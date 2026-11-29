//! Custom error pages: files in the account's home, written as the account.
//!
//! `~/.oxpanel/error-pages/<domain>/<code>.html`. The file manager's worker
//! writes them (as the account: `openat2` beneath the home, no symlink
//! followed, the disk quota charged). The web server gets traverse on the
//! two directories above and read on the site's directory (ACLs set with
//! `--physical`), and on SELinux hosts the site's directory is made
//! label-equivalent to `/usr/share/nginx/html`, like a document root.
//! Nginx serves them only through an `internal` location with
//! `disable_symlinks on` (see [`super::render`]).

use std::path::{Path, PathBuf};

use crate::ctx::Ctx;
use crate::error::{Error, Result, WebCode};
use crate::files::FileService;
use crate::files_worker::Kind;
use crate::records::TenantRecord;
use crate::system::{bin, CommandSpec};
use crate::validate::Domain;

use super::{PageState, ERROR_PAGE_CODES};

const BASE: &str = ".oxpanel/error-pages";

pub fn parse_code(code: u32) -> Result<u16> {
    u16::try_from(code)
        .ok()
        .filter(|c| ERROR_PAGE_CODES.contains(c))
        .ok_or_else(|| {
            Error::web(
                WebCode::ErrorPageCodeUnsupported,
                format!(
                    "{code} is not one of {}",
                    ERROR_PAGE_CODES.map(|c| c.to_string()).join(", ")
                ),
            )
        })
}

/// The site's directory, relative to the home.
pub fn rel_dir(domain: &Domain) -> String {
    format!("{BASE}/{domain}")
}

/// The site's directory, absolute.
pub fn dir(home: &Path, domain: &Domain) -> PathBuf {
    home.join(rel_dir(domain))
}

fn rel_file(domain: &Domain, code: u16) -> String {
    format!("{}/{code}.html", rel_dir(domain))
}

/// Create the directories as the account, let the web server read the
/// site's directory, label it, and write the page as the account.
pub async fn write(
    ctx: &Ctx,
    tenant: &TenantRecord,
    domain: &Domain,
    code: u16,
    html: &[u8],
    first: bool,
) -> Result<()> {
    let files = FileService::new(ctx.clone());
    files
        .make_dir(&tenant.username, &rel_dir(domain), true)
        .await?;
    grant_web_access(ctx, &tenant.home, domain).await?;
    if ctx.selinux {
        let vhosts = crate::vhost::VHostService::new(ctx.clone());
        let d = dir(&tenant.home, domain);
        if first {
            vhosts.label_docroot(&d).await?;
        } else {
            relabel(ctx, &d).await?;
        }
    }
    // Whatever the account put in the page's place (a link, a hard link,
    // a directory) goes first, as the account; then a fresh file.
    remove_as_account(
        ctx,
        tenant,
        &tenant.home.join(rel_file(domain, code)),
        "-rf",
    )
    .await?;
    files
        .write(&tenant.username, &rel_file(domain, code), html, true)
        .await?;
    Ok(())
}

/// `--x` on `~/.oxpanel` and `~/.oxpanel/error-pages`, `r-x` (and the same
/// as default ACL) on the site's directory. `--physical`: a symlink the
/// account planted is skipped, never followed.
async fn grant_web_access(ctx: &Ctx, home: &Path, domain: &Domain) -> Result<()> {
    let timeout = ctx.config.command_timeout;
    let web = &ctx.config.web_user;
    ctx.sys
        .run_ok(
            CommandSpec::new(bin::SETFACL, timeout)
                .args(["--physical", "-m"])
                .arg(format!("u:{web}:--x"))
                .arg("--")
                .arg(home.join(".oxpanel"))
                .arg(home.join(BASE)),
        )
        .await?;
    ctx.sys
        .run_ok(
            CommandSpec::new(bin::SETFACL, timeout)
                .args(["--physical", "-m"])
                .arg(format!("u:{web}:r-x"))
                .args(["-d", "-m"])
                .arg(format!("u:{web}:r-x"))
                .arg("--")
                .arg(dir(home, domain)),
        )
        .await?;
    Ok(())
}

async fn relabel(ctx: &Ctx, d: &Path) -> Result<()> {
    ctx.sys
        .run_ok(
            CommandSpec::new(bin::RESTORECON, ctx.config.command_timeout)
                .args(["-RF", "--"])
                .arg(d),
        )
        .await?;
    Ok(())
}

/// The recorded codes with whether their file is there (listed as the
/// account: a symlinked directory is not followed).
pub async fn states(
    ctx: &Ctx,
    tenant: &TenantRecord,
    domain: &Domain,
    codes: &[u16],
) -> Result<Vec<PageState>> {
    let mut found = std::collections::BTreeMap::new();
    if !codes.is_empty() {
        let files = FileService::new(ctx.clone());
        match files.list(&tenant.username, &rel_dir(domain), 0, 0).await {
            Ok((entries, _, _)) => {
                for e in entries.into_iter().filter(|e| e.kind == Kind::File) {
                    found.insert(e.name, e.size);
                }
            }
            Err(Error::FileRefused { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(codes
        .iter()
        .map(|c| {
            let size = found.get(&format!("{c}.html")).copied();
            PageState {
                code: *c,
                path: rel_file(domain, *c),
                present: size.is_some(),
                size: size.unwrap_or(0),
            }
        })
        .collect())
}

/// Remove one page, as the account (it can only remove its own files).
pub async fn remove_file(
    ctx: &Ctx,
    tenant: &TenantRecord,
    domain: &Domain,
    code: u16,
) -> Result<bool> {
    let path = tenant.home.join(rel_file(domain, code));
    let existed = path.symlink_metadata().is_ok();
    remove_as_account(ctx, tenant, &path, "-f").await?;
    Ok(existed)
}

/// `rm` as the account. The files are the account's own, in its home; if it
/// arranged them so that it cannot remove them itself (a directory without
/// write permission), they stay as its own business — a failure here must
/// never make a page impossible to reset or a site impossible to remove.
async fn remove_as_account(
    ctx: &Ctx,
    tenant: &TenantRecord,
    path: &Path,
    flags: &str,
) -> Result<()> {
    let out = ctx
        .sys
        .run(
            CommandSpec::new(bin::RM, ctx.config.command_timeout)
                .args([flags, "--"])
                .arg(path)
                .as_user(tenant.uid, tenant.gid),
        )
        .await?;
    if !out.success() {
        tracing::warn!(path = %path.display(), stderr = %out.stderr_lossy().trim(), "an error page could not be removed as the account; left in its home");
    }
    Ok(())
}

/// The site is gone: its directory goes (as the account) and so does its
/// label rule.
pub async fn remove_site(
    ctx: &Ctx,
    tenant: &TenantRecord,
    domain: &Domain,
    had_pages: bool,
) -> Result<()> {
    let d = dir(&tenant.home, domain);
    let exists = d.symlink_metadata().is_ok();
    if exists {
        remove_as_account(ctx, tenant, &d, "-rf").await?;
    }
    if ctx.selinux && (had_pages || exists) {
        crate::vhost::VHostService::new(ctx.clone())
            .unlabel_docroot(&d)
            .await?;
    }
    Ok(())
}

/// Reconcile: a recorded page whose file is not in the account's home.
pub async fn drifts(
    ctx: &Ctx,
    tenants: &std::collections::BTreeMap<&str, &TenantRecord>,
    vhosts: &[crate::records::VHostRecord],
    out: &mut Vec<crate::host::Drift>,
) -> Result<()> {
    for v in vhosts.iter().filter(|v| !v.web.error_pages.is_empty()) {
        let Some(t) = tenants.get(v.tenant.as_str()) else {
            continue;
        };
        if t.state != crate::records::TenantState::Ready {
            continue;
        }
        let domain = Domain::parse(&v.domain)?;
        for p in states(ctx, t, &domain, &v.web.error_pages).await? {
            if !p.present {
                out.push(crate::host::Drift::new(
                    crate::host::DriftKind::ErrorPageMissing,
                    format!("{}:{}", v.domain, p.code),
                    format!(
                        "the custom error page ~/{} is not there; Nginx shows its own page",
                        p.path
                    ),
                ));
            }
        }
    }
    Ok(())
}
