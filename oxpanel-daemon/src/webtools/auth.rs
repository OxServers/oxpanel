//! Password files of protected folders.
//!
//! `<nginx dir>/oxpanel-auth/<domain>/<16 hex of sha256(path)>.htpasswd`,
//! next to `oxpanel.d` (never inside it: that directory is included as
//! `*.conf`). Files are 0640 and the directories `02750`, group the web
//! server's: set-gid, so every file created in them — `write_atomic`'s
//! temporary file included — belongs to that group from the start and Nginx
//! can read it at every moment. No account is in that group, so no account's
//! code can read a hash.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tracing::info;

use crate::config::Config;
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::host::{Drift, DriftKind};
use crate::records::VHostRecord;
use crate::validate::Domain;

use super::types::{is_bcrypt_hash, FolderUserName, WebPath};

pub const FILE_MODE: u32 = 0o640;
/// With a group (the web server's): set-gid.
pub const DIR_MODE: u32 = 0o2750;
/// Without one (dry run, tests as a user without that group).
const DIR_MODE_NO_GROUP: u32 = 0o750;
const SUFFIX: &str = ".htpasswd";

/// `<parent of nginx_conf_dir>/oxpanel-auth` (`/etc/nginx/oxpanel-auth`).
pub fn root_dir(cfg: &Config) -> PathBuf {
    cfg.nginx_conf_dir
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join("oxpanel-auth")
}

pub fn site_dir(cfg: &Config, domain: &Domain) -> PathBuf {
    root_dir(cfg).join(domain.as_str())
}

/// The password file of the folder at `path` (without a trailing slash).
pub fn file_path(cfg: &Config, domain: &Domain, path: &WebPath) -> PathBuf {
    let digest = Sha256::digest(path.trimmed().as_bytes());
    let mut name = String::with_capacity(16 + SUFFIX.len());
    for b in digest.iter().take(8) {
        let _ = write!(name, "{b:02x}");
    }
    name.push_str(SUFFIX);
    site_dir(cfg, domain).join(name)
}

/// The files `rec` needs: one per enabled folder, with its contents.
pub fn wanted(cfg: &Config, rec: &VHostRecord) -> Result<Vec<(PathBuf, String)>> {
    let domain = Domain::parse(&rec.domain)?;
    let mut out = Vec::new();
    for f in rec.web.folders.iter().filter(|f| f.enabled) {
        let path = WebPath::parse_field(&f.path, "path")?;
        let mut text = String::new();
        for u in &f.users {
            let name = FolderUserName::parse_field(&u.name, "user")?;
            if !is_bcrypt_hash(&u.hash) {
                return Err(Error::Internal(format!(
                    "the record of '{domain}' holds a password hash in an unexpected form"
                )));
            }
            text.push_str(name.as_str());
            text.push(':');
            text.push_str(&u.hash);
            text.push('\n');
        }
        out.push((file_path(cfg, &domain, &path), text));
    }
    Ok(out)
}

/// The web server's group id, if the host has it.
async fn web_gid(ctx: &Ctx) -> Result<Option<u32>> {
    ctx.sys.group_by_name(&ctx.config.web_user).await
}

fn ensure_dir(dir: &Path, gid: Option<u32>) -> Result<()> {
    fsutil::ensure_dir(dir, DIR_MODE_NO_GROUP)?;
    if let Some(gid) = gid {
        fsutil::set_owner(dir, nix::unistd::geteuid().as_raw(), gid)?;
        fsutil::ensure_dir(dir, DIR_MODE)?;
    }
    Ok(())
}

/// Write every file `rec` needs. Returns whether anything changed.
pub async fn write_files(ctx: &Ctx, rec: &VHostRecord) -> Result<bool> {
    let wanted = wanted(&ctx.config, rec)?;
    if wanted.is_empty() {
        return Ok(false);
    }
    let gid = web_gid(ctx).await?;
    let domain = Domain::parse(&rec.domain)?;
    ensure_dir(&root_dir(&ctx.config), gid)?;
    ensure_dir(&site_dir(&ctx.config, &domain), gid)?;
    let mut changed = false;
    for (path, text) in wanted {
        changed |= fsutil::write_atomic(&path, text.as_bytes(), FILE_MODE)?;
        if let Some(gid) = gid {
            if fsutil::owner_of(&path)?.is_some_and(|(_, g)| g != gid) {
                fsutil::set_owner(&path, nix::unistd::geteuid().as_raw(), gid)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Remove the files `rec` does not need (and the site's directory once it
/// is empty). Returns whether anything was removed.
pub fn prune(cfg: &Config, rec: &VHostRecord) -> Result<bool> {
    let domain = Domain::parse(&rec.domain)?;
    let dir = site_dir(cfg, &domain);
    let keep: Vec<PathBuf> = wanted(cfg, rec)?.into_iter().map(|(p, _)| p).collect();
    let mut removed = false;
    for name in fsutil::list_entry_names(&dir)? {
        let p = dir.join(&name);
        if name.ends_with(SUFFIX) && !keep.contains(&p) {
            removed |= fsutil::remove_if_exists(&p)?;
        }
    }
    if keep.is_empty() && fsutil::list_entry_names(&dir)?.is_empty() {
        removed |= fsutil::remove_empty_dir(&dir)?;
    }
    Ok(removed)
}

/// The site is gone: its directory goes with whatever the engine wrote in it.
pub fn remove_site(cfg: &Config, domain: &Domain) -> Result<bool> {
    let dir = site_dir(cfg, domain);
    let mut removed = false;
    for name in fsutil::list_entry_names(&dir)? {
        if name.ends_with(SUFFIX) {
            removed |= fsutil::remove_if_exists(&dir.join(name))?;
        }
    }
    removed |= fsutil::remove_empty_dir(&dir)?;
    if removed {
        info!(%domain, "password files of protected folders removed");
    }
    Ok(removed)
}

/// Reconcile: every needed file present, equal and private to the web
/// server; nothing under the directory that no site accounts for.
pub async fn drifts(ctx: &Ctx, vhosts: &[VHostRecord], out: &mut Vec<Drift>) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let cfg = &ctx.config;
    let gid = web_gid(ctx).await?;
    let mut known = std::collections::BTreeSet::new();
    for v in vhosts {
        known.insert(v.domain.clone());
        for (path, text) in wanted(cfg, v)? {
            let subject = path.display().to_string();
            match std::fs::symlink_metadata(&path) {
                Err(_) => out.push(Drift::new(
                    DriftKind::WebAuthFileDrift,
                    subject,
                    "a protected folder's password file is missing",
                )),
                Ok(md) => {
                    let bad_mode = !md.is_file() || md.mode() & 0o7777 != FILE_MODE;
                    let bad_group = gid.is_some_and(|g| md.gid() != g);
                    let differs = fsutil::read_optional(&path)?.as_deref() != Some(text.as_bytes());
                    if bad_mode || bad_group || differs {
                        out.push(Drift::new(
                            DriftKind::WebAuthFileDrift,
                            subject,
                            "a protected folder's password file differs from its record (contents, mode or group)",
                        ));
                    }
                }
            }
        }
    }
    let root = root_dir(cfg);
    for name in fsutil::list_entry_names(&root)? {
        let dir = root.join(&name);
        if !known.contains(&name) {
            out.push(Drift::new(
                DriftKind::OrphanWebAuthFile,
                dir.display().to_string(),
                "a password directory without a site",
            ));
            continue;
        }
        let Some(v) = vhosts.iter().find(|v| v.domain == name) else {
            continue;
        };
        let keep: Vec<PathBuf> = wanted(cfg, v)?.into_iter().map(|(p, _)| p).collect();
        for f in fsutil::list_entry_names(&dir)? {
            let p = dir.join(&f);
            if !keep.contains(&p) {
                out.push(Drift::new(
                    DriftKind::OrphanWebAuthFile,
                    p.display().to_string(),
                    "a password file no protected folder of the site uses",
                ));
            }
        }
    }
    Ok(())
}
