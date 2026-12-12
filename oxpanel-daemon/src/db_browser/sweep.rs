//! The component's files and service, the minute sweep that ends sessions,
//! start-up convergence and reconciliation.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use tracing::{error, info, warn};

use super::{
    certificate, end_sessions, group, ours, registration_path, render, secret, systemctl,
    SessionId, SessionState, SessionStore, SERVICE,
};
use crate::ctx::Ctx;
use crate::db::mariadb;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::host::{Drift, DriftKind};
use crate::nginx;
use crate::records::{now_unix, TenantState};
use crate::validate::{Domain, Username};

/// How often sessions are looked at.
pub(super) const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// A file of the component: path, contents, mode, readable by the
/// browser's group.
struct File {
    path: PathBuf,
    text: String,
    mode: u32,
    group: bool,
}

fn nginx_text(ctx: &Ctx, name: &Domain) -> Result<String> {
    let pair = certificate(ctx)?;
    render::nginx_conf(
        &ctx.config.db_browser,
        name,
        pair.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
        &crate::acme::challenge_dir(&ctx.config),
    )
}

/// Every file the engine renders while the browser is on (the Nginx
/// server and the package's neutralised location are written apart).
fn files(ctx: &Ctx, name: &Domain) -> Result<Vec<File>> {
    let cfg = &ctx.config.db_browser;
    Ok(vec![
        File {
            path: cfg.fpm_conf_path(),
            text: render::fpm_conf(cfg, &ctx.config.web_user)?,
            mode: 0o644,
            group: false,
        },
        File {
            path: cfg.signon_path(),
            text: render::signon_php(cfg)?,
            mode: 0o640,
            group: true,
        },
        File {
            path: cfg.pma_config.clone(),
            text: render::pma_config(cfg, &ctx.config.mariadb_socket, &secret(ctx)?)?,
            mode: 0o640,
            group: true,
        },
        File {
            path: registration_path(ctx),
            text: render::registration(name),
            mode: 0o644,
            group: false,
        },
    ])
}

/// phpMyAdmin's own configuration is kept once as `*.oxpanel-orig`.
fn keep_original(path: &std::path::Path) -> Result<()> {
    let orig = PathBuf::from(format!("{}.oxpanel-orig", path.display()));
    if orig.exists() || ours(path)? {
        return Ok(());
    }
    if let Some(bytes) = fsutil::read_optional(path)? {
        fsutil::write_atomic(&orig, &bytes, 0o640)?;
    }
    Ok(())
}

/// The directories, with owners and modes.
async fn ensure_layout(ctx: &Ctx) -> Result<()> {
    let cfg = &ctx.config.db_browser;
    let created = !cfg.etc_dir.exists() || !cfg.data_dir.exists();
    fsutil::ensure_dir(&cfg.etc_dir, 0o755)?;
    super::ensure_tickets_dir(ctx).await?;
    fsutil::ensure_dir(&ctx.config.host_certs.registry_dir, 0o755)?;
    // phpMyAdmin's directory is the package's; only a dry run lacks it.
    if let Some(parent) = cfg.pma_config.parent().filter(|p| !p.exists()) {
        fsutil::ensure_dir(parent, 0o755)?;
    }
    if created && ctx.selinux {
        ctx.sys
            .run_ok(
                crate::system::CommandSpec::new(
                    crate::system::bin::RESTORECON,
                    ctx.config.command_timeout,
                )
                .arg("-R")
                .arg(&cfg.etc_dir)
                .arg(&cfg.data_dir),
            )
            .await?;
    }
    Ok(())
}

async fn unit_active(ctx: &Ctx) -> Result<bool> {
    Ok(ctx
        .sys
        .run(
            systemctl(ctx)
                .args(["is-active", "--quiet", "--", SERVICE])
                .status_is_answer(),
        )
        .await?
        .success())
}

/// Render and write everything, load the Nginx server (validated, rolled
/// back if Nginx refuses), and run the service; or take it all away when
/// the browser is off or cannot be offered. The caller holds the lock.
pub(super) async fn apply(ctx: &Ctx) -> Result<()> {
    let Some(name) = super::active_name(ctx)? else {
        return deactivate(ctx).await;
    };
    let cfg = &ctx.config.db_browser;
    ensure_layout(ctx).await?;
    let gid = group(ctx).await?;
    keep_original(&cfg.pma_config)?;
    let mut changed = false;
    for f in files(ctx, &name)? {
        changed |= fsutil::write_atomic(&f.path, f.text.as_bytes(), f.mode)?;
        if let (true, Some(g)) = (f.group, gid) {
            fsutil::set_owner(&f.path, 0, g)?;
        }
    }
    // The package's location in the default server holds nothing.
    let note = cfg.package_nginx_file.exists()
        && fsutil::write_atomic(
            &cfg.package_nginx_file,
            render::PACKAGE_NOTE.as_bytes(),
            0o644,
        )?;
    let timeout = ctx.config.command_timeout;
    let server = nginx::install_config(
        ctx.sys.as_ref(),
        &cfg.nginx_file,
        &nginx_text(ctx, &name)?,
        timeout,
    )
    .await?;
    if note && !server {
        if let Err(output) = nginx::test_config(ctx.sys.as_ref(), timeout).await? {
            return Err(Error::NginxInvalid(output));
        }
        nginx::reload(ctx.sys.as_ref(), timeout).await?;
    }
    if changed {
        ctx.sys
            .run_ok(systemctl(ctx).args(["enable", "--", SERVICE]))
            .await?;
        ctx.sys
            .run_ok(systemctl(ctx).args(["restart", "--", SERVICE]))
            .await?;
        info!(name = %name, "database browser configured");
    } else if !unit_active(ctx).await? {
        ctx.sys
            .run_ok(systemctl(ctx).args(["enable", "--now", "--", SERVICE]))
            .await?;
    }
    Ok(())
}

/// The browser is off (or cannot be offered): its sessions end, its Nginx
/// server and registration go, the service stops. phpMyAdmin's
/// configuration stays the engine's signon-only one (the package's would
/// be the less safe file); the package's default-server file stays empty.
async fn deactivate(ctx: &Ctx) -> Result<()> {
    let cfg = &ctx.config.db_browser;
    let recs = SessionStore::new(&ctx.config).list()?;
    if !recs.is_empty() {
        end_sessions(ctx, recs).await?;
    }
    if ours(&cfg.nginx_file)? {
        nginx::remove_config(
            ctx.sys.as_ref(),
            &cfg.nginx_file,
            ctx.config.command_timeout,
        )
        .await?;
    }
    let reg = registration_path(ctx);
    if ours(&reg)? {
        fsutil::remove_if_exists(&reg)?;
        // The certificate of the registration goes with it (Nginx no longer
        // names it: the browser's server went first).
        if let Some((crt, key)) = certificate(ctx)? {
            fsutil::remove_if_exists(&key)?;
            fsutil::remove_if_exists(&crt)?;
        }
    }
    if ours(&cfg.fpm_conf_path())? {
        ctx.sys
            .run_ok(systemctl(ctx).args(["disable", "--now", "--", SERVICE]))
            .await?;
        fsutil::remove_if_exists(&cfg.fpm_conf_path())?;
        fsutil::remove_if_exists(&cfg.signon_path())?;
        info!("database browser switched off: its server and service removed");
    }
    Ok(())
}

/// End every session that is over. The caller holds the lock.
async fn sweep_sessions(ctx: &Ctx) -> Result<usize> {
    let now = now_unix();
    let mut stale = Vec::new();
    for r in SessionStore::new(&ctx.config).list()? {
        if super::is_stale(ctx, &r, now)? {
            stale.push(r);
        }
    }
    end_sessions(ctx, stale).await
}

/// Temporary accounts and tickets no record accounts for go. The caller
/// holds the lock.
async fn drop_orphans(ctx: &Ctx) -> Result<()> {
    let recs = SessionStore::new(&ctx.config).list()?;
    let tickets: BTreeSet<&str> = recs.iter().map(|r| r.ticket.as_str()).collect();
    let dir = ctx.config.db_browser.tickets_dir();
    for name in fsutil::list_entry_names(&dir)? {
        if !tickets.contains(name.as_str()) {
            fsutil::remove_if_exists(&dir.join(&name))?;
            warn!(ticket = %name, "a ticket no session accounts for removed");
        }
    }
    let ids: BTreeSet<&str> = recs.iter().map(|r| r.id.as_str()).collect();
    let server = mariadb::snapshot(ctx).await?;
    let mut script = String::new();
    for a in &server.accounts {
        let Some(id) = SessionId::from_account(&a.user) else {
            continue;
        };
        if a.host == mariadb::ACCOUNT_HOST && !ids.contains(id.as_str()) {
            script.push_str(&super::drop_sql(&id));
            warn!(account = %a.user, "a temporary database account no session accounts for dropped");
        }
    }
    if !script.is_empty() {
        mariadb::execute(ctx, script).await?;
    }
    Ok(())
}

/// At start-up: files and service as the configuration says, interrupted
/// and stale sessions ended, orphans dropped. Logged, never fatal.
pub async fn converge(ctx: &Ctx) {
    let _guard = ctx.lock.lock().await;
    if let Err(e) = apply(ctx).await {
        error!(error = %e, "the database browser could not be configured; see `oxpanel-ctl host reconcile`");
    }
    let cfg = &ctx.config.db_browser;
    let has_records = SessionStore::new(&ctx.config)
        .list()
        .map_or(true, |r| !r.is_empty());
    if !cfg.enabled && !has_records {
        return;
    }
    if let Err(e) = sweep_sessions(ctx).await {
        warn!(error = %e, "database browser sessions could not be ended; tried again in a minute");
    }
    match drop_orphans(ctx).await {
        Ok(()) | Err(Error::DbUnavailable(_)) => {}
        Err(e) => warn!(error = %e, "temporary database accounts could not be checked"),
    }
}

/// Every minute: sessions that are over end; the server follows a new
/// (or removed) certificate.
pub fn spawn_sweeper(ctx: Ctx) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SWEEP_EVERY).await;
            let _guard = ctx.lock.lock().await;
            if let Err(e) = sweep_once(&ctx).await {
                warn!(error = %e, "database browser sweep failed; tried again in a minute");
            }
        }
    });
}

pub(super) async fn sweep_once(ctx: &Ctx) -> Result<()> {
    let has_records = !SessionStore::new(&ctx.config).list()?.is_empty();
    if has_records {
        sweep_sessions(ctx).await?;
    }
    if let Some(name) = super::active_name(ctx)? {
        let path = &ctx.config.db_browser.nginx_file;
        if crate::host::compare_file(path, &nginx_text(ctx, &name)?)?.is_some() {
            apply(ctx).await?;
        }
    }
    Ok(())
}

// ---- Reconciliation ----------------------------------------------------------------

/// Findings about the component. The caller holds the mutation lock.
pub async fn drifts(ctx: &Ctx) -> Result<Vec<Drift>> {
    let cfg = &ctx.config.db_browser;
    let recs = SessionStore::new(&ctx.config).list()?;
    let mut out = Vec::new();
    let config_drift =
        |subject: &str, detail: &str| Drift::new(DriftKind::DbBrowserConfigDrift, subject, detail);
    if !cfg.enabled {
        for path in [
            cfg.nginx_file.clone(),
            registration_path(ctx),
            cfg.fpm_conf_path(),
        ] {
            if ours(&path)? {
                out.push(config_drift(
                    &path.display().to_string(),
                    "present while the database browser is off; restart the daemon",
                ));
            }
        }
    } else if let Some(name) = super::active_name(ctx)? {
        let mut expected: Vec<(PathBuf, String)> = files(ctx, &name)?
            .into_iter()
            .map(|f| (f.path, f.text))
            .collect();
        expected.push((cfg.nginx_file.clone(), nginx_text(ctx, &name)?));
        if cfg.package_nginx_file.exists() {
            expected.push((
                cfg.package_nginx_file.clone(),
                render::PACKAGE_NOTE.to_owned(),
            ));
        }
        for (path, text) in expected {
            if let Some(why) = crate::host::compare_file(&path, &text)? {
                out.push(config_drift(&path.display().to_string(), why));
            }
        }
        if !unit_active(ctx).await? {
            out.push(config_drift(SERVICE, "is not running"));
        }
    } else if let Some(why) = super::unavailable_reason(ctx)? {
        out.push(config_drift(
            "db-browser",
            &format!("configured but unavailable: {why}"),
        ));
    }
    if cfg.enabled || !recs.is_empty() {
        session_drifts(ctx, &recs, &mut out).await?;
    }
    Ok(out)
}

/// Sessions against the server: their state and accounts, orphans.
async fn session_drifts(
    ctx: &Ctx,
    recs: &[super::SessionRecord],
    out: &mut Vec<Drift>,
) -> Result<()> {
    let session = |id: &str, detail: String| {
        Drift::new(
            DriftKind::DbBrowserSessionDrift,
            format!("session {id}"),
            detail,
        )
    };
    let now = now_unix();
    for r in recs {
        let t = ctx
            .store
            .load_tenant(&Username::parse_field(&r.tenant, "tenant")?)?;
        let problem = if r.state != SessionState::Ready {
            Some(format!("interrupted ({:?}); restart the daemon", r.state))
        } else if r.expires_at_unix + super::sweep::SWEEP_EVERY.as_secs() * 2 < now {
            Some("expired but not ended".to_owned())
        } else if t.is_none() {
            Some(format!("its account '{}' does not exist", r.tenant))
        } else if t.is_some_and(|t| t.suspended || t.state != TenantState::Ready) {
            Some(format!(
                "its account '{}' is suspended or being deleted",
                r.tenant
            ))
        } else {
            None
        };
        if let Some(p) = problem {
            out.push(session(&r.id, p));
        }
    }
    let server = match mariadb::snapshot(ctx).await {
        Ok(s) => s,
        Err(Error::DbUnavailable(why)) => {
            if !recs.is_empty() {
                out.push(session(
                    "*",
                    format!("{} session(s) cannot be checked: {why}", recs.len()),
                ));
            }
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    for r in recs.iter().filter(|r| r.state == SessionState::Ready) {
        account_drift(r, &server, out)?;
    }
    let ids: BTreeSet<&str> = recs.iter().map(|r| r.id.as_str()).collect();
    for a in &server.accounts {
        if let Some(id) = SessionId::from_account(&a.user) {
            if !ids.contains(id.as_str()) || a.host != mariadb::ACCOUNT_HOST {
                out.push(Drift::new(
                    DriftKind::OrphanDbBrowserAccount,
                    format!("'{}'@'{}'", a.user, a.host),
                    "a temporary database account no session accounts for; restart the daemon",
                ));
            }
        }
    }
    let tickets: BTreeSet<&str> = recs.iter().map(|r| r.ticket.as_str()).collect();
    let dir = ctx.config.db_browser.tickets_dir();
    for name in fsutil::list_entry_names(&dir)? {
        if !tickets.contains(name.as_str()) {
            out.push(Drift::new(
                DriftKind::OrphanDbBrowserAccount,
                dir.join(&name).display().to_string(),
                "a ticket no session accounts for",
            ));
        }
    }
    Ok(())
}

/// A live session's account: present, no global or narrower grants, and
/// database grants only on its account's databases.
fn account_drift(
    r: &super::SessionRecord,
    server: &mariadb::ServerState,
    out: &mut Vec<Drift>,
) -> Result<()> {
    let id = r.session_id()?;
    let grantee = id.grantee();
    let subject = format!("session {}", r.id);
    if !server
        .accounts
        .iter()
        .any(|a| a.user == id.account() && a.host == mariadb::ACCOUNT_HOST)
    {
        out.push(Drift::new(
            DriftKind::DbBrowserSessionDrift,
            subject,
            "its temporary database account does not exist",
        ));
        return Ok(());
    }
    let tenant = Username::parse_field(&r.tenant, "tenant")?;
    let mut allowed = BTreeSet::new();
    for d in &r.databases {
        allowed.insert(mariadb::grant_pattern(&crate::validate::DbName::parse_for(
            d, &tenant, "database",
        )?));
    }
    let mut problems = Vec::new();
    if server.global.contains_key(&grantee) {
        problems.push("holds global privileges".to_owned());
    }
    if server.other.contains_key(&grantee) {
        problems.push("holds table, column, routine, proxy or role grants".to_owned());
    }
    if let Some(held) = server.db_privs.get(&grantee) {
        for (pattern, privileges) in held {
            if !allowed.contains(pattern) {
                problems.push(format!("holds privileges on `{pattern}`"));
            } else if privileges.contains(mariadb::GRANT_OPTION) {
                problems.push(format!("may grant on `{pattern}`"));
            }
        }
    }
    if !problems.is_empty() {
        out.push(Drift::new(
            DriftKind::DbBrowserSessionDrift,
            subject,
            problems.join("; "),
        ));
    }
    Ok(())
}
