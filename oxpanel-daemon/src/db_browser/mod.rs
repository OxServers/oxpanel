//! The database browser: phpMyAdmin for the accounts, with single sign-on.
//!
//! An optional host component (`install.sh --db-browser`,
//! `OXPANEL_DB_BROWSER=true`): phpMyAdmin from EPEL, run by its own PHP-FPM
//! master as its own account (`oxpanel-db-browser.service`), served by
//! Nginx under a host name of its own over HTTPS (the host-certificate
//! machinery, consumer `db-browser`). phpMyAdmin signs in only through the
//! engine: [`DbBrowserService::open`] creates a temporary MariaDB account
//! with exactly the account's databases, hands its password to phpMyAdmin
//! in a single-use ticket and returns a token once; the account is dropped
//! when the session ends (expiry, close, suspension, deletion).
//!
//! See `docs/superpowers/specs/2026-11-29-tier1-dbbrowser-design.md`.

pub mod config;
pub mod render;
pub mod store;
mod sweep;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::ctx::Ctx;
use crate::db::mariadb::{self, PasswordHash};
use crate::error::{DbBrowserCode, Error, Result};
use crate::fsutil;
use crate::records::{now_unix, DbState, TenantState};
use crate::system::{bin, CommandSpec};
use crate::validate::{DbName, DbPassword, Domain, HostCertConsumer, Username};

pub use config::DbBrowserConfig;
pub use store::{SessionId, SessionRecord, SessionState, SessionStore};
pub use sweep::{converge, drifts, spawn_sweeper};

/// The host-certificate consumer the browser registers as.
pub const CONSUMER: &str = "db-browser";
/// The service that runs phpMyAdmin's PHP.
pub const SERVICE: &str = "oxpanel-db-browser.service";
/// Its account (sysusers).
pub const USER: &str = "oxpanel-dbbrowser";
/// A token must be used within this many seconds.
pub const CLAIM_SECS: u64 = 120;
/// Connections one temporary account may hold.
pub const MAX_USER_CONNECTIONS: u32 = 10;

fn refuse(code: DbBrowserCode, detail: impl Into<String>) -> Error {
    Error::db_browser(code, detail)
}

/// Whether a grantee (`'user'@'host'`) is one of the browser's temporary
/// accounts: their grants are checked by [`drifts`], not by the database
/// module's foreign-reach checks.
pub fn is_temp_grantee(grantee: &str) -> bool {
    grantee.starts_with(&format!("'{}", store::ACCOUNT_PREFIX))
}

fn consumer() -> Result<HostCertConsumer> {
    HostCertConsumer::parse(CONSUMER)
}

fn registration_path(ctx: &Ctx) -> PathBuf {
    ctx.config
        .host_certs
        .registry_dir
        .join(format!("{CONSUMER}.conf"))
}

/// The certificate and key, when both are in place.
fn certificate(ctx: &Ctx) -> Result<Option<(PathBuf, PathBuf)>> {
    let c = consumer()?;
    let cfg = &ctx.config.host_certs;
    let pair = (
        crate::host_certs::cert_path(cfg, &c),
        crate::host_certs::key_path(cfg, &c),
    );
    Ok((pair.0.is_file() && pair.1.is_file()).then_some(pair))
}

/// The certificate is there (a dry run has none and needs none).
fn certificate_ready(ctx: &Ctx) -> Result<bool> {
    Ok(ctx.config.dry_run || certificate(ctx)?.is_some())
}

/// Why `name` cannot be the browser's: another of the names the engine
/// serves has it.
fn conflict(ctx: &Ctx, name: &Domain) -> Result<Option<String>> {
    let n = name.as_str();
    if let Some(v) = ctx
        .store
        .list_vhosts()?
        .into_iter()
        .find(|v| v.all_names().any(|x| x == n))
    {
        return Ok(Some(format!(
            "{n} is a name of the site {} of account '{}'",
            v.domain, v.tenant
        )));
    }
    if crate::mail::certs::port80_names(ctx)?
        .iter()
        .any(|x| x == n)
    {
        return Ok(Some(format!("{n} is one of email's names")));
    }
    for e in crate::host_certs::registrations(&ctx.config.host_certs)? {
        if let crate::host_certs::Entry::Valid(r) = e {
            if r.name == *name && r.consumer.as_str() != CONSUMER {
                return Ok(Some(format!(
                    "{n} is the name of the host certificate '{}'",
                    r.consumer
                )));
            }
        }
    }
    Ok(None)
}

/// Why the browser cannot be offered now (`None`: it can, apart from its
/// certificate). Reads configuration and records only.
pub fn unavailable_reason(ctx: &Ctx) -> Result<Option<String>> {
    let cfg = &ctx.config.db_browser;
    if !cfg.enabled {
        return Ok(Some(
            "the database browser is off on this host (install.sh --db-browser)".into(),
        ));
    }
    let Some(name) = &cfg.name else {
        return Ok(Some("OXPANEL_DB_BROWSER_NAME is not set".into()));
    };
    if !ctx.config.dry_run && !cfg.package_installed() {
        return Ok(Some(
            "phpMyAdmin is not installed (run install.sh --db-browser)".into(),
        ));
    }
    conflict(ctx, name)
}

/// The browser's name while it is rendered (switched on and nothing in
/// the way).
pub fn active_name(ctx: &Ctx) -> Result<Option<Domain>> {
    Ok(match unavailable_reason(ctx)? {
        None => ctx.config.db_browser.name.clone(),
        Some(_) => None,
    })
}

/// The name the browser's own server answers on port 80, if any (the
/// host-certificate challenge file leaves it alone).
pub fn served_name(ctx: &Ctx) -> Result<Option<String>> {
    Ok(active_name(ctx)?.map(|n| n.to_string()))
}

/// A site may not be called by the browser's name.
pub fn check_site_name(ctx: &Ctx, name: &str) -> Result<()> {
    let cfg = &ctx.config.db_browser;
    if cfg.enabled && cfg.name.as_ref().is_some_and(|n| n.as_str() == name) {
        return Err(Error::invalid(
            "domain",
            format!("'{name}' is this host's database browser"),
        ));
    }
    Ok(())
}

/// What `GetHostInfo` says about the browser.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Info {
    pub enabled: bool,
    pub available: bool,
    pub certificate_ready: bool,
    pub host_name: String,
    pub url: String,
    pub reason: String,
    pub session_minutes: u32,
    pub max_sessions: u32,
    pub upload_mb: u32,
}

pub async fn info(ctx: &Ctx) -> Result<Info> {
    let cfg = &ctx.config.db_browser;
    let reason = unavailable_reason(ctx)?;
    let ready = certificate_ready(ctx)?;
    let reason = match reason {
        Some(r) => r,
        None if ready => String::new(),
        None => waiting_reason(ctx).await?,
    };
    Ok(Info {
        enabled: cfg.enabled,
        available: reason.is_empty(),
        certificate_ready: ready,
        host_name: cfg
            .name
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
        url: cfg.name.as_ref().map(render::url).unwrap_or_default(),
        reason,
        session_minutes: cfg.session_minutes,
        max_sessions: cfg.max_sessions,
        upload_mb: cfg.upload_mb,
    })
}

/// Why there is no certificate yet, in the host-certificate machinery's words.
async fn waiting_reason(ctx: &Ctx) -> Result<String> {
    let why = crate::host_certs::status(ctx)
        .await?
        .into_iter()
        .find(|s| s.consumer == CONSUMER)
        .map(|s| s.reason)
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "waiting for the first attempt".into());
    Ok(format!(
        "waiting for its certificate ({why}; oxpanel-ctl cert host {CONSUMER})"
    ))
}

// ---- Sessions ---------------------------------------------------------------------------

/// A session as `ListDatabaseBrowserSessions` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    pub id: String,
    pub tenant: String,
    pub created_at_unix: u64,
    pub claim_by_unix: u64,
    pub expires_at_unix: u64,
    /// The token was used (its ticket is gone).
    pub claimed: bool,
    pub databases: Vec<String>,
}

/// What `OpenDatabaseBrowser` returns. The token is shown once.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub url: String,
    pub token: String,
    pub session: SessionView,
    pub open: u32,
    pub max: u32,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

fn ticket_path(ctx: &Ctx, ticket: &str) -> PathBuf {
    ctx.config.db_browser.tickets_dir().join(ticket)
}

fn ticket_waiting(ctx: &Ctx, rec: &SessionRecord) -> bool {
    std::fs::symlink_metadata(ticket_path(ctx, &rec.ticket)).is_ok()
}

fn view(ctx: &Ctx, rec: &SessionRecord) -> SessionView {
    SessionView {
        id: rec.id.clone(),
        tenant: rec.tenant.clone(),
        created_at_unix: rec.created_at_unix,
        claim_by_unix: rec.claim_by_unix,
        expires_at_unix: rec.expires_at_unix,
        claimed: !ticket_waiting(ctx, rec),
        databases: rec.databases.clone(),
    }
}

/// Whether a session is over (or never got going): interrupted, expired,
/// never claimed in time, or its account gone or suspended.
fn is_stale(ctx: &Ctx, rec: &SessionRecord, now: u64) -> Result<bool> {
    if rec.state != SessionState::Ready
        || rec.expires_at_unix <= now
        || (rec.claim_by_unix < now && ticket_waiting(ctx, rec))
    {
        return Ok(true);
    }
    let t = ctx
        .store
        .load_tenant(&Username::parse_field(&rec.tenant, "tenant")?)?;
    Ok(t.is_none_or(|t| t.suspended || t.state != TenantState::Ready))
}

/// `n` random letters and digits.
fn random_alnum(n: usize) -> Result<String> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in store::random_bytes::<32>()? {
            // 62 * 4 = 248: the rest is rejected, so all are equally likely.
            if b < 248 && out.len() < n {
                if let Some(c) = CHARS.get(usize::from(b % 62)) {
                    out.push(char::from(*c));
                }
            }
        }
    }
    Ok(out)
}

/// A token: 256 random bits, base64url without padding (43 characters).
fn new_token() -> Result<String> {
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(store::random_bytes::<32>()?))
}

/// The ticket's name: SHA-256 of the token, in hex (what the sign-on
/// script computes with `hash('sha256', $token)`).
pub fn ticket_name(token: &str) -> String {
    store::hex(&Sha256::digest(token.as_bytes()))
}

/// The statements that create a session's account: no global privilege,
/// a connection limit, and the account users' privilege list on each
/// database (an escaped grant pattern). Only the password's hash is sent.
pub fn create_sql(id: &SessionId, hash: &PasswordHash, databases: &[DbName]) -> String {
    let grantee = id.grantee();
    let mut s = format!(
        "CREATE USER {grantee} IDENTIFIED VIA {} USING '{}' WITH MAX_USER_CONNECTIONS {MAX_USER_CONNECTIONS};\n",
        mariadb::AUTH_PLUGIN,
        hash.as_str()
    );
    for d in databases {
        let _ = writeln!(
            s,
            "GRANT {} ON `{}`.* TO {grantee};",
            mariadb::DB_PRIVILEGES.join(", "),
            mariadb::grant_pattern(d)
        );
    }
    s
}

/// The statements that end a session's account: dropped first (nobody can
/// connect any more), then its open connections are ended.
pub fn drop_sql(id: &SessionId) -> String {
    let g = id.grantee();
    format!("DROP USER IF EXISTS {g};\nKILL USER {g};\n")
}

/// The gid of the browser's account's group (`None` in a dry run or where
/// it does not exist).
async fn group(ctx: &Ctx) -> Result<Option<u32>> {
    if ctx.config.dry_run {
        return Ok(None);
    }
    ctx.sys.group_by_name(USER).await
}

/// The tickets directory: root:<browser> 0730 — the browser's account may
/// open and remove a ticket whose name it knows, never list them.
async fn ensure_tickets_dir(ctx: &Ctx) -> Result<PathBuf> {
    let cfg = &ctx.config.db_browser;
    let gid = group(ctx).await?;
    fsutil::ensure_dir(&cfg.data_dir, 0o750)?;
    let dir = cfg.tickets_dir();
    fsutil::ensure_dir(&dir, 0o730)?;
    if let Some(g) = gid {
        fsutil::set_owner(&cfg.data_dir, 0, g)?;
        fsutil::set_owner(&dir, 0, g)?;
    }
    Ok(dir)
}

/// End `recs`: each is marked closing, its ticket removed, its account
/// dropped (with its connections), then the record removed. The caller
/// holds the mutation lock.
pub(crate) async fn end_sessions(ctx: &Ctx, mut recs: Vec<SessionRecord>) -> Result<usize> {
    if recs.is_empty() {
        return Ok(0);
    }
    let store = SessionStore::new(&ctx.config);
    let mut script = String::new();
    for r in &mut recs {
        if r.state != SessionState::Closing {
            r.state = SessionState::Closing;
            store.save(r)?;
        }
        fsutil::remove_if_exists(&ticket_path(ctx, &r.ticket))?;
        script.push_str(&drop_sql(&r.session_id()?));
    }
    mariadb::execute(ctx, script).await?;
    for r in &recs {
        store.delete(&r.session_id()?)?;
        info!(tenant = %r.tenant, account = %r.session_id()?.account(), "database browser session ended");
    }
    Ok(recs.len())
}

/// End every session of `tenant` (suspension, deletion). The caller holds
/// the mutation lock. Nothing is asked of MariaDB when there is none.
pub async fn end_tenant_sessions(ctx: &Ctx, tenant: &Username) -> Result<usize> {
    let recs = SessionStore::new(&ctx.config).list_tenant(tenant.as_str())?;
    end_sessions(ctx, recs).await
}

/// After a host certificate was installed: the browser's server follows
/// at once when it is the browser's. The caller holds the mutation lock.
pub async fn certificate_installed(ctx: &Ctx, consumer: &HostCertConsumer) {
    if consumer.as_str() != CONSUMER {
        return;
    }
    if let Err(e) = sweep::apply(ctx).await {
        warn!(error = %e, "the database browser could not switch to its new certificate; see `oxpanel-ctl host reconcile`");
    }
}

#[derive(Debug, Clone)]
pub struct DbBrowserService {
    ctx: Ctx,
}

impl DbBrowserService {
    pub fn new(ctx: Ctx) -> Self {
        Self { ctx }
    }

    /// Open a session for `tenant`; `peer` is logged.
    pub async fn open(&self, tenant: &str, peer: &str) -> Result<Opened> {
        let tenant = Username::parse_field(tenant, "tenant")?;
        let ctx = &self.ctx;
        let cfg = &ctx.config.db_browser;
        let _guard = ctx.lock.lock().await;
        if let Some(why) = unavailable_reason(ctx)? {
            return Err(refuse(DbBrowserCode::Unavailable, why));
        }
        let name = cfg
            .name
            .clone()
            .ok_or_else(|| refuse(DbBrowserCode::Unavailable, "no host name"))?;
        if !certificate_ready(ctx)? {
            return Err(refuse(
                DbBrowserCode::Unavailable,
                waiting_reason(ctx).await?,
            ));
        }
        let t = ctx
            .store
            .load_tenant(&tenant)?
            .ok_or_else(|| Error::TenantNotFound(tenant.to_string()))?;
        if t.state != TenantState::Ready {
            return Err(Error::TenantNotReady(tenant.to_string()));
        }
        if t.suspended {
            return Err(refuse(
                DbBrowserCode::AccountSuspended,
                format!("account '{tenant}' is suspended"),
            ));
        }
        let store = SessionStore::new(&ctx.config);
        let now = now_unix();
        let (stale, live): (Vec<_>, Vec<_>) = store
            .list_tenant(tenant.as_str())?
            .into_iter()
            .partition(|r| is_stale(ctx, r, now).unwrap_or(true));
        if live.len() >= cfg.max_sessions as usize {
            return Err(refuse(
                DbBrowserCode::SessionLimitReached,
                format!(
                    "account '{tenant}' has {} of {} database browser sessions open; close one first",
                    live.len(),
                    cfg.max_sessions
                ),
            ));
        }
        let databases = self.databases(&tenant).await?;
        end_sessions(ctx, stale).await?;
        let (rec, token) = self.create(&tenant, &databases, now).await?;
        info!(tenant = %tenant, peer, account = %rec.session_id()?.account(), databases = databases.len(), expires_at = rec.expires_at_unix, "database browser session opened");
        let open = u32::try_from(live.len() + 1).unwrap_or(u32::MAX);
        Ok(Opened {
            url: render::url(&name),
            token,
            session: view(ctx, &rec),
            open,
            max: cfg.max_sessions,
        })
    }

    /// The account's databases that exist on the server (refused when
    /// MariaDB cannot be used or there are none).
    async fn databases(&self, tenant: &Username) -> Result<Vec<DbName>> {
        let server = match mariadb::snapshot(&self.ctx).await {
            Ok(s) => s,
            Err(Error::DbUnavailable(why)) => {
                return Err(refuse(DbBrowserCode::DatabaseServerUnavailable, why))
            }
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for d in self.ctx.store.list_databases()? {
            if d.tenant == tenant.as_str()
                && d.state == DbState::Ready
                && server.schemata.contains(&d.name)
            {
                out.push(DbName::parse_for(&d.name, tenant, "database")?);
            }
        }
        if out.is_empty() {
            return Err(refuse(
                DbBrowserCode::NoDatabases,
                format!("account '{tenant}' has no database"),
            ));
        }
        Ok(out)
    }

    /// Record, account, ticket, ready — rolled back on any failure.
    async fn create(
        &self,
        tenant: &Username,
        databases: &[DbName],
        now: u64,
    ) -> Result<(SessionRecord, String)> {
        let ctx = &self.ctx;
        let cfg = &ctx.config.db_browser;
        let store = SessionStore::new(&ctx.config);
        let id = SessionId::generate()?;
        let token = new_token()?;
        let mut rec = SessionRecord {
            id: id.to_string(),
            tenant: tenant.to_string(),
            state: SessionState::Creating,
            databases: databases.iter().map(ToString::to_string).collect(),
            ticket: ticket_name(&token),
            created_at_unix: now,
            claim_by_unix: now + CLAIM_SECS,
            expires_at_unix: now + cfg.session_secs(),
        };
        store.save(&rec)?;
        if let Err(e) = self.provision(&rec, &id, databases).await {
            if let Err(e2) = end_sessions(ctx, vec![rec]).await {
                warn!(error = %e2, "a session that could not be opened is left to the next sweep");
            }
            return Err(e);
        }
        rec.state = SessionState::Ready;
        store.save(&rec)?;
        Ok((rec, token))
    }

    /// The temporary account and the ticket that carries its password.
    async fn provision(
        &self,
        rec: &SessionRecord,
        id: &SessionId,
        databases: &[DbName],
    ) -> Result<()> {
        let ctx = &self.ctx;
        let password = random_alnum(32)?;
        let hash = PasswordHash::of(&DbPassword::parse(&password)?);
        mariadb::execute_secret(ctx, create_sql(id, &hash, databases)).await?;
        let dir = ensure_tickets_dir(ctx).await?;
        let ticket = serde_json::json!({
            "user": id.account(),
            "password": password,
            "claim_by": rec.claim_by_unix,
            "expires_at": rec.expires_at_unix,
        });
        let bytes =
            serde_json::to_vec(&ticket).map_err(|e| Error::Internal(format!("ticket: {e}")))?;
        let path = dir.join(&rec.ticket);
        fsutil::write_atomic(&path, &bytes, 0o640)?;
        if let Some(g) = group(ctx).await? {
            fsutil::set_owner(&path, 0, g)?;
        }
        Ok(())
    }

    /// Sessions of `tenant` (empty: of every account), and the limit.
    pub fn list(&self, tenant: &str) -> Result<Vec<SessionView>> {
        let store = SessionStore::new(&self.ctx.config);
        let recs = if tenant.is_empty() {
            store.list()?
        } else {
            store.list_tenant(Username::parse_field(tenant, "tenant")?.as_str())?
        };
        Ok(recs
            .iter()
            .filter(|r| r.state == SessionState::Ready)
            .map(|r| view(&self.ctx, r))
            .collect())
    }

    /// End the sessions of `tenant`, or only `session_id`. Returns how many.
    pub async fn close(&self, tenant: &str, session_id: &str) -> Result<u32> {
        let tenant = Username::parse_field(tenant, "tenant")?;
        let id = if session_id.is_empty() {
            None
        } else {
            Some(SessionId::parse(session_id)?)
        };
        let _guard = self.ctx.lock.lock().await;
        let mut recs = SessionStore::new(&self.ctx.config).list_tenant(tenant.as_str())?;
        if let Some(id) = &id {
            recs.retain(|r| r.id == id.as_str());
            if recs.is_empty() {
                return Err(refuse(
                    DbBrowserCode::SessionNotFound,
                    format!("account '{tenant}' has no session {id}"),
                ));
            }
        }
        let n = match end_sessions(&self.ctx, recs).await {
            Ok(n) => n,
            Err(Error::DbUnavailable(why)) => {
                return Err(refuse(DbBrowserCode::DatabaseServerUnavailable, why))
            }
            Err(e) => return Err(e),
        };
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }
}

/// Root-only state of the component: phpMyAdmin's cookie secret.
fn secret(ctx: &Ctx) -> Result<String> {
    let dir = SessionStore::state_dir(&ctx.config);
    let path = dir.join("blowfish.secret");
    if let Some(bytes) = fsutil::read_optional(&path)? {
        let s = String::from_utf8_lossy(&bytes).trim().to_owned();
        if s.len() == 32 && s.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(s);
        }
    }
    fsutil::ensure_dir(&dir, 0o700)?;
    let s = random_alnum(32)?;
    fsutil::write_atomic(&path, s.as_bytes(), 0o600)?;
    Ok(s)
}

/// Whether a file is one the engine rendered for the component.
fn ours(path: &Path) -> Result<bool> {
    Ok(fsutil::read_optional(path)?.is_some_and(|b| {
        b.starts_with(render::HEADER.as_bytes())
            || b.starts_with(render::PHP_HEADER.as_bytes())
            || b.starts_with(render::HEADER.replace('#', ";").as_bytes())
    }))
}

fn systemctl(ctx: &Ctx) -> CommandSpec {
    CommandSpec::new(bin::SYSTEMCTL, ctx.config.command_timeout)
}

#[cfg(test)]
mod tests;
