//! The database browser against the fake OS and the emulated MariaDB.
#![allow(
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::db::DbService;
use crate::host::{DriftKind, HostService};
use crate::records::DbEngine;
use crate::system::FakeSystem;
use crate::tenant::TenantService;
use crate::validate::Limits;

const NAME: &str = "db.example.net";

struct Harness {
    _dir: tempfile::TempDir,
    sys: Arc<FakeSystem>,
    ctx: Ctx,
    tenants: TenantService,
    svc: DbBrowserService,
}

fn args(c: &CommandSpec) -> Vec<String> {
    c.args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// Accounts `alice` (databases `alice_wp`, `alice_shop`) and `bob`
/// (`bob_wp`); MariaDB installed; phpMyAdmin installed; the browser on.
async fn harness_with(configure: impl FnOnce(&mut Config)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.state_dir = dir.path().join("state");
    cfg.home_base = dir.path().join("home");
    cfg.systemd_unit_dir = dir.path().join("systemd");
    cfg.nginx_log_dir = dir.path().join("log");
    cfg.php_conf_dir = dir.path().join("php");
    cfg.nginx_conf_dir = dir.path().join("nginx").join("oxpanel.d");
    cfg.nginx_include_file = dir
        .path()
        .join("nginx")
        .join("conf.d")
        .join("00-oxpanel.conf");
    crate::config::sandbox_feature_paths(&mut cfg, dir.path());
    cfg.db_browser.enabled = true;
    cfg.db_browser.name = Domain::parse(NAME).ok();
    configure(&mut cfg);
    for d in [
        &cfg.home_base,
        &cfg.systemd_unit_dir,
        &cfg.db_browser.pma_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(cfg.db_browser.pma_dir.join("index.php"), "<?php\n").unwrap();
    std::fs::create_dir_all(cfg.db_browser.pma_config.parent().unwrap()).unwrap();
    std::fs::write(
        &cfg.db_browser.pma_config,
        "<?php\n$cfg['Servers'][1]['auth_type'] = 'cookie';\n",
    )
    .unwrap();
    std::fs::create_dir_all(cfg.db_browser.package_nginx_file.parent().unwrap()).unwrap();
    std::fs::write(
        &cfg.db_browser.package_nginx_file,
        "location /phpMyAdmin/ { }\n",
    )
    .unwrap();
    let sys = Arc::new(FakeSystem::new());
    sys.install_mariadb();
    let ctx = Ctx::new(cfg, sys.clone(), false);
    ctx.store.init().unwrap();
    let tenants = TenantService::new(ctx.clone());
    for t in ["alice", "bob"] {
        tenants.create(t, Limits::default(), "").await.unwrap();
    }
    let db = DbService::new(ctx.clone());
    for (t, d) in [
        ("alice", "alice_wp"),
        ("alice", "alice_shop"),
        ("bob", "bob_wp"),
    ] {
        db.create_database(t, d, DbEngine::Mariadb).await.unwrap();
    }
    // As the daemon does at start: the sshd drop-in is in place.
    crate::sftp::converge_all(&ctx).await.unwrap();
    sys.clear_calls();
    Harness {
        _dir: dir,
        sys,
        svc: DbBrowserService::new(ctx.clone()),
        tenants,
        ctx,
    }
}

/// The certificate in place, as the host-certificate sweep leaves it.
fn place_certificate(h: &Harness) {
    let cfg = &h.ctx.config.host_certs;
    let c = consumer().unwrap();
    std::fs::create_dir_all(&cfg.cert_dir).unwrap();
    std::fs::write(crate::host_certs::cert_path(cfg, &c), "cert").unwrap();
    std::fs::write(crate::host_certs::key_path(cfg, &c), "key").unwrap();
    std::fs::set_permissions(
        crate::host_certs::key_path(cfg, &c),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

async fn ready() -> Harness {
    let h = harness_with(|_| {}).await;
    place_certificate(&h);
    {
        let _g = h.ctx.lock.lock().await;
        sweep::apply(&h.ctx).await.unwrap();
    }
    h.sys.clear_calls();
    h
}

/// Scripts that changed something on the server.
fn mutations(h: &Harness) -> Vec<String> {
    h.sys
        .mariadb_scripts()
        .into_iter()
        .filter(|s| s != mariadb::SNAPSHOT_SQL)
        .collect()
}

fn code(e: &Error) -> Option<DbBrowserCode> {
    match e {
        Error::DbBrowser { code, .. } => Some(*code),
        _ => None,
    }
}

async fn reconcile(h: &Harness) -> Vec<crate::host::Drift> {
    HostService::new(h.ctx.clone()).reconcile().await.unwrap()
}

#[tokio::test]
async fn a_session_gets_exactly_the_accounts_databases_and_a_single_use_ticket() {
    let h = ready().await;
    let o = h.svc.open("alice", "uid 990").await.unwrap();
    assert_eq!(o.url, "https://db.example.net/oxpanel-signon.php");
    assert_eq!(o.token.len(), 43);
    assert!(o
        .token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!((o.open, o.max), (1, 3));
    assert!(
        !format!("{o:?}").contains(&o.token),
        "the token is never printed"
    );
    let s = &o.session;
    assert_eq!(s.databases, vec!["alice_shop", "alice_wp"]);
    assert!(!s.claimed);
    assert_eq!(s.claim_by_unix, s.created_at_unix + 120);
    assert_eq!(s.expires_at_unix, s.created_at_unix + 1800);
    let id = SessionId::parse(&s.id).unwrap();
    let account = id.account();
    // One script: the account (hash only, a connection limit, nothing
    // global) and the account users' privileges on each database, escaped.
    let scripts = mutations(&h);
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    let privileges = mariadb::DB_PRIVILEGES.join(", ");
    let expected = format!(
        "CREATE USER '{account}'@'localhost' IDENTIFIED VIA mysql_native_password USING '*"
    );
    assert!(scripts[0].starts_with(&expected), "{}", scripts[0]);
    assert!(scripts[0].contains("' WITH MAX_USER_CONNECTIONS 10;\n"));
    assert!(scripts[0].ends_with(&format!(
        "GRANT {privileges} ON `alice\\_shop`.* TO '{account}'@'localhost';\nGRANT {privileges} ON `alice\\_wp`.* TO '{account}'@'localhost';\n"
    )));
    assert!(!scripts[0].contains("bob"));
    // The password went to the client's standard input only, as a hash.
    let call = h.sys.calls_to(bin::MARIADB).into_iter().last().unwrap();
    assert!(args(&call).iter().all(|a| !a.contains("oxpanel_dbb")));
    // The ticket: named by the token's hash, 0640, user and password.
    let path = h
        .ctx
        .config
        .db_browser
        .tickets_dir()
        .join(ticket_name(&o.token));
    let md = std::fs::metadata(&path).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o640);
    let t: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(t["user"], account);
    let password = t["password"].as_str().unwrap();
    assert_eq!(password.len(), 32);
    assert!(
        !scripts[0].contains(password),
        "only the hash reaches MariaDB"
    );
    assert_eq!(t["claim_by"], s.claim_by_unix);
    assert_eq!(t["expires_at"], s.expires_at_unix);
    let dir_mode = std::fs::metadata(h.ctx.config.db_browser.tickets_dir()).unwrap();
    assert_eq!(dir_mode.permissions().mode() & 0o777, 0o730);
    // The record never holds the token or the password.
    let rec = std::fs::read_to_string(
        h.ctx
            .config
            .state_dir
            .join("db-browser")
            .join("sessions")
            .join(format!("{id}.json")),
    )
    .unwrap();
    assert!(!rec.contains(&o.token) && !rec.contains(password));
    // The server sees the account with exactly that.
    let server = h.sys.mariadb_admin(mariadb::SNAPSHOT_SQL).unwrap();
    assert!(server.contains(&format!("account\t{account}\tlocalhost\t0\t10\t")));
    assert!(reconcile(&h).await.is_empty(), "{:?}", reconcile(&h).await);
    // Listed (once claimed: its ticket gone).
    std::fs::remove_file(&path).unwrap();
    let l = h.svc.list("alice").unwrap();
    assert_eq!(l.len(), 1);
    assert!(l[0].claimed);
    assert!(h.svc.list("bob").unwrap().is_empty());
    assert_eq!(h.svc.list("").unwrap().len(), 1);
}

#[tokio::test]
async fn refusals_create_nothing() {
    let h = harness_with(|_| {}).await;
    // No certificate yet.
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::Unavailable), "{e}");
    assert!(e.to_string().contains("waiting for its certificate"), "{e}");
    place_certificate(&h);
    // Unknown account, invalid name.
    assert!(matches!(
        h.svc.open("carol", "p").await,
        Err(Error::TenantNotFound(_))
    ));
    assert!(matches!(
        h.svc.open("../x", "p").await,
        Err(Error::InvalidInput { .. })
    ));
    // No database.
    h.tenants
        .create("carol", Limits::default(), "")
        .await
        .unwrap();
    let e = h.svc.open("carol", "p").await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::NoDatabases), "{e}");
    // MariaDB down.
    h.sys.set_mariadb_running(false);
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert_eq!(
        code(&e),
        Some(DbBrowserCode::DatabaseServerUnavailable),
        "{e}"
    );
    h.sys.set_mariadb_running(true);
    // Suspended.
    h.tenants.set_suspended("alice", true).await.unwrap();
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::AccountSuspended), "{e}");
    assert!(e.to_string().starts_with("account_suspended: "));
    h.tenants.set_suspended("alice", false).await.unwrap();
    assert!(mutations(&h).iter().all(|s| !s.contains("oxpanel_dbb")));
    assert!(SessionStore::new(&h.ctx.config).list().unwrap().is_empty());
    // At the limit.
    for _ in 0..3 {
        h.svc.open("alice", "p").await.unwrap();
    }
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::SessionLimitReached), "{e}");
    assert!(e.to_string().contains("3 of 3"), "{e}");
    // Another account is not affected.
    h.svc.open("bob", "p").await.unwrap();
}

#[tokio::test]
async fn the_component_off_or_its_name_taken_refuses() {
    let h = harness_with(|c| c.db_browser.enabled = false).await;
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::Unavailable));
    assert!(e.to_string().contains("install.sh --db-browser"), "{e}");
    let h = harness_with(|_| {}).await;
    place_certificate(&h);
    std::fs::remove_file(h.ctx.config.db_browser.pma_dir.join("index.php")).unwrap();
    let e = h.svc.open("alice", "p").await.unwrap_err();
    assert!(e.to_string().contains("phpMyAdmin is not installed"), "{e}");
}

#[tokio::test]
async fn closing_drops_the_account_then_ends_its_connections() {
    let h = ready().await;
    let a = h.svc.open("alice", "p").await.unwrap();
    let b = h.svc.open("alice", "p").await.unwrap();
    h.svc.open("bob", "p").await.unwrap();
    h.sys.clear_calls();
    assert_eq!(h.svc.close("alice", &a.session.id).await.unwrap(), 1);
    let g = SessionId::parse(&a.session.id).unwrap().grantee();
    assert_eq!(
        mutations(&h),
        vec![format!("DROP USER IF EXISTS {g};\nKILL USER {g};\n")]
    );
    assert!(!h
        .ctx
        .config
        .db_browser
        .tickets_dir()
        .join(ticket_name(&a.token))
        .exists());
    let e = h.svc.close("alice", &a.session.id).await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::SessionNotFound));
    // Another account's session cannot be closed by naming it.
    let bob = h.svc.list("bob").unwrap().remove(0);
    let e = h.svc.close("alice", &bob.id).await.unwrap_err();
    assert_eq!(code(&e), Some(DbBrowserCode::SessionNotFound));
    assert!(matches!(
        h.svc.close("alice", "'; DROP USER root; --").await,
        Err(Error::InvalidInput { .. })
    ));
    assert_eq!(h.svc.close("alice", "").await.unwrap(), 1);
    assert!(h.svc.list("alice").unwrap().is_empty());
    assert_eq!(h.svc.list("bob").unwrap().len(), 1);
    let server = h.sys.mariadb_admin(mariadb::SNAPSHOT_SQL).unwrap();
    assert!(!server.contains(&SessionId::parse(&b.session.id).unwrap().account()));
    assert!(reconcile(&h).await.is_empty());
}

#[tokio::test]
async fn suspension_and_the_sweep_end_sessions() {
    let h = ready().await;
    h.svc.open("alice", "p").await.unwrap();
    h.tenants.set_suspended("alice", true).await.unwrap();
    assert!(SessionStore::new(&h.ctx.config)
        .list_tenant("alice")
        .unwrap()
        .is_empty());
    h.tenants.set_suspended("alice", false).await.unwrap();
    // Never claimed in time, expired: ended by the sweep. Claimed and
    // live: kept.
    let unclaimed = h.svc.open("alice", "p").await.unwrap();
    let expired = h.svc.open("alice", "p").await.unwrap();
    let live = h.svc.open("bob", "p").await.unwrap();
    let store = SessionStore::new(&h.ctx.config);
    let mut r = store
        .load(&SessionId::parse(&unclaimed.session.id).unwrap())
        .unwrap()
        .unwrap();
    r.claim_by_unix = 1;
    store.save(&r).unwrap();
    let mut r = store
        .load(&SessionId::parse(&expired.session.id).unwrap())
        .unwrap()
        .unwrap();
    r.expires_at_unix = 1;
    store.save(&r).unwrap();
    std::fs::remove_file(
        h.ctx
            .config
            .db_browser
            .tickets_dir()
            .join(ticket_name(&live.token)),
    )
    .unwrap();
    let mut r = store
        .load(&SessionId::parse(&live.session.id).unwrap())
        .unwrap()
        .unwrap();
    r.claim_by_unix = 1;
    store.save(&r).unwrap();
    {
        let _g = h.ctx.lock.lock().await;
        sweep::sweep_once(&h.ctx).await.unwrap();
    }
    let left: Vec<String> = store.list().unwrap().into_iter().map(|r| r.id).collect();
    assert_eq!(left, vec![live.session.id.clone()]);
    assert!(reconcile(&h).await.is_empty());
}

#[tokio::test]
async fn files_service_and_switching_off() {
    let h = harness_with(|_| {}).await;
    {
        let _g = h.ctx.lock.lock().await;
        sweep::apply(&h.ctx).await.unwrap();
    }
    let cfg = &h.ctx.config.db_browser;
    // Before the certificate: 503 on port 80, no HTTPS server.
    let nginx = std::fs::read_to_string(&cfg.nginx_file).unwrap();
    assert!(nginx.contains("return 503;") && !nginx.contains("443"));
    // The package's location neutralised; its configuration kept once.
    assert_eq!(
        std::fs::read_to_string(&cfg.package_nginx_file).unwrap(),
        render::PACKAGE_NOTE
    );
    let orig =
        std::fs::read_to_string(format!("{}.oxpanel-orig", cfg.pma_config.display())).unwrap();
    assert!(orig.contains("'cookie'"));
    let pma = std::fs::read_to_string(&cfg.pma_config).unwrap();
    assert!(pma.contains("'signon'") && !pma.contains("'cookie'"));
    assert_eq!(
        std::fs::metadata(&cfg.pma_config)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    // The registration for the host certificate.
    let reg = std::fs::read_to_string(registration_path(&h.ctx)).unwrap();
    assert!(reg.ends_with("name=db.example.net\nchallenges=engine\n"));
    // The service: enabled and restarted after the files changed.
    let units: Vec<Vec<String>> = h.sys.calls_to(bin::SYSTEMCTL).iter().map(args).collect();
    assert!(
        units.contains(&vec!["enable".into(), "--".into(), SERVICE.into()]),
        "{units:?}"
    );
    assert!(
        units.contains(&vec!["restart".into(), "--".into(), SERVICE.into()]),
        "{units:?}"
    );
    // The host certificates' challenge file leaves the name to the browser.
    assert!(crate::host_certs::render_challenges(&h.ctx)
        .unwrap()
        .is_none());
    assert!(reconcile(&h).await.is_empty(), "{:?}", reconcile(&h).await);
    // The certificate arrives: the sweep switches to HTTPS.
    place_certificate(&h);
    {
        let _g = h.ctx.lock.lock().await;
        sweep::sweep_once(&h.ctx).await.unwrap();
    }
    let nginx = std::fs::read_to_string(&cfg.nginx_file).unwrap();
    assert!(nginx.contains("listen 443 ssl http2;"), "{nginx}");
    // An edited file is drift; a restart (apply) repairs it.
    std::fs::write(cfg.signon_path(), "<?php echo 'x';\n").unwrap();
    std::fs::write(&cfg.package_nginx_file, "location /phpMyAdmin/ { }\n").unwrap();
    let kinds: Vec<DriftKind> = reconcile(&h).await.into_iter().map(|d| d.kind).collect();
    assert_eq!(kinds, vec![DriftKind::DbBrowserConfigDrift; 2]);
    {
        let _g = h.ctx.lock.lock().await;
        sweep::apply(&h.ctx).await.unwrap();
    }
    assert!(reconcile(&h).await.is_empty());
    // Switched off: the server, registration and service go; phpMyAdmin's
    // configuration stays the engine's signon-only one.
    h.svc.open("alice", "p").await.unwrap();
    let mut off = (*h.ctx.config).clone();
    off.db_browser.enabled = false;
    let ctx = Ctx::new(off, h.sys.clone(), false);
    h.sys.clear_calls();
    {
        let _g = ctx.lock.lock().await;
        sweep::apply(&ctx).await.unwrap();
    }
    assert!(!cfg.nginx_file.exists() && !registration_path(&ctx).exists());
    assert!(!cfg.fpm_conf_path().exists() && !cfg.signon_path().exists());
    assert!(std::fs::read_to_string(&cfg.pma_config)
        .unwrap()
        .contains("'signon'"));
    let units: Vec<Vec<String>> = h.sys.calls_to(bin::SYSTEMCTL).iter().map(args).collect();
    assert!(units.contains(&vec![
        "disable".into(),
        "--now".into(),
        "--".into(),
        SERVICE.into()
    ]));
    assert!(SessionStore::new(&ctx.config).list().unwrap().is_empty());
    // The host certificates forget the pair of the removed registration.
    crate::host_certs::converge(&ctx).await;
    let d = HostService::new(ctx.clone()).reconcile().await.unwrap();
    assert!(d.is_empty(), "{d:?}");
}

#[tokio::test]
async fn orphans_are_reported_and_dropped_at_start() {
    let h = ready().await;
    let o = h.svc.open("alice", "p").await.unwrap();
    let id = SessionId::parse(&o.session.id).unwrap();
    // The record lost (by hand): the account and the ticket are orphans.
    SessionStore::new(&h.ctx.config).delete(&id).unwrap();
    let kinds: Vec<DriftKind> = reconcile(&h).await.into_iter().map(|d| d.kind).collect();
    assert_eq!(kinds, vec![DriftKind::OrphanDbBrowserAccount; 2]);
    // The database module leaves the temporary account to the browser.
    let db = crate::db::drifts(&h.ctx, &h.ctx.store.list_tenants().unwrap())
        .await
        .unwrap();
    assert!(db.is_empty(), "{db:?}");
    converge(&h.ctx).await;
    assert!(reconcile(&h).await.is_empty());
    let server = h.sys.mariadb_admin(mariadb::SNAPSHOT_SQL).unwrap();
    assert!(!server.contains(&id.account()));
    // An interrupted record (left creating by a crash) is rolled back.
    let o = h.svc.open("alice", "p").await.unwrap();
    let store = SessionStore::new(&h.ctx.config);
    let mut r = store
        .load(&SessionId::parse(&o.session.id).unwrap())
        .unwrap()
        .unwrap();
    r.state = SessionState::Creating;
    store.save(&r).unwrap();
    let kinds: Vec<DriftKind> = reconcile(&h).await.into_iter().map(|d| d.kind).collect();
    assert_eq!(kinds, vec![DriftKind::DbBrowserSessionDrift]);
    converge(&h.ctx).await;
    assert!(store.list().unwrap().is_empty());
    assert!(reconcile(&h).await.is_empty());
}

#[tokio::test]
async fn a_temporary_account_with_more_than_its_databases_is_drift() {
    let h = ready().await;
    let o = h.svc.open("alice", "p").await.unwrap();
    let g = SessionId::parse(&o.session.id).unwrap().grantee();
    h.sys
        .mariadb_admin(&format!("GRANT SELECT ON `bob\\_wp`.* TO {g};\n"))
        .unwrap();
    let d = reconcile(&h).await;
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].kind, DriftKind::DbBrowserSessionDrift);
    assert!(d[0].detail.contains("bob\\_wp"), "{d:?}");
}

#[tokio::test]
async fn a_site_cannot_take_the_browsers_name() {
    let h = ready().await;
    let vh = crate::vhost::VHostService::new(h.ctx.clone());
    let e = vh
        .configure(crate::vhost::VHostRequest {
            domain: NAME.into(),
            tenant: "alice".into(),
            ..crate::vhost::VHostRequest::default()
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("database browser"), "{e}");
}

#[tokio::test]
async fn a_dropped_database_does_not_block_its_recreation() {
    let h = ready().await;
    h.svc.open("alice", "p").await.unwrap();
    let db = DbService::new(h.ctx.clone());
    // By hand on the server (as the session itself could): the grant row
    // stays with the temporary account.
    h.sys
        .mariadb_admin("DROP DATABASE IF EXISTS `alice_shop`;\n")
        .unwrap();
    h.ctx
        .store
        .delete_database(&DbName::parse("alice_shop", "n").unwrap())
        .unwrap();
    db.create_database("alice", "alice_shop", DbEngine::Mariadb)
        .await
        .unwrap();
    assert!(reconcile(&h).await.is_empty());
}

#[test]
fn temporary_grantees_are_recognised() {
    assert!(is_temp_grantee(
        "'oxpanel_dbb_0123456789abcdef01234567'@'localhost'"
    ));
    assert!(!is_temp_grantee("'alice_app'@'localhost'"));
    assert!(!is_temp_grantee("oxpanel_dbb_x"));
}

#[test]
fn tokens_and_ticket_names() {
    let t = new_token().unwrap();
    assert_eq!(t.len(), 43);
    assert_ne!(t, new_token().unwrap());
    // What PHP's hash('sha256', 'abc') prints.
    assert_eq!(
        ticket_name("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let p = random_alnum(32).unwrap();
    assert_eq!(p.len(), 32);
    assert!(p.bytes().all(|b| b.is_ascii_alphanumeric()));
}
