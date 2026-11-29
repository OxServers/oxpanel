//! Crash safety of the tier-1 workflows (engine 0.4.0), by `crash_safety.rs`'
//! method: each workflow is interrupted at every external command it runs
//! (the command fails, the daemon dies just before it, the daemon dies just
//! after it), then a new daemon boots on the same disk and the same (fake)
//! operating system — converging as `main` does — and the request is
//! repeated. It must succeed and leave records, files and the database
//! server consistent (`Reconcile` reports nothing, no temporary file is
//! left, every temporary database account belongs to a live session), and
//! a further identical request must keep it so.
//!
//! Stream D: the database browser — opening a session, closing sessions,
//! suspending an account with a session, deleting it (cascade) with one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use common::{Fault, World};
use oxpanel_daemon::backup::BackupService;
use oxpanel_daemon::db::DbService;
use oxpanel_daemon::db_browser::{DbBrowserService, SessionId, SessionState, SessionStore};
use oxpanel_daemon::host::HostService;
use oxpanel_daemon::lifecycle::LifecycleService;
use oxpanel_daemon::records::{DbEngine, JobKind, JobState};
use oxpanel_daemon::tenant::TenantService;
use oxpanel_daemon::validate::{Domain, JobId, Limits, Username};
use oxpanel_daemon::Result;

const TENANT: &str = "alice";
const DB: &str = "alice_wp";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Open,
    Close,
    Suspend,
    Cascade,
}

const ALL: [Op; 4] = [Op::Open, Op::Close, Op::Suspend, Op::Cascade];

#[derive(Debug, Clone)]
struct Daemon {
    ctx: oxpanel_daemon::ctx::Ctx,
    tenants: TenantService,
    host: HostService,
    browser: DbBrowserService,
    lifecycle: LifecycleService,
}

fn world(selinux: bool) -> World {
    let mut w = World::new(selinux);
    let dir = w.dir.path().join("db-browser");
    let b = &mut w.config.db_browser;
    b.enabled = true;
    b.name = Some(Domain::parse("db.host.test").unwrap());
    b.etc_dir = dir.join("etc");
    b.data_dir = dir.join("data");
    b.run_dir = dir.join("run");
    b.nginx_file = dir.join("nginx-db-browser.conf");
    b.package_nginx_file = dir.join("nginx-default.d-phpMyAdmin.conf");
    b.pma_config = dir.join("phpMyAdmin/config.inc.php");
    b.pma_dir = dir.join("phpMyAdmin-files");
    let hc = w.dir.path().join("host-certs");
    w.config.host_certs = oxpanel_daemon::host_certs::HostCertConfig {
        registry_dir: hc.join("host-certificates.d"),
        cert_dir: hc.join("pki"),
        nginx_file: hc.join("nginx-host-certificates.conf"),
    };
    std::fs::create_dir_all(&w.config.db_browser.pma_dir).unwrap();
    std::fs::write(w.config.db_browser.pma_dir.join("index.php"), "<?php\n").unwrap();
    std::fs::create_dir_all(dir.join("phpMyAdmin")).unwrap();
    std::fs::create_dir_all(hc.join("pki")).unwrap();
    // The certificate where the host-certificate sweep leaves it.
    std::fs::write(hc.join("pki/db-browser.crt"), "cert").unwrap();
    std::fs::write(hc.join("pki/db-browser.key"), "key").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            hc.join("pki/db-browser.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    std::fs::create_dir_all(&w.config.backup_dir).unwrap();
    w.chaos.fake.install_mariadb();
    w
}

async fn boot(w: &World) -> Daemon {
    let s = w.boot().await;
    let ctx = s.ctx.clone();
    oxpanel_daemon::db_browser::converge(&ctx).await;
    let backups = BackupService::new(ctx.clone()).with_poll_interval(Duration::from_secs(3600));
    Daemon {
        tenants: s.tenants,
        host: s.host,
        browser: DbBrowserService::new(ctx.clone()),
        lifecycle: LifecycleService::new(ctx.clone(), backups)
            .with_poll_interval(Duration::from_secs(3600)),
        ctx,
    }
}

async fn setup(op: Op, d: &Daemon) {
    d.tenants
        .create(TENANT, Limits::default(), "")
        .await
        .expect("tenant");
    DbService::new(d.ctx.clone())
        .create_database(TENANT, DB, DbEngine::Mariadb)
        .await
        .expect("database");
    if op != Op::Open {
        d.browser.open(TENANT, "test").await.expect("session");
        if op == Op::Close {
            d.browser
                .open(TENANT, "test")
                .await
                .expect("second session");
        }
    }
}

async fn run(op: Op, d: &Daemon) -> Result<()> {
    match op {
        Op::Open => {
            // The panel repeats an open whose answer it never got; one
            // more live session is the result (up to the limit).
            if live(d).len() >= 2 {
                return Ok(());
            }
            d.browser.open(TENANT, "test").await.map(|_| ())
        }
        Op::Close => d.browser.close(TENANT, "").await.map(|_| ()),
        Op::Suspend => d.tenants.set_suspended(TENANT, true).await.map(|_| ()),
        Op::Cascade => {
            drive(d).await;
            if d.ctx
                .store
                .load_tenant(&Username::parse(TENANT).unwrap())?
                .is_some()
                && d.lifecycle
                    .delete_cascade(TENANT, TENANT, 0)
                    .await?
                    .is_some()
            {
                drive(d).await;
            }
            Ok(())
        }
    }
}

async fn drive(d: &Daemon) {
    for _ in 0..50 {
        let running: Vec<String> = d
            .ctx
            .store
            .list_jobs()
            .unwrap()
            .into_iter()
            .filter(|j| j.state == JobState::Running && j.kind == JobKind::DeleteTenant)
            .map(|j| j.id)
            .collect();
        if running.is_empty() {
            return;
        }
        for id in running {
            d.lifecycle
                .step(&JobId::parse(&id).unwrap())
                .await
                .expect("step");
        }
    }
    panic!("the deletion never finished");
}

fn live(d: &Daemon) -> Vec<String> {
    SessionStore::new(&d.ctx.config)
        .list()
        .unwrap()
        .into_iter()
        .filter(|r| r.state == SessionState::Ready)
        .map(|r| r.id)
        .collect()
}

/// Temporary accounts on the (fake) server.
fn temp_accounts(w: &World) -> BTreeSet<String> {
    let snapshot = w
        .chaos
        .fake
        .mariadb_admin(oxpanel_daemon::db::mariadb::SNAPSHOT_SQL)
        .unwrap();
    snapshot
        .lines()
        .filter_map(|l| l.strip_prefix("account\t"))
        .filter_map(|l| l.split('\t').next())
        .filter_map(SessionId::from_account)
        .map(|id| id.to_string())
        .collect()
}

fn verify(op: Op, w: &World, d: &Daemon, context: &str) {
    let recs = SessionStore::new(&d.ctx.config).list().unwrap();
    assert!(
        recs.iter().all(|r| r.state == SessionState::Ready),
        "{context}: an interrupted session is left: {recs:?}"
    );
    let ids: BTreeSet<String> = recs.iter().map(|r| r.id.clone()).collect();
    assert_eq!(
        temp_accounts(w),
        ids,
        "{context}: temporary accounts and sessions differ"
    );
    let tickets: BTreeSet<String> =
        oxpanel_daemon::fsutil::list_entry_names(&w.config.db_browser.tickets_dir())
            .unwrap()
            .into_iter()
            .collect();
    let wanted: BTreeSet<String> = recs.iter().map(|r| r.ticket.clone()).collect();
    assert_eq!(tickets, wanted, "{context}: tickets and sessions differ");
    match op {
        Op::Open => assert!(!recs.is_empty(), "{context}: no session"),
        Op::Close | Op::Suspend | Op::Cascade => {
            assert!(recs.is_empty(), "{context}: a session is left");
        }
    }
    if op == Op::Cascade {
        assert!(
            d.ctx
                .store
                .load_tenant(&Username::parse(TENANT).unwrap())
                .unwrap()
                .is_none(),
            "{context}: tenant left"
        );
    }
}

fn assert_no_temporaries(dir: &Path, context: &str) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".oxpanel-"),
            "{context}: temporary {name} in {}",
            dir.display()
        );
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            assert_no_temporaries(&e.path(), context);
        }
    }
}

async fn assert_consistent(w: &World, d: &Daemon, context: &str) {
    let drifts = d.host.reconcile().await.expect("reconcile");
    assert!(drifts.is_empty(), "{context}: reconcile found {drifts:#?}");
    assert_no_temporaries(w.dir.path(), context);
}

async fn interrupt_and_resume(op: Op, selinux: bool, fault: Fault) -> bool {
    let context = format!("{op:?} selinux={selinux} {fault:?}");
    let w = world(selinux);
    let d = boot(&w).await;
    setup(op, &d).await;
    w.chaos.arm(fault);
    let first = {
        let d = d.clone();
        tokio::spawn(async move { run(op, &d).await })
    };
    tokio::pin!(first);
    tokio::select! {
        _ = &mut first => {}
        () = w.chaos.killed() => {
            first.abort();
            let _ = first.await;
        }
    }
    let hit = w.chaos.was_hit();
    w.chaos.arm(Fault::None);
    drop(d);

    let d = boot(&w).await;
    if let Err(e) = run(op, &d).await {
        panic!("{context}: the repeated request failed: {e}");
    }
    verify(op, &w, &d, &context);
    assert_consistent(&w, &d, &context).await;
    run(op, &d).await.expect("idempotent replay");
    verify(op, &w, &d, &format!("{context} (replay)"));
    assert_consistent(&w, &d, &format!("{context} (replay)")).await;
    hit
}

async fn sweep(op: Op, selinux: bool, failures: &mut Vec<String>) -> usize {
    let mut points = 0;
    for make in [Fault::FailAt, Fault::KillBefore, Fault::KillAfter] {
        let mut k = 0;
        loop {
            match tokio::spawn(interrupt_and_resume(op, selinux, make(k))).await {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    let panic = e.into_panic();
                    let msg = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                        .unwrap_or_else(|| format!("{op:?} {:?}: panicked", make(k)));
                    failures.push(msg.lines().take(12).collect::<Vec<_>>().join(" | "));
                }
            }
            k += 1;
            assert!(k < 300, "{op:?}: runaway workflow");
        }
        points += k;
    }
    points
}

#[tokio::test]
async fn database_browser_workflows_survive_interruption_at_every_command() {
    let mut failures = Vec::new();
    let mut total = 0;
    for selinux in [false, true] {
        for op in ALL {
            let n = sweep(op, selinux, &mut failures).await;
            assert!(n > 0, "{op:?} ran no command at all");
            total += n;
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {total} interruption points failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
