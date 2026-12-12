//! Tests of the apps installer against the fake OS: the whole job (download
//! of the fixture release, database, placement as the account on the test's
//! own directories, emulated php-cli), every refusal, every failure's
//! rollback, crash safety (a job interrupted at each step is rolled back at
//! start-up), the lifecycle hooks, and exact argv of every unit.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::fixture::{self, Hostile};
use super::store::{InstallationState, JobState};
use super::validate::AppJobId;
use super::{AppService, InstallRequest, PasswordState};
use crate::config::Config;
use crate::ctx::Ctx;
use crate::error::{AppCode, Error, Result};
use crate::system::fake_apps::AppsFault;
use crate::system::{bin, FakeSystem, OsUser};
use crate::tenant::TenantService;
use crate::validate::{DbName, Limits as TenantLimits};
use crate::vhost::{VHostRequest, VHostService};

type R = std::result::Result<(), Box<dyn std::error::Error>>;

struct Harness {
    dir: tempfile::TempDir,
    sys: Arc<FakeSystem>,
    ctx: Ctx,
    apps: AppService,
}

impl Harness {
    fn home(&self, tenant: &str) -> PathBuf {
        self.dir.path().join("home").join(tenant)
    }

    fn docroot(&self) -> PathBuf {
        self.home("alice").join("public_html")
    }
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let mut cfg = Config::default();
    cfg.state_dir = dir.path().join("state");
    cfg.home_base = dir.path().join("home");
    cfg.systemd_unit_dir = dir.path().join("systemd");
    cfg.nginx_log_dir = dir.path().join("log");
    cfg.php_conf_dir = dir.path().join("php");
    cfg.nginx_conf_dir = dir.path().join("nginx").join("oxpanel.d");
    cfg.nginx_include_file = dir.path().join("nginx/conf.d/00-oxpanel.conf");
    crate::config::sandbox_feature_paths(&mut cfg, dir.path());
    for d in [
        cfg.home_base.clone(),
        cfg.systemd_unit_dir.clone(),
        dir.path().join("nginx").join("conf.d"),
        cfg.apps.download_dir(),
        cfg.apps.verified_dir(),
    ] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }
    std::fs::set_permissions(
        cfg.apps.download_dir(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let sys = Arc::new(FakeSystem::new());
    sys.install_mariadb();
    let me = nix::unistd::geteuid().as_raw();
    sys.add_user(OsUser {
        name: "oxpanel-apps".into(),
        uid: me,
        gid: me,
        home: "/".into(),
        shell: bin::NOLOGIN.into(),
    });
    let ctx = Ctx::new(cfg, sys.clone(), false);
    ctx.store.init().unwrap_or_else(|e| panic!("{e}"));
    let tenants = TenantService::new(ctx.clone());
    for t in ["alice", "bob"] {
        tenants
            .create(t, TenantLimits::default(), "")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let vhosts = VHostService::new(ctx.clone());
    for (domain, tenant, php) in [
        ("example.com", "alice", true),
        ("static.example.com", "alice", false),
        ("bob.example", "bob", true),
    ] {
        vhosts
            .configure(VHostRequest {
                domain: domain.into(),
                tenant: tenant.into(),
                php,
                document_root: if domain == "static.example.com" {
                    "static".into()
                } else {
                    String::new()
                },
                ..VHostRequest::default()
            })
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let apps = AppService::new(ctx.clone()).with_retry_pause(Duration::from_millis(10));
    apps.store().init().unwrap_or_else(|e| panic!("{e}"));
    let h = Harness {
        dir,
        sys,
        ctx,
        apps,
    };
    std::fs::create_dir_all(h.docroot()).unwrap_or_else(|e| panic!("{e}"));
    h.sys.clear_calls();
    h
}

fn request(path: &str) -> InstallRequest {
    InstallRequest::parse(
        "alice",
        "wordpress",
        "example.com",
        path,
        "My blog",
        "siteadmin",
        "owner@example.com",
        "",
        true,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// Wait until the job is over.
async fn finished(h: &Harness, id: &str) -> super::store::JobRecord {
    let id = AppJobId::parse(id).unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..400 {
        if let Ok(Some(j)) = h.apps.store().load_job(&id) {
            if matches!(j.state, JobState::Succeeded | JobState::Failed) {
                return j;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("job {id} did not finish");
}

fn code_of(e: &Error) -> Option<AppCode> {
    match e {
        Error::App { code, .. } => Some(*code),
        _ => None,
    }
}

fn database_exists(h: &Harness, name: &str) -> bool {
    let n = DbName::parse(name, "n").unwrap_or_else(|e| panic!("{e}"));
    h.ctx.store.load_database(&n).ok().flatten().is_some()
}

fn user_exists(h: &Harness, name: &str) -> bool {
    let n = DbName::parse(name, "n").unwrap_or_else(|e| panic!("{e}"));
    h.ctx.store.load_db_user(&n).ok().flatten().is_some()
}

/// Every argument of every command the fake ran, as text.
fn all_args(h: &Harness) -> String {
    h.sys
        .calls()
        .iter()
        .flat_map(|c| c.args.iter().map(|a| a.to_string_lossy().into_owned()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The site: scripts off in upload folders, the folder's front controller.
fn site_is_set_up_for(h: &Harness, folder: &str) -> R {
    let site = h
        .ctx
        .store
        .load_vhost(&crate::validate::Domain::parse("example.com")?)?
        .ok_or("site")?;
    assert!(site.web.wp_uploads_no_scripts);
    assert_eq!(
        site.web
            .app_folders
            .iter()
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>(),
        [folder]
    );
    let conf = std::fs::read_to_string(&site.config_path)?;
    assert!(conf.contains(&format!(
        "try_files $uri $uri/ {folder}/index.php$is_args$args;"
    )));
    Ok(())
}

/// Refused before anything is created: a folder the site blocks.
async fn a_blocked_folder_cannot_take_an_application(h: &Harness) -> R {
    let web = crate::webtools::WebToolsService::new(h.ctx.clone());
    web.set_blocked_paths(
        "example.com",
        &[crate::webtools::folders::RawBlocked {
            kind: Some(crate::webtools::folders::BlockKind::Folder),
            path: "/private".into(),
            note: String::new(),
        }],
    )
    .await?;
    let r = h.apps.install(request("private/wp")).await;
    assert!(
        matches!(
            r,
            Err(Error::Web {
                code: crate::error::WebCode::PathConflict,
                ..
            })
        ),
        "{r:?}"
    );
    assert!(!h.docroot().join("private/wp").exists());
    web.set_blocked_paths("example.com", &[]).await?;
    Ok(())
}

#[tokio::test]
async fn install_end_to_end_places_the_release_as_planned() -> R {
    let h = harness().await;
    let view = h.apps.install(request("blog")).await?;
    let job = finished(&h, &view.job.id).await;
    assert_eq!(
        (job.state, job.code.as_str()),
        (JobState::Succeeded, ""),
        "{job:?}"
    );
    assert_eq!(job.app_version, fixture::VERSION);
    site_is_set_up_for(&h, "/blog")?;
    let blog = h.docroot().join("blog");
    for f in [
        "index.php",
        "wp-load.php",
        "wp-includes/version.php",
        "wp-config.php",
    ] {
        assert!(blog.join(f).is_file(), "{f}");
    }
    let staging: Vec<_> = std::fs::read_dir(&blog)?
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".oxpanel-app-"))
        .collect();
    assert!(staging.is_empty(), "the staging folder is removed");
    let config = std::fs::read_to_string(blog.join("wp-config.php"))?;
    assert!(config.contains("define( 'DB_NAME', 'alice_wp1' );"));
    assert_eq!(
        std::fs::metadata(blog.join("wp-config.php"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(blog
        .join("wp-content/mu-plugins/oxpanel-auto-updates.php")
        .is_file());
    // The database and its user, through the database service.
    assert!(database_exists(&h, "alice_wp1") && user_exists(&h, "alice_wp1"));
    // The record: ready, with what it placed.
    let (list, count, max) = h.apps.list("alice", false).await?;
    assert_eq!((count, max), (1, 10));
    let inst = list
        .first()
        .and_then(|v| v.record.clone())
        .unwrap_or_else(|| panic!("no record"));
    assert_eq!(inst.state, InstallationState::Ready);
    assert_eq!(inst.url, "http://example.com/blog");
    assert!(
        inst.entries.contains(&"wp-config.php".to_owned())
            && inst.entries.contains(&"wp-includes".to_owned())
    );
    assert_eq!(
        list.first().map(|v| v.version.as_str()),
        Some(fixture::VERSION)
    );
    // The password: once (in InstallApp's answer if the job was over by
    // then, else in the first GetAppJob), then never again.
    let first = if view.password_state == PasswordState::Included {
        view.clone()
    } else {
        h.apps.job("alice", &job.id)?
    };
    assert_eq!(first.password_state, PasswordState::Included);
    let pw = first.admin_password.clone().unwrap_or_default();
    assert_eq!(pw.len(), 24);
    let second = h.apps.job("alice", &job.id)?;
    assert_eq!(
        (second.password_state, second.admin_password),
        (PasswordState::AlreadyReturned, None)
    );
    assert!(h
        .apps
        .jobs("alice")?
        .iter()
        .all(|v| v.admin_password.is_none()));
    // Another account does not see the job.
    assert_eq!(
        h.apps.job("bob", &job.id).err().as_ref().and_then(code_of),
        Some(AppCode::JobNotFound)
    );
    // Secrets never in an argv, and only in the installer's standard input.
    let db_pw = config
        .lines()
        .find_map(|l| l.strip_prefix("define( 'DB_PASSWORD', '"))
        .and_then(|l| l.strip_suffix("' );"))
        .unwrap_or_default()
        .to_owned();
    assert_eq!(db_pw.len(), 32);
    let args = all_args(&h);
    assert!(!args.contains(&pw) && !args.contains(&db_pw));
    let scripts = h.sys.apps_scripts();
    assert_eq!(scripts.len(), 1);
    assert!(
        !scripts
            .iter()
            .any(|s| s.contains(&pw) || s.contains("My blog")),
        "values travel base64-encoded"
    );
    // No secret file is left.
    assert!(h.apps.store().secret_files()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_document_root_itself_and_an_existing_empty_folder_are_accepted() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded, "{j:?}");
    assert!(h.docroot().join("wp-config.php").is_file());
    // An existing empty folder of bob's.
    let bob = h.home("bob").join("public_html").join("shop");
    std::fs::create_dir_all(&bob)?;
    let mut r = request("shop");
    r.tenant = crate::validate::Username::parse("bob")?;
    r.domain = crate::validate::Domain::parse("bob.example")?;
    let j = finished(&h, &h.apps.install(r).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded, "{j:?}");
    assert!(!j.create_dir);
    assert!(database_exists(&h, "bob_wp1"));
    Ok(())
}

#[tokio::test]
async fn requests_that_cannot_succeed_are_refused_before_anything_is_created() -> R {
    let h = harness().await;
    std::fs::create_dir_all(h.docroot().join("full"))?;
    std::fs::write(h.docroot().join("full/x.html"), "x")?;
    std::os::unix::fs::symlink("/etc", h.docroot().join("link"))?;
    std::fs::write(h.docroot().join("file"), "x")?;
    let refused = |r: Result<super::JobView>| r.err().as_ref().and_then(code_of);
    assert_eq!(
        refused(h.apps.install(request("full")).await),
        Some(AppCode::TargetNotEmpty)
    );
    assert_eq!(
        refused(h.apps.install(request("link")).await),
        Some(AppCode::TargetSymlink)
    );
    assert_eq!(
        refused(h.apps.install(request("file")).await),
        Some(AppCode::TargetNotDirectory)
    );
    assert_eq!(
        refused(h.apps.install(request("missing/deeper")).await),
        Some(AppCode::TargetMissing)
    );
    let mut r = request("x");
    r.domain = crate::validate::Domain::parse("static.example.com")?;
    assert_eq!(refused(h.apps.install(r).await), Some(AppCode::SiteNotPhp));
    a_blocked_folder_cannot_take_an_application(&h).await?;
    let mut r = request("x");
    r.domain = crate::validate::Domain::parse("bob.example")?;
    assert!(
        matches!(h.apps.install(r).await, Err(Error::VHostNotFound(_))),
        "another account's site"
    );
    assert!(InstallRequest::parse(
        "alice",
        "drupal",
        "example.com",
        "",
        "t",
        "a",
        "a@example.com",
        "",
        false
    )
    .err()
    .as_ref()
    .and_then(code_of)
    .is_some_and(|c| c == AppCode::AppNotFound));
    for bad in ["../x", "/abs", ".hidden", "a//b"] {
        assert!(
            InstallRequest::parse(
                "alice",
                "wordpress",
                "example.com",
                bad,
                "t",
                "a",
                "a@example.com",
                "",
                false
            )
            .is_err(),
            "{bad}"
        );
    }
    // Nothing was created by any of them.
    assert!(h.apps.store().list_jobs()?.is_empty());
    assert!(h.apps.store().list_installations()?.is_empty());
    assert!(!database_exists(&h, "alice_wp1"));
    assert!(!h.sys.calls().iter().any(|c| c.program == bin::SYSTEMD_RUN
        && c.args
            .iter()
            .any(|a| a.to_string_lossy().contains("oxpanel-apps-fetch"))));
    // Overlap and the per-account limit.
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded);
    assert_eq!(
        refused(h.apps.install(request("blog/sub")).await),
        Some(AppCode::TargetInUse)
    );
    assert_eq!(
        refused(h.apps.install(request("")).await),
        Some(AppCode::TargetInUse)
    );
    let mut cfg = (*h.ctx.config).clone();
    cfg.apps.max_per_tenant = 1;
    let ctx = Ctx::new(cfg, h.sys.clone(), false);
    let limited = AppService::new(ctx);
    assert_eq!(
        refused(limited.install(request("other")).await),
        Some(AppCode::InstallationLimitReached)
    );
    // Suspended: refused.
    TenantService::new(h.ctx.clone())
        .set_suspended("alice", true)
        .await?;
    assert_eq!(
        refused(h.apps.install(request("other")).await),
        Some(AppCode::AccountSuspended)
    );
    Ok(())
}

#[tokio::test]
async fn a_component_that_is_missing_makes_installing_unavailable() -> R {
    let h = harness().await;
    h.sys.set_missing(bin::PHP_CLI);
    let r = h.apps.install(request("blog")).await;
    assert_eq!(
        r.err().as_ref().and_then(code_of),
        Some(AppCode::Unavailable)
    );
    let (_, why) = h.apps.catalogue().await?;
    assert!(why.is_some_and(|w| w.contains("php-cli")));
    Ok(())
}

/// After a failed job: no installation, no database, no user, no folder,
/// no secret file, no download.
fn nothing_left(h: &Harness, dir: &Path) {
    assert!(h
        .apps
        .store()
        .list_installations()
        .unwrap_or_default()
        .is_empty());
    assert!(!database_exists(h, "alice_wp1") && !user_exists(h, "alice_wp1"));
    assert!(!dir.exists(), "{} is left", dir.display());
    assert!(h.apps.store().secret_files().unwrap_or_default().is_empty());
    let downloads = std::fs::read_dir(h.ctx.config.apps.download_dir()).map_or(0, Iterator::count);
    assert_eq!(downloads, 0);
}

#[tokio::test]
async fn every_failure_is_rolled_back_with_its_code() -> R {
    for (fault, code) in [
        (AppsFault::DownloadFails, "download_failed"),
        (AppsFault::WrongChecksum, "checksum_mismatch"),
        (AppsFault::InstallerFails, "install_failed"),
        (
            AppsFault::HostileRelease(Hostile::Traversal),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::Absolute),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::SymlinkOut),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::HardLinkOut),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::SecondTop),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::MissingFile),
            "release_invalid",
        ),
        (
            AppsFault::HostileRelease(Hostile::OwnConfig),
            "release_invalid",
        ),
    ] {
        let h = harness().await;
        h.sys.set_apps_fault(fault);
        let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
        assert_eq!(
            (j.state, j.code.as_str()),
            (JobState::Failed, code),
            "{fault:?}: {j:?}"
        );
        nothing_left(&h, &h.docroot().join("blog"));
        assert!(
            !h.dir.path().join("escape.php").exists()
                && !Path::new("/etc/oxpanel-absolute").exists()
        );
        // No password for a failed job.
        let v = h.apps.job("alice", &j.id)?;
        assert_eq!(
            (v.password_state, v.admin_password),
            (PasswordState::Pending, None)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_failure_in_an_existing_folder_empties_it_and_keeps_it() -> R {
    let h = harness().await;
    std::fs::create_dir_all(h.docroot().join("blog"))?;
    h.sys.set_apps_fault(AppsFault::InstallerFails);
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    assert_eq!(j.code, "install_failed");
    assert!(h.docroot().join("blog").is_dir());
    assert_eq!(std::fs::read_dir(h.docroot().join("blog"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn the_verified_cache_is_reused_and_a_tampered_one_is_not() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("a")).await?.job.id).await;
    let cached = super::fetch::verified_path(&h.ctx.config.apps, &j.release_sha1);
    assert!(cached.is_file());
    let fetches = |h: &Harness| {
        h.sys
            .calls_to(bin::SYSTEMD_RUN)
            .iter()
            .filter(|c| {
                c.args.iter().any(|a| {
                    a.to_string_lossy()
                        .starts_with("--unit=oxpanel-apps-fetch-")
                })
            })
            .map(|c| c.args.iter().filter(|a| *a == "--output").count())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        fetches(&h),
        vec![1, 2],
        "checksum, then checksum and release"
    );
    h.sys.clear_calls();
    let j = finished(&h, &h.apps.install(request("b")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded);
    assert_eq!(fetches(&h), vec![1], "the cached release was used");
    // Tampered: fetched again.
    std::fs::write(&cached, b"not the release")?;
    h.sys.clear_calls();
    let j = finished(&h, &h.apps.install(request("c")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded);
    assert_eq!(fetches(&h), vec![1, 2]);
    Ok(())
}

#[tokio::test]
async fn a_file_source_is_copied_and_checked() -> R {
    let h = harness().await;
    let src = h.dir.path().join("wp.tar.gz");
    fixture::write_to(&src, &[])?;
    let mut cfg = (*h.ctx.config).clone();
    cfg.apps.wordpress_source = super::catalogue::Source::File(src.clone());
    let ctx = Ctx::new(cfg, h.sys.clone(), false);
    let apps = AppService::new(ctx);
    let j = finished(&h, &apps.install(request("blog")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded, "{j:?}");
    // A release that does not match its checksum file.
    std::fs::write(
        format!("{}.sha1", src.display()),
        "1111111111111111111111111111111111111111",
    )?;
    let j = finished(&h, &apps.install(request("other")).await?.job.id).await;
    assert_eq!(j.code, "checksum_mismatch");
    Ok(())
}

#[tokio::test]
async fn removal_deletes_files_trashes_the_database_and_is_repeatable() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    let id = j.installation.clone();
    // Something of the customer's next to the installation, in the docroot.
    std::fs::write(h.docroot().join("keep.html"), "mine")?;
    let (removed, trash) = h.apps.remove("alice", &id).await?;
    assert!(removed && !trash.is_empty());
    let site = h
        .ctx
        .store
        .load_vhost(&crate::validate::Domain::parse("example.com")?)?
        .ok_or("site")?;
    assert!(
        site.web.app_folders.is_empty(),
        "its front controller went too"
    );
    assert!(site.web.wp_uploads_no_scripts, "the upload rule stays");
    assert!(!h.docroot().join("blog").exists());
    assert!(h.docroot().join("keep.html").exists());
    assert!(!database_exists(&h, "alice_wp1") && !user_exists(&h, "alice_wp1"));
    assert!(h
        .ctx
        .store
        .list_trash()?
        .iter()
        .any(|t| t.name == "alice_wp1"));
    assert_eq!(h.apps.remove("alice", &id).await?, (false, String::new()));
    // Another account cannot remove alice's.
    std::fs::remove_file(h.docroot().join("keep.html"))?;
    let j = finished(&h, &h.apps.install(request("")).await?.job.id).await;
    // The trashed database keeps its name: the next installation takes the
    // next one, so restoring the trash never collides.
    assert!(database_exists(&h, "alice_wp2") && !database_exists(&h, "alice_wp1"));
    assert_eq!(
        h.apps.remove("bob", &j.installation).await?,
        (false, String::new())
    );
    // In the document root: only what the installation placed goes.
    std::fs::write(h.docroot().join("mine.txt"), "mine")?;
    assert!(h.apps.remove("alice", &j.installation).await?.0);
    assert!(h.docroot().is_dir() && h.docroot().join("mine.txt").exists());
    assert!(
        !h.docroot().join("wp-config.php").exists() && !h.docroot().join("wp-includes").exists()
    );
    Ok(())
}

#[tokio::test]
async fn password_reset_and_automatic_updates() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    let (user, pw) = h.apps.reset_password("alice", &j.installation).await?;
    assert_eq!((user.as_str(), pw.len()), ("siteadmin", 24));
    let scripts = h.sys.apps_scripts();
    assert!(scripts
        .last()
        .is_some_and(|s| s.contains("wp_set_password(") && !s.contains(&pw)));
    assert!(!all_args(&h).contains(&pw));
    let plugin = h
        .docroot()
        .join("blog/wp-content/mu-plugins/oxpanel-auto-updates.php");
    assert!(plugin.is_file());
    let v = h
        .apps
        .set_auto_updates("alice", &j.installation, false)
        .await?;
    assert!(!plugin.exists() && v.record.is_some_and(|r| !r.auto_updates));
    h.apps
        .set_auto_updates("alice", &j.installation, true)
        .await?;
    assert!(plugin.is_file());
    assert!(std::fs::read_to_string(&plugin)?.contains("auto_update_plugin"));
    // Not for another account; not while suspended.
    assert_eq!(
        h.apps
            .reset_password("bob", &j.installation)
            .await
            .err()
            .as_ref()
            .and_then(code_of),
        Some(AppCode::InstallationNotFound)
    );
    TenantService::new(h.ctx.clone())
        .set_suspended("alice", true)
        .await?;
    assert_eq!(
        h.apps
            .reset_password("alice", &j.installation)
            .await
            .err()
            .as_ref()
            .and_then(code_of),
        Some(AppCode::AccountSuspended)
    );
    assert_eq!(
        h.apps
            .set_auto_updates("alice", &j.installation, false)
            .await
            .err()
            .as_ref()
            .and_then(code_of),
        Some(AppCode::AccountSuspended)
    );
    assert_eq!(
        h.apps
            .remove("alice", &j.installation)
            .await
            .err()
            .as_ref()
            .and_then(code_of),
        Some(AppCode::AccountSuspended)
    );
    // Listing still works while suspended.
    assert_eq!(h.apps.list("alice", false).await?.1, 1);
    Ok(())
}

#[tokio::test]
async fn found_installations_are_listed_read_only() -> R {
    let h = harness().await;
    let other = h.docroot().join("old");
    std::fs::create_dir_all(other.join("wp-includes"))?;
    std::fs::write(
        other.join("wp-includes/version.php"),
        "<?php\n$wp_version = '5.0.3';\n",
    )?;
    let (list, count, _) = h.apps.list("alice", true).await?;
    assert_eq!(count, 0);
    let found: Vec<_> = list.iter().filter(|v| v.record.is_none()).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(
        found
            .first()
            .map(|f| (f.path.as_str(), f.version.as_str()))
            .unwrap_or_default(),
        ("old", "5.0.3")
    );
    assert!(h.apps.list("alice", false).await?.0.is_empty());
    Ok(())
}

#[tokio::test]
async fn crash_safety_an_interrupted_job_is_rolled_back_at_start_up() -> R {
    // Interrupted after each step: records as the job left them.
    for step in ["download", "database", "unpack", "install"] {
        let h = harness().await;
        let id = {
            let _g = h.ctx.lock.lock().await;
            let site = h
                .ctx
                .store
                .load_vhost(&crate::validate::Domain::parse("example.com")?)?
                .unwrap_or_else(|| panic!());
            let req = request("blog");
            let dir = req.path.under(&site.document_root)?;
            h.apps.create_records(&req, &site, &dir, true)?
        };
        let mut job = h.apps.store().load_job(&id)?.unwrap_or_else(|| panic!());
        job.step = step.to_owned();
        if step != "download" {
            job.database = "alice_wp1".into();
            job.db_user = "alice_wp1".into();
            let db = crate::db::DbService::new(h.ctx.clone());
            db.create_database("alice", "alice_wp1", crate::records::DbEngine::Mariadb)
                .await?;
            db.create_user(
                "alice",
                "alice_wp1",
                "Password-12345",
                crate::records::DbEngine::Mariadb,
            )
            .await?;
        }
        if step == "unpack" || step == "install" {
            job.files_touched = true;
            let blog = h.docroot().join("blog");
            std::fs::create_dir_all(blog.join(format!(".oxpanel-app-{id}/wordpress")))?;
            std::fs::write(blog.join("index.php"), "<?php")?;
        }
        if step == "install" {
            job.entries = vec!["index.php".into()];
            std::fs::write(h.apps.store().secret_path(&id, "php"), "secret")?;
        }
        h.apps.store().save_job(&job)?;
        // The engine restarts.
        let restarted = AppService::new(h.ctx.clone()).with_retry_pause(Duration::from_millis(10));
        assert_eq!(restarted.resume_all().await?, 1);
        let j = finished(&h, id.as_str()).await;
        assert_eq!(
            (j.state, j.code.as_str()),
            (JobState::Failed, "interrupted"),
            "{step}"
        );
        nothing_left(&h, &h.docroot().join("blog"));
        // The units of the job were stopped first.
        let stops = h
            .sys
            .calls_to(bin::SYSTEMCTL)
            .iter()
            .filter(|c| {
                c.args
                    .iter()
                    .any(|a| a.to_string_lossy() == format!("oxpanel-apps-php-{id}.service"))
            })
            .count();
        assert_eq!(stops, 1, "{step}");
    }
    Ok(())
}

#[tokio::test]
async fn crash_safety_a_database_older_than_the_job_is_never_dropped() -> R {
    let h = harness().await;
    let db = crate::db::DbService::new(h.ctx.clone());
    db.create_database("alice", "alice_wp1", crate::records::DbEngine::Mariadb)
        .await?;
    let mut rec = h
        .ctx
        .store
        .load_database(&DbName::parse("alice_wp1", "n")?)?
        .unwrap_or_else(|| panic!());
    rec.created_at_unix = 1;
    h.ctx.store.save_database(&rec)?;
    let id = {
        let _g = h.ctx.lock.lock().await;
        let site = h
            .ctx
            .store
            .load_vhost(&crate::validate::Domain::parse("example.com")?)?
            .unwrap_or_else(|| panic!());
        let req = request("blog");
        let dir = req.path.under(&site.document_root)?;
        h.apps.create_records(&req, &site, &dir, true)?
    };
    let mut job = h.apps.store().load_job(&id)?.unwrap_or_else(|| panic!());
    job.database = "alice_wp1".into();
    h.apps.store().save_job(&job)?;
    AppService::new(h.ctx.clone()).resume_all().await?;
    let j = finished(&h, id.as_str()).await;
    assert_eq!(j.state, JobState::Failed);
    assert!(
        database_exists(&h, "alice_wp1"),
        "the customer's database stays"
    );
    Ok(())
}

#[tokio::test]
async fn suspension_stops_a_running_job_and_rolls_it_back() -> R {
    let h = harness().await;
    let id = {
        let _g = h.ctx.lock.lock().await;
        let site = h
            .ctx
            .store
            .load_vhost(&crate::validate::Domain::parse("example.com")?)?
            .unwrap_or_else(|| panic!());
        let req = request("blog");
        let dir = req.path.under(&site.document_root)?;
        h.apps.create_records(&req, &site, &dir, true)?
    };
    // Suspension arrives before the driver's first step.
    TenantService::new(h.ctx.clone())
        .set_suspended("alice", true)
        .await?;
    assert_eq!(
        h.apps.store().load_job(&id)?.map(|j| j.stopped),
        Some("account_suspended".to_owned())
    );
    super::job::spawn(h.apps.clone(), id.clone());
    let j = finished(&h, id.as_str()).await;
    assert_eq!(
        (j.state, j.code.as_str()),
        (JobState::Failed, "account_suspended")
    );
    nothing_left(&h, &h.docroot().join("blog"));
    Ok(())
}

#[tokio::test]
async fn site_removal_and_account_deletion() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    assert_eq!(j.state, JobState::Succeeded);
    // A running job holds the site and the account.
    let id = {
        let _g = h.ctx.lock.lock().await;
        let site = h
            .ctx
            .store
            .load_vhost(&crate::validate::Domain::parse("example.com")?)?
            .unwrap_or_else(|| panic!());
        let req = request("other");
        let dir = req.path.under(&site.document_root)?;
        h.apps.create_records(&req, &site, &dir, true)?
    };
    let vhosts = VHostService::new(h.ctx.clone());
    assert_eq!(
        vhosts
            .remove("example.com")
            .await
            .err()
            .as_ref()
            .and_then(code_of),
        Some(AppCode::JobRunning)
    );
    assert!(super::refuse_while_running(&h.ctx, "alice", None).is_err());
    h.apps.store().delete_job(&id)?;
    h.apps
        .store()
        .delete_installation(&super::validate::InstallationId::parse(&format!(
            "inst{}",
            id.as_str().trim_start_matches("ajob")
        ))?)?;
    // Removing the site forgets the records; files and database stay.
    assert!(vhosts.remove("example.com").await?);
    assert!(h.apps.store().list_installations()?.is_empty());
    assert!(h.docroot().join("blog/wp-config.php").is_file());
    assert!(database_exists(&h, "alice_wp1"));
    // The cascade forgets everything of the account.
    let j = finished(&h, &{
        let mut r = request("x");
        r.tenant = crate::validate::Username::parse("bob")?;
        r.domain = crate::validate::Domain::parse("bob.example")?;
        h.apps.install(r).await?.job.id
    })
    .await;
    assert_eq!(j.state, JobState::Succeeded);
    super::forget_tenant(&h.ctx, &crate::validate::Username::parse("bob")?).await?;
    assert!(h
        .apps
        .store()
        .list_jobs()?
        .iter()
        .all(|j| j.tenant != "bob"));
    assert!(h
        .apps
        .store()
        .list_installations()?
        .iter()
        .all(|i| i.tenant != "bob"));
    Ok(())
}

#[tokio::test]
async fn reconcile_reports_interrupted_installations_and_leftovers() -> R {
    let h = harness().await;
    let j = finished(&h, &h.apps.install(request("blog")).await?.job.id).await;
    assert!(
        super::drifts(&h.ctx).await?.is_empty(),
        "{:?}",
        super::drifts(&h.ctx).await?
    );
    let iid = super::validate::InstallationId::parse(&j.installation)?;
    let mut inst = h
        .apps
        .store()
        .load_installation(&iid)?
        .unwrap_or_else(|| panic!());
    inst.state = InstallationState::Removing;
    h.apps.store().save_installation(&inst)?;
    std::fs::write(
        h.apps.store().secret_path(&AppJobId::parse(&j.id)?, "php"),
        "x",
    )?;
    std::fs::remove_file(h.docroot().join("blog/wp-includes/version.php"))?;
    let drifts = super::drifts(&h.ctx).await?;
    let kinds: Vec<_> = drifts.iter().map(|d| d.kind).collect();
    assert!(
        kinds.contains(&crate::host::DriftKind::AppInstallationDrift),
        "{drifts:?}"
    );
    assert!(
        kinds.contains(&crate::host::DriftKind::AppCacheDrift),
        "{drifts:?}"
    );
    assert!(
        drifts
            .iter()
            .any(|d| d.detail.contains("removal was interrupted")),
        "{drifts:?}"
    );
    inst.state = InstallationState::Ready;
    h.apps.store().save_installation(&inst)?;
    let drifts = super::drifts(&h.ctx).await?;
    assert!(
        drifts.iter().any(|d| d.detail.contains("version.php")),
        "{drifts:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_download_unit_is_exact() -> R {
    let h = harness().await;
    let id = AppJobId::parse("ajob1764000000000")?;
    let source = super::catalogue::Source::Https("https://wordpress.org/latest.tar.gz".into());
    let cmd = super::fetch::command(&h.ctx, &source, &id, true)?;
    let dl = h.ctx.config.apps.download_dir();
    let words: Vec<String> = cmd
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut expected: Vec<String> = [
        "--wait",
        "--collect",
        "--quiet",
        "--unit=oxpanel-apps-fetch-ajob1764000000000",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for p in [
        "User=oxpanel-apps".to_owned(),
        "Group=oxpanel-apps".to_owned(),
        "RuntimeMaxSec=600".to_owned(),
        format!("ReadWritePaths={}", dl.display()),
        "UMask=0077".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        "AmbientCapabilities=".to_owned(),
        "PrivateTmp=yes".to_owned(),
        "PrivateDevices=yes".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "ProtectHome=yes".to_owned(),
        "InaccessiblePaths=-/run/oxpanel -/var/lib/oxpanel".to_owned(),
        "ProtectKernelTunables=yes".to_owned(),
        "ProtectKernelModules=yes".to_owned(),
        "ProtectKernelLogs=yes".to_owned(),
        "ProtectControlGroups=yes".to_owned(),
        "ProtectClock=yes".to_owned(),
        "ProtectHostname=yes".to_owned(),
        "ProtectProc=invisible".to_owned(),
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX".to_owned(),
        "RestrictNamespaces=yes".to_owned(),
        "RestrictRealtime=yes".to_owned(),
        "RestrictSUIDSGID=yes".to_owned(),
        "LockPersonality=yes".to_owned(),
        "MemoryDenyWriteExecute=yes".to_owned(),
        "SystemCallArchitectures=native".to_owned(),
    ] {
        expected.push("--property".into());
        expected.push(p);
    }
    for w in [
        "--",
        bin::CURL,
        "--silent",
        "--show-error",
        "--fail",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "3",
        "--tlsv1.2",
        "--max-filesize",
        "209715200",
        "--max-time",
        "600",
        "--user-agent",
        "OxPanel-apps",
        "--output",
    ] {
        expected.push(w.to_owned());
    }
    expected.push(format!("{}/ajob1764000000000.sha1", dl.display()));
    expected.push("https://wordpress.org/latest.tar.gz.sha1".into());
    expected.push("--output".into());
    expected.push(format!("{}/ajob1764000000000.tar.gz", dl.display()));
    expected.push("https://wordpress.org/latest.tar.gz".into());
    assert_eq!(cmd.program, bin::SYSTEMD_RUN);
    assert_eq!(words, expected);
    // A file source enables file, and only file.
    let file = super::catalogue::Source::File("/srv/wp.tar.gz".into());
    let cmd = super::fetch::command(&h.ctx, &file, &id, false)?;
    let words: Vec<String> = cmd
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(words
        .windows(2)
        .any(|w| w.first().map(String::as_str) == Some("--proto")
            && w.get(1).map(String::as_str) == Some("=file")));
    assert_eq!(
        words.last().map(String::as_str),
        Some("file:///srv/wp.tar.gz.sha1")
    );
    Ok(())
}

#[tokio::test]
async fn the_account_units_are_exact() -> R {
    let h = harness().await;
    let alice = h
        .ctx
        .store
        .load_tenant(&crate::validate::Username::parse("alice")?)?
        .unwrap_or_else(|| panic!());
    let input = Path::new("/var/lib/oxpanel/apps/jobs/ajob1764000000000.php");
    let home = alice.home.display().to_string();
    for (program, tail) in [
        (
            super::units::Program::Worker,
            vec![
                "--property".to_owned(),
                "MemoryDenyWriteExecute=yes".to_owned(),
                "--".to_owned(),
                h.ctx.config.worker_exe.display().to_string(),
                "app-worker".to_owned(),
            ],
        ),
        (
            super::units::Program::Php,
            [
                "--property",
                "RestrictSUIDSGID=yes",
                "--",
                bin::PHP_CLI,
                "-d",
                "display_errors=stderr",
                "-d",
                "memory_limit=256M",
                "-d",
                "max_execution_time=0",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        ),
    ] {
        let cmd = super::units::command(&h.ctx, &alice, program, "ajob1764000000000", input)?;
        let words: Vec<String> = cmd
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let prefix = if program == super::units::Program::Worker {
            "oxpanel-apps-files"
        } else {
            "oxpanel-apps-php"
        };
        let mut expected: Vec<String> = vec![
            "--wait".into(),
            "--collect".into(),
            "--quiet".into(),
            format!("--unit={prefix}-ajob1764000000000"),
            format!("--uid={}", alice.uid),
            format!("--gid={}", alice.gid),
        ];
        for p in [
            "Description=OxPanel application installer (alice)".to_owned(),
            "Slice=oxpanel-tenant-alice.slice".to_owned(),
            format!("StandardInput=file:{}", input.display()),
            "StandardOutput=journal".to_owned(),
            "StandardError=journal".to_owned(),
            format!("WorkingDirectory={home}"),
            format!("Environment=HOME={home}"),
            "RuntimeMaxSec=1800".to_owned(),
            "UMask=0022".to_owned(),
            "Nice=10".to_owned(),
            "MemoryMax=1G".to_owned(),
            "TasksMax=16".to_owned(),
            "SupplementaryGroups=".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            "AmbientCapabilities=".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
            "PrivateNetwork=yes".to_owned(),
            "PrivateTmp=yes".to_owned(),
            "PrivateDevices=yes".to_owned(),
            "ProtectSystem=strict".to_owned(),
            format!("ReadWritePaths={home}"),
            "InaccessiblePaths=-/run/oxpanel".to_owned(),
            "ProtectKernelTunables=yes".to_owned(),
            "ProtectKernelModules=yes".to_owned(),
            "ProtectKernelLogs=yes".to_owned(),
            "ProtectControlGroups=yes".to_owned(),
            "ProtectClock=yes".to_owned(),
            "ProtectHostname=yes".to_owned(),
            "ProtectProc=invisible".to_owned(),
            "RestrictNamespaces=yes".to_owned(),
            "RestrictRealtime=yes".to_owned(),
            "LockPersonality=yes".to_owned(),
            "SystemCallArchitectures=native".to_owned(),
        ] {
            expected.push("--property".into());
            expected.push(p);
        }
        expected.extend(tail);
        assert_eq!(words, expected, "{program:?}");
    }
    Ok(())
}

#[test]
fn the_worker_refuses_a_target_swapped_for_a_symlink_and_never_writes_through_it() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let home = dir.path().join("home");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(home.join("public_html")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&outside, home.join("public_html/blog"))
        .unwrap_or_else(|e| panic!("{e}"));
    let archive = dir.path().join("wp.tar.gz");
    fixture::write_to(&archive, &[]).unwrap_or_else(|e| panic!("{e}"));
    let req = super::worker::Request {
        home: home.clone(),
        limits: crate::files_worker::Limits::default(),
        protected: Vec::new(),
        op: super::worker::Op::Place {
            archive,
            dir: crate::validate::FilePath::parse("public_html/blog", "d")
                .unwrap_or_else(|e| panic!("{e}")),
            create_dir: false,
            staging: ".oxpanel-app-x".into(),
            top_folder: "wordpress".into(),
            required: vec!["wp-load.php".into()],
            config_name: "wp-config.php".into(),
            config: "<?php".into(),
        },
    };
    let o = super::worker::run(&req);
    assert_eq!((o.ok, o.code.as_str()), (false, "target_symlink"), "{o:?}");
    assert_eq!(std::fs::read_dir(&outside).map_or(99, Iterator::count), 0);
    // A symlink on the way (not the last component) is refused too.
    std::fs::remove_file(home.join("public_html/blog")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir_all(outside.join("sub")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&outside, home.join("public_html/via"))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut req = req;
    if let super::worker::Op::Place { dir, .. } = &mut req.op {
        *dir = crate::validate::FilePath::parse("public_html/via/sub", "d")
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let o = super::worker::run(&req);
    assert_eq!((o.ok, o.code.as_str()), (false, "target_symlink"), "{o:?}");
    assert_eq!(
        std::fs::read_dir(outside.join("sub")).map_or(99, Iterator::count),
        0
    );
}

#[test]
fn result_lines_are_parsed_as_untrusted_input() {
    let o = super::worker::parse_outcome(
        "noise\noxpanel-app-result {\"ok\":false,\"code\":\"BAD code\",\"message\":\"a\\u0000b\",\"version\":\"1;rm\",\"entries\":[\"ok\",\"a/b\",\"\"]}\n",
    )
    .unwrap_or_else(|| panic!("parsed"));
    assert_eq!(o.code, "failed");
    assert_eq!(o.message, "ab");
    assert_eq!(o.version, "");
    assert_eq!(o.entries, vec!["ok".to_owned()]);
    assert!(super::worker::parse_outcome("no result here").is_none());
}
