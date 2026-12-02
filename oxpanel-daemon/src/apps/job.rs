//! The installation job: its steps, and the rollback of whatever it
//! created. The job record is saved **before** each side effect with what
//! is about to be created (`files_touched`, `database`, `db_user`), so the
//! rollback — after a failure, a suspension or a restart — removes exactly
//! that and nothing else.

use tracing::{error, info, warn};

use super::catalogue::{self, App};
use super::scripts;
use super::store::{InstallationState, JobRecord, JobState};
use super::units::{self, Program};
use super::validate::{AppJobId, InstallationId};
use super::worker::{Op, Request};
use super::{AppService, ADMIN_PASSWORD_LEN, STAGING_PREFIX};
use crate::db::mariadb::{self, sql};
use crate::db::DbService;
use crate::error::{Error, Result};
use crate::nginx::safe_path_str;
use crate::records::{now_unix, DbEngine, DbState, TenantRecord};
use crate::validate::{DbName, Domain, FilePath, Username};

/// Attempts at a clean-up before it is left to the next start.
const CLEANUP_TRIES: u32 = 3;

/// Why a step failed: the job's code and a message for the panel.
#[derive(Debug)]
struct Failure {
    code: String,
    message: String,
}

impl Failure {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let message = if e.is_client_error() {
            e.to_string()
        } else {
            error!(error = %e, "app job step failed");
            "an internal step failed; see the oxpanel-daemon journal".to_owned()
        };
        Self::new("failed", message)
    }
}

type Step<T> = std::result::Result<T, Failure>;

/// The job vanished (its account was deleted): stop without touching anything.
struct Vanished;

pub(super) fn spawn(svc: AppService, id: AppJobId) {
    tokio::spawn(async move { drive(svc, id).await });
}

pub(super) fn spawn_rollback(
    svc: AppService,
    id: AppJobId,
    code: &'static str,
    message: &'static str,
) {
    tokio::spawn(async move {
        units::stop_all(&svc.ctx, id.as_str()).await;
        rollback(&svc, &id, Failure::new(code, message)).await;
    });
}

async fn drive(svc: AppService, id: AppJobId) {
    let mut password = None;
    match run(&svc, &id, &mut password).await {
        Ok(Ok(())) => {}
        Ok(Err(mut failure)) => {
            if let Ok(Some(j)) = svc.store.load_job(&id) {
                if !j.stopped.is_empty() {
                    failure = Failure::new(
                        &j.stopped,
                        "stopped because the account was suspended; nothing of it was kept",
                    );
                }
            }
            rollback(&svc, &id, failure).await;
        }
        Err(Vanished) => info!(job = %id, "app job record gone (account deleted); stopping"),
    }
    drop(password);
}

/// Load the running job, apply `change`, save it. `Vanished` if the record
/// is gone; a failure if the engine stopped it.
fn update(
    svc: &AppService,
    id: &AppJobId,
    change: impl FnOnce(&mut JobRecord),
) -> std::result::Result<Step<JobRecord>, Vanished> {
    let Ok(Some(mut job)) = svc.store.load_job(id) else {
        return Err(Vanished);
    };
    if !job.stopped.is_empty() {
        return Ok(Err(Failure::new(&job.stopped.clone(), "stopped")));
    }
    change(&mut job);
    Ok(svc
        .store
        .save_job(&job)
        .map(|()| job)
        .map_err(Failure::from))
}

macro_rules! step {
    ($svc:expr, $id:expr, $change:expr) => {
        match update($svc, $id, $change)? {
            Ok(job) => job,
            Err(f) => return Ok(Err(f)),
        }
    };
}

macro_rules! try_step {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(f) => return Ok(Err(f.into())),
        }
    };
}

async fn run(
    svc: &AppService,
    id: &AppJobId,
    password: &mut Option<String>,
) -> std::result::Result<Step<()>, Vanished> {
    let job = step!(svc, id, |j| {
        "download".clone_into(&mut j.step);
        j.percent = 5;
    });
    let app = try_step!(
        catalogue::find(&job.app).ok_or_else(|| Failure::new("failed", "unknown application"))
    );
    let name = try_step!(Username::parse_field(&job.tenant, "tenant").map_err(Failure::from));
    let tenant = try_step!(svc.tenant(&name, true).map_err(Failure::from));

    // 1. The release, verified.
    let (sha1, archive) = try_step!(fetch_release(svc, id, &app).await);
    try_step!(check_quota(svc, &tenant, &archive).await);
    step!(svc, id, |j| {
        j.release_sha1.clone_from(&sha1);
        "database".clone_into(&mut j.step);
        j.percent = 35;
    });

    // 2. The database and its user, names recorded first.
    let (database, user) = try_step!(free_names(svc, &name, &app));
    step!(svc, id, |j| {
        j.database = database.to_string();
        j.db_user = user.to_string();
    });
    let db_password = try_step!(create_database(svc, &name, &database, &user).await);
    let job = step!(svc, id, |j| {
        "unpack".clone_into(&mut j.step);
        j.percent = 45;
        j.files_touched = true;
    });

    // 3. The release placed, wp-config.php written (as the account).
    let config = try_step!(scripts::wp_config(
        database.as_str(),
        user.as_str(),
        &db_password,
        try_step!(safe_path_str(&svc.ctx.config.mariadb_socket).map_err(Failure::from)),
    )
    .map_err(Failure::from));
    drop(db_password);
    let outcome = try_step!(place(svc, id, &tenant, &job, &app, archive, config).await);
    let job = step!(svc, id, |j| {
        j.entries.clone_from(&outcome.entries);
        "install".clone_into(&mut j.step);
        j.percent = 75;
    });

    // 4. WordPress's own installer, as the account.
    let pw = try_step!(crate::mail::ops::random_alnum(ADMIN_PASSWORD_LEN).map_err(Failure::from));
    let version = try_step!(run_installer(svc, &tenant, &job, &app, &pw).await);
    *password = Some(pw);
    let job = step!(svc, id, |j| {
        "finish".clone_into(&mut j.step);
        j.percent = 95;
        j.app_version.clone_from(&version);
    });

    // 5. The site: scripts never run in WordPress upload folders, and an
    // installation in a folder gets its own front controller (pretty links).
    let domain = try_step!(Domain::parse(&job.domain).map_err(Failure::from));
    let url_path = if job.path.is_empty() {
        String::new()
    } else {
        format!("/{}", job.path)
    };
    try_step!(crate::webtools::WebToolsService::new(svc.ctx.clone())
        .app_installed(&domain, &url_path)
        .await
        .map_err(Failure::from));

    // 6. Automatic updates, the installation ready.
    let iid = try_step!(InstallationId::parse(&job.installation).map_err(Failure::from));
    let Ok(Some(mut inst)) = svc.store.load_installation(&iid) else {
        return Err(Vanished);
    };
    inst.database = database.to_string();
    inst.db_user = user.to_string();
    inst.entries.clone_from(&job.entries);
    if inst.auto_updates {
        try_step!(write_auto_updates(svc, &tenant, &inst, true)
            .await
            .map_err(Failure::from));
    }
    inst.app_version.clone_from(&version);
    inst.state = InstallationState::Ready;
    try_step!(svc.store.save_installation(&inst).map_err(Failure::from));
    // The password waits in memory before the job says it succeeded.
    if let Some(pw) = password.take() {
        svc.passwords.put(id.as_str(), pw);
    }
    let finished = update(svc, id, |j| {
        j.state = JobState::Succeeded;
        "done".clone_into(&mut j.step);
        j.percent = 100;
        j.message = format!("{} {} installed at {}", app.name, version, j.url);
        j.finished_at_unix = now_unix();
    })?;
    if let Err(f) = finished {
        svc.passwords.take(id.as_str());
        return Ok(Err(f));
    }
    info!(job = %id, tenant = %name, installation = %iid, version = %version, "app installed");
    prune(svc, &name);
    Ok(Ok(()))
}

/// The verified release of `app`, with the job's code for a failure.
async fn fetch_release(
    svc: &AppService,
    id: &AppJobId,
    app: &App,
) -> Step<(String, std::path::PathBuf)> {
    let source = catalogue::source(&svc.ctx.config.apps, app).clone();
    match super::fetch::release(&svc.ctx, &source, id).await {
        Ok(r) => Ok(r),
        Err(super::fetch::FetchError::Download(m)) => Err(Failure::new("download_failed", m)),
        Err(super::fetch::FetchError::Checksum(m)) => Err(Failure::new("checksum_mismatch", m)),
        Err(super::fetch::FetchError::Other(e)) => Err(e.into()),
    }
}

/// The worker places the release and writes `config` (as the account).
async fn place(
    svc: &AppService,
    id: &AppJobId,
    tenant: &TenantRecord,
    job: &JobRecord,
    app: &App,
    archive: std::path::PathBuf,
    config: String,
) -> Step<super::worker::Outcome> {
    let req = Request {
        home: tenant.home.clone(),
        limits: svc.ctx.config.files,
        protected: protected(svc, tenant)?,
        op: Op::Place {
            archive,
            dir: FilePath::parse(&job.dir, "dir")?,
            create_dir: job.create_dir,
            staging: format!("{STAGING_PREFIX}{id}"),
            top_folder: app.top_folder.to_owned(),
            required: app.required_files.iter().map(|s| (*s).to_owned()).collect(),
            config_name: scripts::CONFIG_NAME.to_owned(),
            config,
        },
    };
    let input = serde_json::to_vec(&req).map_err(|e| Failure::new("failed", e.to_string()))?;
    drop(req);
    let outcome = units::run(
        &svc.ctx,
        tenant,
        Program::Worker,
        id.as_str(),
        &svc.store.secret_path(id, "request"),
        &input,
    )
    .await?;
    if outcome.ok {
        Ok(outcome)
    } else {
        Err(Failure::new(&outcome.code, outcome.message))
    }
}

/// The account's document and application roots (never removed by the worker).
fn protected(svc: &AppService, t: &TenantRecord) -> Step<Vec<FilePath>> {
    let mut out = Vec::new();
    for v in svc.ctx.store.list_vhosts().map_err(Failure::from)? {
        if v.tenant == t.username {
            out.push(FilePath::parse(&v.document_root, "document_root").map_err(Failure::from)?);
            if let Some(app) = &v.app {
                out.push(FilePath::parse(&app.root, "app.root").map_err(Failure::from)?);
            }
        }
    }
    Ok(out)
}

/// The account's disk limit must leave room for the unpacked release (its
/// gzip size field, plus a tenth and 8 MiB for what the installer writes).
async fn check_quota(svc: &AppService, t: &TenantRecord, archive: &std::path::Path) -> Step<()> {
    let Some(limit) = t.limits.disk_max_bytes else {
        return Ok(());
    };
    let need = super::fetch::unpacked_size(archive).unwrap_or(0);
    let need = need + need / 10 + (8 << 20);
    if let Ok(Some(row)) = crate::quota::usage(&svc.ctx, t.uid).await {
        let free = limit.saturating_sub(row.used_bytes);
        if free < need {
            return Err(Failure::new(
                "quota_insufficient",
                format!("the account has {} MiB of disk space left; the installation needs about {} MiB", free >> 20, need >> 20),
            ));
        }
    }
    Ok(())
}

/// `<account>_<suffix><n>` for both, the smallest `n` with neither a
/// database nor a user of that name (record or server), nor a database of
/// that name in the account's trash (so restoring it later never collides
/// with an installation's database).
fn free_names(svc: &AppService, tenant: &Username, app: &App) -> Step<(DbName, DbName)> {
    let trashed: Vec<String> = svc
        .ctx
        .store
        .list_trash()
        .map_err(Failure::from)?
        .into_iter()
        .filter(|t| t.tenant == tenant.as_str())
        .map(|t| t.name)
        .collect();
    for n in 1..=999u32 {
        let name = DbName::parse_for(
            &format!("{tenant}_{}{n}", app.db_suffix),
            tenant,
            "database",
        )
        .map_err(Failure::from)?;
        let taken = svc
            .ctx
            .store
            .load_database(&name)
            .map_err(Failure::from)?
            .is_some()
            || svc
                .ctx
                .store
                .load_db_user(&name)
                .map_err(Failure::from)?
                .is_some()
            || trashed.iter().any(|t| t == name.as_str());
        if !taken {
            return Ok((name.clone(), name));
        }
    }
    Err(Failure::new("database_failed", "no free database name"))
}

/// Database, user, grant, through the database service (its rules apply).
/// Returns the user's password (kept in memory until `wp-config.php` is written).
async fn create_database(
    svc: &AppService,
    tenant: &Username,
    database: &DbName,
    user: &DbName,
) -> Step<String> {
    let db = DbService::new(svc.ctx.clone());
    let fail = |e: Error| Failure::new("database_failed", e.to_string());
    let (_, created) = db
        .create_database(tenant.as_str(), database.as_str(), DbEngine::Mariadb)
        .await
        .map_err(fail)?;
    if !created {
        return Err(Failure::new(
            "database_failed",
            format!("the database {database} appeared meanwhile"),
        ));
    }
    let password = crate::mail::ops::random_alnum(32).map_err(Failure::from)?;
    let (_, created) = db
        .create_user(tenant.as_str(), user.as_str(), &password, DbEngine::Mariadb)
        .await
        .map_err(fail)?;
    if !created {
        return Err(Failure::new(
            "database_failed",
            format!("the database user {user} appeared meanwhile"),
        ));
    }
    db.grant(user.as_str(), database.as_str())
        .await
        .map_err(fail)?;
    Ok(password)
}

async fn run_installer(
    svc: &AppService,
    t: &TenantRecord,
    job: &JobRecord,
    app: &App,
    pw: &str,
) -> Step<String> {
    let host = job.domain.as_str();
    let dir = t.home.join(&job.dir);
    let https = job.url.starts_with("https://");
    let path = if job.path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", job.path)
    };
    let Ok(Some(inst)) =
        InstallationId::parse(&job.installation).and_then(|i| svc.store.load_installation(&i))
    else {
        return Err(Failure::new("failed", "the installation record is gone"));
    };
    let script = scripts::install_script(&scripts::InstallParams {
        dir: safe_path_str(&dir).map_err(Failure::from)?,
        min_php: app.min_php,
        host,
        https,
        path: &path,
        url: job.url.trim_end_matches('/'),
        title: &inst.site_title,
        user: &inst.admin_user,
        email: &inst.admin_email,
        password: pw,
        locale: &inst.locale,
    })
    .map_err(Failure::from)?;
    let id = AppJobId::parse(&job.id).map_err(Failure::from)?;
    let o = units::run(
        &svc.ctx,
        t,
        Program::Php,
        id.as_str(),
        &svc.store.secret_path(&id, "php"),
        script.as_bytes(),
    )
    .await
    .map_err(Failure::from)?;
    if !o.ok {
        return Err(Failure::new(&o.code, o.message));
    }
    Ok(o.version)
}

/// Remove `names` (all, when `None`) and the staging folder from `dir`, and
/// `dir` itself if `remove_dir` and nothing else is in it — as the account.
pub(super) async fn clear_files(
    svc: &AppService,
    t: &TenantRecord,
    id: &str,
    dir: &FilePath,
    names: Option<Vec<String>>,
    staging: &str,
    remove_dir: bool,
) -> Result<()> {
    let req = Request {
        home: t.home.clone(),
        limits: svc.ctx.config.files,
        protected: protected(svc, t).map_err(|f| Error::Internal(f.message))?,
        op: Op::Clear {
            dir: dir.clone(),
            names,
            staging: staging.to_owned(),
            remove_dir,
        },
    };
    let input = serde_json::to_vec(&req).map_err(|e| Error::Internal(format!("serialise: {e}")))?;
    let key = AppJobId::from_millis(super::millis());
    let o = units::run(
        &svc.ctx,
        t,
        Program::Worker,
        &format!("clear-{id}"),
        &svc.store.secret_path(&key, "request"),
        &input,
    )
    .await?;
    if o.ok {
        Ok(())
    } else {
        Err(Error::Internal(format!(
            "the files could not be removed: {}",
            o.message
        )))
    }
}

/// The must-use plugin written (on) or removed (off), as the account.
pub(super) async fn write_auto_updates(
    svc: &AppService,
    t: &TenantRecord,
    inst: &super::store::InstallationRecord,
    on: bool,
) -> Result<()> {
    let dir = FilePath::parse(&inst.dir, "dir")?;
    let mut plugins = dir.clone();
    for c in scripts::AUTO_UPDATES_DIR.split('/') {
        plugins = plugins.join(c, "dir")?;
    }
    if on {
        match svc
            .files
            .make_dir(&t.username, plugins.as_str(), true)
            .await
        {
            Ok(_)
            | Err(Error::FileRefused {
                fault: crate::files_worker::Fault::Exists,
                ..
            }) => {}
            Err(e) => return Err(e),
        }
        let file = plugins.join(scripts::AUTO_UPDATES_FILE, "dir")?;
        svc.files
            .write(
                &t.username,
                file.as_str(),
                scripts::AUTO_UPDATES_PLUGIN.as_bytes(),
                true,
            )
            .await?;
        Ok(())
    } else {
        clear_files(
            svc,
            t,
            &inst.id,
            &plugins,
            Some(vec![scripts::AUTO_UPDATES_FILE.to_owned()]),
            "",
            false,
        )
        .await
    }
}

/// Drop a database this job created (never trashed: it never held the
/// customer's data). Only if its record is younger than the job.
async fn drop_new_database(svc: &AppService, name: &DbName, since: u64) -> Result<()> {
    let _guard = svc.ctx.lock.lock().await;
    let Some(mut rec) = svc.ctx.store.load_database(name)? else {
        return Ok(());
    };
    if rec.created_at_unix < since {
        warn!(database = %name, "not dropping a database older than the job");
        return Ok(());
    }
    if rec.state != DbState::Deleting {
        rec.state = DbState::Deleting;
        svc.ctx.store.save_database(&rec)?;
    }
    let server = mariadb::snapshot(&svc.ctx).await?;
    if server.schemata.contains(name.as_str()) {
        mariadb::execute(&svc.ctx, sql::drop_database(name)).await?;
    }
    svc.ctx.store.delete_database(name)?;
    info!(database = %name, "database of a failed installation dropped");
    Ok(())
}

/// Undo what the job created, then mark it failed with `failure`.
async fn rollback(svc: &AppService, id: &AppJobId, failure: Failure) {
    let mut last = String::new();
    for attempt in 1..=CLEANUP_TRIES {
        match cleanup(svc, id, &failure).await {
            Ok(()) => {
                warn!(job = %id, code = %failure.code, reason = %failure.message, "app job failed; what it created was removed");
                prune_by_job(svc, id);
                return;
            }
            Err(e) => {
                last = e.to_string();
                warn!(job = %id, attempt, error = %e, "app job clean-up failed; will retry");
                tokio::time::sleep(svc.retry).await;
            }
        }
    }
    error!(job = %id, error = %last, "app job clean-up gave up until the next start of the engine");
}

async fn cleanup(svc: &AppService, id: &AppJobId, failure: &Failure) -> Result<()> {
    let Some(mut job) = svc.store.load_job(id)? else {
        return Ok(());
    };
    if job.state != JobState::CleaningUp {
        job.state = JobState::CleaningUp;
        "cleanup".clone_into(&mut job.step);
        job.code.clone_from(&failure.code);
        job.message.clone_from(&failure.message);
        svc.store.save_job(&job)?;
    }
    svc.passwords.take(id.as_str());
    super::fetch::discard_download(&svc.ctx.config.apps, id);
    let name = Username::parse_field(&job.tenant, "tenant")?;
    let tenant = svc.ctx.store.load_tenant(&name)?;
    if job.files_touched {
        if let Some(t) = &tenant {
            let dir = FilePath::parse(&job.dir, "dir")?;
            let names = (!job.entries.is_empty()).then(|| job.entries.clone());
            let staging = format!("{STAGING_PREFIX}{id}");
            clear_files(svc, t, id.as_str(), &dir, names, &staging, job.create_dir).await?;
        }
    }
    if !job.db_user.is_empty() {
        let user = DbName::parse(&job.db_user, "db_user")?;
        if svc
            .ctx
            .store
            .load_db_user(&user)?
            .is_some_and(|u| u.created_at_unix >= job.started_at_unix)
        {
            DbService::new(svc.ctx.clone())
                .delete_user(user.as_str())
                .await?;
        }
    }
    if !job.database.is_empty() {
        drop_new_database(
            svc,
            &DbName::parse(&job.database, "database")?,
            job.started_at_unix,
        )
        .await?;
    }
    for what in super::SECRET_KINDS {
        crate::fsutil::remove_if_exists(&svc.store.secret_path(id, what))?;
    }
    if let Ok(iid) = InstallationId::parse(&job.installation) {
        if svc
            .store
            .load_installation(&iid)?
            .is_some_and(|i| i.state == InstallationState::Installing)
        {
            svc.store.delete_installation(&iid)?;
        }
    }
    job.state = JobState::Failed;
    "cleanup".clone_into(&mut job.step);
    job.finished_at_unix = now_unix();
    svc.store.save_job(&job)
}

fn prune_by_job(svc: &AppService, id: &AppJobId) {
    if let Ok(Some(j)) = svc.store.load_job(id) {
        if let Ok(name) = Username::parse_field(&j.tenant, "tenant") {
            prune(svc, &name);
        }
    }
}

/// Keep the most recent finished jobs of the account.
fn prune(svc: &AppService, tenant: &Username) {
    let Ok(jobs) = svc.store.list_jobs() else {
        return;
    };
    let finished: Vec<&JobRecord> = jobs
        .iter()
        .filter(|j| {
            j.tenant == tenant.as_str() && matches!(j.state, JobState::Succeeded | JobState::Failed)
        })
        .collect();
    let surplus = finished
        .len()
        .saturating_sub(super::store::JOBS_KEPT_PER_TENANT);
    for old in finished.into_iter().take(surplus) {
        if let Ok(id) = AppJobId::parse(&old.id) {
            let _ = svc.store.delete_job(&id);
        }
    }
}
