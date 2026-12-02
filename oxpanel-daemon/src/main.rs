//! `oxpanel-daemon` entry point: configuration, preflight checks, socket
//! setup, and the gRPC server lifecycle.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nix::sys::stat::{umask, Mode};
use nix::unistd::{chown, Gid, Uid};
use tokio::net::UnixListener;
use tonic::transport::Server;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use oxpanel_daemon::auth::{self, PeerPolicy};
use oxpanel_daemon::config::Config;
use oxpanel_daemon::ctx::Ctx;
use oxpanel_daemon::server::Engine;
use oxpanel_daemon::system::{bin, CommandSpec, FakeSystem, OsUser, RealSystem, System};
use oxpanel_daemon::tls::TlsService;
use oxpanel_daemon::{files, files_worker, fsutil, nginx, quota, sftp, vhost, worker};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "\
oxpanel-daemon — OxPanel system engine

USAGE:
    oxpanel-daemon [--dry-run] [--check-config]
    oxpanel-daemon --help | --version

FLAGS:
    --dry-run       Use an in-memory fake OS (no root needed). Point OXPANEL_STATE_DIR,
                    OXPANEL_HOME_BASE, OXPANEL_SYSTEMD_UNIT_DIR, OXPANEL_NGINX_CONF_DIR,
                    OXPANEL_NGINX_INCLUDE_FILE and OXPANEL_SOCKET_PATH at a writable directory.
    --check-config  Validate configuration and preflight requirements, then exit.

Configuration is read from OXPANEL_* environment variables; see
packaging/daemon.env for the full list and defaults.
";

/// Sysexits-style codes so systemd logs say why we stopped.
enum Fatal {
    Config(String),
    Perm(String),
    Unavailable(String),
    Runtime(String),
}

impl Fatal {
    fn code(&self) -> u8 {
        match self {
            Self::Config(_) => 78,
            Self::Perm(_) => 77,
            Self::Unavailable(_) => 69,
            Self::Runtime(_) => 1,
        }
    }
    fn message(&self) -> &str {
        match self {
            Self::Config(m) | Self::Perm(m) | Self::Unavailable(m) | Self::Runtime(m) => m,
        }
    }
}

struct Cli {
    dry_run: bool,
    check_config: bool,
}

fn parse_cli() -> Result<Option<Cli>, Fatal> {
    let mut cli = Cli {
        dry_run: false,
        check_config: false,
    };
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--dry-run" => cli.dry_run = true,
            "--check-config" => cli.check_config = true,
            "--help" | "-h" => {
                // The one place stdout is appropriate: the user asked for text.
                #[allow(clippy::print_stdout)]
                {
                    print!("{USAGE}");
                }
                return Ok(None);
            }
            "--version" | "-V" => {
                #[allow(clippy::print_stdout)]
                {
                    println!("oxpanel-daemon {VERSION}");
                }
                return Ok(None);
            }
            other => {
                return Err(Fatal::Config(format!(
                    "unknown argument '{other}'; see --help"
                )))
            }
        }
    }
    Ok(Some(cli))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("OXPANEL_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    // Under systemd the journal supplies timestamps and ANSI is noise.
    let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr);
    if under_systemd {
        builder.with_ansi(false).without_time().init();
    } else {
        builder.init();
    }
}

fn main() -> ExitCode {
    // `oxpanel-daemon worker …` is the half of a backup or restore job that
    // runs in its own transient unit; it never becomes a server.
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Called as `sendmail` (the link /usr/libexec/oxpanel/sendmail, which
    // Dovecot's autoresponders run): OxPanel's sendmail, whatever the arguments.
    if std::env::args()
        .next()
        .is_some_and(|a| a.rsplit('/').next() == Some(oxpanel_daemon::mail::sendmail::SUBCOMMAND))
    {
        return ExitCode::from(oxpanel_daemon::mail::sendmail::main(&args));
    }
    if args.first().is_some_and(|a| a == worker::SUBCOMMAND) {
        init_tracing();
        return run_worker(&args);
    }
    // `oxpanel-daemon files` / `files-job`: the file manager's worker, run
    // as a tenant (never as root) on one request from standard input.
    if let Some(mode) = args
        .first()
        .filter(|a| *a == files_worker::SUBCOMMAND || *a == files_worker::JOB_SUBCOMMAND)
    {
        return run_files_worker(mode == files_worker::JOB_SUBCOMMAND, args.len());
    }
    // `oxpanel-daemon app-worker`: the apps installer's worker, run as an
    // account (never as root) on one request from standard input.
    if args
        .first()
        .is_some_and(|a| a == oxpanel_daemon::apps::worker::SUBCOMMAND)
    {
        return run_app_worker(args.len());
    }
    // `oxpanel-daemon dns-probe …` asks name servers what the daemon itself
    // cannot (it has no network); it runs unprivileged in a transient unit.
    if args
        .first()
        .is_some_and(|a| a == oxpanel_daemon::dns::probe::SUBCOMMAND)
    {
        return ExitCode::from(oxpanel_daemon::dns::probe::main(&args));
    }
    // `oxpanel-daemon mail-tool …`: one of Postfix's queue tools, in the
    // transient unit the daemon starts for it.
    if args
        .first()
        .is_some_and(|a| a == oxpanel_daemon::mail::queue::TOOL_SUBCOMMAND)
    {
        return ExitCode::from(oxpanel_daemon::mail::queue::tool_main(&args));
    }
    // `oxpanel-daemon mail-policy`: the mail policy service (its own unit,
    // as the account oxpanel-mail).
    if args
        .first()
        .is_some_and(|a| a == oxpanel_daemon::mail::policy::SUBCOMMAND)
    {
        init_tracing();
        return ExitCode::from(oxpanel_daemon::mail::policy::main(&args));
    }
    // `oxpanel-daemon sendmail …`: OxPanel's sendmail, run by sites (PHP's
    // sendmail_path) as their account.
    if args
        .first()
        .is_some_and(|a| a == oxpanel_daemon::mail::sendmail::SUBCOMMAND)
    {
        return ExitCode::from(oxpanel_daemon::mail::sendmail::main(
            args.get(1..).unwrap_or_default(),
        ));
    }
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(daemon()),
        Err(e) => {
            init_tracing();
            error!("cannot start the async runtime: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_worker(args: &[String]) -> ExitCode {
    let task = match worker::Task::parse(args) {
        Ok(task) => task,
        Err(e) => {
            error!("{e}");
            return ExitCode::from(worker::EXIT_USAGE);
        }
    };
    match worker::run(&task) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            error!("{}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

/// The file manager's worker. It takes no arguments besides its mode, and
/// refuses to run as root: its whole point is that the kernel checks every
/// access against the tenant's identity.
fn run_files_worker(job: bool, argc: usize) -> ExitCode {
    if argc != 1 || nix::unistd::geteuid().is_root() || nix::unistd::getuid().is_root() {
        return ExitCode::from(77);
    }
    // As SFTP creates files (0644, directories 0755); the worker also sets
    // every mode explicitly.
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o022));
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    let code = if job {
        files::serve_job(&mut input, &mut output)
    } else {
        files_worker::serve(&mut input, &mut output)
    };
    ExitCode::from(code)
}

/// The apps installer's worker: like the file manager's, it takes no
/// arguments and refuses to run as root.
fn run_app_worker(argc: usize) -> ExitCode {
    if argc != 1 || nix::unistd::geteuid().is_root() || nix::unistd::getuid().is_root() {
        return ExitCode::from(77);
    }
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o022));
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    ExitCode::from(oxpanel_daemon::apps::worker::serve(&mut input, &mut output))
}

async fn daemon() -> ExitCode {
    let cli = match parse_cli() {
        Ok(Some(cli)) => cli,
        Ok(None) => return ExitCode::SUCCESS,
        Err(f) => {
            init_tracing();
            error!("{}", f.message());
            return ExitCode::from(f.code());
        }
    };
    init_tracing();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            error!("{}", f.message());
            ExitCode::from(f.code())
        }
    }
}

/// Job workers run this very binary, wherever it was installed. (After an
/// upgrade the kernel reports the old path as "… (deleted)"; the default
/// location is used then.)
fn locate_worker(config: &mut Config) {
    if let Ok(exe) = std::env::current_exe() {
        let plain = exe.to_str().is_some_and(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        });
        if plain && is_executable(&exe) {
            config.worker_exe = exe;
        }
    }
}

/// Make sure the backup store exists (root-only from the first moment), pick
/// up the backups and restores that were running when the daemon last
/// stopped (they went on without it; find out how they ended), and start
/// expiring retained backups.
async fn resume_jobs(ctx: &Ctx, engine: &Engine) {
    if !ctx.config.dry_run {
        if let Err(e) = fsutil::ensure_dir(&ctx.config.backup_dir, 0o700) {
            warn!(error = %e, dir = %ctx.config.backup_dir.display(), "backup directory is not usable; backups will fail until it is (does the unit's ReadWritePaths cover it?)");
        }
    }
    match engine.backups().resume_all().await {
        Ok(0) => {}
        Ok(n) => info!(jobs = n, "resumed watching running jobs"),
        Err(e) => {
            warn!(error = %e, "could not resume running jobs; see `oxpanel-ctl host reconcile`");
        }
    }
    // Tenant deletions run in the daemon: continue them where they stopped.
    match engine.lifecycle().resume_all().await {
        Ok(0) => {}
        Ok(n) => info!(jobs = n, "resumed tenant deletions"),
        Err(e) => warn!(error = %e, "could not resume tenant deletions; repeat the requests"),
    }
    // Retained backups past their date go now, and hourly from here on.
    engine.backups().spawn_expiry();
    // So do deleted databases past their trash period.
    oxpanel_daemon::db::trash::spawn_purger(ctx.clone());
    match engine.files().resume_all().await {
        Ok(0) => {}
        Ok(n) => info!(jobs = n, "resumed watching running file jobs"),
        Err(e) => warn!(error = %e, "could not resume running file jobs"),
    }
    // Uploads abandoned for a day are removed now, and hourly from here on.
    engine.files().spawn_sweeper();
    // App installations a restart interrupted are rolled back.
    match engine.apps().resume_all().await {
        Ok(0) => {}
        Ok(n) => info!(jobs = n, "rolling back interrupted app installations"),
        Err(e) => warn!(error = %e, "could not look at interrupted app installations"),
    }
}

async fn run(cli: Cli) -> Result<(), Fatal> {
    let mut config = Config::from_env().map_err(|e| Fatal::Config(e.to_string()))?;
    if cli.dry_run {
        config.dry_run = true;
    }
    info!(version = VERSION, dry_run = config.dry_run, socket = %config.socket_path.display(), "starting oxpanel-daemon");

    let sys = make_system(&mut config)?;
    locate_worker(&mut config);

    let selinux = preflight(&config, sys.as_ref()).await?;
    let socket_gid = match &config.socket_group {
        Some(g) => Some(
            sys.group_by_name(g)
                .await
                .map_err(|e| Fatal::Runtime(e.to_string()))?
                .ok_or_else(|| {
                    Fatal::Config(format!("OXPANEL_SOCKET_GROUP '{g}' does not exist"))
                })?,
        ),
        None => None,
    };
    let policy = Arc::new(PeerPolicy::from_config(&config, socket_gid));
    if policy.only_root() {
        warn!(
            "no OXPANEL_ALLOWED_UIDS/GIDS or socket group configured: only root can call the API"
        );
    }

    let ctx = Ctx::new(config, sys, selinux);
    ctx.store
        .init()
        .map_err(|e| Fatal::Runtime(format!("state directory: {e}")))?;
    nginx::ensure_include(
        ctx.sys.as_ref(),
        &ctx.config.nginx_conf_dir,
        &ctx.config.nginx_include_file,
        ctx.config.nginx_default_server,
        ctx.config.command_timeout,
    )
    .await
    .map_err(|e| Fatal::Runtime(format!("nginx include: {e}")))?;

    if !cli.check_config {
        converge_at_start(&ctx).await;
    }

    if cli.check_config {
        info!("configuration and preflight checks passed");
        return Ok(());
    }

    let listener = bind_socket(&ctx.config.socket_path, socket_gid)?;
    let incoming = auth::gate(listener, policy, ctx.sys.clone());
    let engine = Engine::new(ctx.clone());
    tokio::spawn(renew_certificates_periodically(engine.tls()));
    tokio::spawn(auto_https_periodically(engine.tls()));
    tokio::spawn(mail_certificates_periodically(ctx.clone()));
    tokio::spawn(host_certificates_periodically(ctx.clone()));

    resume_jobs(&ctx, &engine).await;
    // Database-browser sessions that are over end within a minute.
    oxpanel_daemon::db_browser::spawn_sweeper(ctx.clone());
    // Scheduled backups: due ones (after downtime: once) now, then periodically.
    engine.schedules().spawn();

    let shutdown = async {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    error!(error = %e, "cannot install SIGTERM handler");
                    std::future::pending::<()>().await;
                    return;
                }
            };
        tokio::select! {
            _ = term.recv() => info!("SIGTERM received; shutting down"),
            r = tokio::signal::ctrl_c() => match r {
                Ok(()) => info!("SIGINT received; shutting down"),
                Err(e) => error!(error = %e, "ctrl_c handler failed"),
            },
        }
    };

    if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
        warn!(error = %e, "sd_notify READY failed");
    }
    info!(socket = %ctx.config.socket_path.display(), "listening");

    let served = Server::builder()
        .timeout(Duration::from_secs(300))
        .concurrency_limit_per_connection(16)
        .max_concurrent_streams(16)
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .add_service(engine.into_service())
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    let _ = std::fs::remove_file(&ctx.config.socket_path);
    served.map_err(|e| Fatal::Runtime(format!("server: {e}")))?;
    info!("stopped");
    Ok(())
}

/// Renew ACME certificates that are due: a few minutes after start-up (so a
/// host that was switched off for a while catches up at once) and then twice
/// a day. Failures are logged and tried again at the next round.
async fn renew_certificates_periodically(tls: TlsService) {
    const FIRST: Duration = Duration::from_secs(5 * 60);
    const EVERY: Duration = Duration::from_secs(12 * 3600);
    tokio::time::sleep(FIRST).await;
    loop {
        match tls.renew_due().await {
            Ok(renewals) => {
                for r in &renewals {
                    if r.succeeded {
                        info!(domain = %r.domain, "certificate renewed");
                    } else {
                        warn!(domain = %r.domain, output = %r.output, "certificate renewal failed; it will be tried again");
                    }
                }
            }
            Err(e) => warn!(error = %e, "could not check certificates for renewal"),
        }
        tokio::time::sleep(EVERY).await;
    }
}

/// Automatic HTTPS: a minute after start-up and then every 15 minutes, give
/// every site that needs one a certificate (back-off decides what is retried).
async fn auto_https_periodically(tls: TlsService) {
    if !tls.auto_https_enabled() {
        info!("automatic HTTPS is off (OXPANEL_AUTO_HTTPS=false)");
        return;
    }
    tokio::time::sleep(oxpanel_daemon::auto_https::FIRST_SWEEP_AFTER).await;
    loop {
        tls.auto_https_sweep().await;
        tokio::time::sleep(oxpanel_daemon::auto_https::SWEEP_EVERY).await;
    }
}

/// Certificates of the mail host name and the webmail names, on the same
/// cadence as Automatic HTTPS.
async fn mail_certificates_periodically(ctx: Ctx) {
    if !ctx.config.mail.enabled || !ctx.config.auto_https.is_on() {
        return;
    }
    tokio::time::sleep(oxpanel_daemon::auto_https::FIRST_SWEEP_AFTER).await;
    loop {
        oxpanel_daemon::mail::certificates_sweep(&ctx, false).await;
        tokio::time::sleep(oxpanel_daemon::auto_https::SWEEP_EVERY).await;
    }
}

/// Host certificates (the panel's own name, …), on the same cadence as the
/// mail certificates. The challenge file and removed registrations are looked
/// after even while Automatic HTTPS is off.
async fn host_certificates_periodically(ctx: Ctx) {
    tokio::time::sleep(oxpanel_daemon::auto_https::FIRST_SWEEP_AFTER).await;
    loop {
        match oxpanel_daemon::host_certs::sweep(&ctx).await {
            Ok(0) => {}
            Ok(n) => info!(certificates = n, "host certificates installed"),
            Err(e) => warn!(error = %e, "host certificates could not be checked"),
        }
        tokio::time::sleep(oxpanel_daemon::auto_https::SWEEP_EVERY).await;
    }
}

/// Bring what the records describe up to date with this version of the
/// daemon. Failures are logged and left to `Reconcile`; they never stop it.
async fn converge_at_start(ctx: &Ctx) {
    // ACME client units of a previous run that nobody waits for any more.
    if let Err(e) = oxpanel_daemon::acme::collect_leftovers(ctx).await {
        warn!(error = %e, "could not collect the ACME client units of a previous run");
    }
    // Files written by an older version are re-rendered from the records.
    match vhost::converge_all(ctx).await {
        Ok(0) => {}
        Ok(n) => info!(tenants = n, "virtual-host configuration brought up to date"),
        Err(e) => {
            warn!(error = %e, "could not bring virtual-host configuration up to date; see `oxpanel-ctl host reconcile`");
        }
    }
    // SFTP: the sshd drop-in confines every tenant account, also those
    // without keys, so it is installed whenever sshd is.
    // Application and scheduled-task units written by an older version.
    match oxpanel_daemon::app::converge_units(ctx).await {
        Ok(0) => {}
        Ok(n) => info!(units = n, "application units brought up to date"),
        Err(e) => {
            warn!(error = %e, "could not bring application units up to date; see `oxpanel-ctl host reconcile`");
        }
    }
    match oxpanel_daemon::task::converge_units(ctx).await {
        Ok(0) => {}
        Ok(n) => info!(tasks = n, "scheduled-task units brought up to date"),
        Err(e) => {
            warn!(error = %e, "could not bring scheduled-task units up to date; see `oxpanel-ctl host reconcile`");
        }
    }
    match sftp::converge_all(ctx).await {
        Ok(n) => info!(tenants_with_sftp = n, "sftp access converged"),
        Err(e) => {
            warn!(error = %e, "could not converge SFTP access; see `oxpanel-ctl host reconcile`");
        }
    }
    match quota::availability(ctx).await {
        Ok(a) => info!(available = a.available, detail = %a.detail, "disk quotas"),
        Err(e) => warn!(error = %e, "could not determine disk-quota support"),
    }
    // DNS hosting: interrupted zone work, zones for sites that have none,
    // every zone and the server configuration re-rendered.
    oxpanel_daemon::dns::converge(ctx).await;
    // Email: interrupted work finished, every file re-rendered, the servers
    // started.
    oxpanel_daemon::mail::converge(ctx).await;
    // The database browser: its files, registration and service; sessions
    // interrupted or over ended. Before the host certificates, whose
    // challenge file leaves the browser's name to the browser's server.
    oxpanel_daemon::db_browser::converge(ctx).await;
    // Host certificates: the challenge file rendered for this version.
    oxpanel_daemon::host_certs::converge(ctx).await;
}

/// The real OS, or the in-memory fake for `--dry-run`.
fn make_system(config: &mut Config) -> Result<Arc<dyn System>, Fatal> {
    if config.dry_run {
        let fake = FakeSystem::new();
        fake.add_user(OsUser {
            name: config.web_user.clone(),
            uid: 991,
            gid: 991,
            home: "/var/lib/nginx".into(),
            shell: bin::NOLOGIN.into(),
        });
        if let Some(g) = &config.socket_group {
            fake.add_group(g, 990);
        }
        // An emulated MariaDB, so the database RPCs can be developed against.
        fake.install_mariadb();
        // Let the developer running the daemon talk to it.
        config.allowed_uids.insert(nix::unistd::geteuid().as_raw());
        // Email's files go below the state directory, never to /etc.
        let mail = config.state_dir.join("dry-run-mail");
        config.mail.postfix_dir = mail.join("postfix");
        config.mail.dovecot_dir = mail.join("dovecot");
        config.mail.rspamd_dir = mail.join("rspamd");
        config.mail.state_dir = mail.join("state");
        config.mail.webmail_dir = mail.join("webmail");
        config.mail.webmail_data_dir = mail.join("webmail-data");
        config.mail.nginx_file = mail.join("nginx-mail.conf");
        config.mail.run_dir = mail.join("run");
        config.mail.milter_dir = mail.join("milter");
        config.mail.selfsigned_dir = mail.join("pki");
        // The filter's resolver too: never /etc/oxpanel-mail-resolver (a
        // real one would otherwise be taken for the dry run's and removed);
        // no Unbound there, so it is not used.
        config.mail.resolver_dir = mail.join("resolver");
        config.mail.resolver_binary = mail.join("resolver").join("unbound");
        // Host certificates too: registrations a dry run's panel writes go
        // below the state directory, never to /etc.
        let host = config.state_dir.join("dry-run-host-certificates");
        config.host_certs = oxpanel_daemon::host_certs::HostCertConfig {
            registry_dir: host.join("host-certificates.d"),
            cert_dir: host.join("pki"),
            nginx_file: host.join("nginx-host-certificates.conf"),
        };
        // The database browser is on, below the state directory, so its
        // sessions can be opened against the emulated MariaDB.
        let dbb = config.state_dir.join("dry-run-db-browser");
        let b = &mut config.db_browser;
        b.enabled = true;
        if b.name.is_none() {
            b.name = oxpanel_daemon::validate::Domain::parse("db.dry-run.example").ok();
        }
        b.etc_dir = dbb.join("etc");
        b.data_dir = dbb.join("data");
        b.run_dir = dbb.join("run");
        b.nginx_file = dbb.join("nginx-db-browser.conf");
        b.package_nginx_file = dbb.join("nginx-default.d-phpMyAdmin.conf");
        b.pma_config = dbb.join("phpMyAdmin").join("config.inc.php");
        b.pma_dir = dbb.join("phpMyAdmin-files");
        // The apps installer: its download account (the fake writes the
        // downloads as this process) and its cache below the state directory.
        let me = nix::unistd::geteuid().as_raw();
        fake.add_user(OsUser {
            name: config.apps.user.clone(),
            uid: me,
            gid: me,
            home: "/".into(),
            shell: bin::NOLOGIN.into(),
        });
        config.apps.dir = config.state_dir.join("dry-run-apps");
        // The modes the package's tmpfiles.d gives them (Reconcile checks them).
        for (dir, mode) in [
            (config.apps.download_dir(), 0o700),
            (config.apps.verified_dir(), 0o755),
        ] {
            if let Err(e) = oxpanel_daemon::fsutil::ensure_dir(&dir, mode) {
                warn!(dir = %dir.display(), error = %e, "dry run: apps directory not created");
            }
        }
        warn!("DRY RUN: no accounts, files under /etc or services will be touched");
        return Ok(Arc::new(fake));
    }
    if !nix::unistd::geteuid().is_root() {
        return Err(Fatal::Perm(
            "must run as root (it manages accounts, cgroups and nginx)".into(),
        ));
    }
    Ok(Arc::new(RealSystem::new()))
}

/// Verify the host has what the daemon needs. Returns whether SELinux is enabled.
async fn preflight(config: &Config, sys: &dyn System) -> Result<bool, Fatal> {
    if config.dry_run {
        return Ok(false);
    }
    for b in [
        bin::USERADD,
        bin::USERDEL,
        bin::NGINX,
        bin::SYSTEMCTL,
        bin::SETPRIV,
        bin::SETFACL,
        bin::MKDIR,
        bin::DU,
        bin::GPASSWD,
        bin::CHPASSWD,
        bin::USERMOD,
    ] {
        if !is_executable(Path::new(b)) {
            return Err(Fatal::Unavailable(format!(
                "required program {b} is missing"
            )));
        }
    }
    let selinux = if is_executable(Path::new(bin::SELINUXENABLED)) {
        let out = sys
            .run(CommandSpec::new(
                bin::SELINUXENABLED,
                config.command_timeout,
            ))
            .await
            .map_err(|e| Fatal::Runtime(e.to_string()))?;
        out.success()
    } else {
        false
    };
    if selinux {
        for b in [bin::RESTORECON, bin::SEMANAGE, bin::GETSEBOOL] {
            if !is_executable(Path::new(b)) {
                return Err(Fatal::Unavailable(format!(
                    "SELinux is enabled but {b} is missing (install policycoreutils-python-utils libselinux-utils)"
                )));
            }
        }
        // Document roots live under tenant homes. httpd_t may only traverse
        // user_home_dir_t with httpd_enable_homedirs, and intermediate tenant
        // directories such as ~/www carry httpd_user_content_t, readable only
        // with httpd_read_user_content. The RPM %post and the handbook set both
        // persistently; we refuse to run half-working.
        for boolean in ["httpd_enable_homedirs", "httpd_read_user_content"] {
            let out = sys
                .run(CommandSpec::new(bin::GETSEBOOL, config.command_timeout).arg(boolean))
                .await
                .map_err(|e| Fatal::Runtime(e.to_string()))?;
            if !out.stdout_lossy().contains("--> on") {
                return Err(Fatal::Config(format!(
                    "SELinux boolean {boolean} is off: web sites under /home cannot be served. Run: setsebool -P {boolean} on"
                )));
            }
        }
    }
    if selinux {
        // Not fatal: static sites and read-only PHP work without it.
        let out = sys
            .run(CommandSpec::new(bin::GETSEBOOL, config.command_timeout).arg("httpd_unified"))
            .await
            .map_err(|e| Fatal::Runtime(e.to_string()))?;
        if !out.stdout_lossy().contains("--> on") {
            warn!("SELinux boolean httpd_unified is off: PHP sites cannot write to their own files (uploads, caches). Run: setsebool -P httpd_unified on");
        }
    }
    info!(selinux, "preflight");
    let Some(web) = sys
        .user_by_name(&config.web_user)
        .await
        .map_err(|e| Fatal::Runtime(e.to_string()))?
    else {
        return Err(Fatal::Config(format!(
            "OXPANEL_WEB_USER '{}' does not exist",
            config.web_user
        )));
    };
    // The web user receives ACL grants on every document root: it must never
    // be root or a tenant.
    require_groups(config, sys).await?;
    if web.uid == 0 {
        return Err(Fatal::Config("OXPANEL_WEB_USER must not be root".into()));
    }
    if (config.uid_min..=config.uid_max).contains(&web.uid) {
        return Err(Fatal::Config(format!(
            "OXPANEL_WEB_USER '{}' (uid {}) is inside the tenant uid range {}..={}",
            config.web_user, web.uid, config.uid_min, config.uid_max
        )));
    }
    Ok(selinux)
}

/// The groups the package creates for the sshd drop-in must exist.
async fn require_groups(config: &Config, sys: &dyn System) -> Result<(), Fatal> {
    for (key, group) in [
        ("OXPANEL_TENANT_GROUP", &config.tenant_group),
        ("OXPANEL_SFTP_PASSWORD_GROUP", &config.sftp_password_group),
    ] {
        if sys
            .group_by_name(group)
            .await
            .map_err(|e| Fatal::Runtime(e.to_string()))?
            .is_none()
        {
            return Err(Fatal::Config(format!(
                "{key} '{group}' does not exist (the package creates it with systemd-sysusers)"
            )));
        }
    }
    Ok(())
}

fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Create the listening socket with restrictive permissions from the first
/// instant: umask guarantees the mode at `bind(2)` time, then ownership is fixed.
fn bind_socket(path: &Path, group_gid: Option<u32>) -> Result<UnixListener, Fatal> {
    if let Some(parent) = path.parent() {
        fsutil::ensure_dir(parent, 0o755)
            .map_err(|e| Fatal::Runtime(format!("socket directory: {e}")))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => {
            std::fs::remove_file(path)
                .map_err(|e| Fatal::Runtime(format!("remove stale socket: {e}")))?;
        }
        Ok(_) => {
            return Err(Fatal::Config(format!(
                "{} exists and is not a socket",
                path.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Fatal::Runtime(format!("stat {}: {e}", path.display()))),
    }
    let mode = if group_gid.is_some() { 0o660 } else { 0o600 };
    let old = umask(Mode::from_bits_truncate(0o777 & !mode));
    let bound = UnixListener::bind(path);
    umask(old);
    let listener = bound.map_err(|e| Fatal::Runtime(format!("bind {}: {e}", path.display())))?;
    if let Some(gid) = group_gid {
        chown(path, Some(Uid::from_raw(0)), Some(Gid::from_raw(gid)))
            .or_else(|e| {
                if nix::unistd::geteuid().is_root() {
                    Err(e)
                } else {
                    Ok(())
                }
            })
            .map_err(|e| Fatal::Runtime(format!("chown socket: {e}")))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| Fatal::Runtime(format!("chmod socket: {e}")))?;
    Ok(listener)
}
