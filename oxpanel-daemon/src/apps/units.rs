//! The transient units that work **as the account**: the worker that places
//! and removes files, and php-cli running an installer script. Both get
//! their input from a root-only file through `StandardInput=file:` (opened
//! by systemd before it drops privileges), so secrets never appear in an
//! argv, an environment or `systemctl show`; both report one result line in
//! the journal.

use std::path::Path;

use super::worker::{parse_outcome, Outcome};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::nginx::safe_path_str;
use crate::records::TenantRecord;
use crate::system::{bin, CommandSpec};
use crate::validate::Username;

const LOG_LINES: &str = "40";

/// What runs in the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// `oxpanel-daemon app-worker`.
    Worker,
    /// `/usr/bin/php` with the script on standard input.
    Php,
}

impl Program {
    fn unit_prefix(self) -> &'static str {
        match self {
            Self::Worker => "oxpanel-apps-files",
            Self::Php => "oxpanel-apps-php",
        }
    }
}

/// The unit of `program` for `id` (a job or a one-off request), without `.service`.
pub fn unit_name(program: Program, id: &str) -> String {
    format!("{}-{id}", program.unit_prefix())
}

/// `systemd-run --wait` of `program` as the tenant, in its slice, writing
/// only its home, without capabilities or network, its standard input the
/// root-only file `input`.
pub fn command(
    ctx: &Ctx,
    tenant: &TenantRecord,
    program: Program,
    id: &str,
    input: &Path,
) -> Result<CommandSpec> {
    let cfg = &ctx.config;
    // Re-validated: these come from records and become unit properties.
    let name = Username::parse(&tenant.username)?;
    let slice = crate::systemd::slice_unit_name(&name);
    let home = safe_path_str(&tenant.home)?;
    let input = safe_path_str(input)?;
    let mut cmd = CommandSpec::new(
        bin::SYSTEMD_RUN,
        cfg.apps.step_timeout + std::time::Duration::from_secs(30),
    )
    .args(["--wait", "--collect", "--quiet"])
    .arg(format!("--unit={}", unit_name(program, id)))
    .arg(format!("--uid={}", tenant.uid))
    .arg(format!("--gid={}", tenant.gid));
    let mut properties = vec![
        format!("Description=OxPanel application installer ({name})"),
        format!("Slice={slice}"),
        format!("StandardInput=file:{input}"),
        "StandardOutput=journal".to_owned(),
        "StandardError=journal".to_owned(),
        format!("WorkingDirectory={home}"),
        format!("Environment=HOME={home}"),
        format!("RuntimeMaxSec={}", cfg.apps.step_timeout.as_secs()),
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
        // The engine's socket is closed to accounts by its mode; here it does
        // not even exist. (/var/lib/oxpanel is root-only; it is not hidden
        // because systemd opens the standard-input file from there.)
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
    ];
    if program == Program::Worker {
        // Rust needs no writable-executable memory (PHP's PCRE JIT does).
        // No RestrictSUIDSGID for the worker: systemd 252-79 (AlmaLinux 9.9)
        // makes it refuse openat2(), which confines every path the worker
        // touches; the worker sets no mode with a set-uid or set-gid bit.
        properties.push("MemoryDenyWriteExecute=yes".to_owned());
    } else {
        properties.push("RestrictSUIDSGID=yes".to_owned());
    }
    for p in properties {
        cmd = cmd.arg("--property").arg(p);
    }
    cmd = cmd.arg("--");
    Ok(match program {
        Program::Worker => cmd
            .arg(safe_path_str(&cfg.worker_exe)?)
            .arg(super::worker::SUBCOMMAND),
        Program::Php => cmd.arg(bin::PHP_CLI).args([
            "-d",
            "display_errors=stderr",
            "-d",
            "memory_limit=256M",
            "-d",
            "max_execution_time=0",
        ]),
    })
}

/// Write `input` (root-only), run `program` as the tenant on it, remove it,
/// and return the result line it printed (or why there was none).
pub async fn run(
    ctx: &Ctx,
    tenant: &TenantRecord,
    program: Program,
    id: &str,
    input_path: &Path,
    input: &[u8],
) -> Result<Outcome> {
    fsutil::write_atomic(input_path, input, 0o600)?;
    let started = crate::records::now_unix();
    let ran = match command(ctx, tenant, program, id, input_path) {
        Ok(cmd) => ctx.sys.run(cmd).await,
        Err(e) => Err(e),
    };
    // The secret goes as soon as the unit has it (systemd opened it at start).
    let removed = fsutil::remove_if_exists(input_path);
    let out = ran?;
    removed?;
    let journal = ctx
        .sys
        .run(
            CommandSpec::new(bin::JOURNALCTL, ctx.config.command_timeout)
                .args(["--no-pager", "--output=cat", "--lines"])
                .arg(LOG_LINES)
                .arg("--since")
                .arg(format!("@{started}"))
                .arg("--unit")
                .arg(format!("{}.service", unit_name(program, id))),
        )
        .await
        .map(|o| o.stdout_lossy())
        .unwrap_or_default();
    match parse_outcome(&journal) {
        Some(o) => Ok(o),
        None if out.success() => Err(Error::Internal(format!(
            "the {program:?} unit of '{}' reported no result",
            tenant.username
        ))),
        None => Ok(Outcome {
            ok: false,
            code: "failed".to_owned(),
            message: "the step did not complete (time limit, memory, or stopped)".to_owned(),
            ..Outcome::default()
        }),
    }
}

/// Stop the account units of `id` (a job whose daemon went away, or a
/// suspension). Best effort: a unit that does not exist is fine.
pub async fn stop_all(ctx: &Ctx, id: &str) {
    for unit in [
        unit_name(Program::Worker, id),
        unit_name(Program::Php, id),
        super::fetch_unit(id),
    ] {
        let cmd = CommandSpec::new(bin::SYSTEMCTL, ctx.config.command_timeout)
            .args(["stop", "--"])
            .arg(format!("{unit}.service"));
        let _ = ctx.sys.run(cmd).await;
    }
}
