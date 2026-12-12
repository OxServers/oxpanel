//! [`System`] implementation backed by the real operating system.

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use nix::fcntl::{open, OFlag};
use nix::sys::stat::{fchmod, fstat, Mode, SFlag};
use std::ffi::CString;

use nix::unistd::{fchown, getgrouplist, Gid, Group, Uid, User};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use super::{CommandOutput, CommandSpec, HostStats, OsUser, PasswordState, QuotaState, System};
use crate::error::{Error, Result};

/// Environment handed to every child process. Nothing from the daemon's own
/// environment leaks through.
const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystem;

impl RealSystem {
    pub fn new() -> Self {
        Self
    }
}

/// Start `spec` for the job worker ([`crate::worker`]), which connects the
/// child's standard input, output and error itself (a pipe, an open file, or
/// its own stderr — the journal) instead of collecting output.
/// The rules of [`System::run`] hold: absolute program, argv array, privileges
/// dropped through `setpriv`, nothing inherited from our environment.
pub fn spawn_streaming(
    spec: &CommandSpec,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<std::process::Child> {
    let (program, argv) = spec.exec_plan();
    std::process::Command::new(program)
        .args(&argv)
        .env_clear()
        .env("PATH", CHILD_PATH)
        .env("LC_ALL", "C")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| Error::io("spawn", program, e))
}

fn os_user(u: User) -> OsUser {
    OsUser {
        name: u.name,
        uid: u.uid.as_raw(),
        gid: u.gid.as_raw(),
        home: u.dir,
        shell: u.shell,
    }
}

#[tonic::async_trait]
impl System for RealSystem {
    async fn run(&self, spec: CommandSpec) -> Result<CommandOutput> {
        let (program, argv) = spec.exec_plan();
        debug!(command = %spec.display(), "exec");
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(&argv)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("LC_ALL", "C")
            // Times a tool prints are UTC whatever the host's zone: systemctl
            // prints a timer's next elapse only as text (task::parse_status).
            .env("TZ", "UTC")
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // If we stop waiting (timeout below), the child is killed rather than orphaned.
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| Error::io("spawn", program, e))?;
        let secs = spec.timeout.as_secs();
        let pipe = child.stdin.take();
        let input = spec.stdin.clone();
        let finished = async move {
            if let (Some(mut pipe), Some(input)) = (pipe, input) {
                // A child that exits early closes the pipe; its exit status
                // and stderr say why, so a failed write is not reported.
                let _ = pipe.write_all(&input).await;
                let _ = pipe.shutdown().await;
            }
            child.wait_with_output().await
        };
        match tokio::time::timeout(spec.timeout, finished).await {
            Ok(Ok(out)) => {
                let result = CommandOutput {
                    program: spec.program,
                    code: out.status.code(),
                    stdout: out.stdout,
                    stderr: out.stderr,
                };
                if !result.success() && spec.secret_input {
                    // The tool may have echoed its input, which carries a secret.
                    warn!(command = %spec.display(), code = ?result.code, "command failed (stderr withheld: its input carried a secret)");
                } else if !result.success() && spec.status_is_answer {
                    debug!(command = %spec.display(), code = ?result.code, "answered no");
                } else if !result.success() {
                    warn!(command = %spec.display(), code = ?result.code, stderr = %result.stderr_lossy(), "command failed");
                }
                Ok(result)
            }
            Ok(Err(e)) => Err(Error::io("wait", program, e)),
            Err(_) => {
                warn!(command = %spec.display(), secs, "command timed out; killed");
                Err(Error::CommandTimeout {
                    program: spec.program.to_owned(),
                    secs,
                })
            }
        }
    }

    async fn user_by_name(&self, name: &str) -> Result<Option<OsUser>> {
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || User::from_name(&name))
            .await
            .map_err(|e| Error::Internal(format!("user lookup task: {e}")))?
            .map(|u| u.map(os_user))
            .map_err(|source| Error::Sys {
                op: "getpwnam",
                source,
            })
    }

    async fn user_by_uid(&self, uid: u32) -> Result<Option<OsUser>> {
        tokio::task::spawn_blocking(move || User::from_uid(Uid::from_raw(uid)))
            .await
            .map_err(|e| Error::Internal(format!("uid lookup task: {e}")))?
            .map(|u| u.map(os_user))
            .map_err(|source| Error::Sys {
                op: "getpwuid",
                source,
            })
    }

    async fn group_by_name(&self, name: &str) -> Result<Option<u32>> {
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || Group::from_name(&name))
            .await
            .map_err(|e| Error::Internal(format!("group lookup task: {e}")))?
            .map(|g| g.map(|g| g.gid.as_raw()))
            .map_err(|source| Error::Sys {
                op: "getgrnam",
                source,
            })
    }

    async fn groups_of(&self, name: &str, primary_gid: u32) -> Result<Vec<u32>> {
        let cname =
            CString::new(name).map_err(|_| Error::Internal("account name contains NUL".into()))?;
        tokio::task::spawn_blocking(move || getgrouplist(&cname, Gid::from_raw(primary_gid)))
            .await
            .map_err(|e| Error::Internal(format!("getgrouplist task: {e}")))?
            .map(|gids| gids.into_iter().map(Gid::as_raw).collect())
            .map_err(|source| Error::Sys {
                op: "getgrouplist",
                source,
            })
    }

    async fn ensure_private_dir(&self, path: &Path, uid: u32, gid: u32) -> Result<()> {
        let path: PathBuf = path.to_owned();
        tokio::task::spawn_blocking(move || ensure_private_dir_sync(&path, uid, gid))
            .await
            .map_err(|e| Error::Internal(format!("ensure_private_dir task: {e}")))?
    }

    async fn verify_owned_dir(&self, path: &Path, uid: u32) -> Result<()> {
        let path: PathBuf = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let md = std::fs::symlink_metadata(&path).map_err(|e| Error::io("lstat", &path, e))?;
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(Error::invalid(
                    "document_root",
                    "must be a directory, not a symlink or file",
                ));
            }
            if md.uid() != uid {
                return Err(Error::invalid(
                    "document_root",
                    "must be owned by the tenant",
                ));
            }
            Ok(())
        })
        .await
        .map_err(|e| Error::Internal(format!("verify_owned_dir task: {e}")))?
    }

    async fn inspect_private_dir(&self, path: &Path, uid: u32, gid: u32) -> Result<Option<String>> {
        let path: PathBuf = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let md = match std::fs::symlink_metadata(&path) {
                Ok(md) => md,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Some("missing".to_owned()))
                }
                Err(e) => return Err(Error::io("lstat", &path, e)),
            };
            if md.file_type().is_symlink() || !md.is_dir() {
                return Ok(Some("not a directory".to_owned()));
            }
            if md.uid() != uid || md.gid() != gid {
                return Ok(Some(format!(
                    "owned by {}:{}, expected {uid}:{gid}",
                    md.uid(),
                    md.gid()
                )));
            }
            let mode = md.mode() & 0o7777;
            if mode & 0o7707 != 0o700 {
                return Ok(Some(format!(
                    "mode {mode:o}, expected 0700 (group bits may carry the ACL mask)"
                )));
            }
            Ok(None)
        })
        .await
        .map_err(|e| Error::Internal(format!("inspect_private_dir task: {e}")))?
    }

    async fn is_installed(&self, program: &'static str) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(program).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    async fn host_stats(&self, path: &Path) -> Result<HostStats> {
        let path: PathBuf = path.to_owned();
        tokio::task::spawn_blocking(move || {
            // sysinfo(2) rather than /proc: the unit runs with ProcSubset=pid,
            // so /proc/loadavg and /proc/meminfo are not there to read.
            let si = nix::sys::sysinfo::sysinfo().map_err(|source| Error::Sys {
                op: "sysinfo",
                source,
            })?;
            let vfs = nix::sys::statvfs::statvfs(&path).map_err(|source| Error::Sys {
                op: "statvfs",
                source,
            })?;
            let frag = vfs.fragment_size();
            Ok(HostStats {
                load: si.load_average(),
                memory_total_bytes: si.ram_total(),
                memory_free_bytes: si.ram_unused(),
                uptime_secs: si.uptime().as_secs(),
                disk_total_bytes: vfs.blocks().saturating_mul(frag),
                disk_free_bytes: vfs.blocks_available().saturating_mul(frag),
            })
        })
        .await
        .map_err(|e| Error::Internal(format!("host_stats task: {e}")))?
    }

    async fn quota_state(&self, path: &Path) -> Result<QuotaState> {
        let path: PathBuf = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let dev = std::fs::metadata(&path)
                .map_err(|e| Error::io("stat", &path, e))?
                .dev();
            // /proc/self is part of ProcSubset=pid, so this works in the sandbox.
            let mountinfo = Path::new("/proc/self/mountinfo");
            let text =
                std::fs::read_to_string(mountinfo).map_err(|e| Error::io("read", mountinfo, e))?;
            Ok(super::parse_mountinfo(
                &text,
                nix::sys::stat::major(dev),
                nix::sys::stat::minor(dev),
            )
            .unwrap_or_default())
        })
        .await
        .map_err(|e| Error::Internal(format!("quota_state task: {e}")))?
    }

    async fn password_state(&self, user: &str) -> Result<PasswordState> {
        let user = user.to_owned();
        tokio::task::spawn_blocking(move || {
            let shadow = Path::new("/etc/shadow");
            // Read, classified and dropped here; the hash is never returned or logged.
            let text = std::fs::read_to_string(shadow).map_err(|e| Error::io("read", shadow, e))?;
            Ok(super::shadow_password_state(&text, &user))
        })
        .await
        .map_err(|e| Error::Internal(format!("password_state task: {e}")))?
    }
}

/// Open the directory without following a final symlink, then operate on the
/// descriptor so the checks and fixes apply to the same inode (no TOCTOU).
fn ensure_private_dir_sync(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let fd = open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| Error::Sys {
        op: "open(O_DIRECTORY|O_NOFOLLOW)",
        source,
    })?;
    let st = fstat(fd.as_fd()).map_err(|source| Error::Sys {
        op: "fstat",
        source,
    })?;
    if SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT != SFlag::S_IFDIR {
        return Err(Error::Internal(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    if st.st_uid != uid || st.st_gid != gid {
        warn!(path = %path.display(), have_uid = st.st_uid, have_gid = st.st_gid, uid, gid, "fixing owner");
        fchown(
            fd.as_fd(),
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|source| Error::Sys {
            op: "fchown",
            source,
        })?;
    }
    // Owner must have rwx; "other" and the setuid/setgid/sticky bits must be
    // clear. The *group* bits are deliberately left alone: once web access has
    // been granted through POSIX ACLs they hold the ACL mask (a tenant home
    // shows as 0710), and chmod'ing them to 0 would silently revoke the
    // web server's traverse right on every resume — found by make acceptance.
    let mode = st.st_mode & 0o7777;
    if mode & 0o7707 != 0o700 {
        let fixed = 0o700 | (mode & 0o070);
        warn!(path = %path.display(), mode = format_args!("{mode:o}"), fixed = format_args!("{fixed:o}"), "fixing mode");
        fchmod(fd.as_fd(), Mode::from_bits_truncate(fixed)).map_err(|source| Error::Sys {
            op: "fchmod",
            source,
        })?;
    }
    Ok(())
}
