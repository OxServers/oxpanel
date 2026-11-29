//! Getting a release: the download runs in a transient unit as the
//! unprivileged account `oxpanel-apps` (the daemon has no network), the
//! daemon verifies what it delivered and keeps a root-owned copy.
//!
//! What the download account delivers is untrusted. It could have been
//! subverted by the server it talked to, and it controls both the archive
//! and the "published" checksum it wrote. So the daemon:
//!
//! - opens each file with `O_NOFOLLOW` and accepts only a regular file owned
//!   by the download account with a single link, within the size limit (a
//!   symlink or a hard link to `/etc/shadow` with a matching checksum must not
//!   become a world-readable "verified" release);
//! - copies the archive into a root-owned temporary file **hashing the bytes
//!   it writes**, and renames it to `verified/<sha1>.tar.gz` only if that hash
//!   is the published one;
//! - hashes a cached verified release again before every use.
//!
//! Layout below `AppsConfig::dir` (created by the package):
//!
//! | directory   | owner          | mode | purpose                            |
//! |-------------|----------------|------|------------------------------------|
//! | `download/` | `oxpanel-apps` | 0700 | what the download unit wrote        |
//! | `verified/` | root           | 0755 | `<sha1>.tar.gz`, 0644, read by the accounts' unpack units |

use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};
use tracing::info;

use super::catalogue::{AppsConfig, Source};
use super::validate::AppJobId;
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::nginx::safe_path_str;
use crate::system::{bin, CommandSpec};

/// Verified releases kept (the most recent ones).
const VERIFIED_KEPT: usize = 4;
/// Largest checksum file read.
const CHECKSUM_MAX: u64 = 4096;
const LOG_LINES: &str = "20";

/// Why getting a release failed (the job's code).
#[derive(Debug)]
pub enum FetchError {
    Download(String),
    Checksum(String),
    Other(Error),
}

impl From<Error> for FetchError {
    fn from(e: Error) -> Self {
        Self::Other(e)
    }
}

/// The unit that downloads for `job`, without `.service`.
pub fn unit_name(job: &AppJobId) -> String {
    format!("oxpanel-apps-fetch-{job}")
}

/// Where the download unit writes the archive and the checksum of `job`.
pub fn download_paths(cfg: &AppsConfig, job: &AppJobId) -> (PathBuf, PathBuf) {
    let dir = cfg.download_dir();
    (
        dir.join(format!("{job}.tar.gz")),
        dir.join(format!("{job}.sha1")),
    )
}

/// The verified release with this checksum.
pub fn verified_path(cfg: &AppsConfig, sha1: &str) -> PathBuf {
    cfg.verified_dir().join(format!("{sha1}.tar.gz"))
}

/// `systemd-run` of the download: as `oxpanel-apps`, no capabilities, no
/// view of the homes, writing only its download directory; `curl` with the
/// source's protocol only (https, or file for an operator's file source),
/// TLS 1.2 or newer, a size and a time limit, no redirect to anything but
/// https. `with_archive`: also fetch the release (else only the checksum).
pub fn command(
    ctx: &Ctx,
    source: &Source,
    job: &AppJobId,
    with_archive: bool,
) -> Result<CommandSpec> {
    let cfg = &ctx.config.apps;
    let (archive, checksum) = download_paths(cfg, job);
    let timeout = cfg.download_timeout;
    let mut cmd = CommandSpec::new(
        bin::SYSTEMD_RUN,
        timeout + std::time::Duration::from_secs(30),
    )
    .args(["--wait", "--collect", "--quiet"])
    .arg(format!("--unit={}", unit_name(job)));
    let properties = [
        format!("User={}", cfg.user),
        format!("Group={}", cfg.user),
        format!("RuntimeMaxSec={}", timeout.as_secs()),
        format!("ReadWritePaths={}", safe_path_str(&cfg.download_dir())?),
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
    ];
    for p in properties {
        cmd = cmd.arg("--property").arg(p);
    }
    cmd = cmd
        .arg("--")
        .arg(bin::CURL)
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", source.protocols(), "--proto-redir", "=https"])
        .args(["--max-redirs", "3", "--tlsv1.2"])
        .arg("--max-filesize")
        .arg(cfg.download_max_bytes.to_string())
        .arg("--max-time")
        .arg(timeout.as_secs().to_string())
        .args(["--user-agent", "OxPanel-apps"])
        .arg("--output")
        .arg(safe_path_str(&checksum)?)
        .arg(source.checksum_url());
    if with_archive {
        cmd = cmd
            .arg("--output")
            .arg(safe_path_str(&archive)?)
            .arg(source.archive_url());
    }
    Ok(cmd)
}

/// Read a file the download account wrote: a regular file of that account
/// with one link, at most `max` bytes, never through a symlink.
fn open_delivered(path: &Path, owner: u32, max: u64) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_nofollow() | libc_nonblock())
        .open(path)
        .map_err(|e| Error::io("open", path, e))?;
    let md = file.metadata().map_err(|e| Error::io("stat", path, e))?;
    if !md.is_file() || md.uid() != owner || md.nlink() != 1 || md.len() > max {
        return Err(Error::Internal(format!(
            "{} is not a plain file of the download account within the size limit",
            path.display()
        )));
    }
    Ok(file)
}

fn libc_nofollow() -> i32 {
    nix::fcntl::OFlag::O_NOFOLLOW.bits()
}

fn libc_nonblock() -> i32 {
    nix::fcntl::OFlag::O_NONBLOCK.bits()
}

/// The published checksum: the first word of the file, exactly 40
/// hexadecimal characters (lower-cased).
pub fn parse_checksum(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    let word = text.split_whitespace().next()?;
    (word.len() == 40 && word.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| word.to_ascii_lowercase())
}

/// SHA-1 of what `read` yields, copied into `out` if given.
fn hash_copy(
    mut read: impl Read,
    mut out: Option<&mut std::fs::File>,
    max: u64,
) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = read.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return Err(std::io::Error::other("larger than the download limit"));
        }
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        if let Some(f) = out.as_deref_mut() {
            f.write_all(chunk)?;
        }
    }
    let digest = hasher.finalize();
    Ok((super::fixture::hex(&digest), total))
}

/// Whether a cached verified release is intact (root-owned regular file
/// whose content hashes to its name).
fn verified_intact(cfg: &AppsConfig, sha1: &str) -> bool {
    let path = verified_path(cfg, sha1);
    let Ok(md) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !md.is_file() || md.uid() != nix::unistd::geteuid().as_raw() {
        return false;
    }
    std::fs::File::open(&path)
        .ok()
        .and_then(|f| hash_copy(f, None, cfg.download_max_bytes).ok())
        .is_some_and(|(h, _)| h == sha1)
}

/// Run the download unit; `Ok` or the reason it failed (from its output).
async fn download(
    ctx: &Ctx,
    source: &Source,
    job: &AppJobId,
    with_archive: bool,
) -> std::result::Result<(), FetchError> {
    let started = crate::records::now_unix();
    let out = ctx
        .sys
        .run(command(ctx, source, job, with_archive)?)
        .await?;
    if out.success() {
        return Ok(());
    }
    let journal = ctx
        .sys
        .run(
            CommandSpec::new(bin::JOURNALCTL, ctx.config.command_timeout)
                .args(["--no-pager", "--output=cat", "--lines"])
                .arg(LOG_LINES)
                .arg("--since")
                .arg(format!("@{started}"))
                .arg("--unit")
                .arg(format!("{}.service", unit_name(job))),
        )
        .await
        .map(|o| o.stdout_lossy())
        .unwrap_or_default();
    let reason = journal
        .lines()
        .rev()
        .find(|l| l.starts_with("curl:"))
        .map_or_else(
            || "the download did not complete".to_owned(),
            |l| l.chars().filter(|c| !c.is_control()).take(300).collect(),
        );
    Err(FetchError::Download(reason))
}

/// Remove what the download unit left for `job`.
pub fn discard_download(cfg: &AppsConfig, job: &AppJobId) {
    let (archive, checksum) = download_paths(cfg, job);
    let _ = fsutil::remove_if_exists(&archive);
    let _ = fsutil::remove_if_exists(&checksum);
}

/// A verified release of `source` for `job`: `(sha1, path)`. Reuses the
/// cache when the published checksum names a release already verified.
pub async fn release(
    ctx: &Ctx,
    source: &Source,
    job: &AppJobId,
) -> std::result::Result<(String, PathBuf), FetchError> {
    let cfg = &ctx.config.apps;
    let owner = ctx
        .sys
        .user_by_name(&cfg.user)
        .await?
        .ok_or_else(|| FetchError::Download(format!("the account '{}' does not exist", cfg.user)))?
        .uid;
    discard_download(cfg, job);
    let result = fetch_and_verify(ctx, source, job, owner).await;
    discard_download(cfg, job);
    result
}

async fn fetch_and_verify(
    ctx: &Ctx,
    source: &Source,
    job: &AppJobId,
    owner: u32,
) -> std::result::Result<(String, PathBuf), FetchError> {
    let cfg = &ctx.config.apps;
    let (archive, checksum_file) = download_paths(cfg, job);
    download(ctx, source, job, false).await?;
    let mut text = Vec::new();
    open_delivered(&checksum_file, owner, CHECKSUM_MAX)
        .map_err(|e| FetchError::Checksum(format!("the checksum could not be read ({e})")))?
        .read_to_end(&mut text)
        .map_err(|e| FetchError::Checksum(format!("the checksum could not be read ({e})")))?;
    let expected = parse_checksum(&text)
        .ok_or_else(|| FetchError::Checksum("the published checksum is not a SHA-1".to_owned()))?;
    if verified_intact(cfg, &expected) {
        info!(job = %job, sha1 = %expected, "release found in the verified cache");
        return Ok((expected.clone(), verified_path(cfg, &expected)));
    }
    download(ctx, source, job, true).await?;
    let delivered = open_delivered(&archive, owner, cfg.download_max_bytes)
        .map_err(|e| FetchError::Download(format!("the release could not be read ({e})")))?;
    let tmp = cfg.verified_dir().join(format!(".{job}.partial"));
    let _ = fsutil::remove_if_exists(&tmp);
    let mut out = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc_nofollow())
            .open(&tmp)
            .map_err(|e| Error::io("create", &tmp, e))?
    };
    let copied = hash_copy(delivered, Some(&mut out), cfg.download_max_bytes)
        .and_then(|r| out.sync_all().map(|()| r));
    let (actual, bytes) = match copied {
        Ok(r) => r,
        Err(e) => {
            let _ = fsutil::remove_if_exists(&tmp);
            return Err(FetchError::Download(format!(
                "the release could not be copied ({e})"
            )));
        }
    };
    if actual != expected {
        let _ = fsutil::remove_if_exists(&tmp);
        return Err(FetchError::Checksum(format!(
            "the release's SHA-1 {actual} is not the published {expected}"
        )));
    }
    let path = verified_path(cfg, &expected);
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| Error::io("chmod", &tmp, e))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| Error::io("rename", &path, e))?;
    info!(job = %job, sha1 = %expected, bytes, "release downloaded and verified");
    prune(cfg);
    Ok((expected, path))
}

/// Keep the most recent [`VERIFIED_KEPT`] verified releases.
fn prune(cfg: &AppsConfig) {
    let Ok(files) = fsutil::list_files_with_suffix(&cfg.verified_dir(), ".tar.gz") else {
        return;
    };
    let mut aged: Vec<(std::time::SystemTime, PathBuf)> = files
        .into_iter()
        .filter_map(|p| Some((std::fs::symlink_metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    aged.sort();
    let surplus = aged.len().saturating_sub(VERIFIED_KEPT);
    for (_, p) in aged.into_iter().take(surplus) {
        let _ = fsutil::remove_if_exists(&p);
    }
}

/// The unpacked size of a gzip member (its trailer: modulo 4 GiB), as an
/// estimate of what the release needs on disk.
pub fn unpacked_size(path: &Path) -> Option<u64> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::End(-4)).ok()?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b).ok()?;
    Some(u64::from(u32::from_le_bytes(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_are_exactly_forty_hex_characters() {
        let h = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12";
        assert_eq!(parse_checksum(h.as_bytes()), Some(h.to_owned()));
        assert_eq!(
            parse_checksum(format!("{}  latest.tar.gz\n", h.to_uppercase()).as_bytes()),
            Some(h.to_owned())
        );
        for bad in ["", "abc", "zz", &format!("{h}0"), "<html>404</html>"] {
            assert_eq!(parse_checksum(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn hashing_matches_sha1() -> std::io::Result<()> {
        let (h, n) = hash_copy(
            &b"The quick brown fox jumps over the lazy dog"[..],
            None,
            1000,
        )?;
        assert_eq!(h, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12");
        assert_eq!(n, 43);
        assert!(hash_copy(&[0u8; 100][..], None, 10).is_err());
        Ok(())
    }

    #[test]
    fn delivered_files_must_be_plain_files_of_the_download_account() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| Error::io("tempdir", "", e))?;
        let me = nix::unistd::geteuid().as_raw();
        let real = dir.path().join("real");
        std::fs::write(&real, b"x").map_err(|e| Error::io("w", &real, e))?;
        assert!(open_delivered(&real, me, 10).is_ok());
        assert!(open_delivered(&real, me + 1, 10).is_err(), "another owner");
        assert!(open_delivered(&real, me, 0).is_err(), "too large");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).map_err(|e| Error::io("l", &link, e))?;
        assert!(open_delivered(&link, me, 10).is_err(), "a symlink");
        let hard = dir.path().join("hard");
        std::fs::hard_link(&real, &hard).map_err(|e| Error::io("h", &hard, e))?;
        assert!(open_delivered(&hard, me, 10).is_err(), "a hard link");
        Ok(())
    }
}
