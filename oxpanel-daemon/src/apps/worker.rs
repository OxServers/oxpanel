//! The half of the application installer that runs **as the account**
//! (`oxpanel-daemon app-worker`, in a transient unit with `User=` the
//! account and no capabilities): placing a release into a site folder and
//! removing what an installation put there. It refuses to run as root.
//!
//! Its request (which carries `wp-config.php`, so a database password and
//! keys) arrives on standard input from a root-only file systemd opened
//! before dropping privileges; it prints one result line,
//! `oxpanel-app-result {json}`, and nothing secret.
//!
//! Every path is resolved from the home with `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS)`, so no symlink anywhere on the way is followed, and
//! everything after that is done relative to directory descriptors: a folder
//! swapped for a symlink after it was opened redirects nothing. The release
//! goes through the file manager's extractor (`files_archive`), so hostile
//! entries are refused exactly as there — and for a release, any refused
//! entry fails the whole placement.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, RenameFlags, ResolveFlag};
use nix::sys::stat::{fstat, fstatat, mkdirat, Mode, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};
use serde::{Deserialize, Serialize};

use crate::files_tree::Notes;
use crate::files_worker::{
    create_with_mode, discard, io_fault, open_beneath, os_fault, put_in_place, read_names,
    temp_name, Fault, Home, Limits, Refusal, Res,
};
use crate::validate::FilePath;

/// The subcommand.
pub const SUBCOMMAND: &str = "app-worker";
/// Prefix of the result line (the worker's and the installer script's).
pub const RESULT: &str = "oxpanel-app-result";
/// Most bytes of the request line (the configuration file is small).
const REQUEST_MAX: u64 = 256 * 1024;
/// Most top-level entries a release may have in its folder.
const ENTRIES_MAX: u64 = 1000;

const RESOLVE: ResolveFlag = ResolveFlag::RESOLVE_BENEATH
    .union(ResolveFlag::RESOLVE_NO_MAGICLINKS)
    .union(ResolveFlag::RESOLVE_NO_XDEV)
    .union(ResolveFlag::RESOLVE_NO_SYMLINKS);

/// What the worker is asked to do.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// Extract `archive` into `dir/<staging>`, move the release folder's
    /// entries into `dir`, write the configuration file.
    Place {
        archive: PathBuf,
        dir: FilePath,
        create_dir: bool,
        staging: String,
        top_folder: String,
        required: Vec<String>,
        config_name: String,
        /// Secret: never in `Debug`.
        config: String,
    },
    /// Remove `names` (all entries when `None`) and `staging` from `dir`,
    /// then `dir` itself if `remove_dir` and it is empty.
    Clear {
        dir: FilePath,
        names: Option<Vec<String>>,
        staging: String,
        remove_dir: bool,
    },
}

impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Place {
                dir, create_dir, ..
            } => f
                .debug_struct("Place")
                .field("dir", dir)
                .field("create_dir", create_dir)
                .finish_non_exhaustive(),
            Self::Clear {
                dir, remove_dir, ..
            } => f
                .debug_struct("Clear")
                .field("dir", dir)
                .field("remove_dir", remove_dir)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub home: PathBuf,
    pub limits: Limits,
    /// Document and application roots of the account (never removed).
    pub protected: Vec<FilePath>,
    pub op: Op,
}

/// The worker's (and the installer script's) verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub ok: bool,
    /// A stable code when not ok.
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    /// Place: the top-level names put into the folder.
    #[serde(default)]
    pub entries: Vec<String>,
    /// The installer: the application's version.
    #[serde(default)]
    pub version: String,
}

impl Outcome {
    fn failed(code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: code.to_owned(),
            message: message.into(),
            ..Self::default()
        }
    }
}

/// The last result line in a unit's output (untrusted: bounded fields).
pub fn parse_outcome(output: &str) -> Option<Outcome> {
    output.lines().rev().find_map(|line| {
        let json = line.trim_end().strip_prefix(RESULT)?.strip_prefix(' ')?;
        let mut o: Outcome = serde_json::from_str(json).ok()?;
        let plain =
            |s: &str| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        if !plain(&o.code) {
            "failed".clone_into(&mut o.code);
        }
        o.message = o
            .message
            .chars()
            .filter(|c| !c.is_control())
            .take(500)
            .collect();
        o.version = super::validate::version_of(&o.version).unwrap_or_default();
        o.entries
            .retain(|e| crate::validate::check_new_name(e, "entry").is_ok());
        o.entries
            .truncate(usize::try_from(ENTRIES_MAX).unwrap_or(1000));
        Some(o)
    })
}

/// Entry point: one request from `input`, one result line to `out`.
pub fn serve(input: &mut impl Read, out: &mut impl Write) -> u8 {
    let mut line = Vec::new();
    if input.take(REQUEST_MAX).read_to_end(&mut line).is_err() {
        return 64;
    }
    let outcome = match serde_json::from_slice::<Request>(&line) {
        Ok(req) => run(&req),
        Err(_) => Outcome::failed("failed", "the request could not be read"),
    };
    let failed = !outcome.ok;
    match serde_json::to_string(&outcome) {
        Ok(json) => {
            let _ = writeln!(out, "{RESULT} {json}");
        }
        Err(_) => return 70,
    }
    let _ = out.flush();
    u8::from(failed)
}

/// Run a request (also used in-process by the fake OS).
pub fn run(req: &Request) -> Outcome {
    let mut home = match Home::at(&req.home, req.limits, req.protected.clone()) {
        Ok(h) => h,
        Err(r) => return Outcome::failed("failed", r.message),
    };
    match &req.op {
        Op::Place {
            archive,
            dir,
            create_dir,
            staging,
            top_folder,
            required,
            config_name,
            config,
        } => {
            let job = Place {
                archive,
                dir,
                create_dir: *create_dir,
                staging,
                top_folder,
                required,
                config_name,
                config,
            };
            match job.run(&home) {
                Ok(entries) => Outcome {
                    ok: true,
                    entries,
                    ..Outcome::default()
                },
                Err((code, r)) => {
                    // Nothing half-placed stays behind the staging name.
                    remove_entry(dir, staging, &mut home);
                    Outcome::failed(code, r.message)
                }
            }
        }
        Op::Clear {
            dir,
            names,
            staging,
            remove_dir,
        } => match clear(&mut home, dir, names.as_deref(), staging, *remove_dir) {
            Ok(()) => Outcome {
                ok: true,
                ..Outcome::default()
            },
            Err(r) => Outcome::failed("cleanup_failed", r.message),
        },
    }
}

/// A folder beneath the home, reached without any symlink.
fn open_dir(home: &Home, dir: &FilePath) -> Res<OwnedFd> {
    open_beneath(
        home.fd(),
        OsStr::new(dir.as_str()),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
        0,
        RESOLVE,
    )
    .map_err(|e| symlink_fault(home.fd(), dir.as_str(), e))
}

/// `O_NOFOLLOW|O_DIRECTORY` on a symlink says "not a directory": tell a
/// symlink apart, so the caller hears what it is.
fn symlink_fault(base: &OwnedFd, path: &str, e: Errno) -> Refusal {
    if e == Errno::ENOTDIR {
        let link = open_beneath(
            base,
            OsStr::new(path),
            OFlag::O_PATH | OFlag::O_NOFOLLOW,
            0,
            RESOLVE,
        )
        .ok()
        .and_then(|fd| fstat(&fd).ok())
        .is_some_and(|st| {
            SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFLNK
        });
        if link {
            return os_fault(Errno::ELOOP, path);
        }
    }
    os_fault(e, path)
}

fn sub_dir(parent: &OwnedFd, name: &str, shown: &str) -> Res<OwnedFd> {
    open_beneath(
        parent,
        OsStr::new(name),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
        0,
        RESOLVE,
    )
    .map_err(|e| {
        let mut r = symlink_fault(parent, name, e);
        r.message = r
            .message
            .replace(&format!("'{name}'"), &format!("'{shown}'"));
        r
    })
}

type Coded = (&'static str, Refusal);

fn coded(code: &'static str) -> impl Fn(Refusal) -> Coded {
    move |r| (code, r)
}

/// A refusal about the target folder, by what the kernel said.
fn target_fault(r: Refusal) -> Coded {
    let code = match r.fault {
        Fault::OutsideHome => "target_symlink",
        Fault::NotADirectory => "target_not_directory",
        Fault::Exists | Fault::NotEmpty => "target_not_empty",
        Fault::NotFound => "target_missing",
        Fault::QuotaExceeded => "quota_insufficient",
        _ => "failed",
    };
    (code, r)
}

struct Place<'a> {
    archive: &'a PathBuf,
    dir: &'a FilePath,
    create_dir: bool,
    staging: &'a str,
    top_folder: &'a str,
    required: &'a [String],
    config_name: &'a str,
    config: &'a str,
}

impl Place<'_> {
    /// The target folder, opened (created first if asked), empty.
    fn target(&self, home: &Home) -> std::result::Result<OwnedFd, Coded> {
        if self.create_dir {
            let name = self
                .dir
                .file_name()
                .ok_or_else(|| ("target_not_empty", Refusal::new(Fault::Exists, "the home")))?;
            let parent = open_dir(home, &self.dir.parent()).map_err(target_fault)?;
            mkdirat(&parent, name, Mode::from_bits_truncate(0o755))
                .map_err(|e| target_fault(os_fault(e, self.dir.as_str())))?;
            return sub_dir(&parent, name, self.dir.as_str()).map_err(target_fault);
        }
        let fd = open_dir(home, self.dir).map_err(target_fault)?;
        let (names, _) = read_names(&fd, 1).map_err(target_fault)?;
        if !names.is_empty() {
            return Err((
                "target_not_empty",
                Refusal::new(Fault::NotEmpty, "the folder is not empty"),
            ));
        }
        Ok(fd)
    }

    fn run(&self, home: &Home) -> std::result::Result<Vec<String>, Coded> {
        let target = self.target(home)?;
        let shown_staging = format!("{}/{}", self.dir.as_str(), self.staging);
        mkdirat(&target, self.staging, Mode::from_bits_truncate(0o700))
            .map_err(|e| target_fault(os_fault(e, &shown_staging)))?;
        let staging = sub_dir(&target, self.staging, &shown_staging).map_err(target_fault)?;
        self.extract(home, &staging)?;
        // Exactly the release folder, a real directory with the files the
        // catalogue requires.
        let invalid = |m: String| ("release_invalid", Refusal::new(Fault::Invalid, m));
        let (top, _) = read_names(&staging, 2).map_err(coded("failed"))?;
        if top.len() != 1
            || top.first().map(|(n, _)| n.as_slice()) != Some(self.top_folder.as_bytes())
        {
            return Err(invalid(format!(
                "the release must hold exactly the folder '{}'",
                self.top_folder
            )));
        }
        let release = sub_dir(&staging, self.top_folder, self.top_folder).map_err(|r| {
            invalid(format!(
                "'{}' is not a folder: {}",
                self.top_folder, r.message
            ))
        })?;
        for file in self.required {
            let ok = open_beneath(
                &release,
                OsStr::new(file),
                OFlag::O_PATH | OFlag::O_NOFOLLOW,
                0,
                RESOLVE,
            )
            .ok()
            .and_then(|fd| fstat(&fd).ok())
            .is_some_and(|st| {
                SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG
            });
            if !ok {
                return Err(invalid(format!("the release has no file '{file}'")));
            }
        }
        let (names, more) = read_names(&release, ENTRIES_MAX).map_err(coded("failed"))?;
        if more {
            return Err(invalid("the release has too many entries".to_owned()));
        }
        let mut placed = Vec::new();
        for (name, _) in &names {
            let Ok(name) = std::str::from_utf8(name) else {
                return Err(invalid(
                    "the release has a name that is not UTF-8".to_owned(),
                ));
            };
            if name == self.config_name || name == self.staging {
                return Err(invalid(format!("the release has its own '{name}'")));
            }
            nix::fcntl::renameat2(&release, name, &target, name, RenameFlags::RENAME_NOREPLACE)
                .map_err(|e| target_fault(os_fault(e, &format!("{}/{name}", self.dir.as_str()))))?;
            placed.push(name.to_owned());
        }
        self.write_config(&target)?;
        placed.push(self.config_name.to_owned());
        // Both are empty now.
        let _ = unlinkat(&staging, self.top_folder, UnlinkatFlags::RemoveDir);
        unlinkat(&target, self.staging, UnlinkatFlags::RemoveDir)
            .map_err(|e| ("failed", os_fault(e, &shown_staging)))?;
        placed.sort();
        Ok(placed)
    }

    fn extract(&self, home: &Home, staging: &OwnedFd) -> std::result::Result<(), Coded> {
        let fd = nix::fcntl::open(
            self.archive.as_path(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| ("failed", os_fault(e, "release")))?;
        let st = fstat(&fd).map_err(|e| ("failed", os_fault(e, "release")))?;
        if SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFREG {
            return Err((
                "failed",
                Refusal::new(Fault::NotRegular, "the release is not a file"),
            ));
        }
        let mut notes = Notes::default();
        let dest = staging
            .try_clone()
            .map_err(|e| ("failed", io_fault(&e, "staging")))?;
        let result = crate::files_archive::extract_open(
            std::fs::File::from(fd),
            &st,
            "release",
            *home.limits(),
            || Ok(dest),
            false,
            &mut notes,
        );
        match result {
            Err(r) if r.fault == Fault::QuotaExceeded => Err(("quota_insufficient", r)),
            Err(r) => Err(("release_invalid", r)),
            Ok(_) if notes.skipped > 0 || notes.failed > 0 => Err((
                "release_invalid",
                Refusal::new(
                    Fault::Invalid,
                    format!(
                        "the release has {} entries that cannot be extracted safely ({})",
                        notes.skipped + notes.failed,
                        notes.lines.first().cloned().unwrap_or_default()
                    ),
                ),
            )),
            Ok(_) => Ok(()),
        }
    }

    /// The configuration file: created exclusively under a temporary name,
    /// readable by the account only (PHP-FPM runs as the account; the web
    /// server's ACL entry is masked by the mode), then renamed into place
    /// without replacing anything.
    fn write_config(&self, target: &OwnedFd) -> std::result::Result<(), Coded> {
        let tmp = temp_name();
        let shown = format!("{}/{}", self.dir.as_str(), self.config_name);
        let mut file = create_with_mode(target, &tmp, 0o600, &shown).map_err(target_fault)?;
        let written = file
            .write_all(self.config.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| target_fault(io_fault(&e, &shown)));
        if let Err(e) = written {
            discard(target, &tmp);
            return Err(e);
        }
        if let Err(r) = put_in_place(target, &tmp, self.config_name, false, &shown) {
            discard(target, &tmp);
            return Err(target_fault(r));
        }
        Ok(())
    }
}

/// Remove one entry of `dir` (a tree is removed as the file manager's
/// deletion does: never through a symlink). Best effort; problems are noted.
fn remove_entry(dir: &FilePath, name: &str, home: &mut Home) -> Option<Refusal> {
    let Ok(path) = dir.join(name, "entry") else {
        return None;
    };
    let mut notes = Notes::default();
    crate::files_tree::delete(home, &[path], &mut notes).err()
}

fn clear(
    home: &mut Home,
    dir: &FilePath,
    names: Option<&[String]>,
    staging: &str,
    remove_dir: bool,
) -> Res<()> {
    let fd = match open_dir(home, dir) {
        Ok(fd) => fd,
        // Gone, or swapped for a symlink by the account: nothing of the
        // installation can be reached through it, and nothing is removed
        // through it (what was placed before the swap moved with the folder
        // the account renamed, inside its own home).
        Err(r) if matches!(r.fault, Fault::NotFound | Fault::OutsideHome) => return Ok(()),
        Err(r) => return Err(r),
    };
    let mut targets: Vec<String> = if let Some(list) = names {
        list.to_vec()
    } else {
        let (all, _) = read_names(&fd, u64::MAX)?;
        all.into_iter()
            .filter_map(|(n, _)| String::from_utf8(n).ok())
            .collect()
    };
    if !targets.iter().any(|t| t == staging) {
        targets.push(staging.to_owned());
    }
    let mut first = None;
    for name in &targets {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        if let Some(r) = remove_entry(dir, name, home) {
            first.get_or_insert(r);
        }
    }
    if let Some(r) = first {
        return Err(r);
    }
    if remove_dir && !dir.is_home() {
        if let Some(name) = dir.file_name() {
            let parent = open_dir(home, &dir.parent())?;
            // The folder this job created: removed only if nothing else is in it.
            let st = fstatat(&parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)
                .map_err(|e| os_fault(e, dir.as_str()))?;
            home.check_unprotected(&st, dir.as_str())?;
            match unlinkat(&parent, name, UnlinkatFlags::RemoveDir) {
                Ok(()) | Err(Errno::ENOENT | Errno::ENOTEMPTY | Errno::EEXIST) => {}
                Err(e) => return Err(os_fault(e, dir.as_str())),
            }
        }
    }
    Ok(())
}
