//! The apps installer's transient units on the fake OS: the download (a
//! `file://` source is copied; an `https://` one "delivers" the built-in
//! fixture release), the worker that places and removes files (run in this
//! process on the test's own directories, its request read from
//! `StandardInput=file:`), and php-cli (emulated: it reports success with
//! the fixture's version, or a scripted failure). What each printed answers
//! `journalctl --unit`, as on a real host.

use std::collections::BTreeMap;
use std::ffi::OsString;

use super::{bin, CommandOutput, CommandSpec};

/// Failures the tests switch on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AppsFault {
    #[default]
    None,
    /// The download unit fails (as curl does on a 404).
    DownloadFails,
    /// The published checksum does not match the release.
    WrongChecksum,
    /// The installer script fails with this code.
    InstallerFails,
    /// The release delivered over https is hostile.
    HostileRelease(crate::apps::fixture::Hostile),
}

#[derive(Debug, Default)]
pub struct FakeApps {
    pub fault: AppsFault,
    /// Every script php-cli was given (tests check what it carries).
    pub scripts: Vec<String>,
}

fn arg(a: &OsString) -> String {
    a.to_string_lossy().into_owned()
}

fn unit_of(args: &[OsString]) -> Option<String> {
    args.iter()
        .find_map(|a| a.to_str()?.strip_prefix("--unit=").map(str::to_owned))
}

fn ok(program: &'static str, code: i32) -> CommandOutput {
    CommandOutput {
        program,
        code: Some(code),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

/// `Some` for the apps units, `None` for anything else.
pub fn command(
    apps: &mut FakeApps,
    journal: &mut BTreeMap<String, String>,
    spec: &CommandSpec,
) -> Option<CommandOutput> {
    if spec.program != bin::SYSTEMD_RUN {
        return None;
    }
    let args = &spec.args;
    let unit = unit_of(args)?;
    if unit.starts_with("oxpanel-apps-fetch-") {
        let (code, text) = fetch(apps.fault, args);
        journal.insert(unit, text);
        return Some(ok(bin::SYSTEMD_RUN, code));
    }
    let input = args.iter().find_map(|a| {
        a.to_str()?
            .strip_prefix("StandardInput=file:")
            .map(str::to_owned)
    })?;
    let data = std::fs::read(input).unwrap_or_default();
    if unit.starts_with("oxpanel-apps-files-")
        && args.last().map(arg).as_deref() == Some(crate::apps::worker::SUBCOMMAND)
    {
        let mut out = Vec::new();
        let code = crate::apps::worker::serve(&mut data.as_slice(), &mut out);
        journal.insert(unit, String::from_utf8_lossy(&out).into_owned());
        return Some(ok(bin::SYSTEMD_RUN, i32::from(code)));
    }
    if unit.starts_with("oxpanel-apps-php-") && args.iter().any(|a| a == bin::PHP_CLI) {
        apps.scripts
            .push(String::from_utf8_lossy(&data).into_owned());
        let (code, line) = if apps.fault == AppsFault::InstallerFails {
            (
                1,
                r#"{"ok":false,"code":"install_failed","message":"emulated failure"}"#.to_owned(),
            )
        } else {
            (
                0,
                format!(
                    r#"{{"ok":true,"code":"","message":"","version":"{}"}}"#,
                    crate::apps::fixture::VERSION
                ),
            )
        };
        journal.insert(unit, format!("{} {line}\n", crate::apps::worker::RESULT));
        return Some(ok(bin::SYSTEMD_RUN, code));
    }
    None
}

/// curl's `--output <file> <url>` pairs.
fn fetch(fault: AppsFault, args: &[OsString]) -> (i32, String) {
    if fault == AppsFault::DownloadFails {
        return (
            22,
            "curl: (22) The requested URL returned error: 404\n".to_owned(),
        );
    }
    let words: Vec<String> = args.iter().map(arg).collect();
    let mut i = 0;
    while let Some(w) = words.get(i) {
        if w == "--output" {
            let (Some(out), Some(url)) = (words.get(i + 1), words.get(i + 2)) else {
                break;
            };
            if let Err(e) = deliver(fault, out, url) {
                return (37, format!("curl: (37) {e}\n"));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    (0, String::new())
}

fn deliver(fault: AppsFault, out: &str, url: &str) -> std::io::Result<()> {
    use crate::apps::fixture;
    if let Some(path) = url.strip_prefix("file://") {
        let data = std::fs::read(path)?;
        return std::fs::write(out, data);
    }
    let hostile = match fault {
        AppsFault::HostileRelease(h) => vec![h],
        _ => Vec::new(),
    };
    let release = fixture::release(&hostile);
    let checksum = std::path::Path::new(url)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("sha1"));
    if checksum {
        let sum = if fault == AppsFault::WrongChecksum {
            "0000000000000000000000000000000000000000".to_owned()
        } else {
            fixture::sha1_hex(&release)
        };
        std::fs::write(out, sum)
    } else {
        std::fs::write(out, release)
    }
}
