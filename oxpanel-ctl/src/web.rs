//! `oxpanel-ctl web …`: a site's redirects, custom error pages,
//! password-protected folders and IP blocker (engine 0.4.0); script-free
//! folders, blocked paths and application folders (engine 0.5.0, in
//! `web_folders.rs`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use tonic::transport::Channel;

use oxpanel_proto::v1 as pb;
use oxpanel_proto::v1::ox_panel_engine_client::OxPanelEngineClient;

use crate::emit;

macro_rules! say {
    ($($arg:tt)*) => { emit(&format!($($arg)*)) };
}

pub(crate) type Client = OxPanelEngineClient<Channel>;

#[derive(Subcommand, Debug)]
pub(crate) enum WebCmd {
    /// List a site's redirects.
    Redirects { domain: String },
    /// Replace a site's redirects (the whole list; no --rule clears it).
    ///
    /// A rule is "KIND SOURCE TARGET [STATUS] [keep-path] [keep-query]":
    /// KIND is exact, prefix or site (site has no SOURCE); TARGET an
    /// http(s) URL or a path on the same site; STATUS 301 (default), 302,
    /// 307 or 308. Example: --rule "prefix /blog https://news.example/ 308 keep-path".
    RedirectsSet {
        domain: String,
        #[arg(long = "rule")]
        rules: Vec<String>,
    },
    /// The site's custom error pages.
    ErrorPages { domain: String },
    /// Set a custom error page from an HTML file (written as the account).
    ErrorPageSet {
        domain: String,
        code: u32,
        #[arg(long)]
        file: PathBuf,
    },
    /// Back to the web server's own page for that code.
    ErrorPageReset { domain: String, code: u32 },
    /// The site's password-protected folders and their users.
    Folders { domain: String },
    /// Protect a folder ("/" = the whole site), or change its realm or switch.
    FolderSet {
        domain: String,
        path: String,
        #[arg(long, default_value = "")]
        realm: String,
        /// Keep it (and its users) but do not ask for a password.
        #[arg(long)]
        disabled: bool,
    },
    /// Stop protecting a folder (its users go with it).
    FolderRemove { domain: String, path: String },
    /// Add a user to a protected folder or change its password. The password
    /// is read from standard input.
    FolderUserSet {
        domain: String,
        path: String,
        user: String,
    },
    FolderUserRemove {
        domain: String,
        path: String,
        user: String,
    },
    /// The site's blocked addresses and networks.
    IpBlock { domain: String },
    /// Replace the site's blocked addresses (no --entry clears the list).
    IpBlockSet {
        domain: String,
        /// "ADDRESS[/PREFIX]" or "ADDRESS[/PREFIX]=note".
        #[arg(long = "entry")]
        entries: Vec<String>,
        /// Needed to block 0.0.0.0/0 or ::/0 (every visitor).
        #[arg(long)]
        block_everyone: bool,
    },
    /// Where scripts never run: the WordPress-uploads switch and the folders.
    NoScripts { domain: String },
    /// Replace them. `*.php` below any `wp-content/uploads/` is refused
    /// unless --allow-wordpress-uploads; no --folder clears the list.
    NoScriptsSet {
        domain: String,
        /// "PATH" or "PATH=note", e.g. --folder /files.
        #[arg(long = "folder")]
        folders: Vec<String>,
        #[arg(long)]
        allow_wordpress_uploads: bool,
    },
    /// Every site: is the WordPress-uploads switch on, and are there `*.php`
    /// files in WordPress upload folders or script-free folders already?
    /// With --apply, switch it on for every site that has it off.
    NoScriptsAll {
        #[arg(long)]
        apply: bool,
    },
    /// The site's blocked folders and files (403 for everyone).
    Blocked { domain: String },
    /// Replace them (no --folder/--file clears the list).
    BlockedSet {
        domain: String,
        /// "PATH" or "PATH=note": the folder and everything below it.
        #[arg(long = "folder")]
        folders: Vec<String>,
        /// "PATH" or "PATH=note": exactly this file.
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// The site's application folders (their own index.php).
    AppFolders { domain: String },
    /// Replace them (no --folder clears the list), e.g. --folder /blog.
    AppFoldersSet {
        domain: String,
        #[arg(long = "folder")]
        folders: Vec<String>,
    },
}

fn parse_rule(text: &str) -> Result<pb::RedirectRule, tonic::Status> {
    let bad = |why: &str| tonic::Status::invalid_argument(format!("--rule '{text}': {why}"));
    let mut words = text.split_whitespace();
    let kind = match words.next() {
        Some("exact") => pb::RedirectKind::Exact,
        Some("prefix") => pb::RedirectKind::Prefix,
        Some("site") => pb::RedirectKind::Site,
        _ => return Err(bad("KIND must be exact, prefix or site")),
    };
    let source = if kind == pb::RedirectKind::Site {
        String::new()
    } else {
        words
            .next()
            .ok_or_else(|| bad("SOURCE is missing"))?
            .to_owned()
    };
    let target = words
        .next()
        .ok_or_else(|| bad("TARGET is missing"))?
        .to_owned();
    let mut rule = pb::RedirectRule {
        kind: kind.into(),
        source,
        target,
        ..pb::RedirectRule::default()
    };
    for w in words {
        match w {
            "keep-path" => rule.keep_path = true,
            "keep-query" => rule.keep_query = true,
            n => rule.status = n.parse().map_err(|_| bad("unknown word"))?,
        }
    }
    Ok(rule)
}

fn print_rules(l: &pb::RedirectList) {
    for r in &l.rules {
        let kind = match pb::RedirectKind::try_from(r.kind) {
            Ok(pb::RedirectKind::Exact) => "exact",
            Ok(pb::RedirectKind::Prefix) => "prefix",
            Ok(pb::RedirectKind::Site) => "site",
            _ => "?",
        };
        say!(
            "redirect kind={kind} source={} target={} status={} keep_path={} keep_query={}",
            if r.source.is_empty() { "-" } else { &r.source },
            r.target,
            r.status,
            r.keep_path,
            r.keep_query
        );
    }
    say!(
        "redirects={} of {} changed={}",
        l.rules.len(),
        l.max_rules,
        l.changed
    );
}

fn print_pages(l: &pb::ErrorPageList) {
    for p in &l.pages {
        say!(
            "page code={} path={} present={} bytes={}",
            p.code,
            p.path,
            p.present,
            p.size_bytes
        );
    }
    let codes: Vec<String> = l.supported_codes.iter().map(ToString::to_string).collect();
    say!(
        "pages={} codes={} max_bytes={} changed={}",
        l.pages.len(),
        codes.join(","),
        l.max_bytes,
        l.changed
    );
}

fn print_folders(l: &pb::ProtectedFolderList) {
    for f in &l.folders {
        let users: Vec<&str> = f.users.iter().map(|u| u.name.as_str()).collect();
        say!(
            "folder path={} enabled={} users={} realm={}",
            f.path,
            f.enabled,
            if users.is_empty() {
                "-".to_owned()
            } else {
                users.join(",")
            },
            f.realm
        );
    }
    say!(
        "folders={} of {} max_users={} changed={}",
        l.folders.len(),
        l.max_folders,
        l.max_users_per_folder,
        l.changed
    );
}

fn print_ips(l: &pb::IpBlocklist) {
    for e in &l.entries {
        if e.note.is_empty() {
            say!("blocked {}", e.cidr);
        } else {
            say!("blocked {} note={}", e.cidr, e.note);
        }
    }
    say!(
        "blocked={} of {} changed={}",
        l.entries.len(),
        l.max_entries,
        l.changed
    );
}

pub(crate) async fn run_web(c: &mut Client, cmd: WebCmd) -> Result<ExitCode, tonic::Status> {
    match cmd {
        WebCmd::Redirects { domain } => {
            print_rules(
                &c.list_redirects(pb::ListRedirectsRequest { domain })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::RedirectsSet { domain, rules } => {
            let rules = rules
                .iter()
                .map(|r| parse_rule(r))
                .collect::<Result<Vec<_>, _>>()?;
            print_rules(
                &c.set_redirects(pb::SetRedirectsRequest { domain, rules })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::ErrorPages { domain } => {
            print_pages(
                &c.get_error_pages(pb::GetErrorPagesRequest { domain })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::ErrorPageSet { domain, code, file } => {
            let html = std::fs::read_to_string(&file)
                .map_err(|e| tonic::Status::invalid_argument(format!("{}: {e}", file.display())))?;
            print_pages(
                &c.set_error_page(pb::SetErrorPageRequest { domain, code, html })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::ErrorPageReset { domain, code } => {
            print_pages(
                &c.reset_error_page(pb::ResetErrorPageRequest { domain, code })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::Folders { .. }
        | WebCmd::FolderSet { .. }
        | WebCmd::FolderRemove { .. }
        | WebCmd::FolderUserSet { .. }
        | WebCmd::FolderUserRemove { .. } => return run_folders(c, cmd).await,
        WebCmd::NoScripts { .. }
        | WebCmd::NoScriptsSet { .. }
        | WebCmd::NoScriptsAll { .. }
        | WebCmd::Blocked { .. }
        | WebCmd::BlockedSet { .. }
        | WebCmd::AppFolders { .. }
        | WebCmd::AppFoldersSet { .. } => return crate::web_folders::run(c, cmd).await,
        WebCmd::IpBlock { domain } => {
            print_ips(
                &c.get_ip_blocklist(pb::GetIpBlocklistRequest { domain })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::IpBlockSet {
            domain,
            entries,
            block_everyone,
        } => {
            let entries = entries
                .iter()
                .map(|e| {
                    let (cidr, note) = e.split_once('=').unwrap_or((e.as_str(), ""));
                    pb::IpBlockEntry {
                        cidr: cidr.to_owned(),
                        note: note.to_owned(),
                    }
                })
                .collect();
            print_ips(
                &c.set_ip_blocklist(pb::SetIpBlocklistRequest {
                    domain,
                    entries,
                    block_everyone,
                })
                .await?
                .into_inner(),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_folders(c: &mut Client, cmd: WebCmd) -> Result<ExitCode, tonic::Status> {
    match cmd {
        WebCmd::Folders { domain } => {
            print_folders(
                &c.list_protected_folders(pb::ListProtectedFoldersRequest { domain })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::FolderSet {
            domain,
            path,
            realm,
            disabled,
        } => {
            print_folders(
                &c.put_protected_folder(pb::PutProtectedFolderRequest {
                    domain,
                    path,
                    realm,
                    disabled,
                })
                .await?
                .into_inner(),
            );
        }
        WebCmd::FolderRemove { domain, path } => {
            print_folders(
                &c.remove_protected_folder(pb::RemoveProtectedFolderRequest { domain, path })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::FolderUserSet { domain, path, user } => {
            let password = crate::read_password()?;
            print_folders(
                &c.put_protected_folder_user(pb::PutProtectedFolderUserRequest {
                    domain,
                    path,
                    user,
                    password,
                })
                .await?
                .into_inner(),
            );
        }
        WebCmd::FolderUserRemove { domain, path, user } => {
            print_folders(
                &c.remove_protected_folder_user(pb::RemoveProtectedFolderUserRequest {
                    domain,
                    path,
                    user,
                })
                .await?
                .into_inner(),
            );
        }
        _ => {}
    }
    Ok(ExitCode::SUCCESS)
}
