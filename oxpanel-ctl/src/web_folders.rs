//! `oxpanel-ctl web no-scripts|blocked|app-folders …` (engine 0.5.0): where
//! scripts never run, what nobody may fetch, which folders have their own
//! front controller; and the host-wide check of the WordPress-uploads
//! switch (`web no-scripts-all`).

use std::process::ExitCode;

use oxpanel_proto::v1 as pb;

use crate::emit;
use crate::web::{Client, WebCmd};

macro_rules! say {
    ($($arg:tt)*) => { emit(&format!($($arg)*)) };
}

/// `PATH` or `PATH=note`.
fn folder(text: &str) -> pb::WebFolder {
    let (path, note) = text.split_once('=').unwrap_or((text, ""));
    pb::WebFolder {
        path: path.to_owned(),
        note: note.to_owned(),
    }
}

fn note(n: &str) -> String {
    if n.is_empty() {
        String::new()
    } else {
        format!(" note={n}")
    }
}

fn print_script_free(l: &pb::ScriptFreeFolders) {
    say!(
        "wordpress_uploads={}",
        if l.wordpress_uploads {
            "no-scripts"
        } else {
            "scripts-allowed"
        }
    );
    for f in &l.folders {
        say!("no-scripts {}{}", f.path, note(&f.note));
    }
    say!(
        "folders={} of {} changed={}",
        l.folders.len(),
        l.max_folders,
        l.changed
    );
}

fn print_blocked(l: &pb::BlockedPaths) {
    for b in &l.entries {
        let kind = match pb::BlockedPathKind::try_from(b.kind) {
            Ok(pb::BlockedPathKind::Folder) => "folder",
            Ok(pb::BlockedPathKind::File) => "file",
            _ => "?",
        };
        say!("blocked {kind} {}{}", b.path, note(&b.note));
    }
    say!(
        "blocked={} of {} changed={}",
        l.entries.len(),
        l.max_entries,
        l.changed
    );
}

fn print_apps(l: &pb::AppFolders) {
    for f in &l.folders {
        say!("app-folder {}{}", f.path, note(&f.note));
    }
    say!(
        "app_folders={} of {} changed={}",
        l.folders.len(),
        l.max_folders,
        l.changed
    );
}

pub(crate) async fn run(c: &mut Client, cmd: WebCmd) -> Result<ExitCode, tonic::Status> {
    match cmd {
        WebCmd::NoScripts { domain } => print_script_free(
            &c.get_script_free_folders(pb::GetScriptFreeFoldersRequest { domain })
                .await?
                .into_inner(),
        ),
        WebCmd::NoScriptsSet {
            domain,
            folders,
            allow_wordpress_uploads,
        } => print_script_free(
            &c.set_script_free_folders(pb::SetScriptFreeFoldersRequest {
                domain,
                wordpress_uploads: !allow_wordpress_uploads,
                folders: folders.iter().map(|f| folder(f)).collect(),
            })
            .await?
            .into_inner(),
        ),
        WebCmd::NoScriptsAll { apply } => return all_sites(c, apply).await,
        WebCmd::Blocked { domain } => print_blocked(
            &c.get_blocked_paths(pb::GetBlockedPathsRequest { domain })
                .await?
                .into_inner(),
        ),
        WebCmd::BlockedSet {
            domain,
            folders,
            files,
        } => {
            let entry = |kind: pb::BlockedPathKind, text: &String| {
                let f = folder(text);
                pb::BlockedPath {
                    path: f.path,
                    kind: kind.into(),
                    note: f.note,
                }
            };
            let entries = folders
                .iter()
                .map(|f| entry(pb::BlockedPathKind::Folder, f))
                .chain(files.iter().map(|f| entry(pb::BlockedPathKind::File, f)))
                .collect();
            print_blocked(
                &c.set_blocked_paths(pb::SetBlockedPathsRequest { domain, entries })
                    .await?
                    .into_inner(),
            );
        }
        WebCmd::AppFolders { domain } => print_apps(
            &c.get_app_folders(pb::GetAppFoldersRequest { domain })
                .await?
                .into_inner(),
        ),
        WebCmd::AppFoldersSet { domain, folders } => print_apps(
            &c.set_app_folders(pb::SetAppFoldersRequest {
                domain,
                folders: folders.iter().map(|f| folder(f)).collect(),
            })
            .await?
            .into_inner(),
        ),
        _ => {}
    }
    Ok(ExitCode::SUCCESS)
}

/// Most `*.php` files listed per site.
const SHOWN: usize = 20;

/// `*.php` files (as PHP-FPM would run them: the name ends in `.php`)
/// below `dir` (relative to the home), searched as the account.
async fn php_below(
    c: &mut Client,
    tenant: &str,
    dir: &str,
) -> Result<(Vec<String>, bool), tonic::Status> {
    let r = c
        .search_files(pb::SearchFilesRequest {
            tenant: tenant.to_owned(),
            path: dir.to_owned(),
            name_contains: ".php".into(),
            max_results: 1000,
        })
        .await?
        .into_inner();
    let files = r
        .matches
        .into_iter()
        .filter(|e| {
            std::path::Path::new(&e.name)
                .extension()
                .is_some_and(|x| x == "php")
                && pb::FileType::try_from(e.r#type) != Ok(pb::FileType::Directory)
        })
        .map(|e| e.path)
        .collect();
    Ok((files, r.truncated))
}

/// The WordPress upload folders below a document root: directories named
/// `uploads` inside a `wp-content`.
async fn upload_folders(
    c: &mut Client,
    tenant: &str,
    root: &str,
) -> Result<(Vec<String>, bool), tonic::Status> {
    let r = c
        .search_files(pb::SearchFilesRequest {
            tenant: tenant.to_owned(),
            path: root.to_owned(),
            name_contains: "uploads".into(),
            max_results: 1000,
        })
        .await?
        .into_inner();
    let dirs = r
        .matches
        .into_iter()
        .filter(|e| {
            pb::FileType::try_from(e.r#type) == Ok(pb::FileType::Directory)
                && (e.path.ends_with("/wp-content/uploads") || e.path == "wp-content/uploads")
        })
        .map(|e| e.path)
        .collect();
    Ok((dirs, r.truncated))
}

/// The `*.php` files of one site in the folders where scripts must not run.
async fn site_scripts(
    c: &mut Client,
    v: &pb::VirtualHost,
    rules: &pb::ScriptFreeFolders,
) -> Result<(Vec<String>, bool), tonic::Status> {
    let root = v.document_root.trim_end_matches('/');
    let (mut dirs, mut truncated) = upload_folders(c, &v.tenant, root).await?;
    for f in &rules.folders {
        dirs.push(format!("{root}{}", f.path));
    }
    let mut files = Vec::new();
    for d in dirs {
        match php_below(c, &v.tenant, &d).await {
            Ok((found, t)) => {
                files.extend(found);
                truncated |= t;
            }
            // A script-free folder that does not exist (yet) holds nothing.
            Err(e) if e.code() == tonic::Code::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    files.sort();
    files.dedup();
    Ok((files, truncated))
}

async fn all_sites(c: &mut Client, apply: bool) -> Result<ExitCode, tonic::Status> {
    let sites = c
        .list_virtual_hosts(pb::ListVirtualHostsRequest {
            tenant: String::new(),
        })
        .await?
        .into_inner()
        .vhosts;
    let (mut off, mut with_scripts, mut switched, mut failed) = (0, 0, 0, 0);
    for v in &sites {
        let rules = c
            .get_script_free_folders(pb::GetScriptFreeFoldersRequest {
                domain: v.domain.clone(),
            })
            .await?
            .into_inner();
        let scripts = if v.php {
            site_scripts(c, v, &rules).await
        } else {
            Ok((Vec::new(), false))
        };
        let (files, truncated, search) = match scripts {
            Ok((f, t)) => (f, t, "ok".to_owned()),
            Err(e) => (Vec::new(), false, format!("failed ({})", e.message())),
        };
        say!(
            "site={} tenant={} php={} wordpress_uploads={} php_files={}{} search={}",
            v.domain,
            v.tenant,
            v.php,
            if rules.wordpress_uploads {
                "no-scripts"
            } else {
                "scripts-allowed"
            },
            files.len(),
            if truncated { "+" } else { "" },
            search
        );
        for f in files.iter().take(SHOWN) {
            say!("  php_file {f}");
        }
        if files.len() > SHOWN {
            say!("  ... {} more", files.len() - SHOWN);
        }
        if !files.is_empty() {
            with_scripts += 1;
        }
        if rules.wordpress_uploads {
            continue;
        }
        off += 1;
        if apply {
            let r = c
                .set_script_free_folders(pb::SetScriptFreeFoldersRequest {
                    domain: v.domain.clone(),
                    wordpress_uploads: true,
                    folders: rules.folders.clone(),
                })
                .await;
            match r {
                Ok(_) => {
                    switched += 1;
                    say!("  switched on");
                }
                Err(e) => {
                    failed += 1;
                    say!("  not switched: {}", e.message());
                }
            }
        }
    }
    say!(
        "sites={} scripts_allowed={} with_php_files={} switched_on={} failed={}",
        sites.len(),
        off,
        with_scripts,
        switched,
        failed
    );
    Ok(if failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
