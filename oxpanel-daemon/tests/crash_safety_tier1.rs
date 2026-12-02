//! Crash safety of the web tools (engine 0.4.0), by `crash_safety.rs`' own
//! method: every workflow is interrupted at every external command it runs
//! — the command fails, the daemon is killed just before it, or just after
//! it (the workflow's future is frozen inside the command and dropped) —
//! then a new daemon boots on the same disk and the same (fake) operating
//! system and the request is repeated. It must succeed and leave records,
//! the site's file, the password files and the error pages consistent
//! (`Reconcile` reports nothing, no temporary file is left), and a further
//! identical request must keep it so.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]

mod common;

use common::{assert_consistent, Fault, Services, World};
use oxpanel_daemon::validate::{Domain, Limits};
use oxpanel_daemon::vhost::VHostRequest;
use oxpanel_daemon::webtools::folders::{BlockKind, RawBlocked};
use oxpanel_daemon::webtools::types::WebPath;
use oxpanel_daemon::webtools::{auth, RawRule, RedirectKind, WebToolsService};
use oxpanel_daemon::Result;

const TENANT: &str = "alice";
const SITE: &str = "site.example";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    SetRedirects,
    SetIpBlocklist,
    PutFolder,
    PutFolderUser,
    RemoveFolderUser,
    RemoveFolder,
    SetErrorPage,
    ResetErrorPage,
    RemoveSite,
    SetFolderRules,
}

const ALL: [Op; 10] = [
    Op::SetRedirects,
    Op::SetIpBlocklist,
    Op::PutFolder,
    Op::PutFolderUser,
    Op::RemoveFolderUser,
    Op::RemoveFolder,
    Op::SetErrorPage,
    Op::ResetErrorPage,
    Op::RemoveSite,
    Op::SetFolderRules,
];

fn web(d: &Services) -> WebToolsService {
    WebToolsService::new(d.ctx.clone())
}

async fn setup(op: Op, d: &Services) {
    d.tenants
        .create(TENANT, Limits::default(), "")
        .await
        .expect("tenant");
    d.vhosts
        .configure(VHostRequest {
            domain: SITE.into(),
            tenant: TENANT.into(),
            php: true,
            ..VHostRequest::default()
        })
        .await
        .expect("site");
    let w = web(d);
    if matches!(
        op,
        Op::PutFolderUser | Op::RemoveFolderUser | Op::RemoveFolder | Op::RemoveSite
    ) {
        w.put_folder(SITE, "/members", "Members", false)
            .await
            .expect("folder");
        w.put_folder_user(SITE, "/members", "ann", "first password")
            .await
            .expect("user");
        w.put_folder_user(SITE, "/members", "bob", "second password")
            .await
            .expect("user");
    }
    if matches!(op, Op::ResetErrorPage | Op::RemoveSite) {
        w.set_error_page(SITE, 404, "<h1>gone</h1>")
            .await
            .expect("page");
        w.set_error_page(SITE, 503, "<h1>later</h1>")
            .await
            .expect("page");
    }
    if op == Op::RemoveSite {
        w.set_ip_blocklist(SITE, &[("192.0.2.0/24".into(), String::new())], false)
            .await
            .expect("blocklist");
        w.set_redirects(
            SITE,
            &[RawRule {
                kind: Some(RedirectKind::Exact),
                source: "/old".into(),
                target: "/new".into(),
                ..RawRule::default()
            }],
        )
        .await
        .expect("redirects");
    }
}

async fn run(op: Op, d: &Services) -> Result<()> {
    let w = web(d);
    match op {
        Op::SetRedirects => {
            w.set_redirects(
                SITE,
                &[
                    RawRule {
                        kind: Some(RedirectKind::Prefix),
                        source: "/blog".into(),
                        target: "https://news.example/".into(),
                        status: 308,
                        keep_path: true,
                        ..RawRule::default()
                    },
                    RawRule {
                        kind: Some(RedirectKind::Exact),
                        source: "/a".into(),
                        target: "/b".into(),
                        ..RawRule::default()
                    },
                ],
            )
            .await?;
        }
        Op::SetIpBlocklist => {
            w.set_ip_blocklist(
                SITE,
                &[
                    ("192.0.2.0/24".into(), "bots".into()),
                    ("2001:db8::1".into(), String::new()),
                ],
                false,
            )
            .await?;
        }
        Op::PutFolder => {
            w.put_folder(SITE, "/members", "Members", false).await?;
        }
        Op::PutFolderUser => {
            w.put_folder_user(SITE, "/members", "ann", "a new password")
                .await?;
        }
        Op::RemoveFolderUser => {
            // A repeat after it completed says the user is not there.
            match w.remove_folder_user(SITE, "/members", "bob").await {
                Ok(_) => {}
                Err(e) if e.to_string().starts_with("folder_user_not_found") => {}
                Err(e) => return Err(e),
            }
        }
        Op::RemoveFolder => {
            w.remove_folder(SITE, "/members").await?;
        }
        Op::SetErrorPage => {
            w.set_error_page(SITE, 404, "<h1>gone</h1>").await?;
        }
        Op::ResetErrorPage => {
            w.reset_error_page(SITE, 404).await?;
        }
        Op::RemoveSite => {
            d.vhosts.remove(SITE).await?;
        }
        // Engine 0.5.0: the three folder lists, one after the other.
        Op::SetFolderRules => {
            w.set_script_free(SITE, true, &[("/files".into(), String::new())])
                .await?;
            w.set_blocked_paths(
                SITE,
                &[RawBlocked {
                    kind: Some(BlockKind::Folder),
                    path: "/private".into(),
                    note: String::new(),
                }],
            )
            .await?;
            w.set_app_folders(SITE, &[("/blog".into(), String::new())])
                .await?;
        }
    }
    Ok(())
}

fn conf(w: &World) -> String {
    std::fs::read_to_string(w.config.nginx_conf_dir.join(format!("{SITE}.conf")))
        .unwrap_or_default()
}

fn auth_text(w: &World) -> Option<String> {
    let f = auth::file_path(
        &w.config,
        &Domain::parse(SITE).unwrap(),
        &WebPath::parse_field("/members", "p").unwrap(),
    );
    std::fs::read_to_string(f).ok()
}

async fn verify(op: Op, w: &World, d: &Services, context: &str) {
    let rec = d
        .ctx
        .store
        .load_vhost(&Domain::parse(SITE).unwrap())
        .unwrap();
    let c = conf(w);
    match op {
        Op::SetRedirects => {
            let r = rec.expect("site").web.redirects;
            assert_eq!(r.len(), 2, "{context}");
            assert!(c.contains("location ^~ /blog/ {"), "{context}");
        }
        Op::SetIpBlocklist => {
            assert_eq!(rec.expect("site").web.ip_block.len(), 2, "{context}");
            assert!(c.contains("    2001:db8::1/128 1;"), "{context}");
        }
        Op::PutFolder => {
            assert_eq!(rec.expect("site").web.folders.len(), 1, "{context}");
            assert_eq!(auth_text(w).as_deref(), Some(""), "{context}");
            assert!(c.contains("location ^~ /members/ {"), "{context}");
        }
        Op::PutFolderUser => {
            let text = auth_text(w).expect("password file");
            let ann = text.lines().find(|l| l.starts_with("ann:")).expect("ann");
            assert!(
                bcrypt::verify("a new password", ann.trim_start_matches("ann:")).unwrap(),
                "{context}: the file has the new password"
            );
            assert_eq!(text.lines().count(), 2, "{context}");
        }
        Op::RemoveFolderUser => {
            let text = auth_text(w).expect("password file");
            assert!(
                text.starts_with("ann:") && !text.contains("bob:"),
                "{context}"
            );
        }
        Op::RemoveFolder => {
            assert!(rec.expect("site").web.folders.is_empty(), "{context}");
            assert!(auth_text(w).is_none(), "{context}");
            assert!(!c.contains("auth_basic"), "{context}");
        }
        Op::SetErrorPage => {
            assert_eq!(rec.expect("site").web.error_pages, vec![404], "{context}");
            let page = w
                .config
                .home_base
                .join(TENANT)
                .join(".oxpanel/error-pages")
                .join(SITE)
                .join("404.html");
            assert_eq!(
                std::fs::read_to_string(page).ok().as_deref(),
                Some("<h1>gone</h1>"),
                "{context}"
            );
            assert!(c.contains("error_page 404"), "{context}");
        }
        Op::ResetErrorPage => {
            assert_eq!(rec.expect("site").web.error_pages, vec![503], "{context}");
            assert!(
                !c.contains("error_page 404") && c.contains("error_page 503"),
                "{context}"
            );
        }
        Op::SetFolderRules => {
            let web = rec.expect("site").web;
            assert_eq!(
                (
                    web.script_free.len(),
                    web.blocked.len(),
                    web.app_folders.len()
                ),
                (1, 1, 1),
                "{context}"
            );
            assert!(c.contains("location ~ ^/files/.*[.]php$ {"), "{context}");
            assert!(c.contains("location ^~ /private/ {"), "{context}");
            assert!(c.contains("location /blog/ {"), "{context}");
        }
        Op::RemoveSite => {
            assert!(rec.is_none(), "{context}");
            assert!(c.is_empty(), "{context}");
            assert!(
                !auth::site_dir(&w.config, &Domain::parse(SITE).unwrap()).exists(),
                "{context}: the password directory goes with the site"
            );
        }
    }
}

/// Interrupt `op` at command `k`, restart, repeat, check. Returns whether
/// command `k` existed.
async fn interrupt_and_resume(op: Op, selinux: bool, fault: Fault) -> bool {
    let context = format!("{op:?} selinux={selinux} {fault:?}");
    let w = World::new(selinux);
    let d = w.boot().await;
    setup(op, &d).await;

    w.chaos.arm(fault);
    let first = {
        let d = d.clone();
        tokio::spawn(async move { run(op, &d).await })
    };
    tokio::pin!(first);
    tokio::select! {
        _ = &mut first => {}
        () = w.chaos.killed() => {
            first.abort();
            let _ = first.await;
        }
    }
    let hit = w.chaos.was_hit();
    w.chaos.arm(Fault::None);
    drop(d);

    let d = w.boot().await;
    if let Err(e) = run(op, &d).await {
        panic!("{context}: the repeated request failed: {e}");
    }
    verify(op, &w, &d, &context).await;
    assert_consistent(&w, &d, &context).await;
    run(op, &d).await.expect("idempotent replay");
    verify(op, &w, &d, &format!("{context} (replay)")).await;
    assert_consistent(&w, &d, &format!("{context} (replay)")).await;
    hit
}

async fn sweep(selinux: bool) {
    let mut failures = Vec::new();
    let mut total = 0;
    for op in ALL {
        let mut points = 0;
        for make in [Fault::FailAt, Fault::KillBefore, Fault::KillAfter] {
            let mut k = 0;
            loop {
                match tokio::spawn(interrupt_and_resume(op, selinux, make(k))).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        let panic = e.into_panic();
                        let msg = panic
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                            .unwrap_or_else(|| format!("{op:?} {:?}: panicked", make(k)));
                        failures.push(msg.lines().take(12).collect::<Vec<_>>().join(" | "));
                    }
                }
                k += 1;
                assert!(k < 200, "{op:?}: runaway workflow");
            }
            points += k;
        }
        // A user's password changes only the password file (Nginx reads it
        // per request; the server block stays): no command to interrupt.
        assert!(
            points > 0 || matches!(op, Op::PutFolderUser | Op::RemoveFolderUser),
            "{op:?} ran no command at all"
        );
        total += points;
    }
    assert!(
        failures.is_empty(),
        "{} of {total} interruption points left an inconsistent state:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn web_tools_survive_interruption_at_every_command() {
    sweep(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_tools_survive_interruption_at_every_command_with_selinux() {
    sweep(true).await;
}
