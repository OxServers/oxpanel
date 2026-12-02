//! Property tests of the web tools (engine 0.4.0; script-free folders,
//! blocked paths and application folders from 0.5.0): every value a customer
//! supplies for redirects, protected folders, the IP blocker and the folder
//! lists, and the server block they render into.
//!
//! - an accepted value contains nothing that is special to Nginx;
//! - whatever text is put into a site's record, rendering either fails or
//!   produces a block with the same structure as a known-good one: balanced
//!   braces, only the directives the engine writes, every `return` a single
//!   quoted string, no variable but the ones the engine puts there;
//! - IP entries round-trip through their canonical text.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::Path;

use proptest::prelude::*;

use oxpanel_daemon::config::Config;
use oxpanel_daemon::nginx::{self, ServerBlock};
use oxpanel_daemon::validate::{Domain, Username};
use oxpanel_daemon::webtools::folders::{BlockKind, BlockedPath, WebFolder};
use oxpanel_daemon::webtools::render::SiteWeb;
use oxpanel_daemon::webtools::types::{
    FolderUserName, IpNet, Realm, RedirectTarget, WebPassword, WebPath,
};
use oxpanel_daemon::webtools::{
    FolderUser, IpBlockEntry, ProtectedFolder, RedirectKind, RedirectRule, WebTools,
};

fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,60}",
        "\\PC{0,60}",
        "[ -~]{0,60}",
        "/[a-z./%$;{}\"'\\\\ \n?#@:~-]{0,40}",
        "https?://[a-zA-Z0-9.:@\\[\\]-]{0,30}/[ -~]{0,30}",
        any::<Vec<u8>>().prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
    ]
}

/// Characters that end, extend or escape something in an Nginx file.
fn nginx_special(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(c, '"' | '\'' | '\\' | '$' | ';' | '{' | '}' | '`' | '#')
}

fn valid_path() -> impl Strategy<Value = String> {
    prop::collection::vec("[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,12}", 0..6)
        .prop_map(|segs| format!("/{}", segs.join("/")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn accepted_paths_are_plain(raw in any_text()) {
        if let Ok(p) = WebPath::parse_field(&raw, "path") {
            prop_assert!(p.as_str().starts_with('/'));
            prop_assert!(!p.as_str().chars().any(nginx_special));
            prop_assert!(!p.as_str().contains("//"));
            prop_assert!(p.as_str().split('/').all(|s| s != "." && s != ".."));
            prop_assert!(p.as_str().chars().all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c)));
        }
    }

    #[test]
    fn generated_paths_are_accepted_and_kept(raw in valid_path()) {
        let p = WebPath::parse_field(&raw, "path").expect("valid");
        prop_assert_eq!(p.as_str(), raw.as_str());
        prop_assert!(p.is_within(&WebPath::parse_field("/", "p").expect("root")));
        prop_assert!(p.is_within(&p));
    }

    #[test]
    fn accepted_targets_cannot_leave_their_quotes(raw in any_text()) {
        if let Ok(t) = RedirectTarget::parse_field(&raw, "target") {
            prop_assert!(!t.as_str().chars().any(nginx_special), "{:?}", t.as_str());
            prop_assert!(t.as_str().len() <= 2048 + 8);
            let r = t.rendered();
            prop_assert!(!r.contains('"'));
            // The only variables are the engine's own, at the front.
            let without = r.strip_prefix("$scheme://$host").unwrap_or(&r);
            prop_assert!(!without.contains('$'));
            match t.host() {
                None => prop_assert!(t.as_str().starts_with('/') && !t.as_str().starts_with("//")),
                Some(h) => {
                    prop_assert!(t.as_str().starts_with("http://") || t.as_str().starts_with("https://"));
                    prop_assert!(!h.contains('@'));
                }
            }
        }
    }

    #[test]
    fn accepted_realms_users_and_passwords_are_plain(raw in any_text()) {
        if let Ok(r) = Realm::parse_field(&raw, "realm") {
            let bad = |c: char| matches!(c, '"' | '\'' | '\\' | '$' | ';' | '{' | '}' | '`') || c.is_control();
            prop_assert!(!r.as_str().chars().any(bad), "{:?}", r.as_str());
            prop_assert!(r.as_str().len() <= 64);
        }
        if let Ok(u) = FolderUserName::parse_field(&raw, "user") {
            prop_assert!(!u.as_str().contains(':') && !u.as_str().chars().any(nginx_special));
        }
        if let Ok(p) = WebPassword::parse(&raw) {
            prop_assert!((8..=72).contains(&p.expose().len()));
            prop_assert!(!p.expose().contains('\n'));
            prop_assert!(!format!("{p:?}").contains(p.expose()), "Debug never shows it");
        }
    }

    #[test]
    fn ip_entries_round_trip(a in any::<[u8; 4]>(), b in any::<[u8; 16]>(), p4 in 0u8..=32, p6 in 0u8..=128) {
        for (addr, prefix) in [
            (std::net::IpAddr::from(a), p4),
            (std::net::IpAddr::from(b), p6),
        ] {
            let raw = format!("{addr}/{prefix}");
            match IpNet::parse_field(&raw, "cidr") {
                Ok(n) => {
                    let again = IpNet::parse_field(&n.to_string(), "cidr").expect("canonical text parses");
                    prop_assert_eq!(again, n);
                    prop_assert!(n.contains(addr));
                    prop_assert!(!n.cidr().chars().any(nginx_special));
                }
                // Host bits, or an IPv4-mapped address.
                Err(e) => prop_assert!(e.to_string().contains("host bits") || e.to_string().contains("IPv4-mapped"), "{e}"),
            }
        }
    }

    #[test]
    fn accepted_ip_text_is_plain(raw in any_text()) {
        if let Ok(n) = IpNet::parse_field(&raw, "cidr") {
            prop_assert!(!n.to_string().chars().any(nginx_special));
        }
    }

    /// Whatever text lands in a record, the rendered block keeps the
    /// structure of the engine's own.
    #[test]
    fn hostile_records_cannot_change_a_server_block(
        texts in prop::collection::vec(any_text(), 11),
        kind in 0..3usize,
        flags in any::<[bool; 4]>(),
        php in any::<bool>(),
    ) {
        let kinds = [RedirectKind::Exact, RedirectKind::Prefix, RedirectKind::Site];
        let web = WebTools {
            redirects: vec![RedirectRule {
                kind: kinds[kind],
                source: texts[0].clone(),
                target: texts[1].clone(),
                status: 301,
                keep_path: flags[0],
                keep_query: flags[1],
                note: texts[2].clone(),
            }],
            error_pages: vec![404],
            folders: vec![ProtectedFolder {
                path: texts[3].clone(),
                realm: texts[4].clone(),
                enabled: flags[2],
                users: vec![FolderUser { name: texts[5].clone(), hash: texts[6].clone() }],
            }],
            ip_block: vec![IpBlockEntry { cidr: texts[7].clone(), note: texts[2].clone() }],
            wp_uploads_no_scripts: flags[3],
            script_free: vec![WebFolder { path: texts[8].clone(), note: texts[2].clone() }],
            blocked: vec![BlockedPath {
                path: texts[9].clone(),
                kind: if flags[3] { BlockKind::File } else { BlockKind::Folder },
                note: texts[2].clone(),
            }],
            app_folders: vec![WebFolder { path: texts[10].clone(), note: texts[2].clone() }],
        };
        if let Some(out) = render(&web, php) {
            check_structure(&out)?;
            // Notes are never rendered.
            if texts[2].len() > 3 {
                prop_assert!(!out.contains(texts[2].as_str()) || texts[2].chars().all(|c| c.is_ascii_alphanumeric()));
            }
        }
    }
}

fn render(web: &WebTools, php: bool) -> Option<String> {
    let cfg = Config::default();
    let domain = Domain::parse("example.com").expect("domain");
    let alice = Username::parse("alice").expect("name");
    let prepared = SiteWeb::prepare(&cfg, Path::new("/home/alice"), &domain, web).ok()?;
    nginx::render_server_block(&ServerBlock {
        domain: &domain,
        aliases: &[],
        tenant: &alice,
        document_root: Path::new("/home/alice/public_html"),
        suspended: false,
        access_log: Path::new("/var/log/nginx/oxpanel/example.com.access.log"),
        error_log: Path::new("/var/log/nginx/oxpanel/example.com.error.log"),
        php_socket: php.then_some(Path::new("/run/oxpanel-php/alice/php.sock")),
        app_socket: None,
        acme_challenge_dir: Path::new("/var/lib/oxpanel-acme/challenges"),
        tls: None,
        php_tuning: None,
        web: prepared.as_ref(),
    })
    .ok()
}

/// The directives the engine writes into a site's file.
const DIRECTIVES: [&str; 33] = [
    "listen",
    "server_name",
    "root",
    "index",
    "access_log",
    "error_log",
    "server_tokens",
    "autoindex",
    "disable_symlinks",
    "location",
    "deny",
    "return",
    "try_files",
    "include",
    "fastcgi_param",
    "fastcgi_hide_header",
    "fastcgi_pass",
    "alias",
    "default_type",
    "geo",
    "default",
    "set",
    "if",
    "error_page",
    "internal",
    "auth_basic",
    "auth_basic_user_file",
    "server",
    "add_header",
    "proxy_pass",
    "proxy_set_header",
    "proxy_http_version",
    "proxy_hide_header",
];

fn check_structure(out: &str) -> Result<(), TestCaseError> {
    prop_assert_eq!(out.matches('{').count(), out.matches('}').count());
    prop_assert_eq!(out.matches("\nserver {").count(), 1);
    let allowed: BTreeSet<&str> = DIRECTIVES.into_iter().collect();
    let mut in_geo = false;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t == "}" {
            if t == "}" {
                in_geo = false;
            }
            continue;
        }
        if t.starts_with("geo ") {
            in_geo = true;
            continue;
        }
        if in_geo {
            // `default 0;` or `<cidr> 1;`.
            let (key, v) = t.split_once(' ').expect("geo line");
            prop_assert!(v == "0;" || v == "1;", "{}", t);
            prop_assert!(
                key == "default" || IpNet::parse_field(key, "cidr").is_ok(),
                "{}",
                t
            );
            continue;
        }
        let word = t.split([' ', ';']).next().unwrap_or("");
        prop_assert!(allowed.contains(word), "unexpected directive in {:?}", t);
        prop_assert!(t.ends_with(';') || t.ends_with('{'), "{}", t);
        prop_assert_eq!(t.matches(';').count() + t.matches('{').count(), 1, "{}", t);
        if word == "return" {
            // `return CODE "…";` or `return CODE;` or the engine's HTTPS redirect.
            let rest = t.trim_start_matches("return ").trim_end_matches(';');
            let (code, value) = rest.split_once(' ').unwrap_or((rest, ""));
            prop_assert!(code.parse::<u16>().is_ok(), "{}", t);
            if !value.is_empty() && value != "https://$host$request_uri" {
                prop_assert!(
                    value.starts_with('"')
                        && value.ends_with('"')
                        && value.matches('"').count() == 2,
                    "{}",
                    t
                );
                let inner = &value[1..value.len() - 1];
                let vars: Vec<&str> = inner.match_indices('$').map(|(i, _)| &inner[i..]).collect();
                for v in vars {
                    prop_assert!(
                        ["$scheme", "$host", "$1", "$is_args", "$args"]
                            .iter()
                            .any(|k| v.starts_with(k)),
                        "{}",
                        t
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn the_structure_check_accepts_a_known_good_block() {
    let web = WebTools {
        redirects: vec![RedirectRule {
            kind: RedirectKind::Prefix,
            source: "/a".into(),
            target: "https://x.example/b".into(),
            status: 308,
            keep_path: true,
            keep_query: true,
            note: String::new(),
        }],
        error_pages: vec![404],
        folders: vec![ProtectedFolder {
            path: "/m".into(),
            realm: "R".into(),
            enabled: true,
            users: vec![],
        }],
        ip_block: vec![IpBlockEntry {
            cidr: "192.0.2.0/24".into(),
            note: String::new(),
        }],
        wp_uploads_no_scripts: true,
        script_free: vec![WebFolder {
            path: "/files".into(),
            note: String::new(),
        }],
        blocked: vec![
            BlockedPath {
                path: "/private".into(),
                kind: BlockKind::Folder,
                note: String::new(),
            },
            BlockedPath {
                path: "/backup.sql".into(),
                kind: BlockKind::File,
                note: String::new(),
            },
        ],
        app_folders: vec![WebFolder {
            path: "/blog".into(),
            note: String::new(),
        }],
    };
    let out = render(&web, true).expect("renders");
    check_structure(&out).expect("structure");
    // And rejects an injected directive.
    assert!(
        check_structure(&out.replace("autoindex off;", "autoindex off; include /etc/shadow;"))
            .is_err()
    );
}
