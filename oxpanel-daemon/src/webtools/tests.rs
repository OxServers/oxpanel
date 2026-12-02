//! Unit tests of the web tools: exact rendering, validation of whole lists,
//! the workflows against the fake OS (exact argv), suspension, removal.
#![allow(clippy::too_many_lines, clippy::indexing_slicing)]

use std::path::Path;
use std::sync::Arc;

use super::render::SiteWeb;
use super::*;
use crate::config::Config;
use crate::error::Error;
use crate::nginx::{self, ServerBlock, TlsBlock};
use crate::system::{bin, CommandSpec, FakeSystem};
use crate::tenant::TenantService;
use crate::validate::{Domain, Limits, Username};
use crate::vhost::{VHostRequest, VHostService};

fn d(s: &str) -> Domain {
    Domain::parse(s).unwrap_or_else(|e| panic!("{e}"))
}

const HASH: &str = "$2y$08$abcdefghijklmnopqrstuu5Xx3k0Dq2mJ7VZ1ZQkqf6l2yG7dXm1O";

fn rule(kind: RedirectKind, source: &str, target: &str) -> RedirectRule {
    RedirectRule {
        kind,
        source: source.into(),
        target: target.into(),
        status: 301,
        keep_path: false,
        keep_query: false,
        note: String::new(),
    }
}

fn all_tools() -> WebTools {
    WebTools {
        redirects: vec![
            rule(RedirectKind::Exact, "/old.html", "https://new.example/page"),
            RedirectRule {
                keep_path: true,
                keep_query: true,
                status: 308,
                ..rule(RedirectKind::Prefix, "/blog", "/news/")
            },
        ],
        error_pages: vec![404, 503],
        folders: vec![
            ProtectedFolder {
                path: "/members".into(),
                realm: "Members only".into(),
                enabled: true,
                users: vec![FolderUser {
                    name: "ann".into(),
                    hash: HASH.into(),
                }],
            },
            ProtectedFolder {
                path: "/off".into(),
                realm: "Off".into(),
                enabled: false,
                users: vec![],
            },
        ],
        ip_block: vec![
            IpBlockEntry {
                cidr: "192.0.2.0/24".into(),
                note: "scanner".into(),
            },
            IpBlockEntry {
                cidr: "2001:db8::1".into(),
                note: String::new(),
            },
        ],
        ..WebTools::default()
    }
}

fn cfg() -> Config {
    Config::default()
}

#[derive(Clone, Copy)]
enum Mode {
    Static,
    Php,
    App,
}

fn render(web: &WebTools, mode: Mode, tls: Option<TlsBlock<'_>>, suspended: bool) -> String {
    let c = cfg();
    let domain = d("example.com");
    let alice = Username::parse("alice").unwrap_or_else(|e| panic!("{e}"));
    let aliases = [d("www.example.com")];
    let prepared = SiteWeb::prepare(&c, Path::new("/home/alice"), &domain, web)
        .unwrap_or_else(|e| panic!("{e}"));
    nginx::render_server_block(&ServerBlock {
        domain: &domain,
        aliases: &aliases,
        tenant: &alice,
        document_root: Path::new("/home/alice/public_html"),
        suspended,
        access_log: Path::new("/var/log/nginx/oxpanel/example.com.access.log"),
        error_log: Path::new("/var/log/nginx/oxpanel/example.com.error.log"),
        php_socket: matches!(mode, Mode::Php)
            .then_some(Path::new("/run/oxpanel-php/alice/php.sock")),
        app_socket: matches!(mode, Mode::App)
            .then_some(Path::new("/run/oxpanel-app/example.com/app.sock")),
        acme_challenge_dir: Path::new("/var/lib/oxpanel-acme/challenges"),
        tls,
        php_tuning: None,
        web: prepared.as_ref(),
    })
    .unwrap_or_else(|e| panic!("{e}"))
}

// ---- Exact rendering ------------------------------------------------------------

const STATIC_ALL: &str = r#"# Managed by oxpanel-daemon. Manual edits will be overwritten.
# tenant: alice
geo $oxpanel_ipb_a379a6f6eeafb9a5 {
    default 0;
    192.0.2.0/24 1;
    2001:db8::1/128 1;
}

server {
    listen 80;
    listen [::]:80;
    server_name example.com www.example.com;

    # Blocked addresses (server rewrite phase: before any location, so
    # none escapes it), except the ACME challenges and the site's error pages.
    set $oxpanel_block $oxpanel_ipb_a379a6f6eeafb9a5;
    if ($uri ~ "^/[.](well-known/acme-challenge|oxpanel-error-pages)/") {
        set $oxpanel_block 0;
    }
    if ($oxpanel_block) {
        return 403;
    }

    root /home/alice/public_html;
    index index.html index.htm;

    access_log /var/log/nginx/oxpanel/example.com.access.log;
    error_log /var/log/nginx/oxpanel/example.com.error.log;
    server_tokens off;
    autoindex off;
    # Refuse to serve through symlinks whose target the tenant does not own.
    disable_symlinks if_not_owner;

    # Custom error pages (the account's own files).
    error_page 404 /.oxpanel-error-pages/404.html;
    error_page 503 /.oxpanel-error-pages/503.html;
    location ^~ /.oxpanel-error-pages/ {
        internal;
        alias /home/alice/.oxpanel/error-pages/example.com/;
        disable_symlinks on;
        auth_basic off;
    }

    # Never serve dot-files (.git, .env, .htaccess, ...).
    location ~ /\. {
        deny all;
        return 404;
    }

    # Well-known files (security.txt, app links, ...): static files only.
    location ^~ /.well-known/ {
        location ~ "^/[.]well-known/(.*/)?[.]" {
            return 404;
        }
        location ~ [.]php$ {
            return 404;
        }
        try_files $uri =404;
    }

    location / {
        try_files $uri $uri/ =404;
    }

    location ~ \.php$ {
        return 404;
    }

    location = /old.html {
        return 301 "https://new.example/page";
    }

    location = /blog {
        return 308 "$scheme://$host/news/$is_args$args";
    }
    location ^~ /blog/ {
        if ($request_uri ~ "^/+blog/+([^?]*)") {
            return 308 "$scheme://$host/news/$1$is_args$args";
        }
        return 308 "$scheme://$host/news/$is_args$args";
    }

    # Password-protected folder.
    location ^~ /members/ {
        auth_basic "Members only";
        auth_basic_user_file /etc/nginx/oxpanel-auth/example.com/bbd4d02ac89a71eb.htpasswd;

        location ~ /\. {
            deny all;
            return 404;
        }

        location ~ \.php$ {
            return 404;
        }

        try_files $uri $uri/ =404;
    }

    # ACME HTTP-01 challenges, answered from a directory only the ACME client
    # writes (before the dot-file rule below, which would hide them).
    location ^~ /.well-known/acme-challenge/ {
        alias /var/lib/oxpanel-acme/challenges/;
        default_type text/plain;
        disable_symlinks on;
    }
}
"#;

const PHP_FOLDER: &str = r#"
    # Password-protected folder.
    location ^~ /members/ {
        auth_basic "Members only";
        auth_basic_user_file /etc/nginx/oxpanel-auth/example.com/bbd4d02ac89a71eb.htpasswd;

        location ~ /\. {
            deny all;
            return 404;
        }

        location ~ \.php$ {
            try_files $uri =404;
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
            fastcgi_param DOCUMENT_ROOT $realpath_root;
            fastcgi_hide_header X-Powered-By;
            fastcgi_pass unix:/run/oxpanel-php/alice/php.sock;
        }

        try_files $uri $uri/ /index.php$is_args$args;
    }
"#;

const APP_FOLDER: &str = r#"
    # Password-protected folder.
    location ^~ /members/ {
        auth_basic "Members only";
        auth_basic_user_file /etc/nginx/oxpanel-auth/example.com/bbd4d02ac89a71eb.htpasswd;

        location ~ /\. {
            deny all;
            return 404;
        }

        location ~ \.php$ {
            return 404;
        }

        try_files $uri @app;
    }
"#;

const GUARD: &str = r#"    server_name example.com www.example.com;

    # Blocked addresses (server rewrite phase: before any location, so
    # none escapes it), except the ACME challenges and the site's error pages.
    set $oxpanel_block $oxpanel_ipb_a379a6f6eeafb9a5;
    if ($uri ~ "^/[.](well-known/acme-challenge|oxpanel-error-pages)/") {
        set $oxpanel_block 0;
    }
    if ($oxpanel_block) {
        return 403;
    }
"#;

fn tls_block(redirect: bool) -> TlsBlock<'static> {
    TlsBlock {
        certificate: Path::new("/etc/pki/oxpanel/example.com.crt"),
        key: Path::new("/etc/pki/oxpanel/example.com.key"),
        redirect,
        hsts: false,
    }
}

#[test]
fn a_static_site_with_every_tool_renders_exactly() {
    assert_eq!(render(&all_tools(), Mode::Static, None, false), STATIC_ALL);
}

#[test]
fn without_tools_the_file_is_what_it_was_before_they_existed() {
    for mode in [Mode::Static, Mode::Php, Mode::App] {
        for tls in [None, Some(tls_block(true)), Some(tls_block(false))] {
            for suspended in [false, true] {
                let with = render(&WebTools::default(), mode, tls, suspended);
                let c = cfg();
                let domain = d("example.com");
                assert!(SiteWeb::prepare(
                    &c,
                    Path::new("/home/alice"),
                    &domain,
                    &WebTools::default()
                )
                .unwrap_or_else(|e| panic!("{e}"))
                .is_none());
                assert!(!with.contains("oxpanel_ipb"));
                assert!(!with.contains("auth_basic"));
                assert!(!with.contains("error_page"));
                assert!(!with.contains("return 308"));
                assert!(with.contains("    disable_symlinks on;\n    }\n") || suspended);
            }
        }
    }
}

#[test]
fn protected_folders_nest_the_sites_own_handlers() {
    let php = render(&all_tools(), Mode::Php, None, false);
    assert!(php.contains(PHP_FOLDER), "{php}");
    let app = render(&all_tools(), Mode::App, None, false);
    assert!(app.contains(APP_FOLDER), "{app}");
    // The disabled folder is not rendered; the application's named location
    // stays at server level (named locations cannot be nested).
    for s in [&php, &app] {
        assert!(!s.contains("/off"));
        assert_eq!(s.matches("auth_basic_user_file").count(), 1);
    }
    assert_eq!(app.matches("location @app {").count(), 1);
}

#[test]
fn https_mirrors_the_tools_and_the_redirect_to_https_is_guarded_too() {
    // With the redirect to HTTPS: port 80 has only ACME + the redirect, both
    // behind the IP guard; port 443 has everything.
    let s = render(&all_tools(), Mode::Php, Some(tls_block(true)), false);
    let (http, https) = s
        .split_once("\nserver {\n    listen 443")
        .unwrap_or_default();
    assert!(http.starts_with(
        "# Managed by oxpanel-daemon. Manual edits will be overwritten.\n# tenant: alice\ngeo $oxpanel_ipb_a379a6f6eeafb9a5 {"
    ));
    assert!(http.contains(GUARD) && https.contains(GUARD));
    assert!(!http.contains("auth_basic") && !http.contains("location = /old.html"));
    assert!(http.contains("location / {\n        return 301 https://$host$request_uri;\n    }"));
    assert!(https.contains(PHP_FOLDER));
    assert!(https.contains(
        "location = /old.html {\n        return 301 \"https://new.example/page\";\n    }"
    ));
    assert!(https.contains("error_page 404 /.oxpanel-error-pages/404.html;"));
    assert_eq!(
        s.matches("geo $oxpanel_ipb_").count(),
        1,
        "one geo block per file"
    );
    // Without the redirect: both ports serve the same body.
    let s = render(&all_tools(), Mode::Static, Some(tls_block(false)), false);
    let (http, https) = s
        .split_once("\nserver {\n    listen 443")
        .unwrap_or_default();
    for piece in [
        "location ^~ /members/ {",
        "location = /blog {",
        GUARD,
        "error_page 503",
    ] {
        assert!(http.contains(piece) && https.contains(piece), "{piece}");
    }
}

#[test]
fn a_suspended_site_keeps_only_the_ip_guard() {
    let s = render(&all_tools(), Mode::Php, Some(tls_block(true)), true);
    assert_eq!(s.matches(GUARD).count(), 2);
    assert_eq!(s.matches("return 503;").count(), 2);
    for gone in [
        "auth_basic",
        "error_page",
        "location = /old.html",
        "/home/alice",
        "acme-challenge/ {",
    ] {
        assert!(!s.contains(gone), "{gone} in a suspended block");
    }
}

#[test]
fn a_whole_site_redirect_replaces_the_body_and_keeps_acme() {
    let web = WebTools {
        redirects: vec![RedirectRule {
            keep_path: true,
            keep_query: true,
            ..rule(RedirectKind::Site, "", "https://new.example")
        }],
        ..WebTools::default()
    };
    let s = render(&web, Mode::Php, None, false);
    assert!(
        s.contains(
            "    server_tokens off;

    # Whole-site redirect.
    location / {
        if ($request_uri ~ \"^/+([^?]*)\") {
            return 301 \"https://new.example/$1$is_args$args\";
        }
        return 301 \"https://new.example$is_args$args\";
    }

    # ACME HTTP-01 challenges"
        ),
        "{s}"
    );
    assert!(!s.contains("root "), "nothing of the account's is served");
    assert!(!s.contains("fastcgi_pass"));
    // Without keeping anything: one plain return.
    let web = WebTools {
        redirects: vec![RedirectRule {
            status: 302,
            ..rule(RedirectKind::Site, "", "http://[2001:db8::1]:8080/x")
        }],
        ..WebTools::default()
    };
    assert!(render(&web, Mode::Static, None, false)
        .contains("    location / {\n        return 302 \"http://[2001:db8::1]:8080/x\";\n    }"));
}

#[test]
fn the_whole_site_can_be_protected() {
    let web = WebTools {
        folders: vec![ProtectedFolder {
            path: "/".into(),
            realm: "Staging".into(),
            enabled: true,
            users: vec![],
        }],
        error_pages: vec![401],
        ..WebTools::default()
    };
    let s = render(&web, Mode::Php, None, false);
    assert!(
        s.contains(
            "    disable_symlinks if_not_owner;

    # The whole site is password-protected.
    auth_basic \"Staging\";
    auth_basic_user_file /etc/nginx/oxpanel-auth/example.com/8a5edab282632443.htpasswd;

    # Custom error pages (the account's own files).
    error_page 401 /.oxpanel-error-pages/401.html;
"
        ),
        "{s}"
    );
    // Certificates keep renewing; the error page itself is not protected.
    assert!(s.contains("        disable_symlinks on;\n        auth_basic off;\n    }\n}\n"));
    assert!(!s.contains("location ^~ //"));
}

#[test]
fn exact_and_prefix_redirects_render_every_combination() {
    let r = |kind, src: &str, target: &str, keep_path, keep_query, status| {
        let web = WebTools {
            redirects: vec![RedirectRule {
                status,
                keep_path,
                keep_query,
                ..rule(kind, src, target)
            }],
            ..WebTools::default()
        };
        render(&web, Mode::Static, None, false)
    };
    assert!(r(
        RedirectKind::Exact,
        "/a/",
        "https://x.example/b?c=1",
        false,
        false,
        302
    )
    .contains("    location = /a/ {\n        return 302 \"https://x.example/b?c=1\";\n    }\n"));
    assert!(
        r(RedirectKind::Exact, "/a", "/b", false, true, 307).contains(
            "    location = /a {\n        return 307 \"$scheme://$host/b$is_args$args\";\n    }\n"
        )
    );
    // A dot in the source is a literal dot in the pattern.
    assert!(r(
        RedirectKind::Prefix,
        "/v1.0/api",
        "https://x.example/v2",
        true,
        false,
        301
    )
    .contains(
        "    location = /v1.0/api {
        return 301 \"https://x.example/v2\";
    }
    location ^~ /v1.0/api/ {
        if ($request_uri ~ \"^/+v1[.]0/+api/+([^?]*)\") {
            return 301 \"https://x.example/v2/$1\";
        }
        return 301 \"https://x.example/v2\";
    }
"
    ));
    assert!(r(RedirectKind::Prefix, "/p/", "https://x.example/", false, false, 301).contains(
        "    location = /p {\n        return 301 \"https://x.example/\";\n    }\n    location ^~ /p/ {\n        return 301 \"https://x.example/\";\n    }\n"
    ));
}

// ---- Validation of lists ---------------------------------------------------------------

fn code_of(e: &Error) -> Option<WebCode> {
    match e {
        Error::Web { code, .. } => Some(*code),
        _ => None,
    }
}

#[test]
fn rules_are_parsed_strictly() {
    let bad = [
        rule(RedirectKind::Exact, "", "https://x.example/"),
        rule(RedirectKind::Exact, "/a b", "https://x.example/"),
        rule(RedirectKind::Exact, "/a", "javascript:alert(1)"),
        rule(RedirectKind::Exact, "/a", "//evil.example/"),
        rule(
            RedirectKind::Exact,
            "/a",
            "https://good.example@evil.example/",
        ),
        rule(
            RedirectKind::Exact,
            "/a",
            "https://x.example/\";return 200 \"x",
        ),
        rule(RedirectKind::Exact, "/a", "https://x.example/$host"),
        rule(RedirectKind::Prefix, "/", "https://x.example/"),
        rule(RedirectKind::Site, "/a", "https://x.example/"),
        RedirectRule {
            status: 200,
            ..rule(RedirectKind::Exact, "/a", "https://x.example/")
        },
        RedirectRule {
            keep_path: true,
            ..rule(RedirectKind::Exact, "/a", "https://x.example/")
        },
        RedirectRule {
            keep_query: true,
            ..rule(RedirectKind::Exact, "/a", "https://x.example/?q=1")
        },
    ];
    for r in bad {
        assert!(Rule::parse(&r).is_err(), "{r:?}");
    }
    for reserved in [
        "/.well-known/acme-challenge",
        "/.well-known/acme-challenge/x",
        "/.oxpanel-error-pages/404.html",
    ] {
        let e = Rule::parse(&rule(RedirectKind::Exact, reserved, "https://x.example/"))
            .err()
            .unwrap_or_else(|| panic!("{reserved} accepted"));
        assert_eq!(code_of(&e), Some(WebCode::ReservedPath));
    }
    let ok = Rule::parse(&rule(
        RedirectKind::Prefix,
        "/a/",
        "HTTPS://X.Example:443/b",
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ok.source.as_ref().map(WebPath::as_str), Some("/a"));
    assert_eq!(ok.target.as_str(), "https://x.example:443/b");
    assert_eq!(ok.status, 301);
}

/// A minimal site record for the list checks.
fn site(names: &[&str]) -> VHostRecord {
    let mut v = crate::tls::tests::bare_vhost(names[0], &names[1..]);
    v.tenant = "alice".into();
    v
}

#[tokio::test]
async fn list_checks_find_duplicates_loops_overlaps_and_exclusivity() {
    let h = harness(false).await;
    let ctx = h.ctx.clone();
    let check = |rules: Vec<RedirectRule>, folders: Vec<ProtectedFolder>| {
        let parsed = rules
            .iter()
            .map(Rule::parse)
            .collect::<Result<Vec<_>>>()
            .unwrap_or_else(|e| panic!("{e}"));
        check_redirects(
            &ctx,
            &parsed,
            &site(&["example.com", "www.example.com"]),
            &folders,
        )
        .err()
        .and_then(|e| code_of(&e))
    };
    let folder = |p: &str| ProtectedFolder {
        path: p.into(),
        realm: "R".into(),
        enabled: false,
        users: vec![],
    };
    assert_eq!(
        check(
            vec![rule(RedirectKind::Exact, "/a", "https://x.example/")],
            vec![]
        ),
        None
    );
    assert_eq!(
        check(
            vec![
                rule(RedirectKind::Exact, "/a", "/b"),
                rule(RedirectKind::Prefix, "/a/", "/c")
            ],
            vec![]
        ),
        Some(WebCode::RedirectDuplicateSource)
    );
    // Loops: to itself, through a chain, through an alias, through the
    // percent-encoded or dotted form, keep-path growth below itself.
    for loop_ in [
        vec![rule(RedirectKind::Exact, "/a", "/a")],
        vec![rule(
            RedirectKind::Exact,
            "/a",
            "https://www.example.com/a?x=1",
        )],
        vec![rule(RedirectKind::Exact, "/a", "http://example.com/%61")],
        vec![rule(RedirectKind::Exact, "/a", "/b/../a")],
        vec![
            rule(RedirectKind::Exact, "/a", "/b"),
            rule(RedirectKind::Exact, "/b", "/a"),
        ],
        vec![RedirectRule {
            keep_path: true,
            ..rule(RedirectKind::Prefix, "/a", "/a/b")
        }],
        vec![rule(RedirectKind::Site, "", "https://example.com/")],
    ] {
        assert_eq!(
            check(loop_.clone(), vec![]),
            Some(WebCode::RedirectLoop),
            "{loop_:?}"
        );
    }
    assert_eq!(
        check(
            vec![rule(RedirectKind::Exact, "/a", "https://other.example/a")],
            vec![]
        ),
        None
    );
    assert_eq!(
        check(vec![rule(RedirectKind::Prefix, "/a", "/b")], vec![]),
        None
    );
    // Overlaps with protected folders, enabled or not, either way round.
    for (src, f) in [
        ("/m", "/m"),
        ("/m/x", "/m"),
        ("/m", "/m/x"),
        ("/anything", "/"),
    ] {
        assert_eq!(
            check(
                vec![rule(RedirectKind::Exact, src, "https://x.example/")],
                vec![folder(f)]
            ),
            Some(WebCode::OverlapsProtectedFolder),
            "{src} {f}"
        );
    }
    assert_eq!(
        check(
            vec![rule(RedirectKind::Exact, "/mx", "https://x.example/")],
            vec![folder("/m")]
        ),
        None
    );
    assert_eq!(
        check(
            vec![rule(RedirectKind::Site, "", "https://x.example/")],
            vec![folder("/m")]
        ),
        Some(WebCode::SiteRedirectExclusive)
    );
    assert_eq!(
        check(
            vec![
                rule(RedirectKind::Site, "", "https://x.example/"),
                rule(RedirectKind::Exact, "/a", "https://y.example/")
            ],
            vec![]
        ),
        Some(WebCode::SiteRedirectExclusive)
    );
    let too_many: Vec<RedirectRule> = (0..=MAX_REDIRECTS)
        .map(|i| rule(RedirectKind::Exact, &format!("/p{i}"), "https://x.example/"))
        .collect();
    assert_eq!(check(too_many, vec![]), Some(WebCode::LimitReached));
}

#[test]
fn ip_lists_are_canonical_and_need_a_confirmation_for_everyone() {
    let l = |v: &[&str], all: bool| {
        parse_ip_list(
            &v.iter()
                .map(|s| ((*s).to_owned(), String::new()))
                .collect::<Vec<_>>(),
            all,
        )
    };
    let ok = l(
        &["192.0.2.7", "192.0.2.0/24", "2001:DB8::/32", "10.0.0.1/32"],
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let cidrs: Vec<&str> = ok.iter().map(|e| e.cidr.as_str()).collect();
    assert_eq!(
        cidrs,
        ["192.0.2.7", "192.0.2.0/24", "2001:db8::/32", "10.0.0.1"]
    );
    for bad in [
        "192.0.2.7/24",
        "::ffff:192.0.2.7",
        "192.0.2.256",
        "192.0.2.0/33",
        "fe80::1%eth0",
        "1.2.3.4/+8",
        "01.2.3.4",
        "",
        "example.com",
    ] {
        assert!(l(&[bad], false).is_err(), "{bad}");
    }
    assert!(l(&["192.0.2.7/24"], false)
        .err()
        .is_some_and(|e| e.to_string().contains("did you mean 192.0.2.0/24")));
    assert_eq!(
        l(&["0.0.0.0/0"], false).err().as_ref().and_then(code_of),
        Some(WebCode::BlockEveryoneUnconfirmed)
    );
    assert_eq!(
        l(&["::/0"], false).err().as_ref().and_then(code_of),
        Some(WebCode::BlockEveryoneUnconfirmed)
    );
    assert!(l(&["0.0.0.0/0", "::/0"], true).is_ok());
    assert_eq!(
        l(&["192.0.2.7", "192.0.2.7/32"], false)
            .err()
            .as_ref()
            .and_then(code_of),
        Some(WebCode::IpDuplicate)
    );
    let many: Vec<String> = (0..=MAX_IP_ENTRIES)
        .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        l(&many, false).err().as_ref().and_then(code_of),
        Some(WebCode::LimitReached)
    );
    let long_note = parse_ip_list(&[("192.0.2.1".into(), "x".repeat(201))], false);
    assert!(long_note.is_err());
    assert!(parse_ip_list(&[("192.0.2.1".into(), "a\nb".into())], false).is_err());
}

// ---- Workflows against the fake OS -------------------------------------------------------

struct Harness {
    _dir: tempfile::TempDir,
    sys: Arc<FakeSystem>,
    ctx: Ctx,
    tenants: TenantService,
    vhosts: VHostService,
    web: WebToolsService,
}

async fn harness(selinux: bool) -> Harness {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let mut cfg = Config::default();
    crate::config::sandbox_feature_paths(&mut cfg, dir.path());
    cfg.state_dir = dir.path().join("state");
    cfg.home_base = dir.path().join("home");
    cfg.systemd_unit_dir = dir.path().join("systemd");
    cfg.nginx_log_dir = dir.path().join("log");
    cfg.php_conf_dir = dir.path().join("php");
    cfg.nginx_conf_dir = dir.path().join("nginx").join("oxpanel.d");
    cfg.nginx_include_file = dir
        .path()
        .join("nginx")
        .join("conf.d")
        .join("00-oxpanel.conf");
    for p in [
        &cfg.home_base,
        &cfg.systemd_unit_dir,
        &dir.path().join("nginx").join("conf.d"),
    ] {
        std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("{e}"));
    }
    let sys = Arc::new(FakeSystem::new());
    let ctx = Ctx::new(cfg, sys.clone(), selinux);
    ctx.store.init().unwrap_or_else(|e| panic!("{e}"));
    let tenants = TenantService::new(ctx.clone());
    for t in ["alice", "bob"] {
        tenants
            .create(t, Limits::default(), "")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let vhosts = VHostService::new(ctx.clone());
    vhosts
        .configure(VHostRequest {
            domain: "example.com".into(),
            tenant: "alice".into(),
            aliases: vec!["www.example.com".into()],
            ..VHostRequest::default()
        })
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    sys.clear_calls();
    let web = WebToolsService::new(ctx.clone());
    Harness {
        _dir: dir,
        sys,
        ctx,
        tenants,
        vhosts,
        web,
    }
}

fn args(c: &CommandSpec) -> Vec<String> {
    c.args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn conf(h: &Harness) -> String {
    std::fs::read_to_string(h.ctx.config.nginx_conf_dir.join("example.com.conf"))
        .unwrap_or_default()
}

fn auth_file(h: &Harness, path: &str) -> std::path::PathBuf {
    auth::file_path(
        &h.ctx.config,
        &d("example.com"),
        &WebPath::parse_field(path, "path").unwrap_or_else(|e| panic!("{e}")),
    )
}

#[tokio::test]
async fn folders_users_and_password_files() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let h = harness(false).await;
    let (folders, changed) = h
        .web
        .put_folder("example.com", "/members/", "Members", false)
        .await?;
    assert!(changed);
    assert_eq!(folders.len(), 1);
    assert_eq!(folders.first().map(|f| f.path.as_str()), Some("/members"));
    let file = auth_file(&h, "/members");
    assert_eq!(
        std::fs::read_to_string(&file).ok().as_deref(),
        Some(""),
        "nobody gets in yet"
    );
    assert!(conf(&h).contains("location ^~ /members/ {\n        auth_basic \"Members\";"));
    // nginx -t, then reload: nothing else ran.
    let programs: Vec<&str> = h.sys.calls().iter().map(|c| c.program).collect();
    assert_eq!(programs, [bin::NGINX, bin::SYSTEMCTL]);

    let (_, changed) = h
        .web
        .put_folder_user("example.com", "/members", "ann", "correct horse")
        .await?;
    assert!(changed);
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    let (user, hash) = text.trim_end().split_once(':').unwrap_or_default();
    assert_eq!(user, "ann");
    assert!(hash.starts_with("$2y$08$") && types::is_bcrypt_hash(hash));
    assert!(bcrypt::verify("correct horse", hash).unwrap_or(false));
    let md = std::fs::metadata(&file).map_err(|e| Error::io("stat", &file, e))?;
    assert_eq!(md.mode() & 0o7777, auth::FILE_MODE);
    // The password is nowhere: not in the record's directory, not in a log or argv.
    let rec = std::fs::read_to_string(h.ctx.config.vhosts_dir().join("example.com.json"))
        .unwrap_or_default();
    assert!(!rec.contains("correct horse") && rec.contains(hash));
    assert!(h
        .sys
        .calls()
        .iter()
        .all(|c| !args(c).iter().any(|a| a.contains("correct horse"))));
    // Listing never returns hashes (the wire type has no field for them).
    assert!(h
        .web
        .folders("example.com")?
        .iter()
        .all(|f| f.users.iter().all(|u| u.name == "ann")));

    // Same user again: the password is replaced, not a second line.
    h.web
        .put_folder_user("example.com", "/members", "ann", "battery staple")
        .await?;
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    assert_eq!(text.lines().count(), 1);
    assert!(bcrypt::verify(
        "battery staple",
        text.trim_end().split_once(':').unwrap_or_default().1
    )
    .unwrap_or(false));

    // Weak, bad names, unknown folders.
    let e = h
        .web
        .put_folder_user("example.com", "/members", "bob", "short")
        .await
        .err();
    assert_eq!(e.as_ref().and_then(code_of), Some(WebCode::WeakPassword));
    assert!(h
        .web
        .put_folder_user("example.com", "/members", "a:b", "long enough")
        .await
        .is_err());
    let e = h
        .web
        .put_folder_user("example.com", "/nope", "bob", "long enough")
        .await
        .err();
    assert_eq!(e.as_ref().and_then(code_of), Some(WebCode::FolderNotFound));
    let e = h
        .web
        .remove_folder_user("example.com", "/members", "zed")
        .await
        .err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::FolderUserNotFound)
    );
    assert!(h
        .web
        .put_folder("example.com", "/.well-known/acme-challenge/x", "", false)
        .await
        .is_err());
    assert!(h
        .web
        .put_folder("example.com", "/a/../b", "", false)
        .await
        .is_err());
    assert!(h
        .web
        .put_folder("example.com", "/a", "Bad \"realm\"", false)
        .await
        .is_err());

    // Disable: the file goes, the location goes, the users stay.
    h.web
        .put_folder("example.com", "/members", "Members", true)
        .await?;
    assert!(!file.exists());
    assert!(!conf(&h).contains("auth_basic"));
    assert_eq!(
        h.web.folders("example.com")?.first().map(|f| f.users.len()),
        Some(1)
    );
    h.web
        .put_folder("example.com", "/members", "Members", false)
        .await?;
    assert!(file.exists());
    h.web
        .remove_folder_user("example.com", "/members", "ann")
        .await?;
    assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), Some(""));
    let (left, changed) = h.web.remove_folder("example.com", "/members/").await?;
    assert!(changed && left.is_empty());
    assert!(!file.exists() && !auth::site_dir(&h.ctx.config, &d("example.com")).exists());
    // Removing it again is not an error.
    assert!(!h.web.remove_folder("example.com", "/members").await?.1);
    Ok(())
}

#[tokio::test]
async fn a_rejected_configuration_puts_the_old_password_files_back() -> Result<()> {
    let h = harness(false).await;
    h.web
        .put_folder("example.com", "/members", "", false)
        .await?;
    h.web
        .put_folder_user("example.com", "/members", "ann", "first password")
        .await?;
    let file = auth_file(&h, "/members");
    let before = std::fs::read(&file).unwrap_or_default();
    let conf_before = conf(&h);
    // A second folder: nginx -t refuses.
    h.sys
        .script_failure(bin::NGINX, 1, "nginx: [emerg] injected");
    assert!(matches!(
        h.web.put_folder("example.com", "/other", "", false).await,
        Err(Error::NginxInvalid(_))
    ));
    assert_eq!(conf(&h), conf_before);
    assert!(
        !auth_file(&h, "/other").exists(),
        "the new folder's file is gone again"
    );
    assert_eq!(std::fs::read(&file).unwrap_or_default(), before);
    assert_eq!(
        h.web.folders("example.com")?.len(),
        1,
        "the record was not saved"
    );
    Ok(())
}

#[tokio::test]
async fn redirects_and_ip_blocklists_through_the_service() -> Result<()> {
    let h = harness(false).await;
    let raw = |kind, source: &str, target: &str| RawRule {
        kind: Some(kind),
        source: source.into(),
        target: target.into(),
        status: 0,
        ..RawRule::default()
    };
    let (rules, changed) = h
        .web
        .set_redirects(
            "example.com",
            &[raw(RedirectKind::Exact, "/old", "HTTPS://New.Example/x")],
        )
        .await?;
    assert!(changed);
    assert_eq!(
        rules.first().map(|r| (r.target.as_str(), r.status)),
        Some(("https://new.example/x", 301))
    );
    assert!(conf(&h).contains("location = /old {\n        return 301 \"https://new.example/x\";"));
    // The same list again: nothing changes, Nginx is not touched.
    h.sys.clear_calls();
    assert!(
        !h.web
            .set_redirects(
                "example.com",
                &[raw(RedirectKind::Exact, "/old", "https://new.example/x")]
            )
            .await?
            .1
    );
    assert!(h.sys.calls().is_empty());
    assert!(h
        .web
        .set_redirects(
            "example.com",
            &[RawRule {
                kind: None,
                ..raw(RedirectKind::Exact, "/a", "/b")
            }]
        )
        .await
        .is_err());
    // A protected folder over an existing redirect is refused, and the other way round.
    let e = h.web.put_folder("example.com", "/", "", false).await.err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::OverlapsProtectedFolder)
    );
    h.web
        .put_folder("example.com", "/members", "", false)
        .await?;
    let e = h
        .web
        .set_redirects(
            "example.com",
            &[raw(RedirectKind::Prefix, "/members/old", "/x")],
        )
        .await
        .err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::OverlapsProtectedFolder)
    );
    assert!(h.web.set_redirects("example.com", &[]).await?.1);
    assert!(!conf(&h).contains("location = /old"));

    let (entries, _) = h
        .web
        .set_ip_blocklist(
            "example.com",
            &[("192.0.2.0/24".into(), "bots".into())],
            false,
        )
        .await?;
    assert_eq!(
        entries.first().map(|e| (e.cidr.as_str(), e.note.as_str())),
        Some(("192.0.2.0/24", "bots"))
    );
    let c = conf(&h);
    assert!(c.contains("    192.0.2.0/24 1;\n") && c.contains("return 403;"));
    assert!(!c.contains("bots"), "notes are never rendered");
    h.web.set_ip_blocklist("example.com", &[], false).await?;
    assert!(!conf(&h).contains("oxpanel_ipb"));
    // Unknown site; another account's names are someone else's business.
    assert!(matches!(
        h.web.ip_blocklist("nope.example"),
        Err(Error::VHostNotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn error_pages_are_written_as_the_account_and_readable_by_the_web_server() -> Result<()> {
    let h = harness(true).await;
    let home = h.ctx.config.home_base.join("alice");
    let (pages, _) = h
        .web
        .set_error_page("example.com", 404, "<h1>gone</h1>")
        .await?;
    assert_eq!(
        pages,
        vec![PageState {
            code: 404,
            path: ".oxpanel/error-pages/example.com/404.html".into(),
            present: true,
            size: 13,
        }]
    );
    let file = home.join(".oxpanel/error-pages/example.com/404.html");
    assert_eq!(
        std::fs::read_to_string(&file).ok().as_deref(),
        Some("<h1>gone</h1>")
    );
    // ACLs with --physical; the directory labelled like a document root.
    let dir = home.join(".oxpanel/error-pages/example.com");
    let acl: Vec<Vec<String>> = h.sys.calls_to(bin::SETFACL).iter().map(args).collect();
    assert_eq!(
        acl,
        vec![
            vec![
                "--physical".to_owned(),
                "-m".into(),
                "u:nginx:--x".into(),
                "--".into(),
                home.join(".oxpanel").to_string_lossy().into_owned(),
                home.join(".oxpanel/error-pages")
                    .to_string_lossy()
                    .into_owned(),
            ],
            vec![
                "--physical".to_owned(),
                "-m".into(),
                "u:nginx:r-x".into(),
                "-d".into(),
                "-m".into(),
                "u:nginx:r-x".into(),
                "--".into(),
                dir.to_string_lossy().into_owned(),
            ],
        ]
    );
    let semanage: Vec<Vec<String>> = h.sys.calls_to(bin::SEMANAGE).iter().map(args).collect();
    assert_eq!(
        semanage,
        vec![vec![
            "fcontext".to_owned(),
            "-a".into(),
            "-N".into(),
            "-e".into(),
            "/usr/share/nginx/html".into(),
            "--".into(),
            dir.to_string_lossy().into_owned(),
        ]]
    );
    assert!(conf(&h).contains("error_page 404 /.oxpanel-error-pages/404.html;"));
    // A second page: no second label rule, only a relabel.
    h.sys.clear_calls();
    h.web
        .set_error_page("example.com", 503, "<p>later</p>")
        .await?;
    assert!(h.sys.calls_to(bin::SEMANAGE).is_empty());
    assert_eq!(h.sys.calls_to(bin::RESTORECON).len(), 1);
    // Refusals.
    let e = h.web.set_error_page("example.com", 418, "x").await.err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::ErrorPageCodeUnsupported)
    );
    let e = h
        .web
        .set_error_page("example.com", 404, &"x".repeat(ERROR_PAGE_MAX_BYTES + 1))
        .await
        .err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::ErrorPageTooLarge)
    );
    // Reset: directive gone first, then the file, removed as the account.
    h.sys.clear_calls();
    let (pages, changed) = h.web.reset_error_page("example.com", 404).await?;
    assert!(changed);
    assert_eq!(pages.iter().map(|p| p.code).collect::<Vec<_>>(), vec![503]);
    assert!(!conf(&h).contains("error_page 404"));
    let rm = h.sys.calls_to(bin::RM);
    assert_eq!(rm.len(), 1);
    assert_eq!(
        rm.first().and_then(|c| c.run_as).map(|r| r.uid),
        Some(20000)
    );
    assert_eq!(
        rm.first().map(args),
        Some(vec![
            "-f".to_owned(),
            "--".into(),
            file.to_string_lossy().into_owned()
        ])
    );
    let programs: Vec<&str> = h.sys.calls().iter().map(|c| c.program).collect();
    assert_eq!(
        programs,
        [bin::NGINX, bin::SYSTEMCTL, bin::RM, bin::SYSTEMD_RUN]
    );
    assert!(
        !file.exists(),
        "the page is gone (the fake OS removes, as the dry run does)"
    );
    // Resetting a code that has no page changes nothing and says so (the
    // contract: `changed` false), and Nginx is neither tested nor reloaded.
    h.sys.clear_calls();
    let (pages, changed) = h.web.reset_error_page("example.com", 404).await?;
    assert!(!changed);
    assert_eq!(pages.iter().map(|p| p.code).collect::<Vec<_>>(), vec![503]);
    assert!(h.sys.calls_to(bin::NGINX).is_empty());
    let (_, changed) = h.web.reset_error_page("example.com", 500).await?;
    assert!(!changed, "a code that never had a page");
    Ok(())
}

#[tokio::test]
async fn a_planted_symlink_is_not_followed_when_writing_a_page() -> Result<()> {
    let h = harness(false).await;
    let home = h.ctx.config.home_base.join("alice");
    let elsewhere = h.ctx.config.home_base.join("bob");
    std::os::unix::fs::symlink(&elsewhere, home.join(".oxpanel"))
        .map_err(|e| Error::io("symlink", &home, e))?;
    assert!(h.web.set_error_page("example.com", 404, "x").await.is_err());
    assert!(!elsewhere.join("error-pages").exists());
    assert!(
        !conf(&h).contains("error_page"),
        "nothing rendered for a page that was not written"
    );
    Ok(())
}

#[tokio::test]
async fn suspension_refuses_changes_and_keeps_the_blocker() -> Result<()> {
    let h = harness(false).await;
    h.web
        .set_ip_blocklist(
            "example.com",
            &[("198.51.100.0/24".into(), String::new())],
            false,
        )
        .await?;
    h.web.put_folder("example.com", "/m", "", false).await?;
    h.tenants.set_suspended("alice", true).await?;
    let c = conf(&h);
    assert!(
        c.contains("198.51.100.0/24 1;") && c.contains("return 403;") && c.contains("return 503;")
    );
    assert!(!c.contains("auth_basic"));
    assert!(
        auth_file(&h, "/m").exists(),
        "the files stay for the resumption"
    );
    for e in [
        h.web
            .set_ip_blocklist("example.com", &[], false)
            .await
            .err(),
        h.web.put_folder("example.com", "/n", "", false).await.err(),
        h.web.set_redirects("example.com", &[]).await.err(),
        h.web.set_error_page("example.com", 404, "x").await.err(),
        h.web.reset_error_page("example.com", 404).await.err(),
        h.web.remove_folder("example.com", "/m").await.err(),
    ] {
        assert_eq!(
            e.as_ref().and_then(code_of),
            Some(WebCode::AccountSuspended),
            "{e:?}"
        );
        assert!(e.is_some_and(|e| e.to_string().starts_with("account_suspended: ")));
    }
    // Reads still work.
    assert_eq!(h.web.ip_blocklist("example.com")?.len(), 1);
    assert_eq!(h.web.error_pages("example.com").await?.len(), 0);
    h.tenants.set_suspended("alice", false).await?;
    assert!(conf(&h).contains("location ^~ /m/ {"));
    Ok(())
}

#[tokio::test]
async fn configure_keeps_the_tools_and_removal_takes_everything() -> Result<()> {
    let h = harness(false).await;
    h.web.put_folder("example.com", "/m", "", false).await?;
    h.web
        .put_folder_user("example.com", "/m", "ann", "long enough")
        .await?;
    h.web.set_error_page("example.com", 404, "x").await?;
    h.web
        .set_redirects(
            "example.com",
            &[RawRule {
                kind: Some(RedirectKind::Exact),
                source: "/a".into(),
                target: "/b".into(),
                ..RawRule::default()
            }],
        )
        .await?;
    // The old panel re-saves the site without knowing the tools.
    let (rec, _) = h
        .vhosts
        .configure(VHostRequest {
            domain: "example.com".into(),
            tenant: "alice".into(),
            php: true,
            ..VHostRequest::default()
        })
        .await?;
    assert_eq!(rec.web.folders.len(), 1);
    assert_eq!(rec.web.error_pages, vec![404]);
    assert_eq!(rec.web.redirects.len(), 1);
    assert!(conf(&h).contains("fastcgi_pass") && conf(&h).contains("location ^~ /m/ {"));
    // Backups' copy of the record has no hashes.
    assert!(rec
        .web
        .without_hashes()
        .folders
        .iter()
        .all(|f| f.users.iter().all(|u| u.hash.is_empty())));

    h.sys.clear_calls();
    assert!(h.vhosts.remove("example.com").await?);
    assert!(!auth::site_dir(&h.ctx.config, &d("example.com")).exists());
    let home = h.ctx.config.home_base.join("alice");
    let rm: Vec<Vec<String>> = h.sys.calls_to(bin::RM).iter().map(args).collect();
    assert!(rm.contains(&vec![
        "-rf".to_owned(),
        "--".into(),
        home.join(".oxpanel/error-pages/example.com")
            .to_string_lossy()
            .into_owned()
    ]));
    assert!(h
        .sys
        .calls_to(bin::RM)
        .iter()
        .all(|c| c.run_as.map(|r| r.uid) == Some(20000)));
    Ok(())
}

#[tokio::test]
async fn reconcile_reports_password_files_and_missing_pages() -> Result<()> {
    use crate::host::{DriftKind, HostService};
    let h = harness(false).await;
    let host = HostService::new(h.ctx.clone());
    h.web.put_folder("example.com", "/m", "", false).await?;
    h.web.set_error_page("example.com", 404, "x").await?;
    let web_drifts = |v: Vec<crate::host::Drift>| -> Vec<DriftKind> {
        v.into_iter()
            .map(|d| d.kind)
            .filter(|k| {
                matches!(
                    k,
                    DriftKind::WebAuthFileDrift
                        | DriftKind::OrphanWebAuthFile
                        | DriftKind::ErrorPageMissing
                )
            })
            .collect()
    };
    assert!(web_drifts(host.reconcile().await?).is_empty());
    let file = auth_file(&h, "/m");
    std::fs::write(&file, "intruder:x\n").map_err(|e| Error::io("write", &file, e))?;
    let stray = auth::site_dir(&h.ctx.config, &d("example.com")).join("stray.htpasswd");
    std::fs::write(&stray, "").map_err(|e| Error::io("write", &stray, e))?;
    let orphan_dir = auth::root_dir(&h.ctx.config).join("gone.example");
    std::fs::create_dir_all(&orphan_dir).map_err(|e| Error::io("mkdir", &orphan_dir, e))?;
    let page = h
        .ctx
        .config
        .home_base
        .join("alice/.oxpanel/error-pages/example.com/404.html");
    std::fs::remove_file(&page).map_err(|e| Error::io("rm", &page, e))?;
    let found = web_drifts(host.reconcile().await?);
    assert_eq!(
        found,
        vec![
            DriftKind::WebAuthFileDrift,
            DriftKind::OrphanWebAuthFile,
            DriftKind::OrphanWebAuthFile,
            DriftKind::ErrorPageMissing
        ]
    );
    // A restart (convergence) puts the password file back.
    crate::vhost::sync_tenant_configs(
        &h.ctx,
        &h.ctx
            .store
            .load_tenant(&Username::parse("alice")?)?
            .unwrap_or_else(|| panic!("alice")),
        true,
    )
    .await?;
    assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), Some(""));
    Ok(())
}

#[tokio::test]
async fn redirect_targets_the_engine_serves_for_something_else_are_refused() -> Result<()> {
    let h = harness(false).await;
    let reg = &h.ctx.config.host_certs.registry_dir;
    std::fs::create_dir_all(reg).map_err(|e| Error::io("mkdir", reg, e))?;
    std::fs::write(
        reg.join("panel.conf"),
        "name=panel.host.example\nchallenges=engine\n",
    )
    .map_err(|e| Error::io("write", reg, e))?;
    let e = h
        .web
        .set_redirects(
            "example.com",
            &[RawRule {
                kind: Some(RedirectKind::Exact),
                source: "/admin".into(),
                target: "https://panel.host.example/login".into(),
                ..RawRule::default()
            }],
        )
        .await
        .err();
    assert_eq!(
        e.as_ref().and_then(code_of),
        Some(WebCode::RedirectReservedTarget)
    );
    Ok(())
}

// ---- Engine 0.5.0: script-free folders, blocked paths, application folders ------------

fn folder_tools() -> WebTools {
    let folder = |path: &str| ProtectedFolder {
        path: path.into(),
        realm: "R".into(),
        enabled: true,
        users: vec![],
    };
    let wf = |path: &str| folders::WebFolder {
        path: path.into(),
        note: String::new(),
    };
    WebTools {
        folders: vec![folder("/blog/wp-admin"), folder("/shop")],
        wp_uploads_no_scripts: true,
        script_free: vec![wf("/files.d")],
        blocked: vec![
            folders::BlockedPath {
                path: "/private".into(),
                kind: folders::BlockKind::Folder,
                note: "logs".into(),
            },
            folders::BlockedPath {
                path: "/backup.sql".into(),
                kind: folders::BlockKind::File,
                note: String::new(),
            },
        ],
        app_folders: vec![wf("/blog"), wf("/shop")],
        ..WebTools::default()
    }
}

const SCRIPT_RULES: &str = "
    # Scripts never run in WordPress upload folders (at the root or in a folder).
    location ~ /wp-content/uploads/.*[.]php$ {
        return 403;
    }

    # Scripts never run in /files.d.
    location ~ ^/files[.]d/.*[.]php$ {
        return 403;
    }

    location ~ \\.php$ {
        try_files $uri =404;";

const BLOCKED: &str = "
    # Blocked folder: nobody may fetch anything in it.
    location = /private {
        return 403;
    }
    location ^~ /private/ {
        return 403;
    }

    # Blocked file.
    location = /backup.sql {
        return 403;
    }
";

#[test]
fn folder_rules_render_before_php_and_inside_protected_folders() {
    let php = render(&folder_tools(), Mode::Php, None, false);
    // At server level, before the PHP location (the first matching regex wins).
    assert!(php.contains(SCRIPT_RULES), "{php}");
    // Inside a protected folder too (its ^~ hides the server's expressions),
    // and its fallback is the application folder's front controller.
    let admin = php
        .split("location ^~ /blog/wp-admin/ {")
        .nth(1)
        .and_then(|s| s.split("\n    }\n").next())
        .unwrap_or_default();
    assert!(
        admin.contains(
            "        location ~ /wp-content/uploads/.*[.]php$ {\n            return 403;"
        ),
        "{admin}"
    );
    assert!(admin.contains("        location ~ ^/files[.]d/.*[.]php$ {"));
    assert!(admin.contains("try_files $uri $uri/ /blog/index.php$is_args$args;"));
    // A protected application folder carries the front controller itself;
    // no second location of the same prefix.
    assert!(php.contains("try_files $uri $uri/ /shop/index.php$is_args$args;"));
    assert!(!php.contains("location /shop/ {"));
    assert!(php.contains(
        "    # Application folder: what is not a file goes to its own index.php.
    location /blog/ {
        try_files $uri $uri/ /blog/index.php$is_args$args;
    }
"
    ));
    assert!(php.contains(BLOCKED));
    // The site's own front controller is unchanged.
    assert!(php.contains("    location / {\n        try_files $uri $uri/ /index.php$is_args$args;"));
    // Without PHP: every .php is refused anyway; no script rules, no front
    // controllers; blocked paths stay.
    for mode in [Mode::Static, Mode::App] {
        let s = render(&folder_tools(), mode, None, false);
        assert!(!s.contains("wp-content") && !s.contains("files[.]d"), "{s}");
        assert!(!s.contains("index.php"), "{s}");
        assert!(s.contains(BLOCKED));
    }
    // Suspended: nothing of it.
    let s = render(&folder_tools(), Mode::Php, None, true);
    assert!(!s.contains("/private") && !s.contains("wp-content"));
}

#[test]
fn well_known_files_are_static_for_every_site() {
    for mode in [Mode::Static, Mode::Php, Mode::App] {
        for tls in [None, Some(tls_block(false))] {
            let s = render(&WebTools::default(), mode, tls, false);
            let n = if tls.is_some() { 2 } else { 1 };
            assert_eq!(s.matches("location ^~ /.well-known/ {").count(), n, "{s}");
            assert_eq!(
                s.matches(
                    "        location ~ \"^/[.]well-known/(.*/)?[.]\" {\n            return 404;"
                )
                .count(),
                n
            );
            assert_eq!(
                s.matches("        location ~ [.]php$ {\n            return 404;\n        }\n        try_files $uri =404;").count(),
                n
            );
        }
    }
    // HTTP redirected to HTTPS: only the ACME location stays on port 80.
    let s = render(
        &WebTools::default(),
        Mode::Php,
        Some(tls_block(true)),
        false,
    );
    assert_eq!(s.matches("location ^~ /.well-known/ {").count(), 1);
    let http = s.split("listen 443").next().unwrap_or_default();
    assert!(http.contains("location ^~ /.well-known/acme-challenge/ {"));
    assert!(!http.contains("location ^~ /.well-known/ {"));
}

async fn php_harness() -> Harness {
    let h = harness(false).await;
    h.vhosts
        .configure(VHostRequest {
            domain: "example.com".into(),
            tenant: "alice".into(),
            aliases: vec!["www.example.com".into()],
            php: true,
            ..VHostRequest::default()
        })
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    h.sys.clear_calls();
    h
}

fn pairs(paths: &[&str]) -> Vec<(String, String)> {
    paths
        .iter()
        .map(|p| ((*p).to_owned(), String::new()))
        .collect()
}

#[tokio::test]
async fn new_sites_start_with_scripts_off_in_wordpress_uploads() -> Result<()> {
    let h = php_harness().await;
    let (on, list) = h.web.script_free("example.com")?;
    assert!(on && list.is_empty());
    assert!(conf(&h).contains("location ~ /wp-content/uploads/.*[.]php$ {\n        return 403;"));
    // A record written before 0.5.0 (no field) keeps its file: switch off.
    let mut rec = h
        .ctx
        .store
        .load_vhost(&d("example.com"))?
        .unwrap_or_else(|| panic!("site"));
    let json = serde_json::to_string(&rec.web).unwrap_or_default();
    assert!(json.contains("wp_uploads_no_scripts"));
    rec.web = serde_json::from_str("{}").unwrap_or_default();
    assert!(!rec.web.wp_uploads_no_scripts);
    // Re-saving an existing site through ConfigureVirtualHost keeps the switch.
    h.web.set_script_free("example.com", false, &[]).await?;
    let (rec, _) = h
        .vhosts
        .configure(VHostRequest {
            domain: "example.com".into(),
            tenant: "alice".into(),
            php: true,
            ..VHostRequest::default()
        })
        .await?;
    assert!(!rec.web.wp_uploads_no_scripts);
    assert!(!conf(&h).contains("wp-content"));
    Ok(())
}

#[tokio::test]
async fn folder_lists_through_the_service() -> Result<()> {
    let h = php_harness().await;
    let (on, list, changed) = h
        .web
        .set_script_free("example.com", true, &pairs(&["/files/"]))
        .await?;
    assert!(on && changed);
    assert_eq!(list.first().map(|f| f.path.as_str()), Some("/files"));
    // Activated through the validate-then-reload path.
    let calls = h.sys.calls();
    assert_eq!(
        calls.iter().map(|c| c.program).collect::<Vec<_>>(),
        vec![bin::NGINX, bin::SYSTEMCTL]
    );
    assert_eq!(
        calls.first().map(args),
        Some(vec!["-t".to_owned(), "-q".into()])
    );
    h.sys.clear_calls();
    assert!(
        !h.web
            .set_script_free("example.com", true, &pairs(&["/files"]))
            .await?
            .2
    );
    assert!(h.sys.calls().is_empty(), "the same list: nothing touched");

    let raw = |kind, path: &str| folders::RawBlocked {
        kind: Some(kind),
        path: path.into(),
        note: String::new(),
    };
    let (blocked, changed) = h
        .web
        .set_blocked_paths(
            "example.com",
            &[
                raw(folders::BlockKind::Folder, "/private/"),
                raw(folders::BlockKind::File, "/dump.sql"),
            ],
        )
        .await?;
    assert!(changed && blocked.len() == 2);
    assert!(conf(&h).contains("location ^~ /private/ {\n        return 403;"));
    assert!(conf(&h).contains("location = /dump.sql {\n        return 403;"));

    let (apps, changed) = h
        .web
        .set_app_folders("example.com", &pairs(&["/blog"]))
        .await?;
    assert!(changed && apps.len() == 1);
    assert!(conf(&h).contains("try_files $uri $uri/ /blog/index.php$is_args$args;"));

    // Conflicts, whichever tool changes: nothing is written.
    let before = conf(&h);
    h.sys.clear_calls();
    let e = h
        .web
        .put_folder("example.com", "/private/inner", "", false)
        .await
        .err();
    assert_eq!(e.as_ref().and_then(code_of), Some(WebCode::PathConflict));
    assert!(e.is_some_and(|e| e.to_string().starts_with("path_conflict: ")));
    let e = h
        .web
        .set_app_folders("example.com", &pairs(&["/private/app"]))
        .await
        .err();
    assert_eq!(e.as_ref().and_then(code_of), Some(WebCode::PathConflict));
    let e = h
        .web
        .set_redirects(
            "example.com",
            &[RawRule {
                kind: Some(RedirectKind::Prefix),
                source: "/blog".into(),
                target: "https://news.example/".into(),
                ..RawRule::default()
            }],
        )
        .await
        .err();
    assert_eq!(e.as_ref().and_then(code_of), Some(WebCode::PathConflict));
    let e = h.web.put_folder("example.com", "/", "", false).await;
    assert!(e.is_ok(), "the whole site may be protected: {e:?}");
    h.web.remove_folder("example.com", "/").await?;
    assert_eq!(
        h.web
            .set_blocked_paths("example.com", &[raw(folders::BlockKind::File, "/a/")])
            .await
            .err()
            .map(|e| e.to_string().starts_with("invalid path")),
        Some(true)
    );
    assert_eq!(conf(&h), before);

    // Suspended: refused with the common code; reads work.
    h.tenants.set_suspended("alice", true).await?;
    for e in [
        h.web.set_script_free("example.com", true, &[]).await.err(),
        h.web.set_blocked_paths("example.com", &[]).await.err(),
        h.web.set_app_folders("example.com", &[]).await.err(),
    ] {
        assert_eq!(
            e.as_ref().and_then(code_of),
            Some(WebCode::AccountSuspended)
        );
    }
    assert_eq!(h.web.blocked_paths("example.com")?.len(), 2);
    assert_eq!(h.web.app_folders("example.com")?.len(), 1);
    h.tenants.set_suspended("alice", false).await?;
    // Unknown sites.
    assert!(matches!(
        h.web.app_folders("nope.example"),
        Err(Error::VHostNotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn the_installer_sets_up_the_site_and_removal_takes_its_folder_back() -> Result<()> {
    let h = php_harness().await;
    h.web.set_script_free("example.com", false, &[]).await?;
    assert!(h.web.app_installed(&d("example.com"), "/blog").await?);
    let (on, _) = h.web.script_free("example.com")?;
    assert!(on, "an installed WordPress gets the uploads rule");
    assert_eq!(h.web.app_folders("example.com")?.len(), 1);
    assert!(!h.web.app_installed(&d("example.com"), "/blog").await?);
    // At the document root: no application folder.
    assert!(!h.web.app_installed(&d("example.com"), "").await?);
    assert_eq!(h.web.app_folders("example.com")?.len(), 1);
    assert!(h.web.app_removed(&d("example.com"), "/blog").await?);
    assert!(h.web.app_folders("example.com")?.is_empty());
    assert!(!h.web.app_removed(&d("example.com"), "/blog").await?);
    assert!(!h.web.app_removed(&d("gone.example"), "/blog").await?);
    Ok(())
}
