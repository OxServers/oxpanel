//! Property tests of everything a request of the apps installer carries
//! (engine 0.4.0): whatever the input, an accepted value is in its
//! allow-list, never leaves the document root, never names a dot-file, and
//! never reaches an installer script outside its base64-encoded parameters.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;

use oxpanel_daemon::apps::catalogue::{parse_wp_version, Source};
use oxpanel_daemon::apps::fetch::parse_checksum;
use oxpanel_daemon::apps::scripts::{install_script, wp_config, InstallParams};
use oxpanel_daemon::apps::validate::{
    version_of, AdminEmail, AdminUser, AppJobId, AppKey, InstallationId, Locale, SiteTitle,
    SubPath,
};
use oxpanel_daemon::apps::worker::parse_outcome;

fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,80}",
        "\\PC{0,80}",
        "[a-zA-Z0-9./_ -]{0,40}",
        any::<Vec<u8>>().prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn sub_paths_stay_below_the_document_root(raw in any_text()) {
        if let Ok(p) = SubPath::parse(&raw) {
            let s = p.as_str();
            prop_assert!(!s.starts_with('/') && !s.ends_with('/') && !s.contains("//"));
            for comp in s.split('/').filter(|c| !c.is_empty()) {
                prop_assert!(!comp.starts_with('.'));
                prop_assert!(comp.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
            }
            let under = p.under("public_html").unwrap();
            prop_assert!(under.as_str() == "public_html" || under.as_str().starts_with("public_html/"));
            prop_assert!(!under.as_str().split('/').any(|c| c == ".." || c == "."));
        }
    }

    #[test]
    fn identifiers_are_plain(raw in any_text()) {
        for ok in [
            InstallationId::parse(&raw).map(|i| i.as_str().to_owned()).ok(),
            AppJobId::parse(&raw).map(|i| i.as_str().to_owned()).ok(),
            AppKey::parse(&raw).map(|k| k.as_str().to_owned()).ok(),
        ].into_iter().flatten() {
            prop_assert!(ok.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        }
    }

    #[test]
    fn request_fields_have_no_control_or_quoting_characters(raw in any_text()) {
        if let Ok(u) = AdminUser::parse(&raw) {
            prop_assert!(u.as_str().bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
        }
        if let Ok(e) = AdminEmail::parse(&raw) {
            prop_assert!(!e.as_str().contains(['\'', '"', '\\', ' ', '\n', '<', '>']));
        }
        if let Ok(l) = Locale::parse(&raw) {
            prop_assert!(l.as_str().bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        }
        if let Ok(t) = SiteTitle::parse(&raw) {
            prop_assert!(!t.as_str().chars().any(char::is_control));
            prop_assert!(!t.as_str().is_empty() && t.as_str().chars().count() <= 200);
        }
        if let Some(v) = version_of(&raw) {
            prop_assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')));
        }
        if let Some(sum) = parse_checksum(raw.as_bytes()) {
            prop_assert!(sum.len() == 40 && sum.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        if let Some(v) = parse_wp_version(&raw) {
            prop_assert!(version_of(&v).is_some());
        }
    }

    #[test]
    fn sources_are_https_or_file_only(raw in any_text()) {
        if let Ok(s) = Source::parse("K", &raw) {
            let url = s.archive_url();
            prop_assert!(url.starts_with("https://") || url.starts_with("file:///"));
            prop_assert!(!url.contains("..") && !url.contains(char::is_whitespace));
        }
    }

    #[test]
    fn nothing_in_a_request_becomes_installer_code(title in any_text(), user in any_text()) {
        let script = install_script(&InstallParams {
            dir: "/home/alice/public_html",
            min_php: "7.4",
            host: "example.com",
            https: true,
            path: "/",
            url: "https://example.com",
            title: &title,
            user: &user,
            email: "a@example.com",
            password: "Pw",
            locale: "en_US",
        }).unwrap();
        // Everything after the fixed prelude is the engine's own text: the
        // values are only in the one base64 literal.
        let start = script.find("base64_decode( '").unwrap() + "base64_decode( '".len();
        let end = start + script[start..].find('\'').unwrap();
        prop_assert!(script[start..end].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    }

    #[test]
    fn configuration_values_are_refused_unless_plain(name in any_text(), pw in any_text()) {
        if let Ok(c) = wp_config(&name, "u", &pw, "/var/lib/mysql/mysql.sock") {
            prop_assert!(!name.contains(['\'', '\\', '\n']) && !pw.contains(['\'', '\\', '\n']));
            prop_assert!(c.starts_with("<?php\n"));
        }
    }

    #[test]
    fn result_lines_never_carry_unchecked_values(line in any_text()) {
        let text = format!("oxpanel-app-result {line}");
        if let Some(o) = parse_outcome(&text) {
            prop_assert!(o.code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            prop_assert!(!o.message.chars().any(char::is_control));
            prop_assert!(o.entries.iter().all(|e| !e.contains('/') && !e.is_empty()));
        }
    }
}
