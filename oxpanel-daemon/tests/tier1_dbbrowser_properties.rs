//! Property tests of the database browser (tier 1, stream D): the session
//! id (a file name and part of a MariaDB account name), the statements that
//! create and drop a session's account, the ticket name, the configuration
//! and the files rendered from it.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;

use oxpanel_daemon::db::mariadb::{self, PasswordHash};
use oxpanel_daemon::db_browser::{
    create_sql, drop_sql, is_temp_grantee, render, ticket_name, DbBrowserConfig, SessionId,
};
use oxpanel_daemon::validate::{DbName, DbPassword, Domain};

fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,40}",
        "\\PC{0,40}",
        "[0-9a-fA-F'\";`\\\\ ]{20,28}",
        any::<Vec<u8>>().prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
    ]
}

proptest! {
    /// A session id is exactly 24 lower-case hex digits, whatever arrives.
    #[test]
    fn session_ids_are_24_lower_case_hex_digits(raw in any_text()) {
        match SessionId::parse(&raw) {
            Ok(id) => {
                prop_assert_eq!(id.as_str(), raw.as_str());
                prop_assert_eq!(raw.len(), 24);
                prop_assert!(raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            }
            Err(e) => prop_assert!(e.to_string().starts_with("invalid session_id")),
        }
    }

    #[test]
    fn valid_ids_round_trip_through_their_account(id in "[0-9a-f]{24}") {
        let s = SessionId::parse(&id).unwrap();
        prop_assert_eq!(SessionId::from_account(&s.account()), Some(s.clone()));
        prop_assert!(is_temp_grantee(&s.grantee()));
        // No account of a customer can ever have the prefix: account names
        // may not start with "oxpanel".
        prop_assert!(DbName::parse(&s.account(), "name").is_err());
    }

    /// The statements carry nothing but the id, a hash and escaped
    /// database names: one statement per line, no global grant, no grant
    /// option, every database escaped as a pattern.
    #[test]
    fn statements_for_a_session_are_closed(
        id in "[0-9a-f]{24}",
        password in "[ -~]{8,64}",
        suffixes in proptest::collection::btree_set("[a-z0-9]{1,12}", 1..6),
    ) {
        let s = SessionId::parse(&id).unwrap();
        let dbs: Vec<DbName> = suffixes
            .iter()
            .map(|x| DbName::parse(&format!("alice_{x}"), "n").unwrap())
            .collect();
        let hash = PasswordHash::of(&DbPassword::parse(&password).unwrap());
        let sql = create_sql(&s, &hash, &dbs);
        let lines: Vec<&str> = sql.lines().collect();
        prop_assert_eq!(lines.len(), dbs.len() + 1);
        prop_assert!(!sql.contains(&password));
        prop_assert!(!sql.contains("*.*"));
        prop_assert!(!sql.contains("GRANT OPTION"));
        prop_assert!(!sql.contains("ALL PRIVILEGES"));
        for (line, d) in lines[1..].iter().zip(&dbs) {
            let expected = format!("GRANT {} ON `{}`.* TO {};", mariadb::DB_PRIVILEGES.join(", "), mariadb::grant_pattern(d), s.grantee());
            prop_assert_eq!(*line, expected.as_str());
        }
        prop_assert_eq!(drop_sql(&s), format!("DROP USER IF EXISTS {g};\nKILL USER {g};\n", g = s.grantee()));
    }

    /// A ticket's name is 64 hex digits, whatever the token.
    #[test]
    fn ticket_names_are_hashes(token in any_text()) {
        let t = ticket_name(&token);
        prop_assert_eq!(t.len(), 64);
        prop_assert!(t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    /// The configuration is refused or within its bounds.
    #[test]
    fn configuration_values_are_bounded(minutes in any_text(), sessions in any_text(), upload in any_text(), name in any_text()) {
        let get = |k: &str| match k {
            "OXPANEL_DB_BROWSER" => Some("true".to_owned()),
            "OXPANEL_DB_BROWSER_NAME" => Some(name.clone()),
            "OXPANEL_DB_BROWSER_SESSION_MINUTES" => Some(minutes.clone()),
            "OXPANEL_DB_BROWSER_MAX_SESSIONS" => Some(sessions.clone()),
            "OXPANEL_DB_BROWSER_UPLOAD_MB" => Some(upload.clone()),
            _ => None,
        };
        if let Ok(c) = DbBrowserConfig::from_lookup(&get) {
            prop_assert!((5..=240).contains(&c.session_minutes));
            prop_assert!((1..=20).contains(&c.max_sessions));
            prop_assert!((1..=1024).contains(&c.upload_mb));
            let n = c.name.clone().unwrap();
            // What reaches the Nginx file is a validated host name only.
            prop_assert!(n.as_str().bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'));
            let text = render::nginx_conf(&c, &n, None, std::path::Path::new("/var/lib/oxpanel-acme/challenges")).unwrap();
            prop_assert_eq!(text.matches("server_name ").count(), 1);
        }
    }

    /// Any valid host name renders one server per port and nothing else.
    #[test]
    fn https_server_for_any_name(label in "[a-z][a-z0-9-]{0,20}[a-z0-9]", tld in "[a-z]{2,8}") {
        let name = Domain::parse(&format!("db.{label}.{tld}")).unwrap();
        let c = DbBrowserConfig::default();
        let crt = std::path::PathBuf::from("/etc/pki/oxpanel-host/db-browser.crt");
        let key = std::path::PathBuf::from("/etc/pki/oxpanel-host/db-browser.key");
        let text = render::nginx_conf(&c, &name, Some((&crt, &key)), std::path::Path::new("/c")).unwrap();
        prop_assert_eq!(text.matches(&format!("server_name {name};")).count(), 2);
        prop_assert_eq!(text.matches("fastcgi_pass ").count(), 2);
        prop_assert_eq!(render::url(&name), format!("https://{name}/oxpanel-signon.php"));
    }
}
