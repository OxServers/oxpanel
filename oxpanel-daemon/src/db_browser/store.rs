//! Session records: `<state_dir>/db-browser/sessions/<id>.json`, root 0600,
//! written atomically. A record is written before the temporary database
//! account it describes exists and removed only after that account is gone:
//! it is the proof that the engine created the account, and what every
//! clean-up is driven by.

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::validate::{DbName, Username};

const RECORD_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
/// Every temporary account's name starts with this. Account names (and so
/// database and database-user names, which start with one) may not start
/// with `oxpanel`, so no account's object can ever carry it.
pub const ACCOUNT_PREFIX: &str = "oxpanel_dbb_";
const ID_LEN: usize = 24;

/// A session's id: 96 random bits as 24 lower-case hex digits. Also the
/// suffix of its temporary database account's name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(String);

impl SessionId {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() == ID_LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Error::invalid(
                "session_id",
                "must be 24 lower-case hexadecimal digits",
            ))
        }
    }

    /// A new random id from the kernel.
    pub fn generate() -> Result<Self> {
        Self::parse(&hex(&random_bytes::<12>()?))
    }

    /// The id of a temporary account's name, if `user` is one.
    pub fn from_account(user: &str) -> Option<Self> {
        user.strip_prefix(ACCOUNT_PREFIX)
            .and_then(|id| Self::parse(id).ok())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `oxpanel_dbb_<id>`
    pub fn account(&self) -> String {
        format!("{ACCOUNT_PREFIX}{}", self.0)
    }

    /// `'oxpanel_dbb_<id>'@'localhost'` — nothing in it needs quoting.
    pub fn grantee(&self) -> String {
        format!(
            "'{}'@'{}'",
            self.account(),
            crate::db::mariadb::ACCOUNT_HOST
        )
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `n` bytes from the kernel's random source.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| Error::io("read", Path::new("/dev/urandom"), e))?;
    Ok(buf)
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Being created: the token was not returned yet. Never completed
    /// after an interruption, always rolled back.
    Creating,
    Ready,
    /// Being ended.
    Closing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub tenant: String,
    pub state: SessionState,
    /// The account's databases the temporary account was granted.
    pub databases: Vec<String>,
    /// SHA-256 of the token (hex): the ticket's file name. The token itself
    /// is never stored.
    pub ticket: String,
    pub created_at_unix: u64,
    /// The token must be used by then.
    pub claim_by_unix: u64,
    pub expires_at_unix: u64,
}

impl SessionRecord {
    pub fn session_id(&self) -> Result<SessionId> {
        SessionId::parse(&self.id)
    }

    /// Every value is re-validated on save and load.
    pub fn validate(&self) -> Result<()> {
        let tenant = Username::parse_field(&self.tenant, "tenant")?;
        self.session_id()?;
        if self.ticket.len() != 64
            || !self
                .ticket
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::invalid("ticket", "must be a SHA-256 in hex"));
        }
        for d in &self.databases {
            DbName::parse_for(d, &tenant, "database")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
}

impl SessionStore {
    pub fn new(config: &Config) -> Self {
        Self {
            dir: config.state_dir.join("db-browser").join("sessions"),
        }
    }

    /// The engine's own state of the component (the cookie secret).
    pub fn state_dir(config: &Config) -> PathBuf {
        config.state_dir.join("db-browser")
    }

    fn path(&self, id: &SessionId) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn save(&self, rec: &SessionRecord) -> Result<()> {
        rec.validate()?;
        if let Some(parent) = self.dir.parent() {
            fsutil::ensure_dir(parent, DIR_MODE)?;
        }
        fsutil::ensure_dir(&self.dir, DIR_MODE)?;
        let bytes = serde_json::to_vec_pretty(rec)
            .map_err(|e| Error::Internal(format!("session record: {e}")))?;
        fsutil::write_atomic(&self.path(&rec.session_id()?), &bytes, RECORD_MODE).map(|_| ())
    }

    pub fn delete(&self, id: &SessionId) -> Result<bool> {
        fsutil::remove_if_exists(&self.path(id))
    }

    pub fn load(&self, id: &SessionId) -> Result<Option<SessionRecord>> {
        let path = self.path(id);
        let Some(bytes) = fsutil::read_optional(&path)? else {
            return Ok(None);
        };
        let rec: SessionRecord =
            serde_json::from_slice(&bytes).map_err(|e| Error::CorruptRecord {
                path: path.clone(),
                reason: e.to_string(),
            })?;
        rec.validate().map_err(|e| Error::CorruptRecord {
            path,
            reason: e.to_string(),
        })?;
        Ok(Some(rec))
    }

    /// Every session; a damaged record is an error (it may stand for an
    /// account on the server: nothing is guessed).
    pub fn list(&self) -> Result<Vec<SessionRecord>> {
        let mut out = Vec::new();
        for path in fsutil::list_files_with_suffix(&self.dir, ".json")? {
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| SessionId::parse(s).ok())
                .ok_or_else(|| Error::CorruptRecord {
                    path: path.clone(),
                    reason: "not a session record's name".into(),
                })?;
            if let Some(rec) = self.load(&id)? {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| (a.created_at_unix, &a.id).cmp(&(b.created_at_unix, &b.id)));
        Ok(out)
    }

    pub fn list_tenant(&self, tenant: &str) -> Result<Vec<SessionRecord>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|r| r.tenant == tenant)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn session_ids_are_allow_listed() {
        let id = SessionId::generate().unwrap();
        assert_eq!(id.as_str().len(), 24);
        assert_eq!(SessionId::parse(id.as_str()).unwrap(), id);
        assert_eq!(id.account(), format!("oxpanel_dbb_{id}"));
        assert_eq!(SessionId::from_account(&id.account()), Some(id.clone()));
        assert_eq!(id.grantee(), format!("'oxpanel_dbb_{id}'@'localhost'"));
        for bad in [
            "",
            "0123456789abcdef0123456",
            "0123456789abcdef012345678",
            "0123456789ABCDEF01234567",
            "0123456789abcdef0123456g",
            "../../../../etc/passwd00",
            "0123456789abcdef01234'67",
        ] {
            assert!(SessionId::parse(bad).is_err(), "{bad:?}");
        }
        for user in ["alice_app", "oxpanel_dbb_", "oxpanel_dbb_xyz", "root"] {
            assert_eq!(SessionId::from_account(user), None, "{user}");
        }
    }

    #[test]
    fn records_are_validated_on_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.state_dir = dir.path().join("state");
        let store = SessionStore::new(&cfg);
        let id = SessionId::generate().unwrap();
        let mut rec = SessionRecord {
            id: id.to_string(),
            tenant: "alice".into(),
            state: SessionState::Creating,
            databases: vec!["alice_wp".into()],
            ticket: "a".repeat(64),
            created_at_unix: 1,
            claim_by_unix: 2,
            expires_at_unix: 3,
        };
        store.save(&rec).unwrap();
        assert_eq!(store.load(&id).unwrap().unwrap(), rec);
        assert_eq!(store.list_tenant("alice").unwrap().len(), 1);
        rec.databases = vec!["bob_wp".into()];
        assert!(store.save(&rec).is_err(), "another account's database");
        rec.databases = vec![];
        rec.ticket = "x".repeat(64);
        assert!(store.save(&rec).is_err());
        assert!(store.delete(&id).unwrap());
        assert!(store.list().unwrap().is_empty());
    }
}
