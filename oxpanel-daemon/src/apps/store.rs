//! Records of installations and app jobs, below `state_dir/apps/`
//! (root-only, like every record). They are the proof of what the engine
//! made ("own it or leave it") and the plan a rollback follows.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::validate::{AppJobId, InstallationId};
use crate::config::Config;
use crate::error::Result;
use crate::fsutil;
use crate::records::{list, load, save};
use crate::validate::Username;

const DIR_MODE: u32 = 0o700;
/// Finished jobs remembered per account.
pub const JOBS_KEPT_PER_TENANT: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallationState {
    /// Its job runs; nothing may touch it.
    Installing,
    Ready,
    /// A removal began; repeating `RemoveAppInstallation` completes it.
    Removing,
}

/// An installation the engine made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationRecord {
    pub version: u32,
    pub id: String,
    pub app: String,
    pub tenant: String,
    pub domain: String,
    /// Below the site's document root ("" = the root).
    pub path: String,
    /// Relative to the home (document root + path), as it was resolved.
    pub dir: String,
    pub state: InstallationState,
    /// The job created the folder (removal deletes it), or it existed empty
    /// (removal empties it).
    pub created_dir: bool,
    pub database: String,
    pub db_user: String,
    pub admin_user: String,
    pub admin_email: String,
    #[serde(default)]
    pub site_title: String,
    pub locale: String,
    pub url: String,
    /// As installed; the list reads the current one from the files.
    pub app_version: String,
    pub auto_updates: bool,
    /// The top-level names the installation put into its folder (what a
    /// removal deletes).
    pub entries: Vec<String>,
    pub job: String,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Running,
    /// Failed; what it created is being removed.
    CleaningUp,
    Succeeded,
    Failed,
}

/// Where a job stands, and what it has created — each field written before
/// the thing it names is created, so a rollback removes exactly that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub version: u32,
    pub id: String,
    pub tenant: String,
    pub app: String,
    pub domain: String,
    pub path: String,
    pub installation: String,
    pub state: JobState,
    pub step: String,
    pub percent: u32,
    /// FAILED: the stable code.
    pub code: String,
    pub message: String,
    pub admin_user: String,
    pub url: String,
    pub app_version: String,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    /// The folder relative to the home, and whether the job creates it.
    pub dir: String,
    pub create_dir: bool,
    /// The worker may have placed files (staging folder or the release).
    pub files_touched: bool,
    /// The names it placed, once it said so (empty: unknown, so a rollback
    /// empties the folder the job held).
    #[serde(default)]
    pub entries: Vec<String>,
    /// Database and user names the job claimed (empty: none yet).
    pub database: String,
    pub db_user: String,
    /// SHA-1 of the release that was installed.
    pub release_sha1: String,
    /// Why the engine stopped the job (suspension), if it did.
    #[serde(default)]
    pub stopped: String,
    /// The administrator password was handed out.
    #[serde(default)]
    pub password_returned: bool,
}

#[derive(Debug, Clone)]
pub struct AppStore {
    installations: PathBuf,
    jobs: PathBuf,
}

impl AppStore {
    pub fn new(cfg: &Config) -> Self {
        let base = cfg.state_dir.join("apps");
        Self {
            installations: base.join("installations"),
            jobs: base.join("jobs"),
        }
    }

    pub fn init(&self) -> Result<()> {
        if let Some(parent) = self.jobs.parent() {
            fsutil::ensure_dir(parent, DIR_MODE)?;
        }
        fsutil::ensure_dir(&self.installations, DIR_MODE)?;
        fsutil::ensure_dir(&self.jobs, DIR_MODE)
    }

    fn installation_path(&self, id: &InstallationId) -> PathBuf {
        self.installations.join(format!("{id}.json"))
    }

    fn job_path(&self, id: &AppJobId) -> PathBuf {
        self.jobs.join(format!("{id}.json"))
    }

    /// Root-only standard input of a job's unit (`<job>.<what>`): the
    /// worker's request or the installer script. Holds secrets while it exists.
    pub fn secret_path(&self, id: &AppJobId, what: &str) -> PathBuf {
        self.jobs.join(format!("{id}.{what}"))
    }

    /// Every secret file left in the jobs directory (a crash leaves them).
    pub fn secret_files(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for name in fsutil::list_entry_names(&self.jobs)? {
            let record = std::path::Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            if !record {
                out.push(self.jobs.join(name));
            }
        }
        Ok(out)
    }

    pub fn load_installation(&self, id: &InstallationId) -> Result<Option<InstallationRecord>> {
        load(&self.installation_path(id))
    }

    pub fn save_installation(&self, rec: &InstallationRecord) -> Result<()> {
        let id = InstallationId::parse(&rec.id)?;
        Username::parse_field(&rec.tenant, "tenant")?;
        save(&self.installation_path(&id), rec)
    }

    pub fn delete_installation(&self, id: &InstallationId) -> Result<bool> {
        fsutil::remove_if_exists(&self.installation_path(id))
    }

    pub fn list_installations(&self) -> Result<Vec<InstallationRecord>> {
        list(&self.installations)
    }

    pub fn load_job(&self, id: &AppJobId) -> Result<Option<JobRecord>> {
        load(&self.job_path(id))
    }

    pub fn save_job(&self, rec: &JobRecord) -> Result<()> {
        let id = AppJobId::parse(&rec.id)?;
        Username::parse_field(&rec.tenant, "tenant")?;
        save(&self.job_path(&id), rec)
    }

    /// The record and any secret file of the job.
    pub fn delete_job(&self, id: &AppJobId) -> Result<bool> {
        for what in super::SECRET_KINDS {
            fsutil::remove_if_exists(&self.secret_path(id, what))?;
        }
        fsutil::remove_if_exists(&self.job_path(id))
    }

    /// Every job, oldest first (ids are creation times).
    pub fn list_jobs(&self) -> Result<Vec<JobRecord>> {
        let mut jobs: Vec<JobRecord> = list(&self.jobs)?;
        jobs.sort_by(|a, b| a.id.len().cmp(&b.id.len()).then(a.id.cmp(&b.id)));
        Ok(jobs)
    }
}
