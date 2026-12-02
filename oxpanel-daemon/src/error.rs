//! The daemon's single error type and its mapping onto gRPC status codes.
//!
//! Every fallible operation in the crate returns [`Error`]. Internal details
//! (paths, command output, OS error text) are logged by the server layer and
//! deliberately *not* echoed back to the client except where the client needs
//! them to act (validation errors, `nginx -t` output).

use std::path::PathBuf;

use tonic::Status;

/// Convenience alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The tenant still has mail domains (removed explicitly, or by a
    /// cascading deletion).
    #[error("tenant '{0}' still has mailboxes or forwarders; delete them first, or delete the tenant with everything it has")]
    TenantHasMailDomains(String),

    /// An email request that cannot be done; the message starts with the
    /// code (see [`MailCode`]), which clients rely on.
    #[error("{}: {detail}", code.as_str())]
    Mail { code: MailCode, detail: String },

    /// A web-tools request (redirects, error pages, protected folders, IP
    /// blocker) that cannot be done; the message starts with the code (see
    /// [`WebCode`]).
    #[error("{}: {detail}", code.as_str())]
    Web { code: WebCode, detail: String },
    /// A database-browser request that cannot be done; the message starts
    /// with the code (see [`DbBrowserCode`]).
    #[error("{}: {detail}", code.as_str())]
    DbBrowser { code: DbBrowserCode, detail: String },
    /// An apps-installer request that cannot be done; the message starts
    /// with the code (see [`AppCode`]), which clients rely on.
    #[error("{}: {detail}", code.as_str())]
    App { code: AppCode, detail: String },

    /// A request field failed validation. Safe to return verbatim.
    #[error("invalid {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },

    #[error("tenant '{0}' already exists")]
    TenantExists(String),

    /// A tenant with this name exists but its recorded specification differs
    /// from the request, so the request cannot be treated as an idempotent replay.
    #[error("tenant '{0}' already exists with a different specification")]
    SpecMismatch(String),

    #[error("tenant '{0}' not found")]
    TenantNotFound(String),

    /// A POSIX user with this name exists but OxPanel did not create it.
    /// The daemon never modifies or deletes users it does not manage.
    #[error("user '{0}' exists but is not managed by OxPanel")]
    NotManaged(String),

    /// The tenant record exists but the tenant is still provisioning or being deleted.
    #[error("tenant '{0}' is not ready")]
    TenantNotReady(String),

    #[error("tenant '{0}' still owns virtual hosts; remove them first")]
    TenantHasVHosts(String),

    #[error("no free UID in range {min}..={max}")]
    UidExhausted { min: u32, max: u32 },

    #[error("virtual host '{0}' not found")]
    VHostNotFound(String),

    #[error("virtual host '{domain}' is owned by tenant '{owner}'")]
    VHostOwnedByOther { domain: String, owner: String },

    /// `nginx -t` rejected the generated configuration. The output is returned
    /// to the caller because it is needed to diagnose the problem.
    #[error("nginx rejected the configuration: {0}")]
    NginxInvalid(String),

    /// A virtual host asked for PHP but PHP-FPM is not installed.
    #[error("PHP is not installed on this host (install php-fpm)")]
    PhpUnavailable,

    /// A virtual host asked for an application runtime that is not installed.
    #[error("{0} is not installed on this host")]
    RuntimeUnavailable(&'static str),

    /// SELinux is enforcing but OxPanel's policy module is not loaded.
    #[error("the OxPanel SELinux module is not installed; run: semodule -i /usr/share/oxpanel/selinux/oxpanel.cil")]
    AppPolicyMissing,

    /// The runtime is installed but older than OxPanel supports.
    #[error("{runtime} {found} is installed, but version {minimum} or newer is required (dnf module switch-to nodejs:{minimum})")]
    RuntimeTooOld {
        runtime: &'static str,
        found: String,
        minimum: u32,
    },

    /// The operation needs an application and the virtual host runs none.
    #[error("virtual host '{0}' does not run an application")]
    NoApp(String),

    /// The certificate or key offered for a virtual host cannot be used.
    /// Never carries key material.
    #[error("certificate rejected: {0}")]
    CertificateInvalid(String),

    /// Certificates need OpenSSL, which is not installed.
    #[error("OpenSSL is not installed on this host (install openssl)")]
    TlsUnavailable,

    /// The host is not set up for requesting certificates.
    #[error("ACME is not available on this host: {0}")]
    AcmeUnavailable(String),
    /// SFTP access cannot be given on this host as it is; the text says why.
    #[error("SFTP is not available on this host: {0}")]
    SftpUnavailable(String),

    #[error("tenant '{tenant}' has no SSH key with fingerprint {fingerprint}")]
    SftpKeyNotFound { tenant: String, fingerprint: String },

    #[error("tenant '{0}' already has the maximum number of SSH keys ({max})", max = crate::validate::MAX_SFTP_KEYS)]
    TooManySftpKeys(String),

    /// A disk limit was requested but the kernel would not enforce it; the
    /// text tells the operator what to change on the host.
    #[error("disk quotas are not available: {0}")]
    DiskQuotaUnavailable(String),
    /// MariaDB is not installed, not running, not reachable or not usable.
    #[error("databases are not available on this host: {0}")]
    DbUnavailable(String),

    /// No record of this database or database user.
    #[error("{kind} '{name}' not found")]
    DbObjectNotFound { kind: &'static str, name: String },

    /// It exists on the MariaDB server but OxPanel did not create it.
    #[error("{kind} '{name}' exists on the MariaDB server but is not managed by OxPanel")]
    DbNotManaged { kind: &'static str, name: String },

    /// The record exists but the object cannot be used as it is.
    #[error("{kind} '{name}' {reason}")]
    DbObjectUnusable {
        kind: &'static str,
        name: String,
        reason: &'static str,
    },

    #[error("tenant '{tenant}' already has the maximum of {max} {kind}s")]
    DbLimitReached {
        tenant: String,
        kind: &'static str,
        max: u32,
    },

    #[error("tenant '{0}' still owns databases, database users or deleted databases in its trash; delete or purge them first")]
    TenantHasDatabases(String),

    /// Moving a database to the trash would make the tenant's trash larger
    /// than its cap.
    #[error("the database trash of tenant '{tenant}' may hold {cap} bytes; it holds {held} and this database has {size}. Empty older trash first (purge one or all deleted databases), then delete again")]
    DbTrashFull {
        tenant: String,
        held: u64,
        size: u64,
        cap: u64,
    },

    #[error("deleted database '{id}' of tenant '{tenant}' not found in the trash")]
    TrashNotFound { tenant: String, id: String },

    #[error("backup '{id}' of tenant '{tenant}' not found")]
    BackupNotFound { tenant: String, id: String },

    /// The backup exists but is still being written.
    #[error("backup '{0}' is not complete yet")]
    BackupNotReady(String),

    /// A file of a sealed backup is missing or no longer what its record
    /// says (size, kind of file): it is not handed out.
    #[error("file '{member}' of backup '{id}' no longer matches its record")]
    BackupMemberChanged { id: String, member: String },

    #[error("job '{0}' not found")]
    JobNotFound(String),

    /// A backup or restore of this tenant is in flight; one at a time.
    #[error("job '{job}' is still running for tenant '{tenant}'; wait for it to finish")]
    JobRunning { tenant: String, job: String },

    #[error("too many backup or restore jobs are running on this host; try again later")]
    TooManyJobs,

    /// Not enough room on the backup file system for a backup of this home.
    #[error("not enough free space for this backup: it may need {needed} bytes and {reserve} bytes must stay free, but only {free} are available")]
    BackupNoSpace {
        needed: u64,
        reserve: u64,
        free: u64,
    },

    #[error("tenant '{0}' still has backups; delete them or mark them retained first")]
    TenantHasBackups(String),

    /// The file manager's worker refused or failed an operation. The
    /// message names only paths relative to the tenant's home, as the
    /// caller gave them.
    #[error("{message}")]
    FileRefused {
        fault: crate::files_worker::Fault,
        message: String,
    },

    /// A suspended tenant's files can be read, not changed.
    #[error("tenant '{0}' is suspended; its files can be read but not changed")]
    TenantSuspended(String),

    #[error("a file job ('{job}') is still running for tenant '{tenant}'; wait for it to finish")]
    FileJobRunning { tenant: String, job: String },

    #[error("too many file jobs are running on this host; try again later")]
    TooManyFileJobs,

    #[error("no upload '{0}' in progress")]
    UploadNotFound(String),

    #[error("tenant '{0}' already has the maximum number of uploads in progress")]
    TooManyUploads(String),
    /// No record of this scheduled task.
    #[error("tenant '{tenant}' has no scheduled task '{name}'")]
    TaskNotFound { tenant: String, name: String },

    #[error("tenant '{tenant}' already has the maximum of {max} scheduled tasks")]
    TaskLimitReached { tenant: String, max: u32 },
    /// Engine 0.5.0: no room for another task on the minute.
    #[error("tenant '{tenant}' may have {max} tasks on the minute (SetTenantTaskLimits)")]
    MinuteTaskLimitReached { tenant: String, max: u32 },
    /// Engine 0.5.0: the allowance cannot go below what the tenant has.
    #[error("tenant '{tenant}' has {have} tasks on the minute; change or delete them first")]
    MinuteTasksInUse { tenant: String, have: usize },

    /// PHP settings were sent for a site that does not run PHP.
    #[error("virtual host '{0}' does not run PHP; enable PHP first")]
    PhpNotEnabled(String),
    /// DNS hosting is off, or the DNS server or public suffix list is missing.
    #[error("DNS hosting is not available on this host: {0}")]
    DnsUnavailable(String),

    #[error("DNS zone '{0}' not found")]
    DnsZoneNotFound(String),

    #[error("zone '{zone}' has no record with id {id}")]
    DnsRecordNotFound { zone: String, id: u64 },

    /// The request conflicts with what exists (zones of other tenants,
    /// protected records, a published DS record, a suspended tenant).
    #[error("{0}")]
    DnsConflict(String),

    #[error("{0}")]
    DnsLimitReached(String),

    /// The DNS server's own checker rejected the zone; its output says why.
    #[error("the DNS server rejected the zone: {0}")]
    DnsZoneRejected(String),

    #[error("tenant '{0}' still owns DNS zones; delete them first")]
    TenantHasDnsZones(String),

    #[error("{program} exited with {status}")]
    CommandFailed {
        program: String,
        status: String,
        stderr: String,
    },

    #[error("{program} did not finish within {secs}s")]
    CommandTimeout { program: String, secs: u64 },

    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{op}: {source}")]
    Sys {
        op: &'static str,
        #[source]
        source: nix::Error,
    },

    #[error("corrupt record {path}: {reason}")]
    CorruptRecord { path: PathBuf, reason: String },

    #[error("peer is not authorised to use this API")]
    Unauthorised,

    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Shorthand for an I/O error tagged with the operation and path.
    pub fn io(op: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            op,
            path: path.into(),
            source,
        }
    }

    /// Shorthand for a validation failure.
    pub fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            field,
            reason: reason.into(),
        }
    }

    /// True when the error is the caller's fault (safe to return in full).
    pub fn is_client_error(&self) -> bool {
        matches!(
            self,
            Self::InvalidInput { .. }
                | Self::TenantExists(_)
                | Self::SpecMismatch(_)
                | Self::TenantNotFound(_)
                | Self::NotManaged(_)
                | Self::TenantNotReady(_)
                | Self::TenantHasVHosts(_)
                | Self::UidExhausted { .. }
                | Self::VHostNotFound(_)
                | Self::VHostOwnedByOther { .. }
                | Self::NginxInvalid(_)
                | Self::PhpUnavailable
                | Self::RuntimeUnavailable(_)
                | Self::NoApp(_)
                | Self::RuntimeTooOld { .. }
                | Self::AppPolicyMissing
                | Self::Unauthorised
                | Self::CertificateInvalid(_)
                | Self::TlsUnavailable
                | Self::AcmeUnavailable(_)
                | Self::SftpUnavailable(_)
                | Self::SftpKeyNotFound { .. }
                | Self::TooManySftpKeys(_)
                | Self::DiskQuotaUnavailable(_)
                | Self::DbUnavailable(_)
                | Self::DbObjectNotFound { .. }
                | Self::DbNotManaged { .. }
                | Self::DbObjectUnusable { .. }
                | Self::DbLimitReached { .. }
                | Self::TenantHasDatabases(_)
                | Self::DbTrashFull { .. }
                | Self::TrashNotFound { .. }
                | Self::BackupNotFound { .. }
                | Self::BackupNotReady(_)
                | Self::BackupMemberChanged { .. }
                | Self::JobNotFound(_)
                | Self::JobRunning { .. }
                | Self::TooManyJobs
                | Self::BackupNoSpace { .. }
                | Self::TenantHasBackups(_)
                | Self::FileRefused { .. }
                | Self::TenantSuspended(_)
                | Self::FileJobRunning { .. }
                | Self::TooManyFileJobs
                | Self::UploadNotFound(_)
                | Self::TooManyUploads(_)
                | Self::TaskNotFound { .. }
                | Self::TaskLimitReached { .. }
                | Self::MinuteTaskLimitReached { .. }
                | Self::MinuteTasksInUse { .. }
                | Self::PhpNotEnabled(_)
                | Self::DnsUnavailable(_)
                | Self::DnsZoneNotFound(_)
                | Self::DnsRecordNotFound { .. }
                | Self::DnsConflict(_)
                | Self::DnsLimitReached(_)
                | Self::DnsZoneRejected(_)
                | Self::TenantHasDnsZones(_)
                | Self::Mail { .. }
                | Self::TenantHasMailDomains(_)
                | Self::Web { .. }
                | Self::DbBrowser { .. }
                | Self::App { .. }
        )
    }
}

impl From<Error> for Status {
    fn from(err: Error) -> Self {
        let message = if err.is_client_error() {
            err.to_string()
        } else {
            // Operational details stay in the daemon journal.
            "internal error; see the oxpanel-daemon journal".to_owned()
        };
        match err {
            Error::InvalidInput { .. }
            | Error::CertificateInvalid(_)
            | Error::DnsZoneRejected(_) => Status::invalid_argument(message),
            Error::TlsUnavailable | Error::AcmeUnavailable(_) => {
                Status::failed_precondition(message)
            }
            Error::TenantExists(_) | Error::SpecMismatch(_) => Status::already_exists(message),
            Error::TenantNotFound(_)
            | Error::TaskNotFound { .. }
            | Error::VHostNotFound(_)
            | Error::SftpKeyNotFound { .. }
            | Error::DbObjectNotFound { .. }
            | Error::BackupNotFound { .. }
            | Error::TrashNotFound { .. }
            | Error::UploadNotFound(_)
            | Error::JobNotFound(_) => Status::not_found(message),
            Error::NotManaged(_)
            | Error::TenantNotReady(_)
            | Error::TenantHasVHosts(_)
            | Error::VHostOwnedByOther { .. }
            | Error::PhpUnavailable
            | Error::RuntimeUnavailable(_)
            | Error::NoApp(_)
            | Error::RuntimeTooOld { .. }
            | Error::AppPolicyMissing
            | Error::SftpUnavailable(_)
            | Error::DiskQuotaUnavailable(_)
            | Error::DbUnavailable(_)
            | Error::DbNotManaged { .. }
            | Error::DbObjectUnusable { .. }
            | Error::TenantHasDatabases(_)
            | Error::DbTrashFull { .. }
            | Error::BackupNotReady(_)
            | Error::BackupMemberChanged { .. }
            | Error::JobRunning { .. }
            | Error::TenantHasBackups(_)
            | Error::TenantSuspended(_)
            | Error::FileJobRunning { .. }
            | Error::PhpNotEnabled(_)
            | Error::NginxInvalid(_)
            | Error::DnsUnavailable(_)
            | Error::DnsConflict(_)
            | Error::TenantHasDnsZones(_)
            | Error::TenantHasMailDomains(_)
            | Error::MinuteTasksInUse { .. } => Status::failed_precondition(message),
            Error::DnsZoneNotFound(_) | Error::DnsRecordNotFound { .. } => {
                Status::not_found(message)
            }
            Error::DnsLimitReached(_)
            | Error::UidExhausted { .. }
            | Error::TooManySftpKeys(_)
            | Error::DbLimitReached { .. }
            | Error::TooManyJobs
            | Error::TooManyFileJobs
            | Error::TooManyUploads(_)
            | Error::TaskLimitReached { .. }
            | Error::MinuteTaskLimitReached { .. }
            | Error::BackupNoSpace { .. } => Status::resource_exhausted(message),
            Error::Mail { code, .. } => code.status(message),
            Error::Web { code, .. } => code.status(message),
            Error::DbBrowser { code, .. } => code.status(message),
            Error::App { code, .. } => code.status(message),
            Error::Unauthorised => Status::permission_denied(message),
            Error::FileRefused { fault, .. } => file_status(fault, message),
            Error::CommandTimeout { .. } => Status::deadline_exceeded(message),
            Error::CommandFailed { .. }
            | Error::Io { .. }
            | Error::Sys { .. }
            | Error::CorruptRecord { .. }
            | Error::Internal(_) => Status::internal(message),
        }
    }
}

/// The stable codes of email refusals: the first word of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailCode {
    /// The mail component is not installed or not switched on.
    Unavailable,
    /// The domain is not a local mail domain (its mode is external or off).
    DomainNotLocal,
    /// The account has no mail domain of this name.
    DomainNotFound,
    /// The account does not hold this name (no site, no DNS zone), or another account does.
    DomainNotOwned,
    MailboxExists,
    MailboxNotFound,
    ForwarderNotFound,
    MailboxLimitReached,
    MailboxQuotaAboveLimit,
    /// A mailbox and a forwarder (without `keep_copy`) would share the address.
    AddressInUse,
    ForwardLoop,
    TooManyDestinations,
    WeakPassword,
    /// A message in the queue that is not there (any more).
    QueuedMailNotFound,
    /// The account is suspended: its email cannot be changed.
    AccountSuspended,
}

impl MailCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "mail_unavailable",
            Self::DomainNotLocal => "mail_domain_not_local",
            Self::DomainNotFound => "mail_domain_not_found",
            Self::DomainNotOwned => "mail_domain_not_owned",
            Self::MailboxExists => "mailbox_exists",
            Self::MailboxNotFound => "mailbox_not_found",
            Self::ForwarderNotFound => "forwarder_not_found",
            Self::MailboxLimitReached => "mailbox_limit_reached",
            Self::MailboxQuotaAboveLimit => "mailbox_quota_above_limit",
            Self::AddressInUse => "address_in_use",
            Self::ForwardLoop => "forward_loop",
            Self::TooManyDestinations => "too_many_destinations",
            Self::WeakPassword => "weak_password",
            Self::QueuedMailNotFound => "queued_mail_not_found",
            Self::AccountSuspended => "account_suspended",
        }
    }

    fn status(self, message: String) -> Status {
        match self {
            Self::Unavailable
            | Self::DomainNotLocal
            | Self::DomainNotOwned
            | Self::AccountSuspended => Status::failed_precondition(message),
            Self::DomainNotFound
            | Self::MailboxNotFound
            | Self::ForwarderNotFound
            | Self::QueuedMailNotFound => Status::not_found(message),
            Self::MailboxExists | Self::AddressInUse => Status::already_exists(message),
            Self::MailboxLimitReached => Status::resource_exhausted(message),
            Self::MailboxQuotaAboveLimit
            | Self::ForwardLoop
            | Self::TooManyDestinations
            | Self::WeakPassword => Status::invalid_argument(message),
        }
    }
}

impl Error {
    /// An email refusal with its stable code.
    pub fn mail(code: MailCode, detail: impl Into<String>) -> Self {
        Self::Mail {
            code,
            detail: detail.into(),
        }
    }
}

/// The stable codes of web-tools refusals (engine 0.4.0): the first word of
/// the message, as for [`MailCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebCode {
    /// The account is suspended: its sites cannot be changed (same string as
    /// email's).
    AccountSuspended,
    /// A per-site limit (redirects, folders, users, IP entries) is reached.
    LimitReached,
    /// A path under the ACME challenge path or the internal error-page path.
    ReservedPath,
    /// Two redirects with the same source.
    RedirectDuplicateSource,
    /// The redirect (or a chain of the site's redirects) leads back to itself.
    RedirectLoop,
    /// The target is a name the engine serves for something else.
    RedirectReservedTarget,
    /// A whole-site redirect together with other redirects or protected folders.
    SiteRedirectExclusive,
    /// A redirect source overlaps a protected folder (or the whole site is protected).
    OverlapsProtectedFolder,
    FolderNotFound,
    FolderUserNotFound,
    /// The same address or network twice in the list.
    IpDuplicate,
    /// `0.0.0.0/0` or `::/0` without `block_everyone`.
    BlockEveryoneUnconfirmed,
    /// Not a code an error page can be set for.
    ErrorPageCodeUnsupported,
    ErrorPageTooLarge,
    WeakPassword,
    /// Engine 0.5.0: the same path twice in a list of folders or blocked paths.
    DuplicatePath,
    /// Engine 0.5.0: a path of one tool would take requests away from
    /// another's (an application folder below a protected or blocked folder,
    /// a redirect or protected folder at or below a blocked folder, ...).
    PathConflict,
}

impl WebCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccountSuspended => "account_suspended",
            Self::LimitReached => "web_limit_reached",
            Self::ReservedPath => "reserved_path",
            Self::RedirectDuplicateSource => "redirect_duplicate_source",
            Self::RedirectLoop => "redirect_loop",
            Self::RedirectReservedTarget => "redirect_reserved_target",
            Self::SiteRedirectExclusive => "site_redirect_exclusive",
            Self::OverlapsProtectedFolder => "overlaps_protected_folder",
            Self::FolderNotFound => "folder_not_found",
            Self::FolderUserNotFound => "folder_user_not_found",
            Self::IpDuplicate => "ip_duplicate",
            Self::BlockEveryoneUnconfirmed => "block_everyone_unconfirmed",
            Self::ErrorPageCodeUnsupported => "error_page_code_unsupported",
            Self::ErrorPageTooLarge => "error_page_too_large",
            Self::WeakPassword => "weak_password",
            Self::DuplicatePath => "duplicate_path",
            Self::PathConflict => "path_conflict",
        }
    }

    /// Every code, for the contract test.
    pub const ALL: [Self; 17] = [
        Self::AccountSuspended,
        Self::LimitReached,
        Self::ReservedPath,
        Self::RedirectDuplicateSource,
        Self::RedirectLoop,
        Self::RedirectReservedTarget,
        Self::SiteRedirectExclusive,
        Self::OverlapsProtectedFolder,
        Self::FolderNotFound,
        Self::FolderUserNotFound,
        Self::IpDuplicate,
        Self::BlockEveryoneUnconfirmed,
        Self::ErrorPageCodeUnsupported,
        Self::ErrorPageTooLarge,
        Self::WeakPassword,
        Self::DuplicatePath,
        Self::PathConflict,
    ];

    pub(crate) fn status(self, message: String) -> Status {
        match self {
            Self::AccountSuspended
            | Self::OverlapsProtectedFolder
            | Self::SiteRedirectExclusive
            | Self::PathConflict => Status::failed_precondition(message),
            Self::LimitReached => Status::resource_exhausted(message),
            Self::FolderNotFound | Self::FolderUserNotFound => Status::not_found(message),
            Self::ReservedPath
            | Self::RedirectDuplicateSource
            | Self::RedirectLoop
            | Self::RedirectReservedTarget
            | Self::IpDuplicate
            | Self::BlockEveryoneUnconfirmed
            | Self::ErrorPageCodeUnsupported
            | Self::ErrorPageTooLarge
            | Self::WeakPassword
            | Self::DuplicatePath => Status::invalid_argument(message),
        }
    }
}

/// The stable codes of database-browser refusals: the first word of the
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbBrowserCode {
    /// The component is off, not installed, its name taken by something
    /// else, or it is waiting for its certificate.
    Unavailable,
    /// MariaDB is not installed, not running or does not let root in.
    DatabaseServerUnavailable,
    /// The account has no database to browse.
    NoDatabases,
    /// The account is suspended.
    AccountSuspended,
    /// The account has as many live sessions as it may.
    SessionLimitReached,
    /// No such session of the account.
    SessionNotFound,
}

impl DbBrowserCode {
    pub const ALL: [Self; 6] = [
        Self::Unavailable,
        Self::DatabaseServerUnavailable,
        Self::NoDatabases,
        Self::AccountSuspended,
        Self::SessionLimitReached,
        Self::SessionNotFound,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "db_browser_unavailable",
            Self::DatabaseServerUnavailable => "database_server_unavailable",
            Self::NoDatabases => "no_databases",
            Self::AccountSuspended => "account_suspended",
            Self::SessionLimitReached => "session_limit_reached",
            Self::SessionNotFound => "session_not_found",
        }
    }

    pub fn status(self, message: String) -> Status {
        match self {
            Self::Unavailable
            | Self::DatabaseServerUnavailable
            | Self::NoDatabases
            | Self::AccountSuspended => Status::failed_precondition(message),
            Self::SessionLimitReached => Status::resource_exhausted(message),
            Self::SessionNotFound => Status::not_found(message),
        }
    }
}

// --- Tier 1: one-click apps (engine 0.4.0) ---

/// Why an apps-installer request is refused. The string is the message's
/// prefix (`code: detail`); panels tell refusals apart by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppCode {
    /// php-cli, curl, MariaDB, the download account or its directories are missing.
    Unavailable,
    /// No such application in the catalogue.
    AppNotFound,
    InstallationNotFound,
    JobNotFound,
    /// The site is not the account's PHP site (PHP off, or an application site).
    SiteNotPhp,
    /// The folder is not empty.
    TargetNotEmpty,
    /// The folder, or a folder on the way, is a symbolic link.
    TargetSymlink,
    /// The folder is a file.
    TargetNotDirectory,
    /// The folder's parent does not exist.
    TargetMissing,
    /// Another installation is at, above or below the folder.
    TargetInUse,
    InstallationLimitReached,
    /// No database or database user can be added to the account.
    DatabaseLimitReached,
    /// Another app job of the account is running.
    JobRunning,
    /// Too many app jobs on the host.
    TooManyJobs,
    /// The account is suspended: its applications cannot be changed.
    AccountSuspended,
    /// The installation is being installed or removed.
    InstallationBusy,
    /// The administrator named in the record no longer exists.
    AdminUserNotFound,
    /// The application's own script failed (detail says how).
    ScriptFailed,
}

impl AppCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "app_unavailable",
            Self::AppNotFound => "app_not_found",
            Self::InstallationNotFound => "installation_not_found",
            Self::JobNotFound => "app_job_not_found",
            Self::SiteNotPhp => "site_not_php",
            Self::TargetNotEmpty => "target_not_empty",
            Self::TargetSymlink => "target_symlink",
            Self::TargetNotDirectory => "target_not_directory",
            Self::TargetMissing => "target_missing",
            Self::TargetInUse => "target_in_use",
            Self::InstallationLimitReached => "installation_limit_reached",
            Self::DatabaseLimitReached => "database_limit_reached",
            Self::JobRunning => "app_job_running",
            Self::TooManyJobs => "too_many_app_jobs",
            Self::AccountSuspended => "account_suspended",
            Self::InstallationBusy => "installation_busy",
            Self::AdminUserNotFound => "admin_user_not_found",
            Self::ScriptFailed => "app_script_failed",
        }
    }

    /// Every code, for tests and the contract.
    pub const ALL: [Self; 18] = [
        Self::Unavailable,
        Self::AppNotFound,
        Self::InstallationNotFound,
        Self::JobNotFound,
        Self::SiteNotPhp,
        Self::TargetNotEmpty,
        Self::TargetSymlink,
        Self::TargetNotDirectory,
        Self::TargetMissing,
        Self::TargetInUse,
        Self::InstallationLimitReached,
        Self::DatabaseLimitReached,
        Self::JobRunning,
        Self::TooManyJobs,
        Self::AccountSuspended,
        Self::InstallationBusy,
        Self::AdminUserNotFound,
        Self::ScriptFailed,
    ];

    pub fn status(self, message: String) -> Status {
        match self {
            Self::AppNotFound | Self::InstallationNotFound | Self::JobNotFound => {
                Status::not_found(message)
            }
            Self::TargetInUse => Status::already_exists(message),
            Self::InstallationLimitReached | Self::DatabaseLimitReached | Self::TooManyJobs => {
                Status::resource_exhausted(message)
            }
            Self::Unavailable
            | Self::SiteNotPhp
            | Self::TargetNotEmpty
            | Self::TargetSymlink
            | Self::TargetNotDirectory
            | Self::TargetMissing
            | Self::JobRunning
            | Self::AccountSuspended
            | Self::InstallationBusy
            | Self::AdminUserNotFound
            | Self::ScriptFailed => Status::failed_precondition(message),
        }
    }
}

impl Error {
    /// A web-tools refusal with its stable code.
    pub fn web(code: WebCode, detail: impl Into<String>) -> Self {
        Self::Web {
            code,
            detail: detail.into(),
        }
    }

    /// A database-browser refusal with its stable code.
    pub fn db_browser(code: DbBrowserCode, detail: impl Into<String>) -> Self {
        Self::DbBrowser {
            code,
            detail: detail.into(),
        }
    }

    /// An apps-installer refusal with its stable code.
    pub fn app(code: AppCode, detail: impl Into<String>) -> Self {
        Self::App {
            code,
            detail: detail.into(),
        }
    }
}

/// The status of a file-manager refusal.
fn file_status(fault: crate::files_worker::Fault, message: String) -> Status {
    use crate::files_worker::Fault;
    match fault {
        Fault::NotFound => Status::not_found(message),
        Fault::Exists => Status::already_exists(message),
        Fault::PermissionDenied => Status::permission_denied(message),
        Fault::QuotaExceeded | Fault::TooLarge => Status::resource_exhausted(message),
        Fault::Invalid => Status::invalid_argument(message),
        Fault::NotADirectory
        | Fault::IsADirectory
        | Fault::NotEmpty
        | Fault::OutsideHome
        | Fault::NotRegular
        | Fault::Protected => Status::failed_precondition(message),
        Fault::Failed => Status::internal(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    #[test]
    fn client_errors_keep_their_message() {
        let s: Status = Error::invalid("username", "too short").into();
        assert_eq!(s.code(), Code::InvalidArgument);
        assert_eq!(s.message(), "invalid username: too short");
    }

    #[test]
    fn internal_errors_are_redacted() {
        let s: Status = Error::io(
            "write",
            "/etc/nginx/oxpanel.d/secret.conf",
            std::io::Error::other("disk on fire"),
        )
        .into();
        assert_eq!(s.code(), Code::Internal);
        assert!(!s.message().contains("secret"));
        assert!(!s.message().contains("disk"));
    }

    #[test]
    fn web_codes_are_prefixes_with_their_status() {
        let expect = |c: WebCode| match c {
            WebCode::AccountSuspended
            | WebCode::OverlapsProtectedFolder
            | WebCode::SiteRedirectExclusive
            | WebCode::PathConflict => Code::FailedPrecondition,
            WebCode::LimitReached => Code::ResourceExhausted,
            WebCode::FolderNotFound | WebCode::FolderUserNotFound => Code::NotFound,
            _ => Code::InvalidArgument,
        };
        let mut seen = std::collections::BTreeSet::new();
        for c in WebCode::ALL {
            assert!(seen.insert(c.as_str()), "{} twice", c.as_str());
            let s: Status = Error::web(c, "why").into();
            assert_eq!(s.code(), expect(c), "{}", c.as_str());
            assert_eq!(s.message(), format!("{}: why", c.as_str()));
        }
        // The same string as email's, so a panel handles both alike.
        assert_eq!(
            WebCode::AccountSuspended.as_str(),
            MailCode::AccountSuspended.as_str()
        );
        assert_eq!(
            WebCode::WeakPassword.as_str(),
            MailCode::WeakPassword.as_str()
        );
    }

    #[test]
    fn db_browser_codes_prefix_the_message_and_map_to_their_status() {
        let expected = [
            ("db_browser_unavailable", Code::FailedPrecondition),
            ("database_server_unavailable", Code::FailedPrecondition),
            ("no_databases", Code::FailedPrecondition),
            ("account_suspended", Code::FailedPrecondition),
            ("session_limit_reached", Code::ResourceExhausted),
            ("session_not_found", Code::NotFound),
        ];
        assert_eq!(DbBrowserCode::ALL.len(), expected.len());
        for (code, (text, status)) in DbBrowserCode::ALL.into_iter().zip(expected) {
            assert_eq!(code.as_str(), text);
            let s: Status = Error::db_browser(code, "detail").into();
            assert_eq!(s.code(), status, "{text}");
            assert_eq!(s.message(), format!("{text}: detail"));
        }
        // The same string as email's refusal of a suspended account.
        assert_eq!(
            DbBrowserCode::AccountSuspended.as_str(),
            MailCode::AccountSuspended.as_str()
        );
    }

    #[test]
    fn app_codes_are_prefixes_and_map_to_their_status() {
        use std::collections::BTreeSet;
        let expected = |c: AppCode| match c {
            AppCode::AppNotFound | AppCode::InstallationNotFound | AppCode::JobNotFound => {
                Code::NotFound
            }
            AppCode::TargetInUse => Code::AlreadyExists,
            AppCode::InstallationLimitReached
            | AppCode::DatabaseLimitReached
            | AppCode::TooManyJobs => Code::ResourceExhausted,
            _ => Code::FailedPrecondition,
        };
        let mut seen = BTreeSet::new();
        for code in AppCode::ALL {
            assert!(seen.insert(code.as_str()), "duplicate {}", code.as_str());
            let s: Status = Error::app(code, "detail").into();
            assert_eq!(s.code(), expected(code), "{}", code.as_str());
            assert_eq!(s.message(), format!("{}: detail", code.as_str()));
        }
        // The same string as email's, as the brief asks.
        assert_eq!(
            AppCode::AccountSuspended.as_str(),
            MailCode::AccountSuspended.as_str()
        );
    }

    #[test]
    fn code_mapping() {
        let cases: Vec<(Error, Code)> = vec![
            (Error::TenantExists("a".into()), Code::AlreadyExists),
            (Error::SpecMismatch("a".into()), Code::AlreadyExists),
            (Error::TenantNotFound("a".into()), Code::NotFound),
            (Error::VHostNotFound("a".into()), Code::NotFound),
            (Error::NotManaged("root".into()), Code::FailedPrecondition),
            (Error::TenantNotReady("a".into()), Code::FailedPrecondition),
            (Error::TenantHasVHosts("a".into()), Code::FailedPrecondition),
            (Error::NginxInvalid("x".into()), Code::FailedPrecondition),
            (
                Error::UidExhausted { min: 1, max: 2 },
                Code::ResourceExhausted,
            ),
            (Error::Unauthorised, Code::PermissionDenied),
            (
                Error::CommandTimeout {
                    program: "p".into(),
                    secs: 1,
                },
                Code::DeadlineExceeded,
            ),
            (Error::Internal("x".into()), Code::Internal),
            (Error::DbUnavailable("x".into()), Code::FailedPrecondition),
            (
                Error::DbObjectNotFound {
                    kind: "database",
                    name: "a_b".into(),
                },
                Code::NotFound,
            ),
            (
                Error::DbNotManaged {
                    kind: "database",
                    name: "a_b".into(),
                },
                Code::FailedPrecondition,
            ),
            (
                Error::DbLimitReached {
                    tenant: "a".into(),
                    kind: "database",
                    max: 1,
                },
                Code::ResourceExhausted,
            ),
            (
                Error::TenantHasDatabases("a".into()),
                Code::FailedPrecondition,
            ),
        ];
        for (err, code) in cases {
            let s: Status = err.into();
            assert_eq!(s.code(), code);
        }
    }
}
