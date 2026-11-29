//! Allow-listed values of the web tools. Everything a customer supplies for
//! redirects, protected folders and the IP blocker goes through one of these
//! before it reaches a record, and is parsed again from the record before it
//! is rendered into the site's Nginx file (a damaged record fails closed).

use std::fmt;
use std::net::IpAddr;

use crate::error::{Error, Result, WebCode};
use crate::validate::Domain;

/// Longest URL path (bytes) and most segments of a [`WebPath`].
pub const PATH_MAX: usize = 512;
pub const PATH_DEPTH_MAX: usize = 32;
/// Longest redirect target (bytes).
pub const TARGET_MAX: usize = 2048;
pub const REALM_MAX: usize = 64;
pub const NOTE_MAX: usize = 200;
pub const USER_MAX: usize = 64;
/// bcrypt reads at most 72 bytes; a longer password would be silently cut.
pub const PASSWORD_MIN: usize = 8;
pub const PASSWORD_MAX: usize = 72;
pub const DEFAULT_REALM: &str = "Restricted";

/// The ACME HTTP-01 path: never a redirect source or a protected folder.
pub const ACME_PATH: &str = "/.well-known/acme-challenge";
/// The internal location custom error pages are served from.
pub const ERROR_PAGES_PATH: &str = "/.oxpanel-error-pages";

// ---- URL paths ----------------------------------------------------------------

/// A URL path a redirect starts from or a folder is protected at: `/`, or
/// `/`-separated segments of `[A-Za-z0-9._~-]`, with no empty, `.` or `..`
/// segment, and at most one trailing `/`. Nothing in it is special to Nginx
/// (no space, quote, `;`, `{`, `}`, `$`, `#`, `?`, `%`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WebPath(String);

fn segment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
}

impl WebPath {
    pub fn parse_field(raw: &str, field: &'static str) -> Result<Self> {
        if raw.is_empty() || raw.len() > PATH_MAX {
            return Err(Error::invalid(
                field,
                format!("must be 1 to {PATH_MAX} characters"),
            ));
        }
        let Some(rest) = raw.strip_prefix('/') else {
            return Err(Error::invalid(field, "must start with '/'"));
        };
        if rest.is_empty() {
            return Ok(Self("/".into()));
        }
        let body = rest.strip_suffix('/').unwrap_or(rest);
        let segments: Vec<&str> = body.split('/').collect();
        if segments.len() > PATH_DEPTH_MAX {
            return Err(Error::invalid(
                field,
                format!("at most {PATH_DEPTH_MAX} segments"),
            ));
        }
        for seg in &segments {
            if seg.is_empty() {
                return Err(Error::invalid(field, "must not contain '//'"));
            }
            if *seg == "." || *seg == ".." {
                return Err(Error::invalid(field, "'.' and '..' are not allowed"));
            }
            if !seg.bytes().all(segment_char) {
                return Err(Error::invalid(
                    field,
                    "segments may contain only A-Z a-z 0-9 . _ ~ -",
                ));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn has_trailing_slash(&self) -> bool {
        self.0.len() > 1 && self.0.ends_with('/')
    }

    /// The path without a trailing slash (`/` stays `/`).
    pub fn trimmed(&self) -> &str {
        if self.has_trailing_slash() {
            &self.0[..self.0.len() - 1]
        } else {
            &self.0
        }
    }

    /// The same path without a trailing slash.
    #[must_use]
    pub fn without_slash(&self) -> Self {
        Self(self.trimmed().to_owned())
    }

    /// The segments (none for `/`).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.trimmed().split('/').filter(|s| !s.is_empty())
    }

    /// Whether `self` is `other` or lies below it, segment-wise
    /// (`/ab` is not below `/a`). Every path is below `/`.
    pub fn is_within(&self, other: &Self) -> bool {
        let mut mine = self.segments();
        for theirs in other.segments() {
            if mine.next() != Some(theirs) {
                return false;
            }
        }
        true
    }

    /// Whether the two paths overlap: one is within the other.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.is_within(other) || other.is_within(self)
    }

    /// Under the ACME challenge path or the engine's internal error-page path.
    pub fn is_reserved(&self) -> bool {
        [ACME_PATH, ERROR_PAGES_PATH]
            .iter()
            .any(|r| WebPath::parse_field(r, "path").is_ok_and(|r| self.is_within(&r)))
    }

    /// [`Self::parse_field`], then refuse the reserved paths with their code.
    pub fn parse_usable(raw: &str, field: &'static str) -> Result<Self> {
        let p = Self::parse_field(raw, field)?;
        if p.is_reserved() {
            return Err(Error::web(
                WebCode::ReservedPath,
                format!(
                    "{field} '{raw}' is reserved for the engine ({ACME_PATH}, {ERROR_PAGES_PATH})"
                ),
            ));
        }
        Ok(p)
    }
}

impl fmt::Display for WebPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A path as a browser and Nginx would compare it: `%XX` decoded, slashes
/// merged, `.` and `..` resolved. Used to find redirect loops.
pub fn normalise_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'%' {
            let hex = raw
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = hex {
                decoded.push(v);
                i += 3;
                continue;
            }
        }
        decoded.push(b);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded);
    let mut out: Vec<&str> = Vec::new();
    for seg in text.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut s = String::from("/");
    s.push_str(&out.join("/"));
    if text.len() > 1
        && (text.ends_with('/') || text.ends_with("/.") || text.ends_with("/.."))
        && s.len() > 1
    {
        s.push('/');
    }
    s
}

// ---- Redirect targets -----------------------------------------------------------

/// Where a redirect sends the visitor: an absolute `http`/`https` URL or a
/// path on the same site. Rendered inside double quotes; nothing in it can
/// end the string, expand a variable or start a new directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectTarget {
    text: String,
    /// Lower-case host (a domain, an IPv4 literal, or `[v6]`); `None` for a
    /// same-site path.
    host: Option<String>,
    /// Where the path (and query) begins in `text`.
    path_at: usize,
}

/// Characters allowed in a target's path and query, besides alphanumerics.
fn target_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b'?'
                | b':'
                | b'@'
                | b'!'
                | b'&'
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'='
                | b'%'
        )
}

fn check_percent(s: &str, field: &'static str) -> Result<()> {
    let b = s.as_bytes();
    for (i, c) in b.iter().enumerate() {
        if *c == b'%' {
            let ok = s
                .get(i + 1..i + 3)
                .is_some_and(|h| h.bytes().all(|x| x.is_ascii_hexdigit()));
            if !ok {
                return Err(Error::invalid(field, "'%' must start a %XX escape"));
            }
        }
    }
    Ok(())
}

impl RedirectTarget {
    pub fn parse_field(raw: &str, field: &'static str) -> Result<Self> {
        if raw.is_empty() || raw.len() > TARGET_MAX {
            return Err(Error::invalid(
                field,
                format!("must be 1 to {TARGET_MAX} characters"),
            ));
        }
        if let Some(path) = raw.strip_prefix('/') {
            if path.starts_with('/') {
                return Err(Error::invalid(
                    field,
                    "a path on the same site must not start with '//'",
                ));
            }
            check_tail(raw, field)?;
            return Ok(Self {
                text: raw.to_owned(),
                host: None,
                path_at: 0,
            });
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(Error::invalid(
                field,
                "must be an http:// or https:// URL, or a path starting with '/'",
            ));
        };
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(Error::invalid(
                field,
                "only http:// and https:// are allowed",
            ));
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let (host, port) = parse_authority(authority, field)?;
        check_tail(tail, field)?;
        let text = match port {
            Some(p) => format!("{scheme}://{host}:{p}{tail}"),
            None => format!("{scheme}://{host}{tail}"),
        };
        let path_at = text.len() - tail.len();
        Ok(Self {
            text,
            host: Some(host),
            path_at,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The host without port; `None` for a same-site path.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The path without the query (`/` when the URL has none).
    pub fn path(&self) -> &str {
        let tail = self.text.get(self.path_at..).unwrap_or("");
        let p = tail.split('?').next().unwrap_or("");
        if p.is_empty() {
            "/"
        } else {
            p
        }
    }

    pub fn has_query(&self) -> bool {
        self.text
            .get(self.path_at..)
            .is_some_and(|t| t.contains('?'))
    }

    /// What goes between the quotes of `return`: a same-site path is made
    /// absolute on the name the request came in on (`$host` is always one
    /// of the site's names: Nginx chose the server block by it).
    pub fn rendered(&self) -> String {
        if self.host.is_some() {
            self.text.clone()
        } else {
            format!("$scheme://$host{}", self.text)
        }
    }
}

fn check_tail(tail: &str, field: &'static str) -> Result<()> {
    if !tail.bytes().all(target_char) {
        return Err(Error::invalid(
            field,
            "the path and query may contain only letters, digits and - . _ ~ / ? : @ ! & ( ) * + , = %",
        ));
    }
    check_percent(tail, field)
}

/// `host[:port]`, lower-cased: a domain, an IPv4 literal or `[IPv6]`.
fn parse_authority(authority: &str, field: &'static str) -> Result<(String, Option<u16>)> {
    if authority.contains('@') {
        return Err(Error::invalid(
            field,
            "user information ('@') is not allowed",
        ));
    }
    let lower = authority.to_ascii_lowercase();
    let (host, port) = if let Some(v6) = lower.strip_prefix('[') {
        let (addr, after) = v6
            .split_once(']')
            .ok_or_else(|| Error::invalid(field, "unterminated IPv6 literal"))?;
        let ip: std::net::Ipv6Addr = addr
            .parse()
            .map_err(|_| Error::invalid(field, "not a valid IPv6 address"))?;
        let port =
            match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or_else(|| {
                    Error::invalid(field, "unexpected text after the IPv6 literal")
                })?),
            };
        (format!("[{ip}]"), port)
    } else {
        let (h, p) = match lower.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (lower.as_str(), None),
        };
        let host = if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
            ip.to_string()
        } else {
            Domain::parse_field(h, field)?.to_string()
        };
        (host, p)
    };
    let port = match port {
        None => None,
        Some(p) => {
            let n = if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse::<u16>().unwrap_or(0)
            } else {
                0
            };
            if n == 0 {
                return Err(Error::invalid(field, "the port must be 1 to 65535"));
            }
            Some(n)
        }
    };
    Ok((host, port))
}

// ---- Protected folders -------------------------------------------------------------

/// The text browsers show in the password prompt: printable ASCII without
/// quotes, backslash, `$`, `;` or braces (rendered inside double quotes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realm(String);

impl Realm {
    pub fn parse_field(raw: &str, field: &'static str) -> Result<Self> {
        if raw.is_empty() {
            return Ok(Self(DEFAULT_REALM.into()));
        }
        if raw.len() > REALM_MAX {
            return Err(Error::invalid(
                field,
                format!("at most {REALM_MAX} characters"),
            ));
        }
        let ok = raw.bytes().all(|b| {
            (0x20..=0x7e).contains(&b)
                && !matches!(b, b'"' | b'\'' | b'\\' | b'$' | b';' | b'{' | b'}' | b'`')
        });
        if !ok {
            return Err(Error::invalid(
                field,
                "printable ASCII only, without quotes, backslash, $, ; or braces",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A protected folder's user name: `[A-Za-z0-9._-]{1,64}` (no `:`, the
/// separator of the password file).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FolderUserName(String);

impl FolderUserName {
    pub fn parse_field(raw: &str, field: &'static str) -> Result<Self> {
        if raw.is_empty() || raw.len() > USER_MAX {
            return Err(Error::invalid(
                field,
                format!("must be 1 to {USER_MAX} characters"),
            ));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::invalid(field, "may contain only A-Z a-z 0-9 . _ -"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A protected folder user's password. Never logged, never stored, never
/// returned: only its bcrypt hash is kept.
pub struct WebPassword(String);

impl fmt::Debug for WebPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebPassword(<redacted>)")
    }
}

impl WebPassword {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() < PASSWORD_MIN || raw.len() > PASSWORD_MAX {
            return Err(Error::web(
                WebCode::WeakPassword,
                format!("a password must be {PASSWORD_MIN} to {PASSWORD_MAX} bytes long"),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(Error::invalid(
                "password",
                "must not contain control characters",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Whether `stored` is a hash [`hash_password`] produces: `$2y$NN$` and 53
/// characters of bcrypt's alphabet. Nothing else reaches a password file.
pub fn is_bcrypt_hash(stored: &str) -> bool {
    let Some(rest) = stored.strip_prefix("$2y$") else {
        return false;
    };
    let Some((cost, tail)) = rest.split_once('$') else {
        return false;
    };
    cost.len() == 2
        && cost.bytes().all(|b| b.is_ascii_digit())
        && tail.len() == 53
        && tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
}

/// The `$2y$` bcrypt hash of `password` that Nginx (libxcrypt's `crypt(3)`)
/// verifies.
pub fn hash_password(password: &WebPassword, cost: u32) -> Result<String> {
    let parts = bcrypt::hash_with_result(password.expose(), cost)
        .map_err(|e| Error::Internal(format!("bcrypt: {e}")))?;
    Ok(parts.format_for_version(bcrypt::Version::TwoY))
}

// ---- IP blocker ---------------------------------------------------------------------

/// An address or network: `IpAddr` + prefix length, host bits zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse_field(raw: &str, field: &'static str) -> Result<Self> {
        if raw.is_empty() || raw.len() > 64 {
            return Err(Error::invalid(field, "must be an address or a network"));
        }
        let (addr, prefix) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| Error::invalid(field, format!("'{raw}' is not an IP address")))?;
        if let IpAddr::V6(v6) = addr {
            if v6.to_ipv4_mapped().is_some() {
                return Err(Error::invalid(
                    field,
                    format!(
                        "'{raw}' is an IPv4-mapped IPv6 address; give the IPv4 address instead"
                    ),
                ));
            }
        }
        let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => {
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::invalid(field, "the prefix length must be a number"));
                }
                p.parse::<u8>().ok().filter(|n| *n <= max).ok_or_else(|| {
                    Error::invalid(field, format!("the prefix length must be 0 to {max}"))
                })?
            }
        };
        let net = Self { addr, prefix };
        let base = net.network();
        if base != addr {
            return Err(Error::invalid(
                field,
                format!(
                    "'{raw}' has host bits set; did you mean {}?",
                    Self { addr: base, prefix }
                ),
            ));
        }
        Ok(net)
    }

    /// The address with the host bits cleared.
    fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let bits = u32::from(a);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                IpAddr::V4((bits & mask).into())
            }
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                IpAddr::V6((bits & mask).into())
            }
        }
    }

    /// `0.0.0.0/0` or `::/0`.
    pub fn is_everyone(&self) -> bool {
        self.prefix == 0
    }

    /// `addr/prefix` always (what goes into the `geo` block).
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.addr, self.prefix)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let probe = Self {
            addr: ip,
            prefix: self.prefix,
        };
        ip.is_ipv4() == self.addr.is_ipv4() && probe.network() == self.addr
    }
}

/// The canonical text: an address alone for a single host, else `addr/prefix`.
impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

// ---- Notes ------------------------------------------------------------------------

/// Free text kept for the customer (≤ 200 characters, no control
/// characters). Stored and returned; never rendered into any file.
pub fn parse_note(raw: &str, field: &'static str) -> Result<String> {
    if raw.chars().count() > NOTE_MAX {
        return Err(Error::invalid(
            field,
            format!("at most {NOTE_MAX} characters"),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(Error::invalid(field, "must not contain control characters"));
    }
    Ok(raw.to_owned())
}
