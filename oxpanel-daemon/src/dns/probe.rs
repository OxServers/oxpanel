//! Looking at the DNS from outside the daemon.
//!
//! The daemon has no network (`PrivateNetwork=yes`), but three things can
//! only be learnt from the network: whether a domain is delegated to this
//! host's name servers, whether its parent publishes a DS record, and which
//! serial each name server (this one and the secondaries) serves. They are
//! asked by `oxpanel-daemon dns-probe`, the daemon's own binary in probe
//! mode, run in a transient unit under a dynamic, unprivileged user with no
//! capabilities and nothing writable; it prints one line per question to a
//! root-only file the daemon reads back. It sends plain queries (UDP, TCP if
//! the answer is truncated) and parses answers with [`super::wire`].
//!
//! Questions are `server name type rd`, where `server` is `resolver` (the
//! configured check resolver, else every `nameserver` of `/etc/resolv.conf`
//! in turn until one answers, see [`Resolvers`]) or an address with port.
//! Answer lines:
//! `<i> ok <rcode> <aa 0|1> [soa=<serial>] [ns=<name>]… [ds=<tag>/<alg>/<type>/<hex>]…`
//! or `<i> fail <reason>`.
//!
//! One question is not DNS: type `SMTP` at an address connects to it and
//! reads the server's greeting (email's check that outbound port 25 is not
//! blocked): `<i> ok NOERROR 0 txt=<hex of the greeting>` or a failure.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read as _, Write as IoWrite};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use super::wire::{self, Data};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::nginx::safe_path_str;
use crate::system::{bin, CommandSpec};

pub const SUBCOMMAND: &str = "dns-probe";
/// How long one exchange with one server waits for its response.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// How often a server that does not respond is asked.
const TRIES: usize = 2;
/// The C library uses at most three `nameserver` lines (MAXNS).
pub const MAX_RESOLVERS: usize = 3;
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// How the failure of a question for the resolver starts when none of the
/// system's resolvers answered it (the checks built on the probe say so
/// instead of blaming the name).
pub const RESOLVERS_DOWN: &str = "the server's resolvers do not answer";
const PARALLEL: usize = 16;
/// How the probe's unit is bounded as a whole.
const UNIT_TIMEOUT: Duration = Duration::from_secs(120);
/// Not a DNS type: connect to an SMTP server and read its greeting.
pub const TYPE_SMTP_GREETING: u16 = 0xff25;
const SMTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a question is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Server {
    Resolver,
    At(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub server: Server,
    /// Absolute, without the final dot.
    pub name: String,
    pub qtype: u16,
    pub recursion: bool,
}

/// What a server answered (only records owned by the name asked for).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    pub rcode: u8,
    pub authoritative: bool,
    pub soa_serial: Option<u32>,
    pub ns: Vec<String>,
    /// `tag/alg/type/HEX`.
    pub ds: Vec<String>,
    /// Email's checks: MX (preference, exchange), TXT (as text, non-printable
    /// bytes as `?`), A/AAAA addresses and PTR names.
    pub mx: Vec<(u16, String)>,
    pub txt: Vec<String>,
    pub addrs: Vec<String>,
    pub ptr: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Answer(Answer),
    Failed(String),
}

fn type_name(t: u16) -> &'static str {
    match t {
        wire::TYPE_NS => "NS",
        wire::TYPE_SOA => "SOA",
        wire::TYPE_DS => "DS",
        wire::TYPE_MX => "MX",
        wire::TYPE_TXT => "TXT",
        wire::TYPE_A => "A",
        wire::TYPE_AAAA => "AAAA",
        wire::TYPE_PTR => "PTR",
        TYPE_SMTP_GREETING => "SMTP",
        _ => "?",
    }
}

fn type_from(s: &str) -> Option<u16> {
    match s {
        "NS" => Some(wire::TYPE_NS),
        "SOA" => Some(wire::TYPE_SOA),
        "DS" => Some(wire::TYPE_DS),
        "MX" => Some(wire::TYPE_MX),
        "TXT" => Some(wire::TYPE_TXT),
        "A" => Some(wire::TYPE_A),
        "AAAA" => Some(wire::TYPE_AAAA),
        "PTR" => Some(wire::TYPE_PTR),
        "SMTP" => Some(TYPE_SMTP_GREETING),
        _ => None,
    }
}

/// Run the probe for `questions` and return one outcome per question.
pub async fn run(ctx: &Ctx, questions: &[Question]) -> Result<Vec<Outcome>> {
    if questions.is_empty() {
        return Ok(Vec::new());
    }
    let cfg = &ctx.config;
    let out = super::bind::scratch_file(cfg, "dns-probe")?;
    let mut cmd = CommandSpec::new(bin::SYSTEMD_RUN, UNIT_TIMEOUT)
        .args(["--wait", "--collect", "--quiet"])
        .arg(format!(
            "--property=StandardOutput=truncate:{}",
            safe_path_str(&out)?
        ));
    for p in [
        "DynamicUser=yes",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6",
        "RestrictNamespaces=yes",
        "MemoryDenyWriteExecute=yes",
        "RuntimeMaxSec=100",
    ] {
        cmd = cmd.arg(format!("--property={p}"));
    }
    cmd = cmd.arg("--").arg(&cfg.worker_exe).arg(SUBCOMMAND);
    if let Some(r) = cfg.dns.check_resolver {
        cmd = cmd.arg("--resolver").arg(r.to_string());
    }
    for q in questions {
        let server = match &q.server {
            Server::Resolver => "resolver".to_owned(),
            Server::At(sa) => sa.to_string(),
        };
        cmd = cmd
            .arg("--q")
            .arg(server)
            .arg(&q.name)
            .arg(type_name(q.qtype))
            .arg(if q.recursion { "1" } else { "0" });
    }
    let result = ctx.sys.run(cmd).await;
    let text = fsutil::read_optional(&out);
    fsutil::remove_if_exists(&out)?;
    let output = result?;
    let text = String::from_utf8_lossy(&text?.unwrap_or_default()).into_owned();
    if !output.success() && text.trim().is_empty() {
        return Err(Error::Internal(format!(
            "the DNS probe did not run: {}",
            output.combined_lossy()
        )));
    }
    Ok(parse_output(&text, questions.len()))
}

/// Read the probe's lines; a question without a line failed.
pub fn parse_output(text: &str, n: usize) -> Vec<Outcome> {
    let mut out = vec![Outcome::Failed("no answer from the probe".to_owned()); n];
    for line in text.lines() {
        let mut f = line.split(' ');
        let Some(i) = f.next().and_then(|i| i.parse::<usize>().ok()) else {
            continue;
        };
        let Some(slot) = out.get_mut(i) else { continue };
        match f.next() {
            Some("fail") => *slot = Outcome::Failed(f.collect::<Vec<_>>().join(" ")),
            Some("ok") => {
                let mut a = Answer {
                    rcode: match f.next() {
                        Some("NOERROR") => 0,
                        Some("SERVFAIL") => 2,
                        Some("NXDOMAIN") => 3,
                        Some("REFUSED") => 5,
                        _ => 255,
                    },
                    authoritative: f.next() == Some("1"),
                    ..Answer::default()
                };
                for item in f {
                    if let Some(v) = item.strip_prefix("soa=") {
                        a.soa_serial = v.parse().ok();
                    } else if let Some(v) = item.strip_prefix("ns=") {
                        a.ns.push(v.to_owned());
                    } else if let Some(v) = item.strip_prefix("ds=") {
                        a.ds.push(v.to_owned());
                    } else if let Some((p, n)) =
                        item.strip_prefix("mx=").and_then(|v| v.split_once('/'))
                    {
                        if let Ok(p) = p.parse() {
                            a.mx.push((p, n.to_owned()));
                        }
                    } else if let Some(v) = item.strip_prefix("txt=") {
                        a.txt.push(from_hex_text(v));
                    } else if let Some(v) = item.strip_prefix("a=") {
                        a.addrs.push(v.to_owned());
                    } else if let Some(v) = item.strip_prefix("ptr=") {
                        a.ptr.push(v.to_owned());
                    }
                }
                *slot = Outcome::Answer(a);
            }
            _ => {}
        }
    }
    out
}

/// A TXT value from the probe's hex, printable ASCII kept, the rest `?`.
fn from_hex_text(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .filter_map(|c| u8::from_str_radix(c, 16).ok())
        .map(|b| {
            if (0x20..0x7f).contains(&b) {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

// ---- the probe process ---------------------------------------------------

/// Parse the probe's arguments (after the program name).
fn parse_args(args: &[String]) -> std::result::Result<(Option<SocketAddr>, Vec<Question>), String> {
    let mut it = args.iter().skip(1);
    let mut resolver = None;
    let mut questions = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--resolver" => {
                let v = it.next().ok_or("--resolver needs an address")?;
                resolver = Some(v.parse().map_err(|_| format!("bad resolver {v}"))?);
            }
            "--q" => {
                let (Some(s), Some(n), Some(t), Some(rd)) =
                    (it.next(), it.next(), it.next(), it.next())
                else {
                    return Err("--q needs server name type rd".to_owned());
                };
                let server = if s == "resolver" {
                    Server::Resolver
                } else {
                    Server::At(s.parse().map_err(|_| format!("bad server {s}"))?)
                };
                questions.push(Question {
                    server,
                    name: n.clone(),
                    qtype: type_from(t).ok_or_else(|| format!("bad type {t}"))?,
                    recursion: rd == "1",
                });
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok((resolver, questions))
}

/// The `nameserver` lines of `text` (resolv.conf syntax), in order: IPv4 and
/// IPv6 addresses, port 53. A line whose address does not parse (a host
/// name, an IPv6 address with a zone such as `fe80::1%eth0`, garbage) is
/// skipped; a repeated address counts once; at most [`MAX_RESOLVERS`], as
/// the C library uses no more.
pub fn resolvers_from(text: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        if f.next() != Some("nameserver") {
            continue;
        }
        let Some(ip) = f.next().and_then(|a| a.parse::<IpAddr>().ok()) else {
            continue;
        };
        let sa = SocketAddr::new(ip, 53);
        if !out.contains(&sa) {
            out.push(sa);
        }
        if out.len() == MAX_RESOLVERS {
            break;
        }
    }
    out
}

/// The resolvers of `/etc/resolv.conf`.
fn system_resolvers() -> Vec<SocketAddr> {
    std::fs::read_to_string(RESOLV_CONF)
        .map(|t| resolvers_from(&t))
        .unwrap_or_default()
}

/// Where the questions of one probe run go, and what the run learnt about
/// the system's resolvers.
///
/// A question for "the resolver" goes to each resolver of `/etc/resolv.conf`
/// in turn until one gives an answer:
///
/// - **Final:** a response with NOERROR or NXDOMAIN (the name exists or it
///   does not; another resolver would say the same). That resolver is
///   remembered and asked first by the rest of the run.
/// - **Next resolver:** no response within [`QUERY_TIMEOUT`], a network
///   error (unreachable, refused), a response that does not parse or does
///   not match the question, and any other answer code (SERVFAIL, REFUSED,
///   FORMERR, NOTIMP: that resolver cannot or will not answer it). A
///   resolver that did not respond in time is asked once more in a second
///   round ([`TRIES`] rounds); the others are not asked again.
/// - **None answered:** the question fails with [`RESOLVERS_DOWN`], naming
///   every resolver tried and what it did. When not one of them sent any
///   response, the later questions of the run are not sent and fail with
///   the same reason, so a list of dead resolvers costs one wait per run.
///
/// One question so takes at most `TRIES × MAX_RESOLVERS × QUERY_TIMEOUT`
/// (12 s), plus a TCP exchange only after a truncated response. The first
/// question for the resolver is asked alone before the others ([`main`]),
/// so a dead first resolver is waited for once per run, not once per
/// question.
///
/// `--resolver` (`OXPANEL_DNS_CHECK_RESOLVER`) is one explicit resolver,
/// asked as an address is: its response is final whatever its code.
#[derive(Debug)]
pub struct Resolvers {
    list: Vec<SocketAddr>,
    explicit: bool,
    preferred: AtomicUsize,
    down: OnceLock<String>,
    timeout: Duration,
}

impl Resolvers {
    /// The system's resolvers (from `/etc/resolv.conf`, in its order).
    pub fn system(list: Vec<SocketAddr>) -> Self {
        Self {
            list,
            explicit: false,
            preferred: AtomicUsize::new(0),
            down: OnceLock::new(),
            timeout: QUERY_TIMEOUT,
        }
    }

    /// One configured resolver.
    pub fn explicit(r: SocketAddr) -> Self {
        Self {
            explicit: true,
            ..Self::system(vec![r])
        }
    }

    /// Another wait per exchange (tests).
    #[must_use]
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// A question for the resolver; the answer line without the index.
    fn ask(&self, q: &Question, query: &[u8], id: u16) -> String {
        let Some(&first) = self.list.first() else {
            return "fail no resolver configured (no usable nameserver line in /etc/resolv.conf)"
                .to_owned();
        };
        if self.explicit {
            return ask_at(first, q, query, id, self.timeout);
        }
        if let Some(why) = self.down.get() {
            return format!("fail {why}");
        }
        let n = self.list.len();
        let start = self.preferred.load(Ordering::Relaxed) % n;
        let mut what: Vec<Option<String>> = vec![None; n];
        let mut settled = vec![false; n];
        let mut responded = false;
        for _ in 0..TRIES {
            for i in (0..n).map(|k| (start + k) % n) {
                let (Some(&server), Some(false)) = (self.list.get(i), settled.get(i).copied())
                else {
                    continue;
                };
                let (note, done) = match exchange_once(server, q, query, id, self.timeout) {
                    Ok((rcode, line)) if rcode == 0 || rcode == 3 => {
                        self.preferred.store(i, Ordering::Relaxed);
                        return line;
                    }
                    Ok((rcode, _)) => {
                        responded = true;
                        (
                            format!("{server} answered {}", wire::rcode_name(rcode)),
                            true,
                        )
                    }
                    Err(Failure::Timeout(e)) => (e, false),
                    Err(Failure::Other(e)) => (e, true),
                };
                if let Some(w) = what.get_mut(i) {
                    *w = Some(note);
                }
                if let Some(s) = settled.get_mut(i) {
                    *s = done;
                }
            }
        }
        let why = format!(
            "{RESOLVERS_DOWN} ({n} tried, the nameserver lines of {RESOLV_CONF}): {}",
            what.into_iter().flatten().collect::<Vec<_>>().join("; ")
        );
        if !responded {
            let _ = self.down.set(why.clone());
        }
        format!("fail {why}")
    }
}

/// Why an exchange gave no answer.
enum Failure {
    /// No response in time: worth asking again.
    Timeout(String),
    /// Anything else.
    Other(String),
}

fn udp_once(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> std::result::Result<Vec<u8>, Failure> {
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let other = |e: std::io::Error| Failure::Other(format!("no answer from {server}: {e}"));
    let sock = UdpSocket::bind(bind).map_err(other)?;
    sock.set_read_timeout(Some(timeout)).map_err(other)?;
    sock.connect(server).map_err(other)?;
    sock.send(query).map_err(other)?;
    let mut buf = vec![0u8; 4096];
    match sock.recv(&mut buf) {
        Ok(n) => {
            buf.truncate(n);
            Ok(buf)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Err(Failure::Timeout(format!(
                "no answer from {server} within {} ms",
                timeout.as_millis()
            )))
        }
        Err(e) => Err(other(e)),
    }
}

fn exchange_tcp(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> std::result::Result<Vec<u8>, String> {
    let mut s = TcpStream::connect_timeout(&server, timeout).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let len = u16::try_from(query.len()).map_err(|_| "query too long".to_owned())?;
    let mut msg = len.to_be_bytes().to_vec();
    msg.extend_from_slice(query);
    s.write_all(&msg).map_err(|e| e.to_string())?;
    let mut lb = [0u8; 2];
    s.read_exact(&mut lb).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(lb))];
    s.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Connect to an SMTP server and read the first line of its greeting.
fn smtp_greeting(server: SocketAddr) -> String {
    let mut s = match TcpStream::connect_timeout(&server, SMTP_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return format!("fail no connection to {server}: {e}"),
    };
    if let Err(e) = s.set_read_timeout(Some(SMTP_TIMEOUT)) {
        return format!("fail {e}");
    }
    let mut buf = [0u8; 256];
    let mut got = Vec::new();
    while !got.contains(&b'\n') && got.len() < buf.len() {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(buf.get(..n).unwrap_or_default()),
            Err(e) => return format!("fail no greeting from {server}: {e}"),
        }
    }
    let first: Vec<u8> = got
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default()
        .iter()
        .copied()
        .take(120)
        .collect();
    if first.is_empty() {
        return format!("fail no greeting from {server}");
    }
    format!("ok NOERROR 0 txt={}", wire::hex_upper(&first))
}

/// One question to one server, one UDP datagram (TCP when the response is
/// truncated): the response's code and the answer line.
fn exchange_once(
    server: SocketAddr,
    q: &Question,
    query: &[u8],
    id: u16,
    timeout: Duration,
) -> std::result::Result<(u8, String), Failure> {
    let mut bytes = udp_once(server, query, timeout)?;
    let mut resp = wire::decode(&bytes)
        .map_err(|e| Failure::Other(format!("bad answer from {server}: {}", e.0)))?;
    if resp.truncated {
        bytes = exchange_tcp(server, query, timeout)
            .map_err(|e| Failure::Other(format!("no answer over TCP from {server}: {e}")))?;
        resp = wire::decode(&bytes)
            .map_err(|e| Failure::Other(format!("bad answer from {server}: {}", e.0)))?;
    }
    if resp.id != id {
        return Err(Failure::Other(format!(
            "answer from {server} does not match the question"
        )));
    }
    Ok((resp.rcode, answer_line(q, &resp)))
}

/// A question to one address ([`TRIES`] times while it does not respond):
/// its answer line whatever the code, or the failure.
fn ask_at(server: SocketAddr, q: &Question, query: &[u8], id: u16, timeout: Duration) -> String {
    let mut last = format!("no answer from {server}");
    for _ in 0..TRIES {
        match exchange_once(server, q, query, id, timeout) {
            Ok((_, line)) => return line,
            Err(Failure::Timeout(e)) => last = e,
            Err(Failure::Other(e)) => return format!("fail {e}"),
        }
    }
    format!("fail {last}")
}

/// `ok <rcode> <aa> …` for the records of `resp` owned by the name asked.
fn answer_line(q: &Question, resp: &wire::Response) -> String {
    let mut line = format!(
        "ok {} {}",
        wire::rcode_name(resp.rcode),
        u8::from(resp.authoritative)
    );
    let name = q.name.to_ascii_lowercase();
    for r in resp.answers.iter().filter(|r| r.name == name) {
        match &r.data {
            Data::Soa { serial } if q.qtype == wire::TYPE_SOA => {
                let _ = write!(line, " soa={serial}");
            }
            Data::Ns(n) if q.qtype == wire::TYPE_NS => {
                let _ = write!(line, " ns={n}");
            }
            Data::Ds(tag, alg, dt, hex) if q.qtype == wire::TYPE_DS => {
                let _ = write!(line, " ds={tag}/{alg}/{dt}/{hex}");
            }
            Data::Mx(p, n) if q.qtype == wire::TYPE_MX => {
                let _ = write!(line, " mx={p}/{n}");
            }
            // Hex: a TXT value may hold spaces.
            Data::Txt(t) if q.qtype == wire::TYPE_TXT => {
                let _ = write!(line, " txt={}", wire::hex_upper(t));
            }
            Data::A(a) if q.qtype == wire::TYPE_A => {
                let _ = write!(line, " a={a}");
            }
            Data::Aaaa(a) if q.qtype == wire::TYPE_AAAA => {
                let _ = write!(line, " a={a}");
            }
            Data::Ptr(n) if q.qtype == wire::TYPE_PTR => {
                let _ = write!(line, " ptr={n}");
            }
            _ => {}
        }
    }
    line
}

/// Ask one question; the answer line without the index.
fn ask(q: &Question, resolvers: &Resolvers, id: u16) -> String {
    if q.qtype == TYPE_SMTP_GREETING {
        return match &q.server {
            Server::At(sa) => smtp_greeting(*sa),
            Server::Resolver => "fail SMTP needs an address".to_owned(),
        };
    }
    let query = match wire::encode_query(id, &q.name, q.qtype, q.recursion) {
        Ok(q) => q,
        Err(e) => return format!("fail {}", e.0),
    };
    match &q.server {
        Server::At(sa) => ask_at(*sa, q, &query, id, resolvers.timeout),
        Server::Resolver => resolvers.ask(q, &query, id),
    }
}

/// Answer every question: the first one for the resolver alone (it finds
/// the resolver that answers, or that none does), then the rest,
/// [`PARALLEL`] at a time. One line per question, in order.
fn answer_all(questions: &[Question], resolvers: &Resolvers, seed: u16) -> Vec<String> {
    let id = |i: usize| seed.wrapping_add(u16::try_from(i & 0xffff).unwrap_or(0));
    let mut lines: Vec<Option<String>> = vec![None; questions.len()];
    let first = questions
        .iter()
        .position(|q| q.server == Server::Resolver && q.qtype != TYPE_SMTP_GREETING);
    if let (Some(i), Some(q)) = (first, first.and_then(|i| questions.get(i))) {
        if let Some(slot) = lines.get_mut(i) {
            *slot = Some(ask(q, resolvers, id(i)));
        }
    }
    let rest: Vec<usize> = (0..questions.len()).filter(|i| Some(*i) != first).collect();
    for chunk in rest.chunks(PARALLEL) {
        let got: Vec<(usize, String)> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .filter_map(|&i| questions.get(i).map(|q| (i, q)))
                .map(|(i, q)| (i, s.spawn(move || ask(q, resolvers, id(i)))))
                .collect();
            handles
                .into_iter()
                .map(|(i, h)| {
                    (
                        i,
                        h.join()
                            .unwrap_or_else(|_| "fail probe thread failed".to_owned()),
                    )
                })
                .collect()
        });
        for (i, l) in got {
            if let Some(slot) = lines.get_mut(i) {
                *slot = Some(l);
            }
        }
    }
    lines
        .into_iter()
        .map(|l| l.unwrap_or_else(|| "fail not asked".to_owned()))
        .collect()
}

/// `oxpanel-daemon dns-probe …`: answer every question, print the lines,
/// exit 0 (failures are lines too) or 2 on bad arguments.
pub fn main(args: &[String]) -> u8 {
    let (resolver, questions) = match parse_args(args) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "dns-probe: {e}");
            return 2;
        }
    };
    let resolvers = match resolver {
        Some(r) => Resolvers::explicit(r),
        None => Resolvers::system(system_resolvers()),
    };
    let seed = u16::try_from(std::process::id() & 0xffff).unwrap_or(1);
    let lines = answer_all(&questions, &resolvers, seed);
    let mut out = std::io::stdout().lock();
    for (i, l) in lines.iter().enumerate() {
        let _ = writeln!(out, "{i} {l}");
    }
    0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn arguments_and_output_round_trip() {
        let args: Vec<String> = [
            "dns-probe",
            "--resolver",
            "127.0.0.1:853",
            "--q",
            "resolver",
            "example.com",
            "NS",
            "1",
            "--q",
            "127.0.0.1:53",
            "example.com",
            "SOA",
            "0",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let (r, q) = parse_args(&args).unwrap();
        assert_eq!(r, Some("127.0.0.1:853".parse().unwrap()));
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].server, Server::Resolver);
        assert!(q[0].recursion);
        assert_eq!(q[1].qtype, wire::TYPE_SOA);
        let out = parse_output(
            "0 ok NOERROR 0 ns=ns1.example.net ns=ns2.example.net\n1 fail no answer from 127.0.0.1:53: timed out\nnoise\n9 ok NOERROR 1 soa=5\n",
            3,
        );
        assert_eq!(
            out[0],
            Outcome::Answer(Answer {
                rcode: 0,
                authoritative: false,
                soa_serial: None,
                ns: vec!["ns1.example.net".into(), "ns2.example.net".into()],
                ds: vec![],
                ..Answer::default()
            })
        );
        assert!(matches!(&out[1], Outcome::Failed(m) if m.contains("timed out")));
        assert!(
            matches!(&out[2], Outcome::Failed(_)),
            "missing line = failed"
        );
        assert!(parse_args(&["dns-probe".into(), "--q".into()]).is_err());
        assert!(parse_args(&["dns-probe".into(), "--evil".into()]).is_err());
    }

    #[test]
    fn a_question_to_nobody_fails_cleanly() {
        let q = Question {
            server: Server::Resolver,
            name: "example.com".into(),
            qtype: wire::TYPE_NS,
            recursion: true,
        };
        assert!(ask(&q, &Resolvers::system(vec![]), 1).starts_with("fail no resolver"));
    }

    #[test]
    fn resolv_conf_lines_are_read_in_order_and_bad_ones_skipped() {
        let text = "# Generated by hand\n\
                    search example.net\n\
                    nameserver 10.0.2.3\n\
                    nameserver   2001:db8::53  # a comment\n\
                    nameserver fe80::1%eth0\n\
                    nameserver resolver.example.net\n\
                    nameserver\n\
                    ;nameserver 192.0.2.9\n\
                    nameserver 10.0.2.3\n\
                    options timeout:1\n\
                    nameserver 192.0.2.53\n\
                    nameserver 192.0.2.54\n";
        assert_eq!(
            resolvers_from(text),
            vec![
                "10.0.2.3:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
                "192.0.2.53:53".parse().unwrap(),
            ],
            "scoped, named, empty, commented and repeated lines skipped; the fourth ignored"
        );
        assert!(resolvers_from("").is_empty());
        assert!(resolvers_from("nameserver 127.0.0.1:53\n").is_empty());
    }

    /// A resolver on the loopback: answers every question it receives with
    /// `rcode` (NOERROR with one A record, 192.0.2.7) until `stop`; counts them.
    struct Fake {
        addr: SocketAddr,
        seen: std::sync::Arc<AtomicUsize>,
    }

    fn fake(rcode: Option<u8>) -> Fake {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let started = std::time::Instant::now();
            while started.elapsed() < Duration::from_secs(30) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let Some(rcode) = rcode else { continue };
                let q = &buf[..n];
                let mut r = Vec::new();
                r.extend_from_slice(&q[..2]);
                r.extend_from_slice(&[0x81, 0x80 | rcode]);
                r.extend_from_slice(&[0, 1, 0, u8::from(rcode == 0), 0, 0, 0, 0]);
                r.extend_from_slice(&q[12..]);
                if rcode == 0 {
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                }
                let _ = sock.send_to(&r, peer);
            }
        });
        Fake { addr, seen }
    }

    fn a_question(name: &str) -> Question {
        Question {
            server: Server::Resolver,
            name: name.into(),
            qtype: wire::TYPE_A,
            recursion: true,
        }
    }

    const T: Duration = Duration::from_millis(300);

    #[test]
    fn a_dead_first_resolver_is_passed_over_and_waited_for_once_per_run() {
        let (dead, good) = (fake(None), fake(Some(0)));
        let r = Resolvers::system(vec![dead.addr, good.addr]).with_timeout(T);
        let qs: Vec<Question> = (0..5)
            .map(|i| a_question(&format!("h{i}.example")))
            .collect();
        let started = std::time::Instant::now();
        let lines = answer_all(&qs, &r, 100);
        let took = started.elapsed();
        assert!(
            lines.iter().all(|l| l == "ok NOERROR 0 a=192.0.2.7"),
            "{lines:?}"
        );
        assert_eq!(
            dead.seen.load(Ordering::SeqCst),
            1,
            "only the first question waited"
        );
        assert_eq!(good.seen.load(Ordering::SeqCst), 5);
        assert!(took >= T && took < T * 3, "{took:?}");
    }

    #[test]
    fn servfail_and_refused_move_on_nxdomain_is_final() {
        let (servfail, refused, good) = (fake(Some(2)), fake(Some(5)), fake(Some(0)));
        let r = Resolvers::system(vec![servfail.addr, refused.addr, good.addr]).with_timeout(T);
        let q = a_question("x.example");
        let query = wire::encode_query(7, &q.name, q.qtype, true).unwrap();
        assert_eq!(r.ask(&q, &query, 7), "ok NOERROR 0 a=192.0.2.7");
        let (nx, good) = (fake(Some(3)), fake(Some(0)));
        let r = Resolvers::system(vec![nx.addr, good.addr]).with_timeout(T);
        assert_eq!(r.ask(&q, &query, 7), "ok NXDOMAIN 0");
        assert_eq!(good.seen.load(Ordering::SeqCst), 0, "NXDOMAIN is an answer");
    }

    #[test]
    fn when_no_resolver_answers_the_failure_names_each_and_the_run_stops_waiting() {
        let (a, b) = (fake(None), fake(None));
        let r = Resolvers::system(vec![a.addr, b.addr]).with_timeout(T);
        let qs: Vec<Question> = (0..4)
            .map(|i| a_question(&format!("h{i}.example")))
            .collect();
        let started = std::time::Instant::now();
        let lines = answer_all(&qs, &r, 1);
        let took = started.elapsed();
        let first = &lines[0];
        assert!(
            first.starts_with(&format!("fail {RESOLVERS_DOWN} (2 tried")),
            "{first}"
        );
        assert!(
            first.contains(&format!("no answer from {} within 300 ms", a.addr))
                && first.contains(&format!("no answer from {} within 300 ms", b.addr)),
            "{first}"
        );
        assert!(lines.iter().all(|l| l == first), "{lines:?}");
        // Two rounds over both, for the first question only.
        assert_eq!(a.seen.load(Ordering::SeqCst), TRIES);
        assert_eq!(b.seen.load(Ordering::SeqCst), TRIES);
        assert!(took >= T * 4 && took < T * 6, "{took:?}");
    }

    #[test]
    fn a_resolver_that_answers_servfail_is_named_and_does_not_stop_the_run() {
        let (dead, servfail) = (fake(None), fake(Some(2)));
        let r = Resolvers::system(vec![dead.addr, servfail.addr]).with_timeout(T);
        let q = a_question("x.example");
        let query = wire::encode_query(9, &q.name, q.qtype, true).unwrap();
        let line = r.ask(&q, &query, 9);
        assert!(
            line.contains(&format!("{} answered SERVFAIL", servfail.addr)),
            "{line}"
        );
        assert_eq!(
            servfail.seen.load(Ordering::SeqCst),
            1,
            "a response is not asked again"
        );
        assert!(
            r.down.get().is_none(),
            "a resolver responded: later questions are asked"
        );
    }

    #[test]
    fn the_explicit_resolver_is_one_and_its_code_is_final() {
        let (servfail, good) = (fake(Some(2)), fake(Some(0)));
        let r = Resolvers::explicit(servfail.addr).with_timeout(T);
        let q = a_question("x.example");
        let query = wire::encode_query(3, &q.name, q.qtype, true).unwrap();
        assert_eq!(r.ask(&q, &query, 3), "ok SERVFAIL 0");
        assert_eq!(good.seen.load(Ordering::SeqCst), 0);
        let dead = fake(None);
        let r = Resolvers::explicit(dead.addr).with_timeout(T);
        let line = r.ask(&q, &query, 3);
        assert_eq!(
            line,
            format!("fail no answer from {} within 300 ms", dead.addr)
        );
        assert_eq!(dead.seen.load(Ordering::SeqCst), TRIES);
    }
}
