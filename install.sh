#!/usr/bin/env bash
# OxPanel one-command installer for a fresh AlmaLinux 9 host.
#
#   sudo ./install.sh                         interactive: asks the few questions it has
#   sudo ./install.sh --yes                   unattended, with the safe defaults
#   sudo ./install.sh --yes --fail2ban --enable-epel --quota --reboot
#   sudo ./install.sh --help                  every option
#   curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash      from the repository
#   sudo oxpanel-update                       update a server installed from the repository
#
# It installs the engine RPM (beside it, given, or from the signed OxPanel
# repository) and performs every host step of docs/HANDBOOK.md
# section 3 as a separate, logged stage. It is idempotent (a second run changes
# nothing and says so) and resumable (a failed stage is simply run again; every
# stage looks at the host, not at a record of what it did before).
#
# Not done without being asked: enabling EPEL, installing fail2ban, switching
# on disk quotas (ext4: mount options, live; XFS: the boot configuration), rebooting, touching an existing
# MariaDB, masking a PHP-FPM you already use. It never disables a firewall.
#
# Log: /var/log/oxpanel-install.log. Result of the last run:
# /var/lib/oxpanel-installer/status. Licence: Apache-2.0.
set -euo pipefail

INSTALLER_VERSION="0.5.4"

# ---------------------------------------------------------------------------
# The OxPanel repository (static files: docs/RELEASING.md). Packages come from
# <root>/<channel>/el9/<arch>/; its metadata (repomd.xml.asc) and every package
# must be signed by the release key below, which this script carries itself
# (never downloaded). Another root (a mirror, a test server): --repo-url or the
# environment variable OXPANEL_REPO_URL.
REPO_URL_DEFAULT="https://repo.oxpanel.io"
# ---------------------------------------------------------------------------
# The OxPanel release key (OxServers Packages <oxpackages@oxservers.com>). Every
# OxPanel package this script installs must carry a signature by this key; its
# public half is built into this script (release_key_embedded) and ships beside
# it as RPM-GPG-KEY-oxpanel. The fingerprint is also published in README.md and
# at https://oxservers.com/keys/RPM-GPG-KEY-oxpanel.
RELEASE_KEY_FPR="6966D27B642245A7A363A88F8CE14D07CE547C3E"
# ---------------------------------------------------------------------------

# Where this script is, when it is a file; empty when it is read from a pipe
# (curl ... | sudo bash): then nothing "beside it" is looked for.
SELF="${BASH_SOURCE[0]:-}" HERE="" SELF_SUM=""
if [ -n "$SELF" ] && [ -f "$SELF" ]; then
  HERE="$(cd "$(dirname "$SELF")" && pwd)"
  SELF_SUM="$(sha256sum <"$SELF" | cut -c1-64)"
fi
# The installer that comes with the engine package (0.5.1 and later), which
# oxpanel-update runs.
PKG_INSTALLER=/usr/share/oxpanel/install.sh
LOG=/var/log/oxpanel-install.log
STATE_DIR=/var/lib/oxpanel-installer
ENV_FILE=/etc/oxpanel/daemon.env
JAIL_FILE=/etc/fail2ban/jail.d/50-oxpanel-sshd.local
MARIADB_CNF=/etc/my.cnf.d/oxpanel-local.cnf
REPO_FILE=/etc/yum.repos.d/oxpanel.repo
ENV_BEGIN="# BEGIN oxpanel-installer (managed by install.sh; edit outside this block)"
ENV_END="# END oxpanel-installer"
MIN_FREE_MB=2048

# Options: "" = not decided yet, yes, no.
OPT_YES=0 OPT_FORCE=0 OPT_UNINSTALL=0 OPT_CHECK=0 OPT_ONLY=""
OPT_FAIL2BAN="" OPT_EPEL="" OPT_QUOTA="" OPT_REBOOT="" OPT_MARIADB=yes OPT_PHP=yes OPT_NODEJS=yes
OPT_HARDEN_EXISTING="" OPT_PANEL_ACCOUNT="" OPT_SWITCH_NODEJS="" OPT_MASK_PHPFPM=""
OPT_IGNORE_IP="" OPT_PANEL_SCOPES="" OPT_PANEL_RPM="" OPT_REPO_URL="" OPT_ANSWERS="" OPT_HOME_BASE=""
OPT_PANEL_PORT="" OPT_PANEL_HOSTNAME="" OPT_PANEL_ADMIN="" OPT_NO_PANEL="" OPT_PURGE_PANEL=""
OPT_DNS="" OPT_DNS_NAMESERVERS="" OPT_DNS_CONTACT="" OPT_DNS_IPV4="" OPT_DNS_IPV6="" OPT_DISABLE_STOCK_NAMED=""
OPT_PUBLIC_IPV4="" OPT_PUBLIC_IPV6=""
OPT_ALLOW_UNSIGNED=""
OPT_UPDATE=0 OPT_TO="" OPT_CHANNEL="" OPT_FORCE_ROLLBACK=0
OPT_MARIADB_CLI="" OPT_PHP_CLI="" OPT_NODEJS_CLI=""
OPT_PHP_NETWORK=""
OPT_SWAP="" OPT_SWAP_SIZE="" OPT_KEEP_RPCBIND=""
ENGINE_FROM_REPO=0 ENGINE_REPO_CURRENT=0
CHOICES_FILE=/var/lib/oxpanel-installer/choices
PANEL_NAME_BEFORE=""
DNS_KEYS='^OXPANEL_DNS(_NAMESERVERS|_SOA_CONTACT|_IPV4|_IPV6)?='
OPT_MAIL="" OPT_MAIL_HOSTNAME="" OPT_MAIL_ANTIVIRUS="" OPT_MAIL_WEBMAIL="" OPT_PURGE_MAIL="" OPT_MAIL_RESOLVER=""
MAIL_KEYS='^OXPANEL_MAIL(_HOSTNAME|_WEBMAIL|_ANTIVIRUS|_RESOLVER)?='
RESOLVER_DIR=/etc/oxpanel-mail-resolver
MAIL_JAIL_FILE=/etc/fail2ban/jail.d/50-oxpanel-mail.local
MAIL_FILTER_FILE=/etc/fail2ban/filter.d/oxpanel-webmail.conf
RSPAMD_REPO_FILE=/etc/yum.repos.d/rspamd.repo
ROUNDCUBE_NGINX_FILE=/etc/nginx/default.d/roundcubemail.conf
OPT_DB_BROWSER="" OPT_DB_BROWSER_HOSTNAME=""
DBB_KEYS='^OXPANEL_DB_BROWSER(_NAME)?='
PMA_NGINX_FILE=/etc/nginx/default.d/phpMyAdmin.conf
ENGINE_RPM=""
INTERACTIVE=0
CHANGE_FILE="" WARN_FILE="" FLAG_DIR=""

# ------------------------------------------------------------------ output
say()  { printf '%s\n' "$*"; printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$LOG" 2>/dev/null || true; }
note() { say "      $*"; }
warn() { say "WARNING: $*"; if [ -n "$WARN_FILE" ]; then printf '%s\n' "$*" >>"$WARN_FILE"; fi; }
die()  { say "ERROR: $*"; exit 1; }
changed() { say "      changed: $*"; if [ -n "$CHANGE_FILE" ]; then printf '%s\n' "$*" >>"$CHANGE_FILE"; fi; }
# run <command...>: output goes to the log; on failure the tail of it is shown.
run() {
  local rc=0
  printf '+ %s\n' "$*" >>"$LOG"
  "$@" >>"$LOG" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf 'ERROR: command failed (exit %s): %s\n' "$rc" "$*" >&2
    tail -n 15 "$LOG" >&2 || true
    return "$rc"
  fi
}
# quiet <command...>: for questions to the host; never logs, never fails the script.
quiet() { "$@" >/dev/null 2>&1; }
# Stages run in subshells, so what one stage tells another goes through files.
flag_set() { : >"$FLAG_DIR/$1"; }
flag_is() { [ -e "$FLAG_DIR/$1" ]; }

usage() {
  cat <<'EOF'
OxPanel installer (AlmaLinux 9)

Usage: install.sh [options] [oxpanel-daemon-*.rpm]
       curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash [-s -- options]
       oxpanel-update [--check] [--to VERSION] [--panel-rpm FILE]

The engine RPM is taken from the command line, else (with --repo-url or
--update) from the repository, else from beside this script, else from the
OxPanel repository (https://repo.oxpanel.io, the stable channel). Read from a
pipe (curl ... | bash) the script never asks: it runs as with --yes.

Every OxPanel package (the engine, and the panel) must be signed by the OxPanel
release key, fingerprint 6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E
(built into this script; RPM-GPG-KEY-oxpanel beside it must be the same key).
The check uses an rpm database of its own, so keys already trusted on this host
do not count. SHA256SUMS.asc, when present, must be a good signature of
SHA256SUMS by the same key. A package signed by another key, or changed after
signing, is always refused; an unsigned one is refused unless --allow-unsigned.

General
  -y, --yes             unattended: ask nothing, use the safe defaults
                        (no EPEL, no fail2ban, no quota change, no reboot)
  --answers FILE        answers file: one key=value per line, keys are the
                        option names below without "--" (fail2ban=yes, epel=yes,
                        quota=yes, reboot=no, ignore_ip=203.0.113.5, ...)
  --check               is this server ready? Changes nothing. Give it the options of
                        the install you plan (--check --mail --mail-hostname ... ):
                        it checks the system, other software already on the server,
                        the connections out, the names in public DNS, the storage
                        and the packages, one line each: [✓] fine, [!] a warning
                        (the install can go on), [✗] a problem (the install would
                        stop, or the feature would not work), with what to do.
                        Last line: CHECK: ready | ready, N warnings | not ready: ...
                        (exit 1 when there is a problem). With --update: only say
                        what the update would change
  --only STAGE[,STAGE]  run only these stages (after preflight), in the usual order; stages:
                        swap nodejs engine selinux nginx mariadb php panel daemon
                        dns mail db-browser
                        panelweb firewall rpcbind fail2ban quota verify
  --force               continue past a conflicting web server or port 80 owner
  --uninstall           remove the engine packages and OxPanel's own
                        configuration; never customers' homes, databases or
                        backups (prints what it leaves). The panel's database
                        is kept too, unless --purge-panel
  -h, --help

Packages
  --rpm FILE            engine RPM (also given as a bare argument)
  --repo-url URL        the repository's root (a mirror, a test server) instead of
                        https://repo.oxpanel.io (also: OXPANEL_REPO_URL=URL); its
                        metadata and packages must be signed by the release key.
                        Kept in /etc/yum.repos.d/oxpanel.repo for later updates
  --channel NAME        stable (default) or testing (a release before it goes
                        to stable; for test servers)
  --allow-unsigned      install an OxPanel package FILE that carries no signature
                        at all (a development build); each one is a warning in
                        RESULT. Never accepts a wrong or broken signature, and
                        never an unsigned package from a repository

Updates (from the repository; what oxpanel-update runs)
  --update              update an installed server: the newest engine from the
                        repository, then every installer step (with the installer
                        of the new package). Keeps what the server has: never adds
                        MariaDB, PHP or Node.js that it does not have. Unattended.
                        Also switches a server installed from a folder to the
                        repository. With --check: only say what would change
  --to VERSION          with --update: install this version (e.g. 0.5.1 or
                        0.5.1-1) instead of the newest, also an older one (a
                        rollback; within the same minor version only)
  --force-rollback      with --to: allow going back to an older minor version
                        (a newer engine may have converted records an older one
                        cannot read: restore a backup instead if you can)
  --no-nodejs           skip the Node.js 22 stream (Node.js apps then unavailable)
  --switch-nodejs       replace an older installed Node.js by stream 22
  --no-php              skip PHP-FPM and php-cli (PHP sites and PHP scheduled tasks)
  --mask-php-fpm        mask the shared php-fpm.service even if it is in use
  --no-mariadb          skip MariaDB
  --no-php-network      leave SELinux's httpd_can_network_connect as it is. By
                        default it is switched on: customers' PHP (which runs in
                        the web server's domain) may open connections out, as
                        WordPress updates, payment and mail APIs need. Remembered:
                        later runs keep it until --php-network is given
  --no-swap             do not create a swap file. By default, on a server with no
                        swap at all, the installer creates /swapfile (2 GB with up to
                        2 GB of memory, as much as the memory up to 4 GB, 4 GB above),
                        unless that would leave less than 10 GB free. Existing swap is
                        never touched. Remembered: later runs and updates keep to it
                        until --swap is given
  --swap-size SIZE      the size of the swap file to create, e.g. 2G or 1536M
                        (instead of the size from the memory)
  --keep-rpcbind        leave rpcbind (the RPC port mapper, port 111) as it is. By
                        default it is stopped, disabled and masked, because only NFS
                        needs it; a server that uses NFS (mounted, in /etc/fstab, or
                        nfs-server enabled) keeps it anyway. Remembered: later runs
                        keep to it until --no-keep-rpcbind (which switches it off)
  --harden-existing-mariadb
                        also harden a MariaDB that was already installed
                        (removes anonymous accounts and the test database,
                        turns off its network listener)

Optional features (each asks when interactive; each is off with --yes)
  --fail2ban            ban addresses guessing SSH/SFTP passwords (needs EPEL)
  --enable-epel         allow enabling EPEL (epel-release) for fail2ban
  --ignore-ip LIST      addresses fail2ban never bans, comma separated
                        (your current session's address is added automatically)
  --quota               disk quotas: on ext4 switched on at once (no reboot);
                        on XFS a boot change that needs a reboot (HANDBOOK 9.1)
  --reboot              reboot at the end if a reboot is needed
  --no-fail2ban --no-quota --no-reboot   say no explicitly
  --home-base PATH      where tenant homes live (default: OXPANEL_HOME_BASE or /home)
  --public-ipv4 ADDR    this host's PUBLIC addresses, as the panel shows them to
  --public-ipv6 ADDR    customers (never guessed; default: --dns-ipv4/--dns-ipv6)

DNS hosting (optional; this host as the name server of its customers' domains)
  --dns                 install BIND and switch DNS hosting on (needs the four below)
  --no-dns              switch it off (zones and keys stay on disk)
  --dns-nameservers L   the name servers' host names, comma separated, first = SOA
                        primary (e.g. ns1.example.net,ns2.example.net)
  --dns-contact ADDR    the zones' SOA contact (e.g. hostmaster@example.net)
  --dns-ipv4 ADDR       this host's PUBLIC IPv4 address (never guessed: behind
  --dns-ipv6 ADDR       NAT the interface's address is private); one or both
  --disable-stock-named stop and disable the distribution's named.service if it
                        runs (it would hold port 53); otherwise the installer stops

Email (optional; mailboxes, forwarders, webmail for the customers' domains)
  --mail                install Postfix, Dovecot, Rspamd (and Roundcube) and switch
                        email on. Rspamd comes from rspamd's own signed repository
                        (written as /etc/yum.repos.d/rspamd.repo) and needs EPEL,
                        as does Roundcube: EPEL must be allowed (--enable-epel).
                        OxPanel takes over Postfix's main.cf/master.cf and
                        Dovecot's dovecot.conf (the originals are kept as *.oxpanel-orig)
  --no-mail             switch it off (mail data and configuration stay on disk)
  --mail-hostname NAME  the host name mail clients and servers reach this host by
                        (default: this host's FQDN, if it has a dot); it should
                        resolve here and be the reverse DNS name of the address
  --mail-antivirus      also install ClamAV and scan mail with it (off by default:
                        it needs about 1 GB of memory)
  --no-webmail          no Roundcube (webmail is on by default with --mail)
  --no-mail-resolver    no local DNS resolver for the mail filter. By default --mail
                        installs Unbound (AlmaLinux) and runs it for Rspamd only, on
                        127.0.0.1:5336 (oxpanel-mail-resolver.service): blocklists such
                        as Spamhaus refuse questions that come through public
                        resolvers. /etc/resolv.conf is not changed. Use this option
                        when the host already has a suitable local resolver
  --purge-mail          with --uninstall: also delete the mail configuration and
                        state OxPanel wrote, and put the distribution's Postfix and
                        Dovecot configuration back (mailboxes in the homes stay)

Database browser (optional; phpMyAdmin for the customers' databases)
  --db-browser          install phpMyAdmin (from EPEL: --enable-epel) and switch the
                        database browser on. Customers open it from the panel and are
                        signed in by the engine with a temporary database account
                        that reaches only their own databases (no password typed).
                        Served under a host name of its own over HTTPS (certificate
                        from the engine's Automatic HTTPS). OxPanel takes over
                        /etc/phpMyAdmin/config.inc.php (signon only; the original is
                        kept as config.inc.php.oxpanel-orig)
  --no-db-browser       switch it off (phpMyAdmin stays installed)
  --db-browser-hostname NAME
                        its host name (default: db.<this host's FQDN>); it must
                        resolve to this host for its certificate

Panel (optional; the panel is a separate product)
  --panel-rpm FILE      install (or upgrade) the panel RPM (with --update: after
                        the engine; its engine requirement is checked first), make sure the
                        `panelapi` account exists in group `oxpanel`, put the
                        panel on HTTPS, start it and create its first
                        administrator. An oxpanel-panel-*.rpm beside this
                        script is used without this option (--no-panel: not)
  --panel-port N        serve the panel on its own HTTPS port (default 8443;
                        opened in firewalld)
  --panel-hostname NAME serve it instead under a host name of its own on 443
                        (NAME must point at this host; no extra port is opened)
  --panel-admin NAME    the first administrator's user name (default: admin);
                        its one-time password is printed at the end, never logged
  --no-panel            do not install a panel RPM found beside this script
  --purge-panel         with --uninstall: also delete the panel's database,
                        configuration and certificate
  --panel-account       only create/repair the `panelapi` account
  --panel-scopes S      confine panelapi to API scopes, e.g. read+vhost
                        (default: unconfined, which the panel needs)
EOF
}

# ------------------------------------------------------------------ arguments
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -y|--yes) OPT_YES=1;;
      -h|--help) usage; exit 0;;
      --answers) [ $# -ge 2 ] || die "--answers needs a file"; OPT_ANSWERS="$2"; shift;;
      --check) OPT_CHECK=1;;
      --only) [ $# -ge 2 ] || die "--only needs a stage name"; OPT_ONLY="$2"; shift
              valid_only "$OPT_ONLY" || die "--only: '$OPT_ONLY' is not a stage or a comma-separated list of stages (see --help)";;
      --force) OPT_FORCE=1;;
      --uninstall) OPT_UNINSTALL=1;;
      --rpm) [ $# -ge 2 ] || die "--rpm needs a file"; ENGINE_RPM="$2"; shift;;
      --repo-url) [ $# -ge 2 ] || die "--repo-url needs a URL"; OPT_REPO_URL="$2"; shift;;
      --allow-unsigned) OPT_ALLOW_UNSIGNED=yes;;
      --update) OPT_UPDATE=1;;
      --to) [ $# -ge 2 ] || die "--to needs a version"; OPT_TO="$2"; shift;;
      --channel) [ $# -ge 2 ] || die "--channel needs a name"; OPT_CHANNEL="$2"; shift;;
      --force-rollback) OPT_FORCE_ROLLBACK=1;;
      --no-nodejs) OPT_NODEJS=no; OPT_NODEJS_CLI=1;;
      --switch-nodejs) OPT_SWITCH_NODEJS=yes;;
      --no-php) OPT_PHP=no; OPT_PHP_CLI=1;;
      --mask-php-fpm) OPT_MASK_PHPFPM=yes;;
      --no-mariadb) OPT_MARIADB=no; OPT_MARIADB_CLI=1;;
      --harden-existing-mariadb) OPT_HARDEN_EXISTING=yes;;
      --php-network) OPT_PHP_NETWORK=yes;;
      --no-php-network) OPT_PHP_NETWORK=no;;
      --swap) OPT_SWAP=yes;;
      --keep-rpcbind) OPT_KEEP_RPCBIND=yes;;
      --no-keep-rpcbind) OPT_KEEP_RPCBIND=no;;
      --no-swap) OPT_SWAP=no;;
      --swap-size) [ $# -ge 2 ] || die "--swap-size needs a size (e.g. 2G)"; OPT_SWAP_SIZE="$2"; shift
                   swap_size_mb "$OPT_SWAP_SIZE" >/dev/null || die "--swap-size: '$OPT_SWAP_SIZE' is not a size from 256M to 64G (e.g. 2G or 1536M)";;
      --fail2ban) OPT_FAIL2BAN=yes;;
      --no-fail2ban) OPT_FAIL2BAN=no;;
      --enable-epel) OPT_EPEL=yes;;
      --ignore-ip) [ $# -ge 2 ] || die "--ignore-ip needs a list"; OPT_IGNORE_IP="$2"; shift;;
      --quota) OPT_QUOTA=yes;;
      --no-quota) OPT_QUOTA=no;;
      --reboot) OPT_REBOOT=yes;;
      --no-reboot) OPT_REBOOT=no;;
      --home-base) [ $# -ge 2 ] || die "--home-base needs a path"; OPT_HOME_BASE="$2"; shift;;
      --public-ipv4) [ $# -ge 2 ] || die "--public-ipv4 needs an address"; OPT_PUBLIC_IPV4="$2"; shift;;
      --public-ipv6) [ $# -ge 2 ] || die "--public-ipv6 needs an address"; OPT_PUBLIC_IPV6="$2"; shift;;
      --panel-rpm) [ $# -ge 2 ] || die "--panel-rpm needs a file"; OPT_PANEL_RPM="$2"; OPT_PANEL_ACCOUNT=yes; shift;;
      --panel-account) OPT_PANEL_ACCOUNT=yes;;
      --panel-port) [ $# -ge 2 ] || die "--panel-port needs a number"; OPT_PANEL_PORT="$2"; shift;;
      --panel-hostname) [ $# -ge 2 ] || die "--panel-hostname needs a name"; OPT_PANEL_HOSTNAME="$2"; shift;;
      --panel-admin) [ $# -ge 2 ] || die "--panel-admin needs a user name"; OPT_PANEL_ADMIN="$2"; shift;;
      --no-panel) OPT_NO_PANEL=yes;;
      --purge-panel) OPT_PURGE_PANEL=yes;;
      --dns) OPT_DNS=yes;;
      --no-dns) OPT_DNS=no;;
      --dns-nameservers) [ $# -ge 2 ] || die "--dns-nameservers needs a list"; OPT_DNS_NAMESERVERS="$2"; shift;;
      --dns-contact) [ $# -ge 2 ] || die "--dns-contact needs an address"; OPT_DNS_CONTACT="$2"; shift;;
      --dns-ipv4) [ $# -ge 2 ] || die "--dns-ipv4 needs an address"; OPT_DNS_IPV4="$2"; shift;;
      --dns-ipv6) [ $# -ge 2 ] || die "--dns-ipv6 needs an address"; OPT_DNS_IPV6="$2"; shift;;
      --disable-stock-named) OPT_DISABLE_STOCK_NAMED=yes;;
      --mail) OPT_MAIL=yes;;
      --no-mail) OPT_MAIL=no;;
      --mail-hostname) [ $# -ge 2 ] || die "--mail-hostname needs a name"; OPT_MAIL_HOSTNAME="$2"; shift;;
      --mail-antivirus) OPT_MAIL_ANTIVIRUS=yes;;
      --no-mail-antivirus) OPT_MAIL_ANTIVIRUS=no;;
      --no-webmail) OPT_MAIL_WEBMAIL=no;;
      --webmail) OPT_MAIL_WEBMAIL=yes;;
      --purge-mail) OPT_PURGE_MAIL=yes;;
      --mail-resolver) OPT_MAIL_RESOLVER=yes;;
      --no-mail-resolver) OPT_MAIL_RESOLVER=no;;
      --db-browser) OPT_DB_BROWSER=yes;;
      --no-db-browser) OPT_DB_BROWSER=no;;
      --db-browser-hostname) [ $# -ge 2 ] || die "--db-browser-hostname needs a name"; OPT_DB_BROWSER_HOSTNAME="$2"; shift;;
      --panel-scopes) [ $# -ge 2 ] || die "--panel-scopes needs a value"; OPT_PANEL_SCOPES="$2"; shift;;
      -*) die "unknown option: $1 (see --help)";;
      *) ENGINE_RPM="$1";;
    esac
    shift
  done
}

yesno_value() { # <key> <value> -> yes|no
  case "$2" in
    yes|y|true|1|on) echo yes;;
    no|n|false|0|off) echo no;;
    *) die "answers file: $1 must be yes or no, not '$2'";;
  esac
}

# Answers file: key=value, '#' comments. Parsed, never sourced. Command-line
# options win over the file, so a key is applied only where still undecided.
load_answers() {
  [ -n "$OPT_ANSWERS" ] || return 0
  [ -r "$OPT_ANSWERS" ] || die "cannot read answers file $OPT_ANSWERS"
  local line key val n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    line="${line%%#*}"
    line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -n "$line" ] || continue
    case "$line" in *=*) ;; *) die "$OPT_ANSWERS:$n: expected key=value";; esac
    key="${line%%=*}"; val="${line#*=}"
    key="$(printf '%s' "$key" | sed -e 's/[[:space:]]*$//')"
    val="$(printf '%s' "$val" | sed -e 's/^[[:space:]]*//')"
    case "$key" in
      fail2ban) [ -n "$OPT_FAIL2BAN" ] || OPT_FAIL2BAN="$(yesno_value "$key" "$val")";;
      epel) [ -n "$OPT_EPEL" ] || OPT_EPEL="$(yesno_value "$key" "$val")";;
      quota) [ -n "$OPT_QUOTA" ] || OPT_QUOTA="$(yesno_value "$key" "$val")";;
      reboot) [ -n "$OPT_REBOOT" ] || OPT_REBOOT="$(yesno_value "$key" "$val")";;
      mariadb) OPT_MARIADB="$(yesno_value "$key" "$val")"; OPT_MARIADB_CLI=1;;
      php) OPT_PHP="$(yesno_value "$key" "$val")"; OPT_PHP_CLI=1;;
      nodejs) OPT_NODEJS="$(yesno_value "$key" "$val")"; OPT_NODEJS_CLI=1;;
      harden_existing_mariadb) [ -n "$OPT_HARDEN_EXISTING" ] || OPT_HARDEN_EXISTING="$(yesno_value "$key" "$val")";;
      mask_php_fpm) [ -n "$OPT_MASK_PHPFPM" ] || OPT_MASK_PHPFPM="$(yesno_value "$key" "$val")";;
      switch_nodejs) [ -n "$OPT_SWITCH_NODEJS" ] || OPT_SWITCH_NODEJS="$(yesno_value "$key" "$val")";;
      ignore_ip) [ -n "$OPT_IGNORE_IP" ] || OPT_IGNORE_IP="$val";;
      home_base) [ -n "$OPT_HOME_BASE" ] || OPT_HOME_BASE="$val";;
      public_ipv4) [ -n "$OPT_PUBLIC_IPV4" ] || OPT_PUBLIC_IPV4="$val";;
      public_ipv6) [ -n "$OPT_PUBLIC_IPV6" ] || OPT_PUBLIC_IPV6="$val";;
      panel_scopes) [ -n "$OPT_PANEL_SCOPES" ] || OPT_PANEL_SCOPES="$val";;
      panel_rpm) [ -n "$OPT_PANEL_RPM" ] || { OPT_PANEL_RPM="$val"; OPT_PANEL_ACCOUNT=yes; };;
      panel_account) [ -n "$OPT_PANEL_ACCOUNT" ] || OPT_PANEL_ACCOUNT="$(yesno_value "$key" "$val")";;
      panel_port) [ -n "$OPT_PANEL_PORT" ] || OPT_PANEL_PORT="$val";;
      panel_hostname) [ -n "$OPT_PANEL_HOSTNAME" ] || OPT_PANEL_HOSTNAME="$val";;
      panel_admin) [ -n "$OPT_PANEL_ADMIN" ] || OPT_PANEL_ADMIN="$val";;
      dns) [ -n "$OPT_DNS" ] || OPT_DNS="$(yesno_value "$key" "$val")";;
      dns_nameservers) [ -n "$OPT_DNS_NAMESERVERS" ] || OPT_DNS_NAMESERVERS="$val";;
      dns_contact) [ -n "$OPT_DNS_CONTACT" ] || OPT_DNS_CONTACT="$val";;
      dns_ipv4) [ -n "$OPT_DNS_IPV4" ] || OPT_DNS_IPV4="$val";;
      dns_ipv6) [ -n "$OPT_DNS_IPV6" ] || OPT_DNS_IPV6="$val";;
      disable_stock_named) [ -n "$OPT_DISABLE_STOCK_NAMED" ] || OPT_DISABLE_STOCK_NAMED="$(yesno_value "$key" "$val")";;
      mail) [ -n "$OPT_MAIL" ] || OPT_MAIL="$(yesno_value "$key" "$val")";;
      mail_hostname) [ -n "$OPT_MAIL_HOSTNAME" ] || OPT_MAIL_HOSTNAME="$val";;
      mail_antivirus) [ -n "$OPT_MAIL_ANTIVIRUS" ] || OPT_MAIL_ANTIVIRUS="$(yesno_value "$key" "$val")";;
      webmail) [ -n "$OPT_MAIL_WEBMAIL" ] || OPT_MAIL_WEBMAIL="$(yesno_value "$key" "$val")";;
      mail_resolver) [ -n "$OPT_MAIL_RESOLVER" ] || OPT_MAIL_RESOLVER="$(yesno_value "$key" "$val")";;
      php_network) [ -n "$OPT_PHP_NETWORK" ] || OPT_PHP_NETWORK="$(yesno_value "$key" "$val")";;
      keep_rpcbind) [ -n "$OPT_KEEP_RPCBIND" ] || OPT_KEEP_RPCBIND="$(yesno_value "$key" "$val")";;
      swap) [ -n "$OPT_SWAP" ] || OPT_SWAP="$(yesno_value "$key" "$val")";;
      swap_size) [ -n "$OPT_SWAP_SIZE" ] || { swap_size_mb "$val" >/dev/null || die "$OPT_ANSWERS:$n: swap_size: '$val' is not a size from 256M to 64G (e.g. 2G or 1536M)"; OPT_SWAP_SIZE="$val"; };;
      db_browser) [ -n "$OPT_DB_BROWSER" ] || OPT_DB_BROWSER="$(yesno_value "$key" "$val")";;
      db_browser_hostname) [ -n "$OPT_DB_BROWSER_HOSTNAME" ] || OPT_DB_BROWSER_HOSTNAME="$val";;
      allow_unsigned) [ -n "$OPT_ALLOW_UNSIGNED" ] || OPT_ALLOW_UNSIGNED="$(yesno_value "$key" "$val")";;
      *) die "$OPT_ANSWERS:$n: unknown key '$key'";;
    esac
  done <"$OPT_ANSWERS"
}

# ------------------------------------------------------------------ questions
# ask <question> -> 0 for yes. Interactive: asks (default no). Otherwise: no.
ask() {
  local reply
  if [ "$INTERACTIVE" -ne 1 ]; then return 1; fi
  printf '%s [y/N] ' "$1" >&2
  read -r reply || reply=""
  case "$reply" in y|Y|yes|YES|Yes) return 0;; *) return 1;; esac
}

# decide <var-name> <explanation> <question>: fill an undecided yes/no option by
# asking (interactive) or by defaulting to no (unattended). Prints the outcome.
decide() {
  local var="$1" why="$2" q="$3" cur
  cur="${!var}"
  if [ -n "$cur" ]; then return 0; fi
  if [ "$INTERACTIVE" -eq 1 ]; then
    printf '\n%s\n' "$why" >&2
    if ask "$q"; then printf -v "$var" %s yes; else printf -v "$var" %s no; fi
  else
    printf -v "$var" %s no
  fi
}

# ------------------------------------------------------------------ host facts
os_field() { sed -n "s/^$1=//p" /etc/os-release | head -1 | tr -d '"'; }
installed() { quiet rpm -q "$1"; }
unit_active() { quiet systemctl is-active "$1"; }
unit_enabled() { quiet systemctl is-enabled "$1"; }
valid_ip() { printf '%s' "$1" | grep -Eq '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$'; }
# Version comparison: version_lt A B -> 0 when A < B.
version_lt() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }
cur_version() { if installed oxpanel-daemon; then rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon; fi; }

home_base() {
  local b
  if [ -n "$OPT_HOME_BASE" ]; then echo "$OPT_HOME_BASE"; return; fi
  b="$(sed -n 's/^OXPANEL_HOME_BASE=//p' "$ENV_FILE" 2>/dev/null | tail -1 | tr -d '"'"'"'')"
  echo "${b:-/home}"
}

# The address of the session this script runs in: from sshd's environment of
# this process or an ancestor (sudo drops it from ours), else `who`.
session_addr() {
  local pid=$$ conn="" addr=""
  for _ in $(seq 1 12); do
    [ "$pid" -gt 1 ] 2>/dev/null || break
    if [ -r "/proc/$pid/environ" ]; then
      conn="$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -1)" || conn=""
      if [ -n "$conn" ]; then addr="${conn%% *}"; break; fi
    fi
    pid="$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null || echo 1)"
  done
  if [ -z "$addr" ]; then
    addr="$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' | head -1)" || addr=""
  fi
  if [ -n "$addr" ] && valid_ip "$addr"; then echo "$addr"; fi
}

# ------------------------------------------------------------------ stage runner
STAGES_RUN=0
ALL_STAGES="swap nodejs engine selinux nginx mariadb php panel daemon dns mail db-browser panelweb firewall rpcbind fail2ban quota verify"
valid_only() { # every name in the comma-separated list is a stage
  local s
  [ -n "$1" ] || return 1
  case "$1" in ,*|*,|*,,*|*[!a-z0-9,-]*) return 1;; esac
  for s in ${1//,/ }; do
    case " $ALL_STAGES " in *" $s "*) ;; *) return 1;; esac
  done
}
stage() { # <name> <title> <function>
  local name="$1" title="$2" fn="$3" rc=0 before after
  if [ -n "$OPT_ONLY" ] && ! printf ',%s,' "$OPT_ONLY" | grep -q ",$name,"; then return 0; fi
  STAGES_RUN=$((STAGES_RUN + 1))
  say "[$name] $title"
  before="$(wc -l <"$CHANGE_FILE")"
  set +e
  ( set -e; "$fn" )
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    say "FAILED stage '$name'. Nothing is half-recorded: fix the cause (see $LOG) and run install.sh again; it resumes here."
    printf 'result=failed\nfailed_stage=%s\nfinished=%s\n' "$name" "$(date -u +%FT%TZ)" >"$STATE_DIR/status"
    exit 1
  fi
  after="$(wc -l <"$CHANGE_FILE")"
  if [ "$after" -eq "$before" ]; then say "      ok (nothing to change)"; else say "      ok ($((after - before)) change(s))"; fi
}

# ------------------------------------------------------------------ the server's resolvers
# The nameserver lines of /etc/resolv.conf that the system uses (the C
# library takes the first three), one address per line.
resolv_nameservers() { awk '$1 == "nameserver" && $2 != "" {print $2}' /etc/resolv.conf 2>/dev/null | head -3; }
resolv_nameservers_all() { awk '$1 == "nameserver" && $2 != "" {n++} END {print n + 0}' /etc/resolv.conf 2>/dev/null || echo 0; }
# ns_answers <address>: one DNS question (the root's NS, recursion desired)
# to that resolver alone, two tries of 2 s. Succeeds when it answers
# (NOERROR or NXDOMAIN, as the engine counts an answer); otherwise prints
# what happened. Python 3 is on every AlmaLinux 9 (dnf is written in it);
# no dig or host needed. Sends one UDP datagram, changes nothing.
ns_answers() {
  command -v python3 >/dev/null 2>&1 || { echo "not checked: python3 is missing"; return 2; }
  python3 -I -c '
import os, socket, struct, sys
a = sys.argv[1]
qid = struct.unpack(">H", os.urandom(2))[0]
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack(">HH", 2, 1)
why = "no answer"
for _ in range(2):
    try:
        info = socket.getaddrinfo(a, 53, 0, socket.SOCK_DGRAM)[0]
        s = socket.socket(info[0], socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect(info[4])
        s.send(q)
        r = s.recv(4096)
    except socket.timeout:
        why = "no answer within 2 s"
        continue
    except OSError as e:
        print(e.strerror or str(e))
        sys.exit(1)
    if len(r) < 12 or struct.unpack(">H", r[:2])[0] != qid or not r[2] & 0x80:
        print("an answer that does not match the question")
        sys.exit(1)
    rc = r[3] & 15
    if rc in (0, 3):
        sys.exit(0)
    print("answers " + {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}.get(rc, "code %d" % rc))
    sys.exit(1)
print(why)
sys.exit(1)
' "$1" 2>&1
}
# NetworkManager leaves /etc/resolv.conf alone (dns=none, or rc-manager=unmanaged).
resolv_static() {
  grep -rqsiE '^[[:space:]]*(dns[[:space:]]*=[[:space:]]*none|rc-manager[[:space:]]*=[[:space:]]*unmanaged)' /etc/NetworkManager/NetworkManager.conf /etc/NetworkManager/conf.d/ 2>/dev/null \
    || ! grep -qs 'Generated by NetworkManager' /etc/resolv.conf
}
# resolver_report: sets RESOLV_OK, RESOLV_DEAD ("addr (what happened)" per
# line) and RESOLV_N for the nameservers the system uses.
RESOLV_OK="" RESOLV_DEAD="" RESOLV_N=0
resolver_report() {
  local a why
  RESOLV_OK="" RESOLV_DEAD="" RESOLV_N=0
  for a in $(resolv_nameservers); do
    RESOLV_N=$((RESOLV_N + 1))
    if why="$(ns_answers "$a")"; then RESOLV_OK="${RESOLV_OK:+$RESOLV_OK }$a"
    else RESOLV_DEAD="${RESOLV_DEAD:+$RESOLV_DEAD$'\n'}$a ($why)"; fi
  done
}
# How to remove dead resolvers, for the warning and the handbook's words.
resolver_fix_lines() { # <dead addresses, space separated> <working ones>
  local d
  if resolv_static; then
    printf '%s\n' "/etc/resolv.conf is a plain file here (NetworkManager does not write it, e.g. dns=none): remove the line(s):"
    for d in $1; do printf '%s\n' "  sed -i '/^nameserver[[:space:]]\+${d//./\\.}[[:space:]]*\$/d' /etc/resolv.conf"; done
  else
    printf '%s\n' "NetworkManager writes /etc/resolv.conf: set the connection's resolvers instead of editing the file:" \
      "  nmcli connection modify \"\$(nmcli -g NAME connection show --active | head -1)\" ipv4.ignore-auto-dns yes ipv4.dns \"${2:-<working resolver>}\"" \
      "  nmcli connection up \"\$(nmcli -g NAME connection show --active | head -1)\""
  fi
}

# ------------------------------------------------------------------ stage: preflight
# Facts about the host that both the preflight and --check use, so the two
# never disagree.
selinux_mode() { if command -v getenforce >/dev/null; then getenforce; else echo Disabled; fi; }
free_mb_var() { df -Pm /var | awk 'NR==2{print $4}'; }
# Apache httpd installed and enabled or running.
httpd_conflict() { installed httpd && { unit_active httpd || unit_enabled httpd; }; }
# Listeners on port 80 other than nginx (one line each, as ss prints them).
port80_foreign() { ss -H -ltnp 'sport = :80' 2>/dev/null | grep -v 'users:(("nginx"' || true; }
# Nginx files outside OxPanel's that make a default server on 80 or 443: only
# such a server clashes with the engine's catch-all (one on the panel's 8443
# does not).
nginx_foreign_default_server() {
  [ -d /etc/nginx ] || return 0
  grep -rlE '^[^#]*listen[[:space:]]+([^;[:space:]]*:)?(80|443)([[:space:]][^;]*)?[[:space:]]default_server' /etc/nginx --include='*.conf' 2>/dev/null | grep -v '/oxpanel\.d/\|00-oxpanel\.conf' || true
}

preflight() {
  local id ver arch mode free_mb listener
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo ./install.sh)"
  command -v dnf >/dev/null || die "dnf not found: this installer is for AlmaLinux 9"
  id="$(os_field ID)"; ver="$(os_field VERSION_ID)"
  case "$ver" in 9|9.*) ;; *) die "this is $(os_field PRETTY_NAME); OxPanel needs AlmaLinux 9";; esac
  case "$id" in
    almalinux) ;;
    rocky|rhel|centos|ol) warn "$id $ver is a RHEL 9 rebuild but untested; continuing";;
    *) die "unsupported distribution '$id'";;
  esac
  arch="$(uname -m)"
  [ "$arch" = x86_64 ] || die "architecture $arch is not supported (x86_64 only)"
  say "      OS $(os_field PRETTY_NAME), $arch"
  mode="$(selinux_mode)"
  case "$mode" in
    Enforcing) say "      SELinux: Enforcing";;
    Permissive) warn "SELinux is Permissive: OxPanel works, but nothing is enforced; the supported setting is Enforcing";;
    *) warn "SELinux is $mode: OxPanel works, but nothing is confined; the supported setting is Enforcing";;
  esac
  free_mb="$(free_mb_var)"
  if [ "${free_mb:-0}" -lt "$MIN_FREE_MB" ]; then die "only ${free_mb} MB free on /var; at least ${MIN_FREE_MB} MB needed"; fi
  say "      free space on /var: ${free_mb} MB"
  [ -d /run/systemd/system ] || die "systemd is not running as PID 1"
  # The server's resolvers (a dead one makes every lookup wait; engines
  # before 0.5.4 asked only the first). Reported, never a reason to stop.
  resolver_report
  if [ "$RESOLV_N" -eq 0 ]; then
    warn "/etc/resolv.conf names no resolver: this server cannot look up names (packages, certificates, mail)"
  elif [ -z "$RESOLV_OK" ]; then
    warn "no resolver in /etc/resolv.conf answers ($(printf '%s' "$RESOLV_DEAD" | paste -sd';' - | sed 's/;/; /g')): this server cannot look up names; correct /etc/resolv.conf (handbook: \"The panel says a name does not resolve, but DNS is correct\")"
  elif [ -n "$RESOLV_DEAD" ]; then
    warn "a resolver in /etc/resolv.conf does not answer: $(printf '%s' "$RESOLV_DEAD" | paste -sd';' - | sed 's/;/; /g'); every lookup waits for it first. Remove its line (install.sh --check says how; handbook: \"The panel says a name does not resolve, but DNS is correct\")"
  else
    say "      resolvers: $RESOLV_OK answer"
  fi

  # Conflicting web servers.
  if httpd_conflict; then
    if [ "$OPT_FORCE" -eq 1 ]; then warn "Apache httpd is enabled or running; --force given";
    else die "Apache httpd is installed and enabled/running. OxPanel serves sites with Nginx on ports 80 and 443; two web servers would fight over them. Stop and disable httpd (systemctl disable --now httpd) or use --force if you know what you are doing."; fi
  fi
  listener="$(port80_foreign)"
  if [ -n "$listener" ]; then
    if [ "$OPT_FORCE" -eq 1 ]; then warn "something other than nginx listens on port 80; --force given";
    else die "port 80 is in use by something other than nginx: $(printf '%s' "$listener" | head -1 | tr -s ' ')"; fi
  fi
  EXISTING_DEFAULT_SERVER="$(nginx_foreign_default_server)"
  if [ -n "$EXISTING_DEFAULT_SERVER" ]; then
    warn "Nginx already defines a default_server ($(printf '%s' "$EXISTING_DEFAULT_SERVER" | tr '\n' ' ')); the engine's own catch-all will be turned off so the two do not clash (OXPANEL_NGINX_DEFAULT_SERVER=false in $ENV_FILE)"
  fi
}
EXISTING_DEFAULT_SERVER=""

# ------------------------------------------------------------------ locating the RPMs
find_engine_rpm() {
  local f newest=""
  if [ -n "$ENGINE_RPM" ]; then
    [ -r "$ENGINE_RPM" ] || die "cannot read $ENGINE_RPM"
    return 0
  fi
  # --repo-url and --update mean the repository; a piped script has no "beside".
  if [ -n "$OPT_REPO_URL" ] || [ "$OPT_UPDATE" -eq 1 ] || [ -z "$HERE" ]; then return 0; fi
  for f in "$HERE"/oxpanel-daemon-[0-9]*.rpm; do
    [ -e "$f" ] || continue
    case "$f" in *debuginfo*|*debugsource*|*.src.rpm) continue;; esac
    if [ -z "$newest" ] || [ "$(printf '%s\n%s\n' "$newest" "$f" | sort -V | tail -1)" = "$f" ]; then newest="$f"; fi
  done
  ENGINE_RPM="$newest"
}

verify_checksum() { # <file>: against SHA256SUMS beside it, when there is one (and SHA256SUMS.asc first)
  local f="$1" dir base
  dir="$(cd "$(dirname "$f")" && pwd)"; base="$(basename "$f")"
  # A package copied by itself (a panel RPM, say) has no list beside it: its
  # signature, checked next, covers its integrity.
  [ -r "$dir/SHA256SUMS" ] || { note "no SHA256SUMS beside $base: its signature is what proves it intact"; return 0; }
  verify_sums_signature "$dir"
  if ! grep -qF -- " $base" "$dir/SHA256SUMS"; then warn "$base is not listed in $dir/SHA256SUMS"; return 0; fi
  (cd "$dir" && grep -F -- " $base" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $base: do not install it"
  note "checksum ok: $base"
}

# ------------------------------------------------------------------ package signatures
# Every OxPanel package is checked before anything is installed: its rpm
# signature against the release key alone, in an rpm database of our own (the
# host's database, and whatever keys it trusts, are neither used nor changed),
# and SHA256SUMS.asc beside it with gpg. A key file beside this script must be
# the release key (by fingerprint), so a replaced one is noticed; the key used
# is the copy built into this script.
#
# Test only: OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint> makes the key file
# beside this script (or OXPANEL_TEST_RELEASE_KEY_FILE, for a script read from
# a pipe or run from the package) the trusted key when it has that fingerprint
# (the acceptance rig signs its releases and repositories with a throwaway
# key). Every run says so.
TEST_KEY_FPR="$(printf '%s' "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
SIG_KEY="" SIG_DB="" SIG_FPR=""
fmt_fpr() { printf '%s' "$1" | sed -E 's/(.{4})/\1 /g; s/ $//; s/^(.{24}) /\1  /'; }
test_key_banner() {
  [ -n "$TEST_KEY_FPR" ] || return 0
  say "*******************************************************************************"
  say "TEST MODE: OXPANEL_TEST_RELEASE_KEY_FPR is set. Packages are checked against the"
  say "key file beside this script with fingerprint $(fmt_fpr "$TEST_KEY_FPR"),"
  say "NOT against the OxPanel release key. Never set this on a real server."
  say "*******************************************************************************"
}

# key_fpr <file>: the fingerprint of the one public key in an armoured key file
# (gpg, in a keyring of its own); fails when the file holds no key or several.
key_fpr() {
  local h out
  h="$(mktemp -d)"
  out="$(GNUPGHOME="$h" gpg --batch --with-colons --import-options show-only --import "$1" 2>/dev/null \
    | awk -F: '$1=="pub"{s=1;n++;next} s&&$1=="fpr"{f=$10; s=0} END{if(n==1&&f!="")print f; else exit 1}')" || { rm -rf "$h"; return 1; }
  rm -rf "$h"
  printf '%s' "$out"
}

# release_key: decide the trusted key once, check the key file beside this
# script, and make the rpm database that holds that key only.
release_key() {
  [ -z "$SIG_DB" ] || return 0
  local beside="" got want="$RELEASE_KEY_FPR" d="$FLAG_DIR/signatures"
  if [ -n "$HERE" ]; then beside="$HERE/RPM-GPG-KEY-oxpanel"; fi
  mkdir -p "$d"
  if [ -n "$TEST_KEY_FPR" ]; then
    want="$TEST_KEY_FPR"
    if [ -n "${OXPANEL_TEST_RELEASE_KEY_FILE:-}" ]; then beside="$OXPANEL_TEST_RELEASE_KEY_FILE"; fi
    if [ -z "$beside" ] || [ ! -r "$beside" ]; then die "OXPANEL_TEST_RELEASE_KEY_FPR is set, but there is no RPM-GPG-KEY-oxpanel beside install.sh (or OXPANEL_TEST_RELEASE_KEY_FILE)"; fi
    command -v gpg >/dev/null || die "OXPANEL_TEST_RELEASE_KEY_FPR needs gpg (dnf install gnupg2)"
  fi
  if [ -n "$beside" ] && [ -e "$beside" ]; then
    if command -v gpg >/dev/null; then
      got="$(key_fpr "$beside")" || die "$beside is not a single OpenPGP public key. Do not install from this directory: the release key has been replaced or damaged."
      [ "$got" = "$want" ] || die "$beside is not the OxPanel release key: its fingerprint is $(fmt_fpr "$got"), the release key's is $(fmt_fpr "$want"). Someone replaced it; do not install from this directory."
    elif [ "$(cat "$beside")" != "$(release_key_embedded)" ]; then
      die "$beside differs from the release key built into install.sh. Someone replaced it; do not install from this directory."
    fi
  fi
  if [ -n "$TEST_KEY_FPR" ]; then
    SIG_KEY="$beside"
  else
    SIG_KEY="$d/RPM-GPG-KEY-oxpanel"
    release_key_embedded >"$SIG_KEY"
    if command -v gpg >/dev/null; then
      got="$(key_fpr "$SIG_KEY")" || got="none"
      [ "$got" = "$want" ] || die "the key built into install.sh does not have the pinned fingerprint (install.sh is damaged)"
    fi
  fi
  SIG_FPR="$want"
  SIG_DB="$d/rpmdb"
  mkdir -p "$SIG_DB"
  if ! rpm --dbpath "$SIG_DB" --import "$SIG_KEY" >/dev/null 2>&1; then
    die "rpm could not load the release key into its own database ($SIG_DB)"
  fi
}

# verify_sums_signature <dir>: SHA256SUMS.asc (when there is one) must be a
# good signature of SHA256SUMS by the release key. Once per directory.
verify_sums_signature() {
  local dir="$1" h signer mark
  mark="sums-$(printf '%s' "$dir" | sha256sum | cut -c1-16)"
  if flag_is "$mark"; then return 0; fi
  flag_set "$mark"
  if [ ! -e "$dir/SHA256SUMS.asc" ]; then note "no SHA256SUMS.asc in $dir: the checksum list is not signed (each package's own signature is checked)"; return 0; fi
  if ! command -v gpg >/dev/null; then warn "gpg is not installed, so SHA256SUMS.asc was not checked (each package's own signature is checked with rpm)"; return 0; fi
  release_key
  h="$(mktemp -d)"
  GNUPGHOME="$h" gpg --batch --quiet --import "$SIG_KEY" >/dev/null 2>&1 || true
  signer="$(GNUPGHOME="$h" gpg --batch --status-fd 1 --verify "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS" 2>/dev/null | awk '$2=="VALIDSIG"{print $NF}')" || signer=""
  rm -rf "$h"
  [ "$signer" = "$SIG_FPR" ] || die "SHA256SUMS.asc in $dir is not a good signature of SHA256SUMS by the OxPanel release key: the list of checksums was changed or replaced. Do not install from this directory."
  note "SHA256SUMS.asc: good signature by $(fmt_fpr "$SIG_FPR")"
}

# verify_package <file>: checksum and signature of one OxPanel package, or stop.
verify_package() {
  local f="$1" base out rc=0 sigs
  base="$(basename "$f")"
  [ -r "$f" ] || die "cannot read $f"
  release_key
  verify_checksum "$f"
  out="$(LC_ALL=C rpm --dbpath "$SIG_DB" -K "$f" 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    case "$out" in *": digests signatures OK")
      note "signature ok: $base (key $(fmt_fpr "$SIG_FPR"))"; return 0;;
    esac
  fi
  sigs="$(LC_ALL=C rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}|%{SIGPGP:pgpsig}|%{DSAHEADER:pgpsig}|%{SIGGPG:pgpsig}' "$f" 2>/dev/null)" || sigs=""
  if [ "$rc" -eq 0 ] && [ "$sigs" = "(none)|(none)|(none)|(none)" ]; then
    case "$out" in *": digests OK")
      if [ "$OPT_ALLOW_UNSIGNED" = yes ]; then
        warn "$base is NOT signed; it is installed anyway because of --allow-unsigned (nothing proves who built it)"
        return 0
      fi
      die "$base is not signed. Released OxPanel packages are signed by the release key ($(fmt_fpr "$SIG_FPR")); this one may be a development build or may have been altered. Nothing was installed. To install an unsigned build you trust, run again with --allow-unsigned.";;
    esac
  fi
  log_line "rpm -K $f: $out"
  die "$base FAILED the signature check: it was not signed by the OxPanel release key, or it was changed after signing (rpm: $(printf '%s' "$out" | tail -1)). Nothing was installed. Do not install it."
}
log_line() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$LOG" 2>/dev/null || true; }

# verify_packages: every OxPanel package this run would install, before any stage.
verify_packages() {
  if [ -n "$ENGINE_RPM" ] && [ "$ENGINE_FROM_REPO" -ne 1 ]; then verify_package "$ENGINE_RPM"; fi
  if [ -n "$OPT_PANEL_RPM" ]; then verify_package "$OPT_PANEL_RPM"; fi
}

release_key_embedded() {
  cat <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGsQb14BEADDUV+4AEjrIAjJ1BJQB4X7lw1zuvQWzuZB4pX074KjNyDuEpTk
nnaKQo7dS3k9uIXqDhgRjrLFk9vYGXpzE7tgNfgbMUqp/jAi8AVUgyKMKIC/qZbr
IL20ZP+/Li3ytNO/34NE1AW+ZkEf8C3WiGefGRUGoSoUcJ/tGxugpAopV1uY20/d
2+WR2lqsaMZa3FmqYZEYQcmjF89/CoN9iop4OY1WbOoqUn8GZqeeL58Nj49nbxxn
XM91O1dHitaBAB4WkpzwR+SfmIt//2Z1CTTKv4RmNRH4ClFa6z60psyb71dTgAJF
pChyhA0mXznOzwnPChUJV7/fS+E7ljO6yIvcmk5+noCjji56lfuKLxhtxgalrP/P
jeARIhPaQXjWTkJa/jjWdhNy+jDMCas2ASZNfLVlFSy+Na1tlYoQdF7x/LKf6H/g
T/MwpcFNw5K6oHivxiqkAgaxvG/yAYVu12PqDsMGiNjcghvF6zTz832ALzUIukYA
opaePA1tEbx3SnaesVW9vZKJvD0CB4rKLg2Gp3LOmDAxtWAsPpY0GiCaWw9fHReE
bvyV6SZ1Ji84QKoL2tNnDyaOGwomAEA4QmmtikG3Z21p8sKNITtrQoZ2WY9U/EYG
rWk+u2XDkmfcxRewOdAurJZ+wl6WKSm38mMesCFDM1LRJFurTVu2XUKSzQARAQAB
tC1PeFNlcnZlcnMgUGFja2FnZXMgPG94cGFja2FnZXNAb3hzZXJ2ZXJzLmNvbT6J
AlcEEwEIAEEWIQRpZtJ7ZCJFp6NjqI+M4U0HzlR8PgUCaxBvXgIbAwUJBaOagAUL
CQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRCM4U0HzlR8PrzWEACwSuWJvOOL
c5Kw1QF2iAQP7beuc57qD65tyhcnk+5TEpHGBL4LK5Zbt8Vkd/nY1vaZJpA8b+VR
bHrM+G0gzxZ9TWSwCswCk7btX8n1Pq+udpY3FPkozT9YnLb4QiHEVu0BxX8FbNqU
rAPKET+1K9GJvmEF5j67z35nKV8puQZbTP+IG6Sv9lUBTNHxaTJr+cPn1rNv8ODi
GuvK1khhjllKeJQpDJHS/2ykGdkoAjvfYpN+vNQKBF9zxR52M9zfyrESbtYKhVuE
ImiSnzK7cGMgHEaRKq7IrzdOMvjy7k0mwTRtgSQsiYjfls9S8dRpu/kYl7BLiG4s
2xf8PQ2xsK9ZvoKZ6dSTO3IsxUs2IVJA5ILyvUJL7Y17Uhxfxy2PR9DHIjFu3jAu
3NXoJlqj+gXWc952gB6pjsnMYlOf5riV/9KgekEYR8jKGj3ghiw9YKdBMKz29H9v
mrqI+BIfhTNH3e7S5ITclIgthktXRGaOOsNEC9Ra+6/vugJ0bHcK6s2UQqPZ9mL7
KX4tplhQkfJG/rI2Q63wc4kBUgX7ttwq2qW8edMms85gy6Hu/KEDpw3xjrZNWJz+
3+0NrL0u6ZbnJ8uhilfZcNnidMh1dLe++msPpuLh6D5TZY+4r3DvmWCjgDMzvqew
MlDWrEGELHxXsnRiFK0c0UHJbOpq1eHnZw==
=3uZ+
-----END PGP PUBLIC KEY BLOCK-----
KEY
}

rpm_field() { rpm -qp --qf "%{$2}" "$1" 2>/dev/null; }

# ------------------------------------------------------------------ remembered choices
# choice_of <key>: the value a run recorded in the choices file (empty: none).
choice_of() { sed -n "s/^$1=//p" "$CHOICES_FILE" 2>/dev/null | tail -1; }
# remember_choice <key> <value>: keep one choice for later runs and updates.
remember_choice() {
  mkdir -p "$STATE_DIR"
  if [ -r "$CHOICES_FILE" ]; then
    { grep -v "^$1=" "$CHOICES_FILE" || true; printf '%s=%s\n' "$1" "$2"; } >"$CHOICES_FILE.new" && mv -f "$CHOICES_FILE.new" "$CHOICES_FILE"
  else printf '%s=%s\n' "$1" "$2" >"$CHOICES_FILE"; fi
}

# ------------------------------------------------------------------ stage: swap
# A server with no swap at all gets a swap file: without one, a peak of
# memory (a dnf transaction, a big import, ClamAV loading its signatures)
# makes the kernel kill a process (often MariaDB) instead of slowing down.
# Existing swap (a partition, a file, zram) is never touched.
SWAPFILE=/swapfile
SWAP_MARKER=/var/lib/oxpanel-installer/swapfile-by-installer
SWAP_MIN_LEFT_MB=10240
# swap_size_mb <SIZE>: 2G, 1536M (also lower case) -> megabytes; fails when
# not a size from 256 MB to 64 GB.
swap_size_mb() {
  local n
  case "$1" in
    *[Gg]) n="${1%[Gg]}"; case "$n" in ''|*[!0-9]*) return 1;; esac; n=$((10#$n * 1024));;
    *[Mm]) n="${1%[Mm]}"; case "$n" in ''|*[!0-9]*) return 1;; esac; n=$((10#$n));;
    *) return 1;;
  esac
  [ "$n" -ge 256 ] && [ "$n" -le 65536 ] || return 1
  printf '%s' "$n"
}
swap_choice() {
  if [ -n "$OPT_SWAP" ]; then printf '%s' "$OPT_SWAP"; return 0; fi
  if [ "$(choice_of swap)" = no ]; then echo no; else echo yes; fi
}
mem_mb() { awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0; }
# (rounded up: the kernel counts one page less than the file or partition, its header)
swap_active_mb() { awk 'NR > 1 {kb += $3} END {print int((kb + 1023) / 1024)}' /proc/swaps 2>/dev/null || echo 0; }
swap_active() { [ "$(awk 'NR > 1' /proc/swaps 2>/dev/null | wc -l)" -gt 0 ]; }
swap_in_fstab() { awk '!/^[[:space:]]*#/ && $3 == "swap" {f = 1} END {exit !f}' /etc/fstab 2>/dev/null; }
# The size to create: --swap-size, else 2 GB with up to 2 GB of memory, as
# much as the memory (rounded up to 256 MB) up to 4 GB, and 4 GB above that.
swap_wanted_mb() {
  local m
  if [ -n "$OPT_SWAP_SIZE" ]; then swap_size_mb "$OPT_SWAP_SIZE"; return 0; fi
  m="$(mem_mb)"
  if [ "$m" -le 2048 ]; then echo 2048
  elif [ "$m" -le 4096 ]; then echo $(( (m + 255) / 256 * 256 ))
  else echo 4096; fi
}
# Why a swap file cannot work on this server (empty: it can).
swap_unsupported() {
  local v f
  v="$(systemd-detect-virt -c 2>/dev/null || true)"
  if [ -n "$v" ] && [ "$v" != none ]; then printf 'this server is a container (%s): its swap is the host'"'"'s business' "$v"; return 0; fi
  if [ -e /proc/user_beancounters ]; then printf 'this server is an OpenVZ/Virtuozzo container: its swap is the host'"'"'s business'; return 0; fi
  if ! command -v mkswap >/dev/null || ! command -v swapon >/dev/null; then printf 'mkswap or swapon is missing'; return 0; fi
  f="$(findmnt -no FSTYPE --target "$(dirname "$SWAPFILE")" 2>/dev/null || true)"
  case "$f" in
    xfs|ext4|ext3|ext2) ;;
    btrfs) printf 'the root file system is btrfs (a swap file there needs a file system layout of its own)';;
    *) printf 'the root file system is %s (a swap file is made only on XFS or ext4)' "${f:-unknown}";;
  esac
}
# What the swap stage would do, one word and its details:
#   off | active MB | fstab | unsupported REASON | foreign | space MB LEFT | create MB
swap_plan() {
  local why mb avail
  if [ "$(swap_choice)" = no ]; then echo off; return 0; fi
  if swap_active; then echo "active $(swap_active_mb)"; return 0; fi
  if swap_in_fstab; then echo fstab; return 0; fi
  why="$(swap_unsupported)"
  if [ -n "$why" ]; then echo "unsupported $why"; return 0; fi
  if [ -e "$SWAPFILE" ] && [ ! -e "$SWAP_MARKER" ]; then echo foreign; return 0; fi
  mb="$(swap_wanted_mb)"
  avail="$(df -Pm "$(dirname "$SWAPFILE")" | awk 'NR==2{print $4}')"
  # A file left by an interrupted run of this stage is made again: its room counts as free.
  if [ -f "$SWAPFILE" ]; then avail=$(( avail + $(du -m "$SWAPFILE" | cut -f1) )); fi
  if [ $(( avail - mb )) -lt "$SWAP_MIN_LEFT_MB" ]; then echo "space $mb $(( avail - mb ))"; return 0; fi
  echo "create $mb"
}
stage_swap() {
  local plan w1 w2 rest
  plan="$(swap_plan)"; read -r w1 w2 rest <<<"$plan"
  case "$w1" in
    off) note "no swap file (--no-swap, remembered; --swap creates one)"; return 0;;
    active) note "swap already on ($w2 MB in total): left as it is"; return 0;;
    fstab) note "/etc/fstab names swap (not on at the moment): left as it is"; return 0;;
    unsupported) note "no swap file: ${plan#unsupported }"; return 0;;
    foreign) warn "no swap file created: $SWAPFILE exists, is not in use and was not made by OxPanel (switch it on yourself, or remove it and run the installer again)"; return 0;;
    space) warn "no swap file created: a $w2 MB swap file would leave only $rest MB free on $(dirname "$SWAPFILE") (the installer keeps 10 GB free). Free some space, choose a smaller size with --swap-size, or --no-swap"; return 0;;
    create) ;;
    *) die "swap: unexpected plan '$plan'";;
  esac
  # Marked first: an interrupted run finds its own half-made file and makes it again.
  : >"$SWAP_MARKER"
  rm -f "$SWAPFILE"
  # Private from the first byte (it will hold pieces of every process's memory).
  ( umask 077; run dd if=/dev/zero of="$SWAPFILE" bs=1M count="$w2" status=none ) || { rm -f "$SWAPFILE"; return 1; }
  run chown root:root "$SWAPFILE" || return 1
  run chmod 0600 "$SWAPFILE" || return 1
  run mkswap "$SWAPFILE" || return 1
  if quiet selinuxenabled; then
    # The policy's label for swap files, kept for a relabel too (semanage:
    # policycoreutils-python-utils, which the engine package needs anyway).
    if ! command -v semanage >/dev/null; then run dnf -y -q install policycoreutils-python-utils || true; fi
    if ! matchpathcon -n "$SWAPFILE" 2>/dev/null | grep -q ':swapfile_t:' && command -v semanage >/dev/null; then
      run semanage fcontext -a -t swapfile_t "$SWAPFILE" || return 1
    fi
    if matchpathcon -n "$SWAPFILE" 2>/dev/null | grep -q ':swapfile_t:'; then run restorecon "$SWAPFILE" || return 1
    else run chcon -t swapfile_t "$SWAPFILE" || return 1; fi
  fi
  run swapon "$SWAPFILE" || return 1
  if ! awk -v f="$SWAPFILE" '!/^[[:space:]]*#/ && $1 == f {x = 1} END {exit !x}' /etc/fstab; then
    printf '%s none swap defaults 0 0\n' "$SWAPFILE" >>/etc/fstab
  fi
  changed "swap file $SWAPFILE created ($w2 MB, mode 0600, label swapfile_t), switched on and added to /etc/fstab"
}

# ------------------------------------------------------------------ stage: nodejs
stage_nodejs() {
  if [ "$OPT_NODEJS" != yes ]; then note "skipped (--no-nodejs): Node.js applications will be unavailable"; return 0; fi
  local enabled node_major=""
  enabled="$(dnf -q module list --enabled nodejs 2>/dev/null | awk '$1=="nodejs"{print $2}' | head -1 || true)"
  if command -v node >/dev/null; then node_major="$(node --version | sed 's/^v//; s/\..*//')"; fi
  if [ -n "$node_major" ] && [ "$node_major" -lt 22 ] && [ "$OPT_SWITCH_NODEJS" != yes ]; then
    warn "Node.js $node_major is installed and is not touched (Node.js 22 is the minimum for applications); run again with --switch-nodejs to replace it with stream 22"
    return 0
  fi
  if [ -n "$node_major" ] && [ "$node_major" -ge 22 ] && installed npm; then
    note "Node.js $(node --version) and npm are installed${enabled:+ (module stream $enabled)}"; return 0
  fi
  if [ -n "$node_major" ] && [ "$node_major" -lt 22 ]; then
    run dnf -y module switch-to nodejs:22 || return 1
  else
    run dnf -y module enable nodejs:22 || return 1
  fi
  run dnf -y install nodejs npm || return 1
  changed "Node.js 22 stream enabled; nodejs and npm installed ($(node --version))"
}

# ------------------------------------------------------------------ the repository
# The OxPanel repository: static files, metadata and packages signed by the
# release key. Its root and channel are recorded in the repository file (the
# "# oxpanel-..." lines) so that later runs and oxpanel-update use the same.
# The file is written with enabled=0: `dnf upgrade` (and dnf-automatic) never
# update OxPanel by themselves; oxpanel-update does, with the installer steps.
REPO_KEY_FILE=/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel
repo_marker() { sed -n "s/^# oxpanel-$1=//p" "$REPO_FILE" 2>/dev/null | tail -1; }
repo_root() {
  local u="${OPT_REPO_URL:-${OXPANEL_REPO_URL:-}}"
  [ -n "$u" ] || u="$(repo_marker root)"
  [ -n "$u" ] || u="$REPO_URL_DEFAULT"
  printf '%s' "${u%/}"
}
repo_channel() {
  local c="$OPT_CHANNEL"
  [ -n "$c" ] || c="$(repo_marker channel)"
  printf '%s' "${c:-stable}"
}
# shellcheck disable=SC2016  # $basearch is dnf's variable, written literally
repo_baseurl() { printf '%s/%s/el9/$basearch/' "$(repo_root)" "$(repo_channel)"; }
repo_check_settings() {
  local u c
  u="$(repo_root)"; c="$(repo_channel)"
  case "$c" in stable|testing) ;; *) die "--channel must be stable or testing, not '$c'";; esac
  printf '%s' "$u" | grep -Eq '^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$' \
    || die "the repository address '$u' is not a plain http(s) URL (no user name or password in it, no spaces or quotes)"
  case "$u" in http://*) warn "the repository is reached over plain HTTP ($u): packages and metadata are still checked against the release key, but use HTTPS where you can (a man in the middle could serve old metadata)";; esac
}

# dnf with a configuration of its own in this run's private folder: only the
# OxPanel repository, its metadata checked against the trusted key (the one
# built into this script); the host's repositories, cache, logs, history and
# rpm keys are neither used nor changed.
PRIV=""
dnf_priv() {
  dnf -y --setopt=reposdir="$PRIV/repos.d" --setopt=cachedir="$PRIV/cache" --setopt=logdir="$PRIV/log" \
    --setopt=persistdir="$PRIV/persist" --noplugins --repo oxpanel-fetch "$@"
}
repo_prepare() {
  [ -z "$PRIV" ] || return 0
  release_key
  PRIV="$FLAG_DIR/dnf"
  mkdir -p "$PRIV/repos.d" "$PRIV/cache" "$PRIV/log" "$PRIV/persist" "$PRIV/pkgs"
  printf '[oxpanel-fetch]\nname=OxPanel (%s)\nbaseurl=%s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://%s\nmetadata_expire=0\nskip_if_unavailable=0\n' \
    "$(repo_channel)" "$(repo_baseurl)" "$SIG_KEY" >"$PRIV/repos.d/oxpanel-fetch.repo"
}
# repo_die <dnf output file>: say why the repository could not be used.
repo_die() {
  local out="$1" why last
  cat "$out" >>"$LOG" 2>/dev/null || true
  last="$(grep -v '^[[:space:]]*$' "$out" | tail -1 | cut -c1-200)"
  if grep -Eqi 'gpg|signature|repomd\.xml\.asc|public key' "$out"; then
    why="its metadata is not signed by the OxPanel release key ($(fmt_fpr "$SIG_FPR")), or was changed after signing. Do not use this repository"
  elif grep -Eqi 'Curl error \((6|7|28|35|60)\)|Could not resolve|Failed to connect|Connection refused|timed out|Status code: 404|Cannot download repomd' "$out"; then
    why="it cannot be reached, or is not an OxPanel repository (check the address and the network)"
  else
    why="dnf could not read it"
  fi
  die "the OxPanel repository $(repo_root) (channel $(repo_channel)) cannot be used: $why. dnf said: $last. Nothing was installed or changed."
}
# repo_versions <name>: REPO_VERSIONS = every version-release of a package the
# repository offers, oldest first, one per line. (Globals, not output: a die
# inside $(...) would only end the subshell.)
REPO_VERSIONS="" FETCHED=""
repo_versions() {
  local out="$PRIV/query.out"
  if ! dnf_priv -q repoquery --qf '%{version}-%{release}' "$1" >"$PRIV/query.txt" 2>"$out"; then repo_die "$out"; fi
  # Only version-release lines (dnf may say more, e.g. when it imports the key).
  REPO_VERSIONS="$(grep -E '^[0-9][0-9A-Za-z.+~_]*-[0-9A-Za-z.+~_]+$' "$PRIV/query.txt" | sort -uV || true)"
}
# repo_fetch <name> <version-release>: download that package into the private
# folder and check it like a package beside this script, but strictly: it must
# be exactly what the metadata names, and signed (a repository package is
# never accepted unsigned). FETCHED = the file.
repo_fetch() {
  local name="$1" vr="$2" url file got out="$PRIV/fetch.out"
  dnf_priv -q repoquery --location "$name-$vr" >"$PRIV/location.txt" 2>"$out" || repo_die "$out"
  url="$(grep -E '^https?://' "$PRIV/location.txt" | head -1 || true)"
  case "$url" in http://*|https://*) ;; *) die "the repository gave no download address for $name-$vr (got '$url')";; esac
  file="$PRIV/pkgs/$(basename "$url")"
  printf '+ curl %s\n' "$url" >>"$LOG"
  if ! curl -fsS --proto '=https,http' --retry 2 --connect-timeout 20 -o "$file" "$url" 2>"$out"; then
    die "could not download $name-$vr from $url ($(tail -1 "$out")). Nothing was installed or changed."
  fi
  got="$(rpm -qp --nosignature --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$file" 2>/dev/null || true)"
  [ "$got" = "$name-$vr" ] || die "the repository's file $(basename "$url") is $got, not $name-$vr as its metadata says: the repository was changed after it was signed. Nothing was installed or changed."
  verify_package_strict "$file"
  FETCHED="$file"
}
verify_package_strict() {
  local f="$1" base out rc=0
  base="$(basename "$f")"
  out="$(LC_ALL=C rpm --dbpath "$SIG_DB" -K "$f" 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ]; then case "$out" in *": digests signatures OK") note "signature ok: $base (key $(fmt_fpr "$SIG_FPR"), from the repository)"; return 0;; esac; fi
  log_line "rpm -K $f: $out"
  die "$base from the repository FAILED the signature check: it is not signed by the OxPanel release key, or it was changed after signing (rpm: $(printf '%s' "$out" | tail -1)). Packages from a repository are never installed unsigned. Nothing was installed or changed."
}

# Version comparison of version-release strings (or bare versions).
vr_cmp() { # <a> <b> -> prints -1, 0 or 1
  if [ "$1" = "$2" ]; then echo 0; elif [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; then echo -1; else echo 1; fi
}
minor_of() { printf '%s' "$1" | cut -d. -f1-2; }

# The engine from the repository, decided in the preflight: the newest version
# (or --to), downloaded and checked; nothing on the host changes here.
repo_resolve_engine() {
  local installed versions target
  repo_check_settings
  repo_prepare
  note "repository: $(repo_root) (channel $(repo_channel))"
  repo_versions oxpanel-daemon; versions="$REPO_VERSIONS"
  [ -n "$versions" ] || die "the OxPanel repository $(repo_root) (channel $(repo_channel)) offers no oxpanel-daemon package. Nothing was installed or changed."
  if [ -n "$OPT_TO" ]; then
    target="$(printf '%s\n' "$versions" | awk -v t="$OPT_TO" '$0==t || index($0, t "-")==1 || index($0, t ".")==1' | tail -1)"
    [ -n "$target" ] || die "the repository has no oxpanel-daemon $OPT_TO; it offers: $(printf '%s\n' "$versions" | paste -sd' ' -). Nothing was changed."
  else
    target="$(printf '%s\n' "$versions" | tail -1)"
  fi
  installed="$(cur_version)"
  note "engine: installed ${installed:-none}; the repository offers $(printf '%s\n' "$versions" | paste -sd' ' -)"
  ENGINE_FROM_REPO=1
  if [ -n "$installed" ]; then
    case "$(vr_cmp "$target" "$installed")" in
      0) ENGINE_REPO_CURRENT=1; note "the engine is up to date ($installed)"; return 0;;
      -1)
        if [ -z "$OPT_TO" ]; then
          ENGINE_REPO_CURRENT=1
          warn "the installed engine $installed is newer than any in the repository (newest: $target); it is left as it is"
          return 0
        fi
        if [ "$(minor_of "$target")" != "$(minor_of "$installed")" ] && [ "$OPT_FORCE_ROLLBACK" -ne 1 ]; then
          die "going back from $installed to $target crosses a minor version: a newer engine may have converted records that an older one cannot read. Restore a backup instead, or run again with --force-rollback if you know the records are compatible. Nothing was changed."
        fi
        note "ROLLBACK: $installed -> $target (--to)";;
    esac
  fi
  if [ "$OPT_CHECK" -eq 1 ] && [ "$OPT_UPDATE" -eq 1 ]; then note "would install: oxpanel-daemon-$target"; fi
  repo_fetch oxpanel-daemon "$target"; ENGINE_RPM="$FETCHED"
}

# Engine requirements of the panel, checked before anything changes: the
# panel package to be installed (--panel-rpm), or the installed panel when
# the engine changes, against the engine version this run leaves behind.
engine_after() {
  if [ -n "$ENGINE_RPM" ]; then rpm -qp --qf '%{VERSION}-%{RELEASE}' "$ENGINE_RPM" 2>/dev/null; else cur_version; fi
}
req_ok() { # <engine version-release> <op> <required version>
  local have="$1" op="$2" want="$3" c
  case "$want" in *-*) ;; *) have="${have%%-*}";; esac
  c="$(vr_cmp "$have" "$want")"
  case "$op" in
    '>=') [ "$c" -ge 0 ];; '>') [ "$c" -gt 0 ];; '<=') [ "$c" -le 0 ];; '<') [ "$c" -lt 0 ];; '='|'==') [ "$c" -eq 0 ];; *) return 0;;
  esac
}
check_panel_requirements() {
  local engine reqs what op want line
  engine="$(engine_after)"
  [ -n "$engine" ] || return 0
  if [ -n "$OPT_PANEL_RPM" ] && [ -r "$OPT_PANEL_RPM" ]; then
    what="the panel package $(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$OPT_PANEL_RPM" 2>/dev/null)"
    reqs="$(rpm -qp --requires "$OPT_PANEL_RPM" 2>/dev/null | grep '^oxpanel-daemon' || true)"
  elif installed oxpanel-panel && [ "$engine" != "$(cur_version)" ]; then
    what="the installed panel $(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}' oxpanel-panel)"
    reqs="$(rpm -q --requires oxpanel-panel 2>/dev/null | grep '^oxpanel-daemon' || true)"
  else
    return 0
  fi
  while read -r line; do
    [ -n "$line" ] || continue
    read -r _ op want <<<"$line"
    [ -n "${want:-}" ] || continue
    if ! req_ok "$engine" "$op" "$want"; then
      if [ -n "$OPT_PANEL_RPM" ]; then
        die "$what needs oxpanel-daemon $op $want, but this run would leave the engine at $engine. Update the engine first (oxpanel-update, or a newer release), then install this panel. Nothing was installed or changed."
      fi
      die "$what needs oxpanel-daemon $op $want, but this run would change the engine to $engine. Give the matching panel package in the same run (--panel-rpm FILE), or choose another engine version (--to). Nothing was installed or changed."
    fi
  done <<<"$reqs"
  note "panel requirement met: $(printf '%s' "$reqs" | paste -sd' ' -) (engine $engine)"
}

# ------------------------------------------------------------------ stage: engine
setup_repo() {
  local want
  release_key
  if ! cmp -s "$SIG_KEY" "$REPO_KEY_FILE"; then
    install -D -m 0644 "$SIG_KEY" "$REPO_KEY_FILE"; quiet restorecon "$REPO_KEY_FILE" || true
    changed "installed the release key ($(fmt_fpr "$SIG_FPR")) as $REPO_KEY_FILE"
  fi
  want="# Written by the OxPanel installer. Not enabled on purpose: dnf upgrade
# (and dnf-automatic) leave OxPanel alone; update it with: sudo oxpanel-update
# (the packages, then the installer's steps). See docs/HANDBOOK.md section 12.
# oxpanel-root=$(repo_root)
# oxpanel-channel=$(repo_channel)
[oxpanel]
name=OxPanel engine ($(repo_channel))
baseurl=$(repo_baseurl)
enabled=0
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$REPO_KEY_FILE
"
  if [ "$(cat "$REPO_FILE" 2>/dev/null || true)" != "$(printf '%s' "$want")" ]; then
    printf '%s' "$want" >"$REPO_FILE"; chmod 0644 "$REPO_FILE"; quiet restorecon "$REPO_FILE" || true
    changed "wrote $REPO_FILE ($(repo_root), channel $(repo_channel); updates: oxpanel-update)"
  fi
}

stage_engine() {
  local before after target tver
  before="$(cur_version)"
  if [ "$ENGINE_FROM_REPO" -eq 1 ]; then setup_repo; fi
  if [ "$ENGINE_REPO_CURRENT" -eq 1 ]; then
    note "oxpanel-daemon $before is installed (the repository's version)"
  elif [ -n "$ENGINE_RPM" ]; then
    [ "$(rpm_field "$ENGINE_RPM" NAME)" = oxpanel-daemon ] || die "$ENGINE_RPM is not an oxpanel-daemon package"
    tver="$(rpm_field "$ENGINE_RPM" VERSION)-$(rpm_field "$ENGINE_RPM" RELEASE)"
    if [ -n "$before" ] && version_lt "$tver" "$before"; then
      if [ "$ENGINE_FROM_REPO" -eq 1 ] && [ -n "$OPT_TO" ]; then
        note "going back to $(basename "$ENGINE_RPM") from $before (--to)"
        run dnf -y downgrade "$ENGINE_RPM" || return 1
      else
        warn "installed $before is newer than $tver; not downgrading (from the repository: oxpanel-update --to VERSION)"
        return 0
      fi
    elif [ "$before" = "$tver" ]; then note "oxpanel-daemon $before is already installed"; else
      note "installing $(basename "$ENGINE_RPM")${before:+ (upgrade from $before)}"
      run dnf -y install "$ENGINE_RPM" || return 1
    fi
  else
    die "no engine RPM: give one on the command line, put oxpanel-daemon-*.rpm beside install.sh, or install from the repository"
  fi
  # The weak dependencies are what the handbook calls required for SFTP and quotas.
  run dnf -y install openssh-server xfsprogs || return 1
  after="$(cur_version)"
  if [ "$before" != "$after" ]; then changed "oxpanel-daemon ${before:-(none)} -> $after"; fi
  target="$(oxpanel-daemon --version 2>/dev/null || true)"; note "engine: $target"
  engine_env_block
}

# The installer's own settings in daemon.env live in one marked block, rewritten
# from scratch each run, so a second run changes nothing and a hand edit outside
# it is never touched. The block is a function of host facts and options only;
# the panel's peer-scope line is kept from the previous run unless a new one is given.
env_block_current() { [ -r "$ENV_FILE" ] || return 0; awk -v b="$ENV_BEGIN" -v e="$ENV_END" '$0==b{f=1;next} $0==e{f=0;next} f' "$ENV_FILE"; }
env_block_content() {
  local scopes=""
  if [ -n "$EXISTING_DEFAULT_SERVER" ]; then echo "OXPANEL_NGINX_DEFAULT_SERVER=false"; fi
  if [ -n "$OPT_PANEL_SCOPES" ] && id -u panelapi >/dev/null 2>&1; then
    scopes="OXPANEL_PEER_SCOPES=$(id -u panelapi):${OPT_PANEL_SCOPES}"
  else
    scopes="$(env_block_current | grep '^OXPANEL_PEER_SCOPES=' || true)"
  fi
  if [ -n "$scopes" ]; then echo "$scopes"; fi
  dns_env_lines
  mail_env_lines
  dbb_env_lines
  public_env_lines
}

# This host's public addresses (OXPANEL_PUBLIC_IPV4/_IPV6), per family: the
# one given (--public-ipv4, else --dns-ipv4), else what the block says. Never
# guessed from the interfaces (behind NAT they are private).
public_env_lines() {
  local fam want
  for fam in 4 6; do
    if [ "$fam" = 4 ]; then want="${OPT_PUBLIC_IPV4:-$OPT_DNS_IPV4}"; else want="${OPT_PUBLIC_IPV6:-$OPT_DNS_IPV6}"; fi
    if [ -n "$want" ]; then echo "OXPANEL_PUBLIC_IPV$fam=$want"
    else env_block_current | grep -E "^OXPANEL_PUBLIC_IPV$fam=" || true; fi
  done
}

# The checks the engine applies to OXPANEL_PUBLIC_IPV4/_IPV6 (it would refuse
# to start otherwise): an address of the family, not unspecified, loopback or
# multicast (nor broadcast).
valid_public_ipv4() {
  local a b c d
  printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
  IFS=. read -r a b c d <<<"$1"
  [ "$a" -le 255 ] && [ "$b" -le 255 ] && [ "$c" -le 255 ] && [ "$d" -le 255 ] || return 1
  [ "$a" -ne 0 ] && [ "$a" -ne 127 ] && [ "$a" -lt 224 ]
}
valid_public_ipv6() {
  printf '%s' "$1" | grep -Eq '^[0-9a-fA-F:]+$' && printf '%s' "$1" | grep -q ':' || return 1
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in ::|::1|ff*) return 1;; esac
}
decide_public() {
  if [ -n "$OPT_PUBLIC_IPV4" ]; then valid_public_ipv4 "$OPT_PUBLIC_IPV4" || die "--public-ipv4: '$OPT_PUBLIC_IPV4' is not a public IPv4 address of this host"; fi
  if [ -n "$OPT_PUBLIC_IPV6" ]; then valid_public_ipv6 "$OPT_PUBLIC_IPV6" || die "--public-ipv6: '$OPT_PUBLIC_IPV6' is not a public IPv6 address of this host"; fi
  if [ -z "$OPT_PUBLIC_IPV4" ] && [ -n "$OPT_DNS_IPV4" ] && ! valid_public_ipv4 "$OPT_DNS_IPV4"; then die "--dns-ipv4: '$OPT_DNS_IPV4' cannot be this host's public address"; fi
  if [ -z "$OPT_PUBLIC_IPV6" ] && [ -n "$OPT_DNS_IPV6" ] && ! valid_public_ipv6 "$OPT_DNS_IPV6"; then die "--dns-ipv6: '$OPT_DNS_IPV6' cannot be this host's public address"; fi
  if grep -Eq '^[[:space:]]*OXPANEL_PUBLIC_IPV[46]=' "$ENV_FILE" 2>/dev/null && ! env_block_current | grep -Eq '^OXPANEL_PUBLIC_IPV[46]='; then
    if [ -n "$OPT_PUBLIC_IPV4$OPT_PUBLIC_IPV6" ]; then
      die "$ENV_FILE already sets OXPANEL_PUBLIC_IPV4/_IPV6 outside the installer's block; change it there, or remove those lines and run again"
    fi
  fi
}

# The DNS hosting lines of the installer's block: written once BIND is there
# (so the daemon never starts with DNS on and no server); kept as they are by
# a run that does not mention DNS; removed only by --no-dns.
dns_env_lines() {
  case "$OPT_DNS" in
    yes)
      installed bind || return 0
      echo "OXPANEL_DNS=true"
      echo "OXPANEL_DNS_NAMESERVERS=$OPT_DNS_NAMESERVERS"
      echo "OXPANEL_DNS_SOA_CONTACT=$OPT_DNS_CONTACT"
      if [ -n "$OPT_DNS_IPV4" ]; then echo "OXPANEL_DNS_IPV4=$OPT_DNS_IPV4"; fi
      if [ -n "$OPT_DNS_IPV6" ]; then echo "OXPANEL_DNS_IPV6=$OPT_DNS_IPV6"; fi
      ;;
    no) ;;
    *) env_block_current | grep -E "$DNS_KEYS" || true;;
  esac
}

# The email lines of the installer's block: written once the mail servers are
# installed (so the daemon never starts with email on and no server); kept as
# they are by a run that does not mention email; removed only by --no-mail.
mail_env_lines() {
  case "$OPT_MAIL" in
    yes)
      mail_packages_present || return 0
      echo "OXPANEL_MAIL=true"
      echo "OXPANEL_MAIL_HOSTNAME=$OPT_MAIL_HOSTNAME"
      if [ "$OPT_MAIL_WEBMAIL" = no ]; then echo "OXPANEL_MAIL_WEBMAIL=false"; else echo "OXPANEL_MAIL_WEBMAIL=true"; fi
      if [ "$OPT_MAIL_ANTIVIRUS" = yes ]; then echo "OXPANEL_MAIL_ANTIVIRUS=true"; else echo "OXPANEL_MAIL_ANTIVIRUS=false"; fi
      if resolver_wanted && installed unbound; then echo "OXPANEL_MAIL_RESOLVER=true"; else echo "OXPANEL_MAIL_RESOLVER=false"; fi
      ;;
    no) ;;
    *) env_block_current | grep -E "$MAIL_KEYS" || true;;
  esac
}

# The mail filter's own resolver: with --mail unless --no-mail-resolver; a run
# that does not mention email keeps what the block says (a block from before
# 0.3.1 has no such line: no resolver until the next run with --mail).
resolver_wanted() {
  [ "$OPT_MAIL_RESOLVER" != no ] || return 1
  [ "$OPT_MAIL" = yes ] && return 0
  [ -z "$OPT_MAIL" ] && env_block_current | grep -qx 'OXPANEL_MAIL_RESOLVER=true'
}
mail_packages_present() { installed postfix && installed dovecot && installed dovecot-pigeonhole && installed rspamd; }
mail_in_block() { env_block_current | grep -qx 'OXPANEL_MAIL=true'; }
mail_wanted() { [ "$OPT_MAIL" = yes ] || { [ -z "$OPT_MAIL" ] && mail_in_block; }; }
# The block's value of an email setting (for a run that does not mention email).
mail_block_value() { env_block_current | sed -n "s/^$1=//p" | tail -1; }
# Another mail server that would hold port 25.
other_mta() {
  local u
  for u in sendmail exim; do
    if unit_active "$u" || unit_enabled "$u"; then echo "$u"; return 0; fi
  done
}

# The database browser's lines of the installer's block: written once
# phpMyAdmin is installed (so the daemon never starts with the browser on and
# nothing to serve); kept as they are by a run that does not mention it;
# removed only by --no-db-browser.
dbb_env_lines() {
  case "$OPT_DB_BROWSER" in
    yes)
      installed phpMyAdmin || return 0
      echo "OXPANEL_DB_BROWSER=true"
      echo "OXPANEL_DB_BROWSER_NAME=$OPT_DB_BROWSER_HOSTNAME"
      ;;
    no) ;;
    *) env_block_current | grep -E "$DBB_KEYS" || true;;
  esac
}
dbb_in_block() { env_block_current | grep -qx 'OXPANEL_DB_BROWSER=true'; }
dbb_wanted() { [ "$OPT_DB_BROWSER" = yes ] || { [ -z "$OPT_DB_BROWSER" ] && dbb_in_block; }; }

# DNS hosting is configured in the installer's block (by an earlier run).
dns_in_block() { env_block_current | grep -qx 'OXPANEL_DNS=true'; }
dns_wanted() { [ "$OPT_DNS" = yes ] || { [ -z "$OPT_DNS" ] && dns_in_block; }; }
stock_named_on() { installed bind && { unit_active named || unit_enabled named; }; }

engine_env_block() {
  local want cur new
  [ -f "$ENV_FILE" ] || die "$ENV_FILE is missing (is the engine package installed?)"
  want="$(env_block_content)"
  cur="$(env_block_current)"
  if [ "$want" = "$cur" ]; then return 0; fi
  new="$(mktemp "${ENV_FILE}.XXXXXX")"
  awk -v b="$ENV_BEGIN" -v e="$ENV_END" '$0==b{f=1;next} $0==e{f=0;next} !f' "$ENV_FILE" >"$new"
  if [ -n "$want" ]; then printf '%s\n%s\n%s\n' "$ENV_BEGIN" "$want" "$ENV_END" >>"$new"; fi
  chmod --reference="$ENV_FILE" "$new"; chown --reference="$ENV_FILE" "$new"
  mv -f "$new" "$ENV_FILE"
  quiet restorecon "$ENV_FILE" || true
  flag_set env-changed
  changed "updated the installer block of $ENV_FILE"
}

# ------------------------------------------------------------------ stage: selinux
# Customers' PHP connecting out (httpd_can_network_connect): yes unless
# --no-php-network was given now or in an earlier run (php_network=no in the
# choices file; the package's %post reads the same line).
php_network_choice() {
  if [ -n "$OPT_PHP_NETWORK" ]; then printf '%s' "$OPT_PHP_NETWORK"; return 0; fi
  if grep -qsx 'php_network=no' "$CHOICES_FILE"; then echo no; else echo yes; fi
}
# Keep the choice before the engine package is installed (its %post reads it).
remember_php_network() {
  local c; c="$(php_network_choice)"
  mkdir -p "$STATE_DIR"
  if [ -r "$CHOICES_FILE" ]; then
    { grep -v '^php_network=' "$CHOICES_FILE" || true; printf 'php_network=%s\n' "$c"; } >"$CHOICES_FILE.new" && mv -f "$CHOICES_FILE.new" "$CHOICES_FILE"
  else printf 'php_network=%s\n' "$c" >"$CHOICES_FILE"; fi
}
stage_selinux() {
  local b cil=/usr/share/oxpanel/selinux/oxpanel.cil any=0
  if ! quiet selinuxenabled; then note "SELinux is not enabled; nothing to do"; return 0; fi
  for b in httpd_enable_homedirs httpd_read_user_content httpd_unified; do
    if [ "$(getsebool "$b" 2>/dev/null | awk '{print $3}')" != on ]; then any=1; fi
  done
  if [ "$any" -eq 1 ]; then
    run setsebool -P httpd_enable_homedirs=on httpd_read_user_content=on httpd_unified=on || return 1
    changed "SELinux booleans httpd_enable_homedirs, httpd_read_user_content, httpd_unified set on"
  else note "SELinux booleans already on"; fi
  if [ "$(php_network_choice)" = yes ]; then
    if [ "$(getsebool httpd_can_network_connect 2>/dev/null | awk '{print $3}')" != on ]; then
      run setsebool -P httpd_can_network_connect=on || return 1
      changed "SELinux boolean httpd_can_network_connect set on: customers' PHP may connect out"
    else note "customers' PHP may connect out (httpd_can_network_connect on)"; fi
  else
    note "httpd_can_network_connect left as it is ($(getsebool httpd_can_network_connect 2>/dev/null | awk '{print $3}'); --no-php-network, remembered; --php-network switches it on)"
  fi
  [ -r "$cil" ] || die "$cil is missing (engine package not installed?)"
  if semodule -l 2>/dev/null | grep -Eq '^oxpanel([[:space:]]|$)'; then
    note "policy module oxpanel is loaded"
  else
    run semodule -i "$cil" || return 1
    changed "loaded the oxpanel policy module"
  fi
  run restorecon -R /var/lib/oxpanel-acme /etc/pki/oxpanel || true
}

# ------------------------------------------------------------------ stage: nginx
stage_nginx() {
  run nginx -t || die "the existing Nginx configuration does not pass 'nginx -t'; fix it first"
  if ! unit_enabled nginx || ! unit_active nginx; then
    run systemctl enable --now nginx || return 1
    changed "nginx enabled and started"
  else note "nginx enabled and running"; fi
}

# ------------------------------------------------------------------ stage: mariadb
mariadb_sql() { mariadb --no-defaults --user=root -N -B -e "$1"; }

stage_mariadb() {
  if [ "$OPT_MARIADB" != yes ]; then note "skipped (--no-mariadb): tenant databases will be unavailable"; return 0; fi
  local ours=0 anon testdb want
  mkdir -p "$STATE_DIR"
  [ -e "$STATE_DIR/mariadb-installed-by-installer" ] && ours=1
  if installed mariadb-server; then
    if [ "$ours" -eq 0 ] && [ "$OPT_HARDEN_EXISTING" != yes ]; then
      note "MariaDB was already installed on this host: it is left exactly as it is"
      note "(to have OxPanel harden it as the handbook describes - remove anonymous accounts and the test database, no network listener - run again with --harden-existing-mariadb)"
      if ! unit_active mariadb; then warn "MariaDB is installed but not running; tenant databases are unavailable until it is started"; fi
      return 0
    fi
  else
    run dnf -y install mariadb-server || return 1
    : >"$STATE_DIR/mariadb-installed-by-installer"
    changed "mariadb-server installed"
  fi
  if ! unit_enabled mariadb || ! unit_active mariadb; then
    run systemctl enable --now mariadb || return 1
    changed "mariadb enabled and started"
  fi
  # HANDBOOK 3.5: what mysql_secure_installation does, without the prompts.
  anon="$(mariadb_sql "SELECT COUNT(*) FROM mysql.global_priv WHERE User=''")" || return 1
  testdb="$(mariadb_sql "SELECT (SELECT COUNT(*) FROM mysql.db WHERE Db='test' OR Db='test\\\\_%') + (SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='test')")" || return 1
  if [ "$anon" != 0 ] || [ "$testdb" != 0 ]; then
    run mariadb --no-defaults --user=root -e "DELETE FROM mysql.global_priv WHERE User=''; DELETE FROM mysql.db WHERE Db='test' OR Db='test\\\\_%'; DROP DATABASE IF EXISTS test; FLUSH PRIVILEGES;" || return 1
    changed "removed $anon anonymous account(s) and the test database"
  else note "no anonymous accounts, no test database"; fi
  want="[mysqld]
skip-networking"
  if [ "$(cat "$MARIADB_CNF" 2>/dev/null || true)" != "$want" ]; then
    printf '%s\n' "$want" >"$MARIADB_CNF"; chmod 0644 "$MARIADB_CNF"; quiet restorecon "$MARIADB_CNF" || true
    run systemctl restart mariadb || return 1
    changed "MariaDB no longer listens on the network ($MARIADB_CNF); restarted"
  else note "MariaDB network listener already off"; fi
  if ss -H -ltn 2>/dev/null | grep -Eq ':3306[[:space:]]'; then die "MariaDB still listens on TCP 3306"; fi
  note "no TCP listener on 3306"
}

# ------------------------------------------------------------------ stage: php
stage_php() {
  if [ "$OPT_PHP" != yes ]; then note "skipped (--no-php): sites are static only"; return 0; fi
  local state in_use=0
  if ! installed php-fpm; then run dnf -y install php-fpm || return 1; changed "php-fpm installed"; fi
  # PHP's command-line interpreter runs the tenants' scheduled PHP tasks.
  if ! installed php-cli; then run dnf -y install php-cli || return 1; changed "php-cli installed"; fi
  if [ "$OPT_MARIADB" = yes ] && ! installed php-mysqlnd; then run dnf -y install php-mysqlnd || return 1; changed "php-mysqlnd installed"; fi
  state="$(systemctl is-enabled php-fpm.service 2>/dev/null || true)"
  if [ "$state" = masked ]; then note "the shared php-fpm.service is masked (every tenant has its own PHP-FPM)"; return 0; fi
  # A php-fpm that this installer brought in (marker, written before the first
  # package is installed) is nobody's; one that was there before is left running.
  if unit_active php-fpm.service && [ ! -e "$STATE_DIR/php-fpm-installed-by-installer" ]; then in_use=1; fi
  if [ "$in_use" -eq 1 ] && [ "$OPT_MASK_PHPFPM" != yes ]; then
    warn "the shared php-fpm.service is running, so it is NOT masked (something may use it). OxPanel never uses it; to switch it off run: systemctl mask --now php-fpm.service (or run this installer with --mask-php-fpm)"
    return 0
  fi
  run systemctl mask --now php-fpm.service || return 1
  changed "masked the shared php-fpm.service"
}

# ------------------------------------------------------------------ stage: daemon
stage_daemon() {
  # The installer's block is current (a run with --only daemon, e.g. for
  # --public-ipv4, writes it here; after the engine stage this changes nothing).
  engine_env_block
  if ! unit_enabled oxpanel-daemon || ! unit_active oxpanel-daemon; then
    run systemctl daemon-reload || return 1
    run systemctl enable --now oxpanel-daemon || return 1
    changed "oxpanel-daemon enabled and started"
  elif flag_is env-changed; then
    run systemctl restart oxpanel-daemon || return 1
    changed "oxpanel-daemon restarted to read its changed configuration"
  else note "oxpanel-daemon enabled and running"; fi
  for _ in $(seq 1 30); do [ -S /run/oxpanel/oxpanel.sock ] && break; sleep 1; done
  [ -S /run/oxpanel/oxpanel.sock ] || die "the engine socket did not appear; see: journalctl -u oxpanel-daemon"
}

# ------------------------------------------------------------------ stage: dns
stage_dns() {
  if ! dns_wanted; then
    if [ "$OPT_DNS" = no ] || [ -z "$(env_block_current | grep -E "$DNS_KEYS" || true)" ]; then
      rm -f "$FLAG_DIR/env-changed"
      engine_env_block
      if flag_is env-changed && unit_active oxpanel-daemon; then run systemctl restart oxpanel-daemon || return 1; fi
    fi
    note "DNS hosting not requested (--dns to switch it on)"; return 0
  fi
  local pkg ns1
  for pkg in bind bind-utils publicsuffix-list; do
    if ! installed "$pkg"; then run dnf -y install "$pkg" || return 1; changed "$pkg installed"; fi
  done
  # The distribution's named would hold port 53 and the control port. Decided
  # (and refused when not allowed) before any change; here it is carried out.
  if unit_active named || unit_enabled named; then
    run systemctl disable --now named || return 1
    changed "the distribution's named.service stopped and disabled (--disable-stock-named)"
  fi
  if [ "$OPT_DNS" = yes ]; then
    rm -f "$FLAG_DIR/env-changed"
    engine_env_block
    if flag_is env-changed && unit_active oxpanel-daemon; then run systemctl restart oxpanel-daemon || return 1; fi
  fi
  # The daemon renders the server's configuration and starts oxpanel-dns.service itself.
  for _ in $(seq 1 30); do unit_active oxpanel-dns && break; sleep 1; done
  unit_active oxpanel-dns || die "oxpanel-dns.service did not start; see: journalctl -u oxpanel-daemon -u oxpanel-dns"
  ns1="$(env_block_current | sed -n 's/^OXPANEL_DNS_NAMESERVERS=\([^,]*\).*/\1/p')"
  if dig +norec +time=2 +tries=2 @127.0.0.1 "${ns1:-example.invalid}" SOA 2>/dev/null | grep -q 'status:'; then
    note "oxpanel-dns answers on port 53 (authoritative only; no recursion)"
  else
    die "oxpanel-dns.service runs but does not answer on 127.0.0.1:53; see: journalctl -u oxpanel-dns"
  fi
}

# ------------------------------------------------------------------ stage: mail
# shellcheck disable=SC2016  # $basearch is dnf's variable, written literally
RSPAMD_REPO='[rspamd]
name=Rspamd stable repository (rspamd.com)
baseurl=https://rspamd.com/rpm-stable/centos-9/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://rspamd.com/rpm/rspamd.asc'
ROUNDCUBE_NGINX_NOTE="# OxPanel: Roundcube is served by OxPanel as webmail.<domain> (its own PHP-FPM), not in the default server."

# The services the engine runs for email once it is on.
mail_units() {
  local u="postfix dovecot rspamd oxpanel-mail-policy"
  if resolver_wanted && installed unbound; then u="$u oxpanel-mail-resolver"; fi
  if [ "$OPT_MAIL_WEBMAIL" != no ] && installed roundcubemail; then u="$u oxpanel-webmail"; fi
  echo "$u"
}

# ClamAV for Rspamd: clamd@scan on its UNIX socket, which Rspamd's account may use.
mail_antivirus_setup() {
  local conf=/etc/clamd.d/scan.conf before
  [ -f "$conf" ] || die "$conf is missing (clamd not installed?)"
  before="$(sha256sum <"$conf")"
  sed -i -e 's/^Example$/# Example (removed by OxPanel)/' \
         -e 's|^#[[:space:]]*LocalSocket[[:space:]].*|LocalSocket /run/clamd.scan/clamd.sock|' \
         -e 's|^#[[:space:]]*LocalSocketGroup[[:space:]].*|LocalSocketGroup virusgroup|' \
         -e 's|^#[[:space:]]*LocalSocketMode[[:space:]].*|LocalSocketMode 660|' "$conf"
  grep -q '^LocalSocket /run/clamd.scan/clamd.sock' "$conf" || printf 'LocalSocket /run/clamd.scan/clamd.sock\n' >>"$conf"
  grep -q '^LocalSocketGroup ' "$conf" || printf 'LocalSocketGroup virusgroup\n' >>"$conf"
  grep -q '^LocalSocketMode ' "$conf" || printf 'LocalSocketMode 660\n' >>"$conf"
  if [ "$(sha256sum <"$conf")" != "$before" ]; then changed "$conf: clamd listens on /run/clamd.scan/clamd.sock for the group virusgroup"; flag_set clamd-changed; fi
  if getent group virusgroup >/dev/null && ! id -nG _rspamd | tr ' ' '\n' | grep -qx virusgroup; then
    run usermod -aG virusgroup _rspamd || return 1
    changed "_rspamd added to virusgroup (it may scan through clamd's socket)"
    # A running Rspamd gets the new group only from a restart (a reload keeps it without).
    if unit_active rspamd; then run systemctl restart rspamd || return 1; fi
  fi
  if [ ! -s /var/lib/clamav/main.cvd ] && [ ! -s /var/lib/clamav/main.cld ]; then
    run freshclam || warn "freshclam could not download the virus signatures yet; clamav-freshclam.service retries"
  fi
  local u
  for u in clamav-freshclam clamd@scan; do
    if ! unit_enabled "$u" || ! unit_active "$u"; then run systemctl enable --now "$u" || return 1; changed "$u enabled and started"
    elif [ "$u" = clamd@scan ] && flag_is clamd-changed; then run systemctl restart "$u" || return 1; fi
  done
}

stage_mail() {
  if ! mail_wanted; then
    if [ "$OPT_MAIL" = no ] || [ -z "$(env_block_current | grep -E "$MAIL_KEYS" || true)" ]; then
      rm -f "$FLAG_DIR/env-changed"
      engine_env_block
      if flag_is env-changed && unit_active oxpanel-daemon; then run systemctl restart oxpanel-daemon || return 1; fi
    fi
    if [ "$OPT_MAIL" = no ]; then
      local u
      for u in oxpanel-mail-policy oxpanel-webmail oxpanel-mail-resolver; do
        if unit_active "$u" || unit_enabled "$u"; then run systemctl disable --now "$u" || true; changed "$u stopped and disabled (--no-mail)"; fi
      done
      note "email is off; Postfix, Dovecot and Rspamd were left as they are (stop them yourself if nothing else uses them)"
    fi
    note "email not requested (--mail to switch it on)"; return 0
  fi
  local pkgs="postfix dovecot dovecot-pigeonhole rspamd" missing="" pkg u
  # Rspamd needs EPEL's libraries (jemalloc, hyperscan, libsodium); Roundcube
  # and ClamAV are in EPEL. Decided (and refused when not allowed) before any change.
  if ! installed epel-release; then
    [ "$OPT_EPEL" = yes ] || die "email needs EPEL (Rspamd's libraries, Roundcube) and EPEL is not enabled; run again with --enable-epel"
    run dnf -y install epel-release || return 1
    changed "EPEL enabled (epel-release installed); it stays enabled so Rspamd's libraries and Roundcube get their updates"
  fi
  if [ "$(cat "$RSPAMD_REPO_FILE" 2>/dev/null || true)" != "$RSPAMD_REPO" ]; then
    printf '%s\n' "$RSPAMD_REPO" >"$RSPAMD_REPO_FILE"; chmod 0644 "$RSPAMD_REPO_FILE"; quiet restorecon "$RSPAMD_REPO_FILE" || true
    changed "wrote $RSPAMD_REPO_FILE (rspamd's own repository, over HTTPS, packages and metadata signed)"
  fi
  if [ "$OPT_MAIL_WEBMAIL" != no ]; then pkgs="$pkgs roundcubemail php-pdo php-fpm php-cli"; fi
  if [ "$OPT_MAIL_ANTIVIRUS" = yes ]; then pkgs="$pkgs clamav clamd clamav-update"; fi
  if resolver_wanted; then pkgs="$pkgs unbound"; fi
  for pkg in $pkgs; do installed "$pkg" || missing="$missing $pkg"; done
  if [ -n "$missing" ]; then
    # shellcheck disable=SC2086  # a list of package names on purpose
    run dnf -y install $missing || return 1
    changed "installed$missing"
  fi
  # The rspamd package does not create the account its unit runs as.
  if ! getent passwd _rspamd >/dev/null; then
    run useradd -r -d /var/lib/rspamd -s /sbin/nologin _rspamd || return 1
    changed "created the _rspamd account"
  fi
  if [ "$(stat -c %U /var/lib/rspamd 2>/dev/null)" != _rspamd ] || [ "$(stat -c %U /var/log/rspamd 2>/dev/null)" != _rspamd ]; then
    mkdir -p /var/lib/rspamd /var/log/rspamd
    run chown -R _rspamd:_rspamd /var/lib/rspamd /var/log/rspamd || return 1
    changed "/var/lib/rspamd and /var/log/rspamd given to _rspamd"
  fi
  # Roundcube's package puts a location into Nginx's default server; OxPanel
  # serves Roundcube itself, so that one is emptied (the file is
  # %config(noreplace): updates leave it so).
  if [ -e "$ROUNDCUBE_NGINX_FILE" ] && [ "$(cat "$ROUNDCUBE_NGINX_FILE")" != "$ROUNDCUBE_NGINX_NOTE" ]; then
    printf '%s\n' "$ROUNDCUBE_NGINX_NOTE" >"$ROUNDCUBE_NGINX_FILE"
    changed "emptied $ROUNDCUBE_NGINX_FILE (Roundcube is not served from the default server)"
    if unit_active nginx; then run nginx -t || return 1; run systemctl reload nginx || return 1; fi
  fi
  if [ "$OPT_MAIL_ANTIVIRUS" = yes ]; then mail_antivirus_setup || return 1; fi
  if resolver_wanted; then
    # The distribution's timer keeps the DNSSEC root key the resolver reads
    # (/var/lib/unbound/root.key) up to date; unbound.service itself stays as
    # it is (not used, not started).
    if ! unit_enabled unbound-anchor.timer || ! unit_active unbound-anchor.timer; then
      run systemctl enable --now unbound-anchor.timer || return 1; changed "unbound-anchor.timer enabled (keeps the DNSSEC root key current)"
    fi
    note "the mail filter asks its own resolver (oxpanel-mail-resolver, Unbound on 127.0.0.1:5336); /etc/resolv.conf is unchanged"
  elif [ "$OPT_MAIL_RESOLVER" = no ]; then
    note "the mail filter uses the system's resolver (--no-mail-resolver); blocklists may refuse its questions if that is a public resolver"
  fi
  note "OxPanel now owns /etc/postfix/main.cf, master.cf and /etc/dovecot/dovecot.conf (the originals are kept as *.oxpanel-orig)"
  rm -f "$FLAG_DIR/env-changed"
  engine_env_block
  if flag_is env-changed; then
    run systemctl restart oxpanel-daemon || return 1
  else
    for u in $(mail_units); do
      if ! unit_active "$u"; then run systemctl restart oxpanel-daemon || return 1; changed "oxpanel-daemon restarted: $u was not running"; break; fi
    done
  fi
  # The daemon renders every mail server's configuration and starts them itself.
  for u in $(mail_units); do
    for _ in $(seq 1 60); do unit_active "$u" && break; sleep 1; done
    unit_active "$u" || die "$u did not start; see: journalctl -u oxpanel-daemon -u $u"
  done
  for _ in $(seq 1 30); do oxpanel-ctl mail host 2>/dev/null | grep -q '^enabled=true ' && break; sleep 1; done
  oxpanel-ctl mail host 2>/dev/null | grep -q '^enabled=true ' || die "the engine does not report email as enabled; see: oxpanel-ctl mail host; journalctl -u oxpanel-daemon"
  note "email is on: $(mail_units | tr ' ' ',') running; mail host name $OPT_MAIL_HOSTNAME"
}

# ------------------------------------------------------------------ stage: db-browser
PMA_NGINX_NOTE="# OxPanel: phpMyAdmin is served by OxPanel's database browser under its own host name (its own PHP-FPM), never in the default server."

stage_db_browser() {
  if ! dbb_wanted; then
    if [ "$OPT_DB_BROWSER" = no ] || [ -z "$(env_block_current | grep -E "$DBB_KEYS" || true)" ]; then
      rm -f "$FLAG_DIR/env-changed"
      engine_env_block
      # The engine stops the browser's service and removes its server itself.
      if flag_is env-changed && unit_active oxpanel-daemon; then run systemctl restart oxpanel-daemon || return 1; fi
    fi
    note "database browser not requested (--db-browser to switch it on)"; return 0
  fi
  if ! installed phpMyAdmin; then
    # Decided (and refused when not allowed) before any change.
    if ! installed epel-release; then
      [ "$OPT_EPEL" = yes ] || die "the database browser needs EPEL (phpMyAdmin) and EPEL is not enabled; run again with --enable-epel"
      run dnf -y install epel-release || return 1
      changed "EPEL enabled (epel-release installed); it stays enabled so phpMyAdmin gets its updates"
    fi
    run dnf -y install phpMyAdmin php-fpm php-mysqlnd || return 1
    changed "installed phpMyAdmin ($(rpm -q phpMyAdmin))"
  fi
  # phpMyAdmin needs "a web server": Nginx is one, so httpd must not have come with it.
  if installed httpd; then warn "httpd is installed; OxPanel serves everything with Nginx (phpMyAdmin did not need it)"; fi
  # The package's location in Nginx's default server would publish phpMyAdmin
  # at /phpMyAdmin/ through the shared pool: it is emptied before Nginx is
  # reloaded (the file is %config(noreplace): updates leave it so; the
  # engine keeps it so and reports any other content).
  if [ -e "$PMA_NGINX_FILE" ] && [ "$(cat "$PMA_NGINX_FILE")" != "$PMA_NGINX_NOTE" ]; then
    printf '%s\n' "$PMA_NGINX_NOTE" >"$PMA_NGINX_FILE"
    changed "emptied $PMA_NGINX_FILE (phpMyAdmin is not served from the default server)"
    if unit_active nginx; then run nginx -t || return 1; run systemctl reload nginx || return 1; fi
  fi
  rm -f "$FLAG_DIR/env-changed"
  engine_env_block
  if flag_is env-changed || ! unit_active oxpanel-db-browser; then
    run systemctl restart oxpanel-daemon || return 1
  fi
  # The daemon renders phpMyAdmin's configuration, its server and starts the service itself.
  for _ in $(seq 1 60); do unit_active oxpanel-db-browser && break; sleep 1; done
  unit_active oxpanel-db-browser || die "oxpanel-db-browser.service did not start; see: journalctl -u oxpanel-daemon -u oxpanel-db-browser"
  oxpanel-ctl db-browser status 2>/dev/null | grep -q '^db_browser=true ' || die "the engine does not report the database browser as on; see: oxpanel-ctl db-browser status"
  # Its certificate now rather than at the next sweep (not fatal: the sweep
  # runs every 15 minutes, and the status says why there is none yet).
  printf '+ timeout 300 oxpanel-ctl cert auto run\n' >>"$LOG"
  timeout 300 oxpanel-ctl cert auto run >>"$LOG" 2>&1 || true
  note "database browser: https://$OPT_DB_BROWSER_HOSTNAME/ ($(oxpanel-ctl db-browser status 2>/dev/null | sed -n 's/^db_browser=true available=\([a-z]*\) .*/available=\1/p'))"
  local why; why="$(oxpanel-ctl db-browser status 2>/dev/null | sed -n 's/^db_browser_reason=//p')"
  if [ -n "$why" ]; then note "not available yet: $why"; fi
}

# ------------------------------------------------------------------ stage: firewall
stage_firewall() {
  local svc zone any=0
  if ! unit_active firewalld; then
    note "firewalld is not running: no firewall was touched. If another firewall is in use, open ports 80 and 443 in it yourself."
    return 0
  fi
  zone="$(firewall-cmd --get-default-zone)"
  local svcs="http https"
  if dns_wanted; then svcs="$svcs dns"; fi
  # Email: SMTP (25), submissions (465), submission (587), IMAPS, POP3S.
  if mail_wanted; then svcs="$svcs smtp smtps smtp-submission imaps pop3s"; fi
  for svc in $svcs; do
    if ! quiet firewall-cmd --permanent --query-service="$svc"; then run firewall-cmd --permanent --add-service="$svc" || return 1; any=1; fi
    if ! quiet firewall-cmd --query-service="$svc"; then run firewall-cmd --add-service="$svc" || return 1; any=1; fi
  done
  if [ "$any" -eq 1 ]; then changed "firewalld: ${svcs// /, } opened in zone $zone"; else note "firewalld already allows ${svcs// /, } in zone $zone"; fi
  # The panel's own HTTPS port (port mode; in host-name mode it shares 443).
  local pport; pport="$(panel_port)"
  if [ -n "$pport" ] && panel_installed; then
    any=0
    if ! quiet firewall-cmd --permanent --query-port="$pport/tcp"; then run firewall-cmd --permanent --add-port="$pport/tcp" || return 1; any=1; fi
    if ! quiet firewall-cmd --query-port="$pport/tcp"; then run firewall-cmd --add-port="$pport/tcp" || return 1; any=1; fi
    if [ "$any" -eq 1 ]; then changed "firewalld: panel port $pport/tcp opened in zone $zone"; else note "firewalld already allows the panel port $pport/tcp"; fi
  fi
  note "(only the default zone '$zone' was changed; interfaces in other zones are yours)"
}

# ------------------------------------------------------------------ stage: fail2ban
# ------------------------------------------------------------------ stage: rpcbind
# rpcbind (the RPC port mapper, port 111 on every address, TCP and UDP) comes
# with AlmaLinux's NFS tools and is on in many images. Only NFS needs it, and
# it answers anyone who asks which RPC services run here (and was used to
# amplify floods over UDP). Switched off, unless this server uses NFS or the
# operator keeps it (--keep-rpcbind, remembered).
RPCBIND_MARKER=/var/lib/oxpanel-installer/rpcbind-masked-by-installer
keep_rpcbind_choice() {
  if [ -n "$OPT_KEEP_RPCBIND" ]; then printf '%s' "$OPT_KEEP_RPCBIND"; return 0; fi
  if [ "$(choice_of keep_rpcbind)" = yes ]; then echo yes; else echo no; fi
}
rpcbind_present() { [ -e /usr/lib/systemd/system/rpcbind.service ] || [ -e /etc/systemd/system/rpcbind.service ] || installed rpcbind; }
rpcbind_running() { unit_active rpcbind.service || unit_active rpcbind.socket; }
rpcbind_masked() { [ "$(systemctl is-enabled rpcbind.service 2>/dev/null)" = masked ] && [ "$(systemctl is-enabled rpcbind.socket 2>/dev/null)" = masked ]; }
# Why this server needs rpcbind (empty: it does not): NFS mounted, NFS in
# /etc/fstab, or an NFS server.
nfs_in_use() {
  local m
  m="$(findmnt -rn -t nfs,nfs4 -o TARGET 2>/dev/null | head -1 || true)"
  if [ -n "$m" ]; then printf 'an NFS file system is mounted on %s' "$m"; return 0; fi
  m="$(awk '!/^[[:space:]]*#/ && ($3 == "nfs" || $3 == "nfs4") {print $2; exit}' /etc/fstab 2>/dev/null || true)"
  if [ -n "$m" ]; then printf '/etc/fstab mounts NFS on %s' "$m"; return 0; fi
  if unit_enabled nfs-server || unit_active nfs-server; then printf 'nfs-server is enabled'; return 0; fi
}
stage_rpcbind() {
  local why u
  if ! rpcbind_present; then note "rpcbind is not installed: nothing to do"; return 0; fi
  if [ "$(keep_rpcbind_choice)" = yes ]; then
    if [ -e "$RPCBIND_MARKER" ]; then
      # Switched off by an earlier run: back as AlmaLinux has it.
      run systemctl unmask rpcbind.service rpcbind.socket || return 1
      run systemctl enable --now rpcbind.socket rpcbind.service || return 1
      rm -f "$RPCBIND_MARKER"
      changed "rpcbind unmasked, enabled and started again (--keep-rpcbind)"
    else note "rpcbind left as it is (--keep-rpcbind, remembered; $(rpcbind_running && echo running || echo not running))"; fi
    return 0
  fi
  why="$(nfs_in_use)"
  if [ -n "$why" ]; then note "rpcbind left on: this server uses NFS ($why), which needs it"; return 0; fi
  if rpcbind_masked && ! rpcbind_running; then note "rpcbind is off (masked): nothing listens on port 111"; return 0; fi
  run systemctl stop rpcbind.socket rpcbind.service || return 1
  for u in rpcbind.socket rpcbind.service; do
    if unit_enabled "$u"; then run systemctl disable "$u" || return 1; fi
  done
  run systemctl mask rpcbind.socket rpcbind.service || return 1
  : >"$RPCBIND_MARKER"
  changed "rpcbind stopped, disabled and masked: nothing listens on port 111 any more (only NFS needs it; --keep-rpcbind keeps it)"
}

ban_action() {
  if unit_active firewalld; then echo firewallcmd-rich-rules; else echo nftables-multiport; fi
}

ssh_ports() {
  local p
  p="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -un | paste -sd, -)" || p=""
  echo "${p:-22}"
}

stage_fail2ban() {
  if [ "$OPT_FAIL2BAN" != yes ]; then
    # A run that does not mention it (oxpanel-update, a later run for another
    # part) leaves login banning set up earlier exactly as it is, and says so.
    if [ -e "$JAIL_FILE" ] && unit_active fail2ban; then
      note "set up earlier and left as it is: fail2ban is running with $JAIL_FILE (--fail2ban rewrites its jails)"
    else
      note "not requested (--fail2ban): SSH/SFTP password guessing is limited only by sshd's own penalties"
    fi
    return 0
  fi
  local tmpl=/usr/share/oxpanel/fail2ban/oxpanel-sshd.local want action pkgs ips sess addr
  [ -r "$tmpl" ] || die "$tmpl is missing (engine package not installed?)"
  if ! installed fail2ban-server; then
    if ! installed epel-release; then
      [ "$OPT_EPEL" = yes ] || die "fail2ban is in EPEL and EPEL is not enabled; run again with --enable-epel to allow it"
      run dnf -y install epel-release || return 1
      changed "EPEL enabled (epel-release installed); it stays enabled so fail2ban gets its updates"
    fi
  fi
  action="$(ban_action)"
  pkgs="fail2ban-server"
  if [ "$action" = firewallcmd-rich-rules ]; then pkgs="$pkgs fail2ban-firewalld"; else pkgs="$pkgs nftables"; fi
  if ! installed fail2ban-selinux && quiet selinuxenabled; then pkgs="$pkgs fail2ban-selinux"; fi
  # shellcheck disable=SC2086  # $pkgs is a list of package names on purpose
  if ! quiet rpm -q $pkgs; then run dnf -y install $pkgs || return 1; changed "installed $pkgs"; fi
  # The addresses that are never banned: loopback, this session, what was asked for.
  ips="127.0.0.1/8 ::1"
  sess="$(session_addr)"
  if [ -n "$sess" ]; then ips="$ips $sess"; note "never banned: your current session address $sess"
  else warn "could not tell which address this session comes from; if you administer this host over SSH, add your address with --ignore-ip so a typo cannot ban you"; fi
  if [ -n "$OPT_IGNORE_IP" ]; then
    for addr in $(printf '%s' "$OPT_IGNORE_IP" | tr ',' ' '); do
      valid_ip "$addr" || die "--ignore-ip: '$addr' is not an address or network"
      ips="$ips $addr"
    done
  fi
  want="$(sed -e "s|@SSH_PORT@|$(ssh_ports)|" -e "s|@IGNORE_IP@|$ips|" -e "s|@BAN_ACTION@|$action|" "$tmpl")"
  mkdir -p /etc/fail2ban/jail.d
  if [ "$(cat "$JAIL_FILE" 2>/dev/null || true)" != "$want" ]; then
    printf '%s\n' "$want" >"$JAIL_FILE"; chmod 0644 "$JAIL_FILE"; quiet restorecon "$JAIL_FILE" || true
    changed "wrote $JAIL_FILE (ban action $action, ignoreip: $ips)"
    flag_set jail-changed
  else note "jail configuration already in place"; fi
  if mail_wanted; then fail2ban_mail_jails "$ips" "$action" || return 1; fi
  if ! unit_enabled fail2ban || ! unit_active fail2ban; then
    run systemctl enable --now fail2ban || return 1
    changed "fail2ban enabled and started"
  elif flag_is jail-changed; then
    run systemctl restart fail2ban || return 1
  fi
  for _ in $(seq 1 20); do quiet fail2ban-client status sshd && break; sleep 1; done
  quiet fail2ban-client status sshd || die "the sshd jail is not running; see: journalctl -u fail2ban"
  note "jail sshd is running ($(fail2ban-client status sshd | sed -n 's/.*Currently banned:[[:space:]]*//p') currently banned)"
  if mail_wanted; then
    for j in dovecot postfix-sasl oxpanel-webmail; do
      for _ in $(seq 1 10); do quiet fail2ban-client status "$j" && break; sleep 1; done
      quiet fail2ban-client status "$j" || die "the $j jail is not running; see: journalctl -u fail2ban"
    done
    note "mail jails dovecot, postfix-sasl and oxpanel-webmail are running"
  fi
}

# The email jails: the same never-banned addresses and ban action as sshd's.
fail2ban_mail_jails() {
  local ips="$1" action="$2" tmpl=/usr/share/oxpanel/fail2ban/oxpanel-mail.local filt=/usr/share/oxpanel/fail2ban/filter.d/oxpanel-webmail.conf want
  if [ ! -r "$tmpl" ] || [ ! -r "$filt" ]; then die "$tmpl or $filt is missing (engine package not installed?)"; fi
  want="$(sed -e "s|@IGNORE_IP@|$ips|" -e "s|@BAN_ACTION@|$action|" "$tmpl")"
  if [ "$(cat "$MAIL_JAIL_FILE" 2>/dev/null || true)" != "$want" ]; then
    printf '%s\n' "$want" >"$MAIL_JAIL_FILE"; chmod 0644 "$MAIL_JAIL_FILE"; quiet restorecon "$MAIL_JAIL_FILE" || true
    changed "wrote $MAIL_JAIL_FILE (Dovecot, Postfix submission and webmail logins)"
    flag_set jail-changed
  fi
  mkdir -p /etc/fail2ban/filter.d
  if ! cmp -s "$filt" "$MAIL_FILTER_FILE"; then
    install -m 0644 "$filt" "$MAIL_FILTER_FILE"; quiet restorecon "$MAIL_FILTER_FILE" || true
    changed "wrote $MAIL_FILTER_FILE"
    flag_set jail-changed
  fi
}

# ------------------------------------------------------------------ stage: quota
# Prints "target fstype options" of the file system holding $1.
fs_of() {
  local p="$1"
  while [ ! -e "$p" ] && [ "$p" != / ]; do p="$(dirname "$p")"; done
  findmnt -no TARGET,FSTYPE,OPTIONS -T "$p"
}

grub_flags_of_default() { grubby --info=DEFAULT 2>/dev/null | sed -n 's/^args="\(.*\)"$/\1/p' | tr ' ' '\n' | sed -n 's/^rootflags=//p' | head -1; }

# ext4 (HANDBOOK 9.1): journalled quota files, switched on while the file
# system stays mounted and in use — the root included, no reboot. Proven on
# a VM whose root is ext4 (acceptance phases 05 and 14). The `quota` feature
# (hidden quota inodes) needs an unmounted file system (tune2fs refuses
# otherwise), so it is never enabled here; where the operator already has it,
# it is used as it is.
EXT4_QUOTA_OPTS="usrjquota=aquota.user,jqfmt=vfsv1"
QUOTACHECK_DROPIN=/etc/systemd/system/systemd-quotacheck.service.d/50-oxpanel-quota.conf
ext4_quota_option() { printf '%s' "$1" | tr ',' '\n' | grep -Eq '^(usrquota|quota|usrjquota=.+)$'; }
ext4_quota_feature() { tune2fs -l "$1" 2>/dev/null | grep -i '^Filesystem features:' | grep -qw quota; }
# quotaon -p exits 1 when quotas are ON (and 0 when off): only its words count.
ext4_quota_on() { local out; out="$(quotaon -p -u "$1" 2>/dev/null)" || true; grep -q ' is on$' <<<"$out"; }
ext4_fstab_opts() { awk -v t="$1" '$1!~/^#/ && $2==t && $3=="ext4" {print $4}' /etc/fstab; }
# ext4_quota_refusal <mount point>: why switching quotas on there would be
# refused before anything changes (empty: it would not). The quota stage and
# --check both ask this.
ext4_quota_refusal() {
  local target="$1" qf="${1%/}/aquota.user"
  if [ -z "$(ext4_fstab_opts "$target")" ]; then
    echo "$target is mounted but has no ext4 line in /etc/fstab (a systemd .mount unit?): add the quota mount options there yourself (HANDBOOK 9.1)"
  elif ! ext4_quota_feature "$(findmnt -no SOURCE "$target")" && [ -e "$qf" ] && ! grep -qxF "$qf" "$STATE_DIR/quota-files" 2>/dev/null; then
    echo "$qf already exists and OxPanel did not create it (another tool's quota file, perhaps with its limits): it is not overwritten. Switch quotas on with it yourself (HANDBOOK 9.1), or move it away and run again."
  fi
}

# The quota file must be quota_db_t, or quotaon.service (quota_t) is denied at
# boot and quotas stay off. quotacheck replaces the file (a new inode, labelled
# after the directory), so this follows every quotacheck. While quotas are on
# the kernel marks the file immutable, and the flag outlives a reboot.
ext4_quota_label() { # <mount point> <quota file>
  local target="$1" qf="$2" was_on=0
  quiet selinuxenabled || return 0
  case "$(stat -c %C "$qf")" in *:quota_db_t:*) return 0;; esac
  if ext4_quota_on "$target"; then was_on=1; run quotaoff -u "$target" || return 1; fi
  run chattr -i "$qf" || return 1
  # The stock policy labels the quota file at the top of / and /home (and of a
  # few other places); one elsewhere (a home base mounted at /mnt/homes, say)
  # needs a rule of its own, for exactly that file. It stays on --uninstall,
  # with the file and the limits it holds.
  if ! matchpathcon -n "$qf" 2>/dev/null | grep -q ':quota_db_t:'; then
    # shellcheck disable=SC2016 # a sed expression: $ is a literal character here
    run semanage fcontext -a -t quota_db_t "$(printf '%s' "$qf" | sed 's/[][\\.*^$()+?{}|]/\\&/g')" || return 1
    changed "SELinux file-context rule: $qf is quota_db_t (semanage fcontext)"
  fi
  run restorecon "$qf" || return 1
  case "$(stat -c %C "$qf")" in *:quota_db_t:*) ;; *) die "$qf could not be labelled quota_db_t (it is $(stat -c %C "$qf")); quotas would stay off after a reboot";; esac
  if [ "$was_on" = 1 ]; then run quotaon -u "$target" || return 1; fi
  changed "$qf labelled quota_db_t (the boot's quotaon.service may read it)"
}

# After an unclean shutdown systemd-quotacheck.service would run quotacheck on
# every file system with quota options. Journalled quotas (and the ext4 quota
# feature) are consistent after the journal is replayed, and on a root file
# system in use that quotacheck cannot work (it remounts read-only; SELinux
# denies it too) — the boot would end "degraded". Skipped unless the kernel
# command line asks for it (quotacheck.mode=force).
ext4_quotacheck_dropin() {
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp" <<'DROPIN'
# Written by OxPanel's install.sh (HANDBOOK 9.1). The user quotas of the ext4
# file system holding the homes are journalled: they are consistent after a
# crash without a quotacheck, which cannot run on a root file system in use.
# A check is still made when the kernel command line asks: quotacheck.mode=force
[Unit]
ConditionKernelCommandLine=quotacheck.mode=force
DROPIN
  if cmp -s "$tmp" "$QUOTACHECK_DROPIN"; then rm -f "$tmp"; return 0; fi
  mkdir -p "$(dirname "$QUOTACHECK_DROPIN")"
  install -m 0644 "$tmp" "$QUOTACHECK_DROPIN"; rm -f "$tmp"; quiet restorecon -R "$(dirname "$QUOTACHECK_DROPIN")" || true
  run systemctl daemon-reload || return 1
  changed "wrote $QUOTACHECK_DROPIN (no boot-time quotacheck unless quotacheck.mode=force)"
}

stage_quota_ext4() { # <mount point> <mount options>
  local target="$1" opts="$2" dev qf fopts newopts tmp line journalled=1 edited=0
  dev="$(findmnt -no SOURCE "$target")"
  qf="${target%/}/aquota.user"
  if ext4_quota_feature "$dev"; then journalled=0; fi
  if ext4_quota_option "$opts" && installed quota && ext4_quota_on "$target"; then
    # Active: keep what the next boot needs.
    if [ "$journalled" = 1 ] && [ -e "$qf" ]; then ext4_quota_label "$target" "$qf" || return 1; fi
    ext4_quotacheck_dropin || return 1
    note "user quotas are active on $target (ext4)"
    return 0
  fi
  if [ "$OPT_QUOTA" != yes ]; then
    note "user quotas are NOT active on $target (ext4), so per-customer disk limits are refused. Not changed (ask for it with --quota: on ext4 it needs no reboot; HANDBOOK 9.1)."
    return 0
  fi
  # Refuse what cannot be done safely, before changing anything.
  local why; why="$(ext4_quota_refusal "$target")"
  [ -z "$why" ] || die "$why"
  installed quota || run dnf -y install quota || return 1
  fopts="$(ext4_fstab_opts "$target")"
  if ext4_quota_option "$fopts"; then
    note "/etc/fstab already has a user quota option for $target"
  else
    [ -e /etc/fstab.oxpanel-installer.bak ] || cp -p /etc/fstab /etc/fstab.oxpanel-installer.bak
    cp -p /etc/fstab "$STATE_DIR/fstab.before-quota"
    tmp="$(mktemp /etc/fstab.XXXXXX)"
    awk -v t="$target" -v o="$([ "$journalled" = 1 ] && echo "$EXT4_QUOTA_OPTS" || echo usrquota)" \
      '$1!~/^#/ && $2==t && $3=="ext4" { $4=$4","o } {print}' /etc/fstab >"$tmp"
    newopts="$(awk -v t="$target" '$1!~/^#/ && $2==t && $3=="ext4" {print $4}' "$tmp")"
    ext4_quota_option "$newopts" || { rm -f "$tmp"; die "could not edit /etc/fstab"; }
    chmod --reference=/etc/fstab "$tmp"; chown --reference=/etc/fstab "$tmp"
    mv -f "$tmp" /etc/fstab; quiet restorecon /etc/fstab || true
    run systemctl daemon-reload || return 1
    edited=1
    line="$(awk -v t="$target" '$1!~/^#/ && $2==t && $3=="ext4"' /etc/fstab | head -1)"
    changed "/etc/fstab: user quota option added for $target (original saved as /etc/fstab.oxpanel-installer.bak): $line"
  fi
  if ! ext4_quota_option "$(findmnt -no OPTIONS "$target")"; then
    # A remount of a mounted, in-use file system: the files and processes stay as they are.
    if ! run mount -o remount "$target"; then
      if [ "$edited" = 1 ]; then cp -p "$STATE_DIR/fstab.before-quota" /etc/fstab; quiet systemctl daemon-reload || true; fi
      die "remounting $target with the quota option failed; /etc/fstab is as it was before this run, and nothing else was changed (apart from installing the package quota). HANDBOOK 9.1"
    fi
    ext4_quota_option "$(findmnt -no OPTIONS "$target")" || die "$target was remounted but the kernel does not show the quota option (findmnt -no OPTIONS $target)"
    changed "$target remounted with user quotas (live: nothing was stopped or unmounted)"
  fi
  if [ "$journalled" = 1 ]; then
    if [ ! -e "$qf" ]; then
      note "counting what every user owns on $target (quotacheck reads the whole file system once; it stays mounted and in use)"
      printf '%s\n' "$qf" >>"$STATE_DIR/quota-files"
      run quotacheck -cum "$target" || return 1
      changed "created $qf"
    else
      # Ours, from an earlier run, and quotas are off: its figures may be stale.
      run chattr -i "$qf" || return 1
      run quotacheck -um "$target" || return 1
      changed "recounted $qf"
    fi
    ext4_quota_label "$target" "$qf" || return 1
  fi
  run quotaon -u "$target" || return 1
  ext4_quota_on "$target" || die "quotaon ran but the kernel does not report user quotas on for $target"
  ext4_quotacheck_dropin || return 1
  sync
  changed "user quotas switched on for $target (ext4): no reboot needed; quotaon.service switches them on at every boot"
}

stage_quota() {
  local base target fstype opts flags newopts line tmp
  base="$(home_base)"
  read -r target fstype opts <<<"$(fs_of "$base")"
  if [ "$fstype" = ext4 ]; then
    stage_quota_ext4 "$target" "$opts"
    return
  fi
  if [ "$fstype" != xfs ]; then
    note "tenant homes ($base) are on $fstype, not XFS or ext4: disk limits cannot be offered on this host (see HANDBOOK 9.1); everything else works"
    return 0
  fi
  if printf '%s' "$opts" | tr ',' '\n' | grep -qx usrquota; then note "user quotas are active on $target"; return 0; fi
  if [ "$target" = / ] && command -v grubby >/dev/null && grub_flags_of_default | tr ',' '\n' | grep -qx uquota; then
    flag_set reboot-required
    note "user quotas are not active yet: the kernel argument rootflags=uquota is set and waits for a reboot"
    return 0
  fi
  if [ "$OPT_QUOTA" != yes ]; then
    note "user quotas are NOT active on $target, so per-customer disk limits are refused. Not changed (ask for it with --quota; HANDBOOK 9.1)."
    return 0
  fi
  quiet dnf -y install xfsprogs || true
  if [ "$target" = / ]; then
    command -v grubby >/dev/null || die "grubby is missing; cannot set the kernel argument (HANDBOOK 9.1 shows the manual steps)"
    flags="$(grub_flags_of_default)"
    if printf '%s' "$flags" | tr ',' '\n' | grep -qx uquota; then
      note "the kernel argument rootflags=uquota is already set; waiting for a reboot"
    elif [ -n "$flags" ]; then
      run grubby --update-kernel=ALL --remove-args="rootflags=$flags" --args="rootflags=$flags,uquota" || return 1
      changed "kernel argument rootflags=$flags changed to rootflags=$flags,uquota for all boot entries"
    else
      run grubby --update-kernel=ALL --args=rootflags=uquota || return 1
      changed "kernel argument rootflags=uquota added to all boot entries"
    fi
  else
    # /home (or the home base) is a file system of its own: its mount options.
    grep -qE "^[^#]*[[:space:]]${target}[[:space:]]+xfs[[:space:]]" /etc/fstab || die "$target is mounted but has no XFS line in /etc/fstab (a systemd .mount unit?): add the uquota mount option there yourself (HANDBOOK 9.1)"
    if awk -v t="$target" '$1!~/^#/ && $2==t && $3=="xfs" {print $4}' /etc/fstab | tr ',' '\n' | grep -Eqx 'uquota|usrquota|quota'; then
      note "/etc/fstab already has the quota option for $target; waiting for a remount or reboot"
    else
      [ -e /etc/fstab.oxpanel-installer.bak ] || cp -p /etc/fstab /etc/fstab.oxpanel-installer.bak
      tmp="$(mktemp /etc/fstab.XXXXXX)"
      awk -v t="$target" '$1!~/^#/ && $2==t && $3=="xfs" { $4=$4",uquota" } {print}' /etc/fstab >"$tmp"
      newopts="$(awk -v t="$target" '$1!~/^#/ && $2==t && $3=="xfs" {print $4}' "$tmp")"
      [ -n "$newopts" ] || { rm -f "$tmp"; die "could not edit /etc/fstab"; }
      chmod --reference=/etc/fstab "$tmp"; chown --reference=/etc/fstab "$tmp"
      mv -f "$tmp" /etc/fstab; quiet restorecon /etc/fstab || true
      run systemctl daemon-reload || return 1
      line="$(grep -E "[[:space:]]${target}[[:space:]]+xfs" /etc/fstab | head -1)"
      changed "/etc/fstab: uquota added for $target (original saved as /etc/fstab.oxpanel-installer.bak): $line"
    fi
  fi
  flag_set reboot-required
  note "REBOOT NEEDED: the quota option takes effect when the file system is next mounted"
  if [ "$target" != / ]; then note "(or: stop everything using $target, then umount $target && mount $target)"; fi
}

# ------------------------------------------------------------------ stage: panel
stage_panel() {
  local uid rpmfile name want_scopes="$OPT_PANEL_SCOPES" before tver
  if [ "$OPT_PANEL_ACCOUNT" != yes ]; then note "no panel requested (--panel-rpm FILE, or --panel-account)"; return 0; fi
  if [ -n "$OPT_PANEL_RPM" ]; then
    rpmfile="$OPT_PANEL_RPM"
    [ -r "$rpmfile" ] || die "cannot read $rpmfile"
    name="$(rpm_field "$rpmfile" NAME)"
    case "$name" in oxpanel-panel*) ;; *) die "$rpmfile is not an OxPanel panel package (name: $name)";; esac
    tver="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$rpmfile" 2>/dev/null)"
    before="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$name" 2>/dev/null || true)"
    if ! installed "$name"; then run dnf -y install "$rpmfile" || return 1; changed "installed $name $tver"
    elif [ "$before" = "$tver" ]; then note "$name $before is already installed"
    elif version_lt "$before" "$tver"; then run dnf -y install "$rpmfile" || return 1; changed "$name $before -> $tver"
    else warn "$name $before is newer than $rpmfile ($tver); not downgraded"; fi
  fi
  # The panel service account: no login, member of the engine's group, which is
  # all the engine checks (HANDBOOK 5). A panel package usually creates it with
  # sysusers; this repairs or creates it otherwise.
  getent group oxpanel >/dev/null || die "group oxpanel is missing (engine package not installed?)"
  if ! getent passwd panelapi >/dev/null; then
    run useradd -r -G oxpanel -s /sbin/nologin -c "OxPanel panel API" panelapi || return 1
    changed "created the panelapi account in group oxpanel"
  elif ! id -nG panelapi | tr ' ' '\n' | grep -qx oxpanel; then
    run usermod -aG oxpanel panelapi || return 1
    changed "added panelapi to group oxpanel"
  else note "panelapi exists and is in group oxpanel"; fi
  # Peer scopes: the panel needs every scope (it creates and deletes accounts),
  # so the default is none. Offered only for a setup that wants less.
  if [ -n "$want_scopes" ]; then
    printf '%s' "$want_scopes" | grep -Eq '^(read|vhost|tenant|delete|all)(\+(read|vhost|tenant|delete|all))*$' || die "--panel-scopes: '$want_scopes' is not a '+'-separated list of read, vhost, tenant, delete, all"
    uid="$(id -u panelapi)"
    if grep -Eq '^[[:space:]]*OXPANEL_PEER_SCOPES=' "$ENV_FILE" && ! sed -n "/^$ENV_BEGIN\$/,/^$ENV_END\$/p" "$ENV_FILE" | grep -q OXPANEL_PEER_SCOPES; then
      OPT_PANEL_SCOPES=""
      warn "$ENV_FILE already sets OXPANEL_PEER_SCOPES; it was not changed. Add ${uid}:${want_scopes} to it yourself."
      return 0
    fi
    rm -f "$FLAG_DIR/env-changed"
    engine_env_block
    if flag_is env-changed && unit_active oxpanel-daemon; then run systemctl restart oxpanel-daemon || return 1; fi
  fi
}

# ------------------------------------------------------------------ stage: panelweb
# The panel package brings `oxpanel-panel-setup` (it owns the panel's Nginx
# block, certificate and proxy secret); this stage asks it to put the panel on
# HTTPS, starts the service and creates the first administrator.
PANEL_SETUP=/usr/sbin/oxpanel-panel-setup
panel_installed() { installed oxpanel-panel && [ -x "$PANEL_SETUP" ]; }

panel_mode_args() {
  local name
  if [ -n "$OPT_PANEL_HOSTNAME" ]; then printf -- '--hostname %s' "$OPT_PANEL_HOSTNAME"; return 0; fi
  if [ -n "$OPT_PANEL_PORT" ]; then printf -- '--port %s' "$OPT_PANEL_PORT"; fi
  # Port mode (asked for, or kept): the name the engine gets the panel's
  # certificate for. Only a setup tool that knows --name (panel 0.2.2 and
  # later) is given it; an older one installs as before.
  if grep -qx 'MODE=hostname' /etc/oxpanel-panel/setup.conf 2>/dev/null && [ -z "$OPT_PANEL_PORT" ]; then return 0; fi
  # A name the setup tool kept BEFORE this run (given to it by the
  # administrator, or by an earlier run) stays unless --panel-port is given
  # again. One its package derived while this run upgraded it from 0.2.1 does
  # not count: it comes from the certificate's subject, which ACME
  # certificates no longer carry, and then falls back to `hostname -f`.
  if [ -n "$PANEL_NAME_BEFORE" ] && [ -z "$OPT_PANEL_PORT" ]; then return 0; fi
  name="$(panel_name)"
  if [ -n "$name" ] && panel_setup_knows_name; then printf -- ' --name %s' "$name"; fi
}

# The panel's host name for its certificate: --panel-hostname, else the mail
# host name (with email), else this host's fully-qualified name (with a dot);
# empty when there is none. Never invented.
panel_name() {
  local fqdn
  if [ -n "$OPT_PANEL_HOSTNAME" ]; then printf '%s' "$OPT_PANEL_HOSTNAME"; return 0; fi
  if mail_wanted && [ -n "$OPT_MAIL_HOSTNAME" ]; then printf '%s' "$OPT_MAIL_HOSTNAME"; return 0; fi
  fqdn="$(hostname -f 2>/dev/null || true)"
  case "$fqdn" in
    *.*) printf '%s' "$fqdn" | tr '[:upper:]' '[:lower:]' | grep -E '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$' || true;;
  esac
}

# Whether the installed setup tool's usage mentions --name (it prints its
# usage for an unknown command, with exit status 2: captured first, as under
# pipefail a pipe from it would always fail).
panel_setup_knows_name() {
  local usage
  usage="$("$PANEL_SETUP" help 2>&1 || true)"
  grep -q -- '--name' <<<"$usage"
}

# Which certificate the panel serves, in one line (from the setup tool's
# status; the engine's view of the automatic one as a fallback).
panel_certificate_line() {
  local line
  line="$("$PANEL_SETUP" status 2>/dev/null | sed -n 's/^certificate:[[:space:]]*//p' | head -1 || true)"
  if [ -z "$line" ] && quiet oxpanel-ctl cert host panel; then
    line="automatic certificate $(oxpanel-ctl cert host panel | sed -n 's/^state=//p') ($(oxpanel-ctl cert host panel | sed -n 's/^reason=//p'))"
  fi
  printf '%s' "${line:-unknown (see: oxpanel-panel-setup status)}"
}

# The panel's port in port mode (as configured), else nothing.
panel_port() {
  [ -r /etc/oxpanel-panel/setup.conf ] || return 0
  if grep -qx 'MODE=port' /etc/oxpanel-panel/setup.conf; then sed -n 's/^PORT=//p' /etc/oxpanel-panel/setup.conf | tail -1; fi
}

# What `oxpanel-panel-setup enable` writes, as one checksum (files may not exist yet).
panel_web_state() { { cat /etc/nginx/conf.d/00-oxpanel-panel.conf /etc/oxpanel-panel/setup.conf 2>/dev/null || true; } | sha256sum; }

stage_panelweb() {
  local before after out code args name="${OPT_PANEL_ADMIN:-admin}"
  if ! panel_installed; then note "no panel installed"; return 0; fi
  if [ -n "$OPT_PANEL_PORT" ] && [ -n "$OPT_PANEL_HOSTNAME" ]; then die "--panel-port and --panel-hostname exclude each other"; fi
  before="$(panel_web_state)"
  args="$(panel_mode_args)"
  # shellcheck disable=SC2086  # $args is "--port N [--name NAME]" or "--hostname NAME", validated by the setup tool
  run "$PANEL_SETUP" enable $args || return 1
  # The engine looks for the panel's certificate now (a registration the
  # panel just wrote), not at its next sweep. Failing here is not fatal: the
  # sweep runs every 15 minutes, and `status` says why there is none yet.
  if [ -d /etc/oxpanel/host-certificates.d ] && oxpanel-ctl cert host >/dev/null 2>&1; then
    printf '+ timeout 300 oxpanel-ctl cert auto run\n' >>"$LOG"
    timeout 300 oxpanel-ctl cert auto run >>"$LOG" 2>&1 || note "certificates: not all could be obtained yet (oxpanel-ctl cert auto status; oxpanel-ctl cert host)"
  fi
  after="$(panel_web_state)"
  if [ "$before" != "$after" ]; then changed "panel served by Nginx at $("$PANEL_SETUP" url)"; else note "panel already served at $("$PANEL_SETUP" url)"; fi
  if ! unit_enabled oxpanel-panel || ! unit_active oxpanel-panel; then
    run systemctl enable --now oxpanel-panel || return 1
    changed "oxpanel-panel enabled and started"
  elif [ "$before" != "$after" ]; then
    run systemctl restart oxpanel-panel || return 1
  else note "oxpanel-panel enabled and running"; fi
  # The first administrator: created once, with a random password that is shown
  # once (at the end of this run) and must be changed at the first sign-in. The
  # output never goes to the log.
  printf '+ %s bootstrap-admin %s (output not logged)\n' "$PANEL_SETUP" "$name" >>"$LOG"
  if out="$("$PANEL_SETUP" bootstrap-admin "$name" 2>&1)"; then
    # FLAG_DIR is this run's private temporary directory (0700, removed at exit).
    printf '%s\n' "$out" | sed -n 's/^temporary password:[[:space:]]*//p' >"$FLAG_DIR/panel-admin-password"
    printf '%s\n' "$name" >"$FLAG_DIR/panel-admin"
    changed "panel administrator '$name' created (one-time password at the end of this run)"
  elif printf '%s' "$out" | grep -q 'an administrator already exists'; then
    note "the panel already has an administrator (lost access: panel-api reset-password, see the panel's README)"
  else
    printf '%s\n' "$out" | grep -v -i 'password' >>"$LOG" || true
    die "could not create the panel's first administrator: $(printf '%s' "$out" | grep -v -i 'password' | head -3)"
  fi
  for _ in $(seq 1 20); do
    # `status` exits non-zero while the panel is not answering (yet): that is
    # what this loop waits out, so it must not end the run (set -e, pipefail).
    code="$("$PANEL_SETUP" status 2>/dev/null | sed -n 's/^health:[[:space:]]*HTTP //p' || true)"
    [ "$code" = 200 ] && break; sleep 1
  done
  [ "$code" = 200 ] || die "the panel does not answer over HTTPS (HTTP ${code:-none}); see: journalctl -u oxpanel-panel -u nginx"
  note "panel answers over HTTPS: $("$PANEL_SETUP" url)"
  note "panel certificate: $(panel_certificate_line)"
}

# ------------------------------------------------------------------ stage: verify
stage_verify() {
  local out rc=0
  if ! oxpanel-daemon --check-config >>"$LOG" 2>&1; then die "oxpanel-daemon --check-config failed (see $LOG)"; fi
  note "oxpanel-daemon --check-config: ok"
  out="$(oxpanel-ctl host info 2>&1)" || { printf '%s\n' "$out" >>"$LOG"; die "oxpanel-ctl host info failed: $out"; }
  printf '%s\n' "$out" >>"$LOG"
  printf '%s\n' "$out" | sed -n '1p' | cut -c1-200 | sed 's/^/      host info: /'
  printf '%s\n' "$out" | grep -E '^(database_engine|disk_quota_detail)=' | cut -c1-200 | sed 's/^/      host info: /' || true
  out="$(oxpanel-ctl host reconcile 2>&1)" || rc=$?
  printf '%s\n' "$out" >>"$LOG"
  case "$rc" in
    0) note "host reconcile: clean";;
    3) warn "host reconcile reports drift (details in $LOG); most findings are healed by repeating the original request"; printf '%s\n' "$out" | head -20 | sed 's/^/      /';;
    *) die "oxpanel-ctl host reconcile failed (exit $rc): $out";;
  esac
  if [ "$OPT_FAIL2BAN" = yes ]; then quiet fail2ban-client status sshd || die "fail2ban jail sshd is not running"; note "fail2ban jail sshd: running"; fi
  if panel_installed && [ -e /etc/nginx/conf.d/00-oxpanel-panel.conf ]; then
    unit_active oxpanel-panel || die "oxpanel-panel.service is not running; see: journalctl -u oxpanel-panel"
    "$PANEL_SETUP" status >/dev/null 2>&1 || die "the panel does not answer over HTTPS; see: oxpanel-panel-setup status"
    note "panel: running, answers over HTTPS at $("$PANEL_SETUP" url)"
  fi
  if dns_wanted; then
    unit_active oxpanel-dns || die "DNS hosting is configured but oxpanel-dns.service is not running"
    oxpanel-ctl host info 2>&1 | grep -q '^dns=true .*dns_available=true' || warn "the engine does not report DNS hosting as available; see: oxpanel-ctl host info | grep ^dns"
    note "DNS hosting: oxpanel-dns running"
  fi
  if mail_wanted; then
    local u
    # A unit the engine is (re)starting just now gets a few seconds.
    for u in $(mail_units); do
      for _ in $(seq 1 20); do unit_active "$u" && break; sleep 1; done
      unit_active "$u" || die "email is configured but $u is not running (systemctl status $u)"
    done
    out="$(oxpanel-ctl mail host 2>&1)" || die "oxpanel-ctl mail host failed: $out"
    printf '%s\n' "$out" | grep -q '^enabled=true ' || die "the engine does not report email as enabled: $out"
    printf '%s\n' "$out" | sed -n '1p' | cut -c1-200 | sed 's/^/      mail host: /'
    printf '%s\n' "$out" | grep '^warning:' | cut -c1-200 | sed 's/^/      mail /' || true
  fi
  if dbb_wanted; then
    for _ in $(seq 1 20); do unit_active oxpanel-db-browser && break; sleep 1; done
    unit_active oxpanel-db-browser || die "the database browser is configured but oxpanel-db-browser.service is not running (systemctl status oxpanel-db-browser)"
    out="$(oxpanel-ctl db-browser status 2>&1)" || die "oxpanel-ctl db-browser status failed: $out"
    printf '%s\n' "$out" | sed -n '1p' | cut -c1-200 | sed 's/^/      /'
  fi
  if [ "$OPT_QUOTA" = yes ] && ! flag_is reboot-required; then
    if oxpanel-ctl host info 2>&1 | grep -q ' disk_quota=true '; then note "disk quotas: active"; else warn "disk quotas were requested but the engine reports them unavailable"; fi
  fi
}

# ------------------------------------------------------------------ uninstall
count_files() { find "$1" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l; }

do_uninstall() {
  local tenants vhosts
  [ "$(id -u)" -eq 0 ] || die "run as root"
  mkdir -p "$STATE_DIR"
  tenants="$(count_files /var/lib/oxpanel/tenants)"; vhosts="$(count_files /var/lib/oxpanel/vhosts)"
  say "This removes the OxPanel engine (and the panel package, if installed) and OxPanel's own"
  say "configuration. It does not touch customers: $tenants tenant account(s), $vhosts site(s), their homes, databases and backups stay."
  if [ "$OPT_YES" -ne 1 ]; then
    if [ "$INTERACTIVE" -ne 1 ] || ! ask "Remove OxPanel now?"; then say "Nothing removed."; exit 0; fi
  fi
  # dnf would also remove the packages that only the engine pulled in (Nginx, ...),
  # which would take the customers' sites down. Keep every one of them.
  for pkg in nginx php-fpm php-cli nodejs npm mariadb-server openssl acl openssh-server xfsprogs bind bind-utils publicsuffix-list \
             postfix dovecot dovecot-pigeonhole rspamd roundcubemail php-pdo clamav clamd clamav-update phpMyAdmin; do
    if installed "$pkg"; then run dnf -y mark install "$pkg" || true; fi
  done
  local pport; pport="$(panel_port)"
  if installed oxpanel-panel; then
    # The package's own removal scriptlet takes the panel off Nginx and stops it.
    run dnf -y remove --noautoremove oxpanel-panel || die "could not remove oxpanel-panel"
    say "removed: oxpanel-panel (panel API, web interface, its Nginx server block, its SELinux module)"
  fi
  if [ -n "$pport" ] && unit_active firewalld && quiet firewall-cmd --permanent --query-port="$pport/tcp"; then
    run firewall-cmd --permanent --remove-port="$pport/tcp" || true; run firewall-cmd --remove-port="$pport/tcp" || true
    say "closed: the panel's port $pport/tcp in firewalld"
  fi
  if [ "$OPT_PURGE_PANEL" = yes ]; then
    rm -rf /var/lib/oxpanel-panel /etc/oxpanel-panel /etc/pki/oxpanel-panel /var/lib/oxpanel-panel-acme
    say "deleted (--purge-panel): the panel's database /var/lib/oxpanel-panel, /etc/oxpanel-panel, /etc/pki/oxpanel-panel"
  elif [ -d /var/lib/oxpanel-panel ]; then
    say "kept: the panel's database /var/lib/oxpanel-panel (people, plans, audit log), /etc/oxpanel-panel and its"
    say "      certificate /etc/pki/oxpanel-panel; a reinstalled panel continues with them (--purge-panel deletes them)"
  fi
  # Email: OxPanel's own services stop with the engine (the package removal
  # would stop them too; done here so the order is clear).
  local u had_mail=0
  for u in oxpanel-mail-policy oxpanel-webmail oxpanel-mail-resolver; do
    if unit_active "$u" || unit_enabled "$u"; then run systemctl disable --now "$u" || true; say "stopped: $u"; had_mail=1; fi
  done
  if [ -d /var/lib/oxpanel-mail ]; then had_mail=1; fi
  # The database browser: its service stops and its server goes (it would
  # answer 502 without the service); its sessions' temporary database
  # accounts are dropped first, while the engine still runs.
  if unit_active oxpanel-db-browser || unit_enabled oxpanel-db-browser; then
    if unit_active oxpanel-daemon; then
      oxpanel-ctl db-browser sessions 2>/dev/null | sed -n 's/^session=[0-9a-f]* tenant=\([^ ]*\) .*/\1/p' | sort -u | while read -r t; do
        oxpanel-ctl db-browser close --tenant "$t" >/dev/null 2>&1 || true
      done
    fi
    run systemctl disable --now oxpanel-db-browser || true; say "stopped: oxpanel-db-browser"
  fi
  if [ -e /etc/nginx/conf.d/oxpanel-db-browser.conf ]; then
    rm -f /etc/nginx/conf.d/oxpanel-db-browser.conf /etc/oxpanel/host-certificates.d/db-browser.conf
    if unit_active nginx; then run systemctl reload nginx || true; fi
    say "removed: the database browser's Nginx server (phpMyAdmin stays installed with OxPanel's signon-only configuration)"
  fi
  if unit_active oxpanel-daemon || unit_enabled oxpanel-daemon; then run systemctl disable --now oxpanel-daemon || true; fi
  if installed oxpanel-daemon; then run dnf -y remove --noautoremove oxpanel-daemon || die "could not remove oxpanel-daemon"; say "removed: oxpanel-daemon (engine, oxpanel-ctl, oxpanel-acme, unit, SELinux module)"; fi
  if [ -e "$JAIL_FILE" ]; then rm -f "$JAIL_FILE"; say "removed: $JAIL_FILE"; if unit_active fail2ban; then run systemctl restart fail2ban || true; fi; fi
  if [ -e "$REPO_FILE" ]; then rm -f "$REPO_FILE"; say "removed: $REPO_FILE"; fi
  if [ -e "$REPO_KEY_FILE" ]; then rm -f "$REPO_KEY_FILE"; say "removed: $REPO_KEY_FILE"; fi
  if [ "$had_mail" -eq 1 ]; then uninstall_mail; fi
  if [ -f "$ENV_FILE" ]; then
    # Only reachable when the file was edited (rpm keeps those as .rpmsave).
    say "kept: $ENV_FILE"
  fi
  say ""
  say "LEFT IN PLACE on purpose (customers' data and what keeps their sites running):"
  say "  - tenant accounts and homes (${tenants} tenant(s)), /var/lib/oxpanel (the records; reinstalling resumes from them)"
  say "  - jobs in progress (backups, restores, file-manager jobs, a customer deletion): their records stay in"
  say "    /var/lib/oxpanel; a transient job unit runs to its end, and a reinstalled engine concludes or continues each one"
  say "  - databases: MariaDB and everything in it, and $MARIADB_CNF, including deleted databases in the trash"
  say "    (oxpanel_trash_* schemas: purged after their trash period only by the engine, so not while it is uninstalled)"
  say "  - backups: /var/lib/oxpanel-backups; certificates and keys: /etc/pki/oxpanel"
  say "  - /etc/nginx/oxpanel.d and /etc/nginx/conf.d/00-oxpanel.conf (the sites keep being served by Nginx)"
  say "  - /etc/ssh/sshd_config.d/60-oxpanel.conf and /etc/oxpanel-sftp (SFTP confinement and keys)"
  if [ -e "$SWAP_MARKER" ]; then say "  - the swap file $SWAPFILE and its line in /etc/fstab (remove: swapoff $SWAPFILE, delete the line, rm $SWAPFILE)"; fi
  if [ -e "$RPCBIND_MARKER" ]; then say "  - rpcbind stays off (masked); back on: systemctl unmask rpcbind.service rpcbind.socket; systemctl enable --now rpcbind.socket"; fi
  say "  - DNS hosting data: zones and DNSSEC signing keys in /var/lib/oxpanel-dns, the server's configuration and"
  say "    TSIG/rndc keys in /etc/named/oxpanel, zone records in /var/lib/oxpanel/dns-zones. oxpanel-dns.service went"
  say "    with the package, so THE HOSTED DOMAINS DO NOT RESOLVE until a reinstall (secondaries keep answering"
  say "    until their zones expire). Keep the signing keys: new ones would need a new DS at every registrar"
  if [ "$had_mail" -eq 1 ] && [ "$OPT_PURGE_MAIL" != yes ]; then
    say "  - email: the mailboxes (in the homes, ~/mail), the mail records in /var/lib/oxpanel/mail, DKIM keys and"
    say "    the policy map in /var/lib/oxpanel-mail, Roundcube's database in /var/lib/oxpanel-webmail, the configuration"
    say "    OxPanel wrote for Postfix, Dovecot, Rspamd, Nginx and the filter's resolver ($RESOLVER_DIR; the resolver stopped with the package). Postfix and Dovecot keep receiving and serving mail, but"
    say "    mailboxes and sites CANNOT SEND until a reinstall (the mail policy service went with the package), and webmail"
    say "    is down. --purge-mail deletes OxPanel's mail configuration and puts the distribution's back"
  fi
  say "  - per-tenant slices, PHP-FPM, application and scheduled-task units (they keep running and the tasks keep firing;"
  say "    the engine can no longer manage them; scheduled backups, which the engine itself starts, pause until a reinstall;"
  say "    Node.js/Python applications and scheduled tasks need the OxPanel SELinux module, which the package removal took out: reinstall to restore it)"
  say "  - disk quotas: the quota options in /etc/fstab (and rootflags=uquota on XFS); on ext4 the quota file"
  say "    (aquota.user, and its semanage fcontext rule when it is not at / or /home) and $QUOTACHECK_DROPIN:"
  say "    the customers' limits stay enforced"
  say "  - nginx, MariaDB, PHP-FPM, Node.js, fail2ban, EPEL, firewall rules: installed packages and settings are yours now"
  say "  - the oxpanel groups and /var/lib/oxpanel-installer, $LOG"
  printf 'result=uninstalled\nfinished=%s\n' "$(date -u +%FT%TZ)" >"$STATE_DIR/status"
  say "RESULT: uninstalled"
}

# Email on uninstall: with --purge-mail, OxPanel's mail configuration and state
# go and the distribution's Postfix and Dovecot configuration comes back; the
# mailboxes in the homes and the engine's records stay either way.
uninstall_mail() {
  local f d any=0
  if [ "$OPT_PURGE_MAIL" != yes ]; then return 0; fi
  for f in /etc/postfix/main.cf /etc/postfix/master.cf /etc/dovecot/dovecot.conf; do
    if [ -e "$f.oxpanel-orig" ]; then mv -f "$f.oxpanel-orig" "$f"; quiet restorecon "$f" || true; say "restored: $f (the distribution's, from $f.oxpanel-orig)"; any=1; fi
  done
  for d in /etc/postfix/oxpanel /etc/dovecot/oxpanel /var/lib/oxpanel-mail /etc/oxpanel-webmail /var/lib/oxpanel-webmail \
           /var/spool/postfix/oxpanel-milter /etc/pki/oxpanel-mail /etc/nginx/conf.d/oxpanel-mail.conf "$MAIL_JAIL_FILE" "$MAIL_FILTER_FILE" \
           "$RESOLVER_DIR"; do
    if [ -e "$d" ]; then rm -rf "$d"; say "deleted (--purge-mail): $d"; any=1; fi
  done
  for f in /etc/rspamd/local.d/* /etc/rspamd/rspamd.local.lua; do
    [ -f "$f" ] || continue
    case "$(head -n 1 "$f")" in
      "# Managed by oxpanel-daemon"*|"-- Managed by oxpanel-daemon"*) rm -f "$f"; say "deleted (--purge-mail): $f"; any=1;;
    esac
  done
  [ "$any" -eq 1 ] || return 0
  if unit_active nginx; then run systemctl reload nginx || true; fi
  for d in postfix dovecot rspamd fail2ban; do if unit_active "$d"; then run systemctl restart "$d" || true; fi; done
  say "email: Postfix, Dovecot and Rspamd run with the distribution's configuration again (no customer domain is served)"
}

# ------------------------------------------------------------------ main
stage_selected() { [ -z "$OPT_ONLY" ] || printf ',%s,' "$OPT_ONLY" | grep -q ",$1,"; }

# --update keeps what the server has. MariaDB, PHP and Node.js come from what
# the last full run recorded, else (servers installed by 0.5.0 or older) from
# what is installed: an update never adds one of them unasked.
apply_update_choices() {
  local v
  if [ -r "$CHOICES_FILE" ]; then
    v="$(sed -n 's/^mariadb=//p' "$CHOICES_FILE" | tail -1)"; [ -n "$OPT_MARIADB_CLI" ] || [ -z "$v" ] || OPT_MARIADB="$v"
    v="$(sed -n 's/^php=//p' "$CHOICES_FILE" | tail -1)"; [ -n "$OPT_PHP_CLI" ] || [ -z "$v" ] || OPT_PHP="$v"
    v="$(sed -n 's/^nodejs=//p' "$CHOICES_FILE" | tail -1)"; [ -n "$OPT_NODEJS_CLI" ] || [ -z "$v" ] || OPT_NODEJS="$v"
  else
    [ -n "$OPT_MARIADB_CLI" ] || { if installed mariadb-server; then OPT_MARIADB=yes; else OPT_MARIADB=no; fi; }
    [ -n "$OPT_PHP_CLI" ] || { if installed php-fpm; then OPT_PHP=yes; else OPT_PHP=no; fi; }
    [ -n "$OPT_NODEJS_CLI" ] || { if command -v node >/dev/null; then OPT_NODEJS=yes; else OPT_NODEJS=no; fi; }
  fi
  say "      update: keeping what this server has (mariadb=$OPT_MARIADB php=$OPT_PHP nodejs=$OPT_NODEJS)"
}

# ------------------------------------------------------------------ --check: is this server ready?
# install.sh --check [the options of the planned install]: the checks the
# install itself makes (the same functions), and those it cannot make on its
# own (names, connections out, other software on the host), one line each:
#   [✓] fine;  [!] a warning: the install can go on (the line says what it
#   means);  [✗] a problem: the install would stop, or what was asked for
#   would not work. Under each [!] and [✗]: what was found, and what to do.
# The last line is CHECK: ready | ready, N warning(s) | not ready: N
# problem(s), M warning(s); the exit status is 1 when there is a problem.
# It changes nothing on the host: no package, no file outside this run's
# temporary folder, no log, no key in the host's rpm database. Connections
# out (each can be pointed elsewhere, or switched off with "off"):
#   OXPANEL_CHECK_HTTPS_URL    any HTTPS address; default the certificate
#                              authority's directory (Let's Encrypt)
#   OXPANEL_MAIL_PORT25_CHECK  a public mail server, port 25 is only opened
#                              and closed (the engine's own setting)
#   OXPANEL_CHECK_EPEL_URL, OXPANEL_CHECK_RSPAMD_URL   where those packages come from
CK_WARN=0 CK_BAD=0 M_OK="[ok]" M_WARN="[!!]" M_BAD="[XX]"
ck_marks() {
  if [ "$(locale charmap 2>/dev/null)" = UTF-8 ]; then M_OK='[✓]' M_WARN='[!]' M_BAD='[✗]'; fi
}
ck_head() { say ""; say "$1"; }
ck_ok() { say "  $M_OK $1"; }
ck_more() { local l; for l in "$@"; do say "        $l"; done; }
ck_warn() { local t="$1"; shift; CK_WARN=$((CK_WARN + 1)); say "  $M_WARN $t"; ck_more "$@"; }
ck_bad() { local t="$1"; shift; CK_BAD=$((CK_BAD + 1)); say "  $M_BAD $t"; ck_more "$@"; }
# ck_sev <bad|warn> <title> [lines...]
ck_sev() { local s="$1"; shift; if [ "$s" = bad ]; then ck_bad "$@"; else ck_warn "$@"; fi; }
plural() { if [ "$1" -eq 1 ]; then printf '1 %s' "$2"; else printf '%s %ss' "$1" "$2"; fi; }

# Who listens on a TCP port: "process unit" per line (unit from its cgroup).
port_owners() { # <port>
  local line name pid unit
  ss -H -ltnp "sport = :$1" 2>/dev/null | while read -r line; do
    name="$(printf '%s' "$line" | sed -n 's/.*users:(("\([^"]*\)",pid=.*/\1/p')"
    pid="$(printf '%s' "$line" | sed -n 's/.*users:(("[^"]*",pid=\([0-9]*\).*/\1/p')"
    unit=""
    if [ -n "$pid" ]; then unit="$(sed -n 's#^0::.*/\([^/]*\)$#\1#p' "/proc/$pid/cgroup" 2>/dev/null | head -1)"; fi
    printf '%s %s\n' "${name:-unknown}" "${unit:--}"
  done | sort -u
}
# Only on loopback addresses (127.x, ::1)?
port_loopback_only() { # <port>
  local a
  a="$(ss -H -ltn "sport = :$1" 2>/dev/null | awk '{print $4}')"
  [ -n "$a" ] && ! printf '%s\n' "$a" | grep -Evq '^(127\.[0-9.]+|\[::1\]):'
}
# port_foreign <port> <allowed unit regex>: "process (unit)" of the owners
# whose unit does not match, comma separated.
port_foreign() { port_owners "$1" | RE="$2" awk '$2 !~ ENVIRON["RE"] {print $1 ($2 == "-" ? "" : " (" $2 ")")}' | paste -sd, - | sed 's/,/, /g'; }
local_addrs() { ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1; }
private_ipv4() {
  case "$1" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0;;
    *) return 1;;
  esac
}
# The addresses this server is known by: its interfaces and the public ones given.
my_addrs() { { local_addrs; printf '%s\n' "$OPT_PUBLIC_IPV4" "$OPT_PUBLIC_IPV6" "$OPT_DNS_IPV4" "$OPT_DNS_IPV6"; } | grep -v '^$' | sort -u; }
# Behind NAT: no public address known (every interface address private, none given).
behind_nat() {
  local a
  [ -z "$OPT_PUBLIC_IPV4$OPT_PUBLIC_IPV6$OPT_DNS_IPV4$OPT_DNS_IPV6" ] || return 1
  for a in $(local_addrs); do
    case "$a" in *:*) case "$a" in fd*|fc*|fe80*) ;; *) return 1;; esac;; *) private_ipv4 "$a" || return 1;; esac
  done
  return 0
}
# port25_open <host>: a TCP connection to its port 25 opens (it is closed at
# once; nothing is sent).
# shellcheck disable=SC2016  # $1 is expanded by the inner bash
port25_open() { timeout 12 bash -c 'exec 3<>"/dev/tcp/$1/25"' _ "$1" 2>/dev/null; }
in_etc_hosts() { awk -v n="$1" '!/^[[:space:]]*#/ {for (i = 2; i <= NF; i++) if (tolower($i) == n) f = 1} END {exit !f}' /etc/hosts 2>/dev/null; }
LAST_HIT=""
# ck_name <severity> <what> <name>: the name points at this server (public DNS
# only: /etc/hosts is seen by this server alone).
ck_name() {
  local sev="$1" what="$2" name="$3" addrs a mine
  LAST_HIT=""
  addrs="$(getent -s dns ahosts "$name" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' -)"
  if [ -z "$addrs" ]; then
    if in_etc_hosts "$name"; then
      ck_warn "$what $name is only in /etc/hosts" "public DNS does not know it, so other computers cannot reach it (nor the certificate authority)." "Create its A record pointing at this server's public address (handbook section 2.1)."
    else
      ck_sev "$sev" "$what $name does not resolve" "Create its A record (and AAAA with a public IPv6 address) pointing at this server (handbook section 2.1), wait until it answers, then check again."
    fi
    return 0
  fi
  mine="$(my_addrs)"
  for a in $addrs; do if printf '%s\n' "$mine" | grep -qxF "$a"; then LAST_HIT="$a"; fi; done
  if [ -n "$LAST_HIT" ]; then ck_ok "$what $name points at this server ($addrs)"; return 0; fi
  if behind_nat; then
    ck_warn "$what $name points at $addrs; this server's own addresses are private (behind NAT), so it cannot tell whether that is this server" "Give its public address with --public-ipv4 ADDR (and --public-ipv6) to have it compared."
    return 0
  fi
  ck_sev "$sev" "$what $name points at $addrs, not at this server ($(printf '%s' "$mine" | paste -sd' ' -))" "Change its A/AAAA record to this server's public address."
}
# The effective host names of a run (as decide_mail / decide_db_browser make them).
host_fqdn() { local f; f="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"; printf '%s' "$f" | tr '[:upper:]' '[:lower:]'; }
ck_mail_name() {
  local n="$OPT_MAIL_HOSTNAME"
  [ -n "$n" ] || n="$(mail_block_value OXPANEL_MAIL_HOSTNAME)"
  if [ -z "$n" ]; then case "$(host_fqdn)" in *.*) n="$(host_fqdn)";; esac; fi
  printf '%s' "$n"
}
ck_dbb_name() {
  local n="$OPT_DB_BROWSER_HOSTNAME"
  [ -n "$n" ] || n="$(env_block_current | sed -n 's/^OXPANEL_DB_BROWSER_NAME=//p' | tail -1)"
  if [ -z "$n" ]; then case "$(host_fqdn)" in *.*) n="db.$(host_fqdn)";; esac; fi
  printf '%s' "$n"
}
HOSTNAME_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$'
# ck_url <severity> <what> <url> <consequence>: an HTTPS address answers.
ck_url() {
  local sev="$1" what="$2" url="$3" why="$4" err
  if [ "$url" = off ]; then ck_ok "$what: not checked (switched off)"; return 0; fi
  if curl -fsS -o /dev/null --proto '=https,http' --connect-timeout 10 --max-time 20 "$url" 2>"$FLAG_DIR/curl.err"; then
    ck_ok "$what: $url answers"
  else
    err="$(tail -1 "$FLAG_DIR/curl.err" | cut -c1-160)"
    ck_sev "$sev" "$what: $url cannot be reached ($err)" "$why" "Ask the provider whether outgoing HTTPS is filtered, and check the server's DNS resolver (/etc/resolv.conf)."
  fi
}
# Well-known folders of other hosting control panels.
OTHER_PANEL_DIRS="/usr/local/cpanel /var/cpanel /usr/local/directadmin /usr/local/webuzo /usr/local/emps /usr/local/psa /opt/psa /usr/local/hestia /usr/local/vesta /usr/local/CyberCP /usr/local/ispconfig /usr/local/interworx /usr/local/lsws /www/server/panel /usr/local/sentora /etc/virtualmin-license"

doctor() {
  local mode mem need_mem free_mb v id ver arch base target fstype opts f u owners p rc out line n epel_for="" mail_on=0 dbb_on=0 dns_on=0 ours=0
  local -a fix=()
  ck_marks
  installed oxpanel-daemon && ours=1
  mail_wanted && mail_on=1
  dbb_wanted && dbb_on=1
  dns_wanted && dns_on=1
  say "Checking whether this server is ready for OxPanel (nothing is changed)."

  if [ "$ours" -eq 1 ]; then
    ck_head "Already installed"
    ck_ok "OxPanel engine $(cur_version) is installed$(installed oxpanel-panel && printf ', panel %s' "$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-panel)")"
    ck_more "Updates: sudo oxpanel-update --check (only looks), then sudo oxpanel-update. The checks below still run;" "OxPanel's own services are not counted as other software."
  fi

  ck_head "System"
  ck_ok "running as root"
  id="$(os_field ID)"; ver="$(os_field VERSION_ID)"; arch="$(uname -m)"
  case "$ver" in
    9|9.*)
      case "$id" in
        almalinux) ck_ok "$(os_field PRETTY_NAME), $arch";;
        rocky|rhel|centos|ol) ck_warn "$(os_field PRETTY_NAME): a RHEL 9 rebuild, untested" "The installer goes on; OxPanel is tested on AlmaLinux 9 only.";;
        *) ck_bad "$(os_field PRETTY_NAME) is not supported" "OxPanel needs AlmaLinux 9: choose the plain AlmaLinux 9 image at your provider.";;
      esac;;
    *) ck_bad "$(os_field PRETTY_NAME) is not supported" "OxPanel needs AlmaLinux 9: choose the plain AlmaLinux 9 image at your provider.";;
  esac
  [ "$arch" = x86_64 ] || ck_bad "architecture $arch is not supported" "OxPanel runs on x86_64 only."
  command -v dnf >/dev/null || ck_bad "dnf is missing" "This is not a usual AlmaLinux 9: choose the plain AlmaLinux 9 image at your provider."
  mode="$(selinux_mode)"
  case "$mode" in
    Enforcing) ck_ok "SELinux: Enforcing";;
    Permissive) ck_warn "SELinux is Permissive: OxPanel works, but nothing is enforced" "Switch it on: setenforce 1, and SELINUX=enforcing in /etc/selinux/config (stays after a reboot).";;
    *) ck_bad "SELinux is $mode: nothing would be confined (the installer would go on with a warning)" \
         "Plain AlmaLinux 9 images have it on; a disabled SELinux usually means an image made for another control panel." \
         "Best: reinstall the server with the plain AlmaLinux 9 image. Or switch it on and relabel every file (one long reboot):" \
         "grubby --update-kernel ALL --remove-args selinux; sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; touch /.autorelabel; reboot";;
  esac
  if [ "$mode" != Disabled ] && command -v getsebool >/dev/null; then
    v="$(getsebool httpd_can_network_connect 2>/dev/null | awk '{print $3}')"
    if [ "$v" = on ]; then ck_ok "customers' PHP may connect out (SELinux boolean httpd_can_network_connect on)"
    elif [ "$(php_network_choice)" = no ]; then ck_ok "customers' PHP may not connect out (httpd_can_network_connect ${v:-off}; --no-php-network, left as it is)"
    elif [ "$ours" -eq 1 ]; then ck_warn "customers' PHP cannot connect out (SELinux boolean httpd_can_network_connect ${v:-off})" "WordPress updates, plugins, payment and mail APIs fail. The installer of 0.5.4 and later switches it on: sudo oxpanel-update," "or now: setsebool -P httpd_can_network_connect on (keep it off: install.sh --no-php-network)."
    else ck_ok "customers' PHP: the install lets it connect out (httpd_can_network_connect, now ${v:-off}; --no-php-network leaves it)"; fi
  fi
  mem="$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
  need_mem=1024; v="the engine, Nginx, PHP and MariaDB"
  if [ "$mail_on" -eq 1 ]; then need_mem=2048; v="$v with email"; fi
  if [ "$mail_on" -eq 1 ] && { [ "$OPT_MAIL_ANTIVIRUS" = yes ] || { [ -z "$OPT_MAIL_ANTIVIRUS" ] && [ "$(mail_block_value OXPANEL_MAIL_ANTIVIRUS)" = true ]; }; }; then
    need_mem=3072; v="$v and ClamAV (about 1 GB by itself)"
  fi
  # MemTotal is a little below the size the provider sells.
  if [ "${mem:-0}" -ge $((need_mem * 90 / 100)) ]; then ck_ok "memory: $mem MB"
  else ck_warn "memory: $mem MB, less than the $need_mem MB that $v want" "The install goes on; services may be slow or stopped for lack of memory. Choose a bigger plan (swap, below, only helps through short peaks)."; fi
  v="$(swap_plan)"
  case "$v" in
    active*) ck_ok "swap: $(swap_active_mb) MB (left as it is)";;
    fstab) ck_warn "swap: none on, but /etc/fstab names some" "The installer leaves it so. Switch it on: swapon -a";;
    off) ck_warn "swap: none (--no-swap: the installer creates no swap file)" "Without swap, a peak of memory makes the kernel stop a process (often MariaDB). --swap: the installer creates one.";;
    unsupported*) ck_warn "swap: none, and the installer cannot create a swap file here" "${v#unsupported }.";;
    foreign) ck_warn "swap: none; $SWAPFILE exists but is not in use (not made by OxPanel)" "The installer creates no swap file over it: switch it on yourself (swapon $SWAPFILE, and a line in /etc/fstab) or remove it.";;
    space*) ck_warn "swap: none, and not enough room for a swap file" "A $(echo "$v" | awk '{print $2}') MB swap file would leave $(echo "$v" | awk '{print $3}') MB free (the installer keeps 10 GB free): it creates none. Free some space, or choose a size: --swap-size.";;
    create*) ck_warn "swap: none; the installer creates a swap file of $(echo "$v" | awk '{print $2}') MB ($SWAPFILE)" "Without swap, a peak of memory makes the kernel stop a process (often MariaDB). --no-swap: no swap file; --swap-size: another size.";;
  esac
  free_mb="$(free_mb_var)"
  if [ "${free_mb:-0}" -lt "$MIN_FREE_MB" ]; then ck_bad "only ${free_mb} MB free on /var (the installer stops below ${MIN_FREE_MB} MB)" "Free some space or choose a bigger disk."
  else ck_ok "free space on /var: ${free_mb} MB"; fi
  if [ -d /run/systemd/system ]; then
    if [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ]; then ck_ok "systemd with cgroup v2"
    else ck_bad "cgroup v1: the customers' memory, CPU and process limits need cgroup v2 (the AlmaLinux 9 default)" "Remove systemd.unified_cgroup_hierarchy=0 from the kernel command line (grubby --update-kernel ALL --remove-args systemd.unified_cgroup_hierarchy) and reboot."; fi
  else
    ck_bad "systemd is not running as PID 1 (a container?)" "OxPanel needs a whole server or virtual machine with systemd."
  fi
  if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then ck_ok "the clock is synchronised"
  else ck_warn "the clock is not synchronised" "Certificates and signatures are checked against the time. Run: systemctl enable --now chronyd (it can take a minute)."; fi
  case "$(host_fqdn)" in
    *.*) ck_ok "host name: $(host_fqdn)";;
    *) ck_warn "host name '$(host_fqdn)' is not a full name with a dot" "Mail and the database browser take their names from it. Set it: hostnamectl set-hostname host1.example.net (handbook section 2.1).";;
  esac

  ck_head "Other software (a clean server)"
  n=0
  for f in $OTHER_PANEL_DIRS; do
    if [ -e "$f" ]; then
      ck_bad "$f exists: another hosting control panel is (or was) installed here" "It owns the web, mail and DNS ports and replaces those programs with its own builds." "Reinstall the server, choosing the plain AlmaLinux 9 image at your provider (not an image with a control panel)."
      n=1; break
    fi
  done
  [ "$n" -eq 1 ] || ck_ok "no other hosting control panel found"
  if httpd_conflict; then
    if [ "$OPT_FORCE" -eq 1 ]; then ck_warn "Apache httpd is enabled or running (--force: the installer goes on)" "Two web servers would fight over ports 80 and 443."
    else ck_bad "Apache httpd is enabled or running (the installer stops)" "OxPanel serves sites with Nginx on 80 and 443. If nothing on it is needed: systemctl disable --now httpd"; fi
  elif installed httpd; then ck_warn "Apache httpd is installed (stopped and disabled)" "Leave it so: started, it would take ports 80 and 443 from Nginx. Or remove it: dnf remove httpd"
  else ck_ok "no Apache httpd"; fi
  out="$(port80_foreign)"
  if [ -n "$out" ]; then
    if [ "$OPT_FORCE" -eq 1 ]; then ck_warn "port 80 is held by $(port_foreign 80 '^nginx\.service$'); --force: the installer goes on" "Nginx could not start while it does."
    else ck_bad "port 80 is held by $(port_foreign 80 '^nginx\.service$'): the installer stops" "Stop and disable that service (systemctl disable --now UNIT)."; fi
  fi
  owners="$(port_foreign 443 '^nginx\.service$')"
  if [ -n "$owners" ]; then ck_bad "port 443 is held by $owners" "Nginx could not start (HTTPS for every site): stop and disable that service (systemctl disable --now UNIT)."; fi
  if [ -z "$out" ] && [ -z "$owners" ]; then
    if [ "$ours" -eq 0 ] && { unit_active nginx || [ -n "$(port_owners 80)" ]; }; then
      ck_warn "an Nginx is already running" "OxPanel adds its own files next to its configuration; sites already in it stay and are not managed by OxPanel."
    else ck_ok "ports 80 and 443: free, or OxPanel's own Nginx"; fi
  fi
  out="$(nginx_foreign_default_server)"
  if [ -n "$out" ]; then ck_warn "Nginx already has a default server ($(printf '%s' "$out" | paste -sd' ' -))" "The engine's own catch-all is turned off so the two do not clash: unknown names get that server's page."; fi

  # Mail.
  u="$(other_mta || true)"
  if [ -n "$u" ]; then
    if [ "$mail_on" -eq 1 ]; then ck_bad "$u.service is running or enabled (the installer stops with --mail)" "It would hold port 25. OxPanel's email uses Postfix: systemctl disable --now $u"
    else ck_warn "$u.service is running or enabled: another mail server" "Email by OxPanel (--mail, now or later) needs it gone: systemctl disable --now $u"; fi
  fi
  owners=""
  for p in 25 465 587 110 143 993 995; do
    out="$(port_foreign "$p" '^(postfix|dovecot)\.service$')"
    [ -z "$out" ] || owners="$owners port $p: $out;"
  done
  if [ -n "$owners" ]; then ck_sev "$([ "$mail_on" -eq 1 ] && echo bad || echo warn)" "mail ports in use by other programs:${owners%;}" "Postfix and Dovecot could not listen there. Stop and disable those services (systemctl disable --now UNIT)."; fi
  if [ "$mail_on" -eq 1 ] && ! mail_in_block; then
    f=""
    if installed postfix && rpm -V postfix 2>/dev/null | grep -q ' /etc/postfix/main.cf$'; then f="Postfix (main.cf)"; fi
    if installed dovecot && rpm -V dovecot 2>/dev/null | grep -q ' /etc/dovecot/dovecot.conf$'; then f="${f:+$f, }Dovecot (dovecot.conf)"; fi
    if [ -n "$f" ]; then ck_warn "$f already configured by someone else" "OxPanel takes over their configuration (the originals are kept as *.oxpanel-orig); mail set up there stops working as it was."; fi
  fi
  if [ -z "$u" ] && [ -z "$owners" ]; then ck_ok "no other mail server"; fi

  # DNS.
  n=0
  if stock_named_on; then
    n=1
    if [ "$dns_on" -eq 1 ] && [ "$OPT_DISABLE_STOCK_NAMED" = yes ]; then ck_warn "the distribution's named.service runs: --disable-stock-named stops and disables it" "Zones it serves ($(grep -cE '^[[:space:]]*zone[[:space:]]' /etc/named.conf 2>/dev/null || echo 0) zone statements in /etc/named.conf) stop being served."
    elif [ "$dns_on" -eq 1 ]; then ck_bad "the distribution's named.service is running or enabled (the installer stops with --dns)" "It would hold port 53. Move what it serves, then add --disable-stock-named."
    else ck_warn "the distribution's named.service is running or enabled: another DNS server" "DNS hosting by OxPanel (--dns) would need it stopped (--disable-stock-named)."; fi
  fi
  out="$(port_foreign 53 '^(named|oxpanel-dns)\.service$')"
  if [ -n "$out" ]; then
    if port_loopback_only 53; then ck_ok "port 53: a local resolver only ($out)"
    else ck_sev "$([ "$dns_on" -eq 1 ] && echo bad || echo warn)" "port 53 is held by $out" "The name server for customers' domains (--dns) could not listen there. Stop and disable that service."; n=1; fi
  fi
  [ "$n" -eq 1 ] || ck_ok "no other DNS server"

  # Databases.
  out="$(port_foreign 3306 '^$')"
  if installed mariadb-server && [ ! -e "$STATE_DIR/mariadb-installed-by-installer" ]; then
    if [ -n "$out" ]; then ck_warn "MariaDB is already installed and listens on the network (port 3306: $out)" "OxPanel leaves an existing MariaDB exactly as it is. --harden-existing-mariadb also removes its anonymous accounts and test database and turns the network listener off."
    else ck_warn "MariaDB is already installed" "OxPanel leaves it exactly as it is (--harden-existing-mariadb: hardened as the handbook describes)."; fi
  elif [ -n "$out" ] && ! installed mariadb-server; then
    ck_sev "$([ "$OPT_MARIADB" = yes ] && echo bad || echo warn)" "port 3306 is held by $out (not this system's MariaDB)" "MariaDB for the customers' databases could not start. Stop and disable that database server, or install with --no-mariadb."
  else ck_ok "no other database server"; fi

  # The panel's port.
  p="${OPT_PANEL_PORT:-8443}"
  out="$(port_foreign "$p" '^nginx\.service$')"
  if [ -n "$out" ]; then
    if [ -n "$OPT_PANEL_RPM" ] && [ -z "$OPT_PANEL_HOSTNAME" ]; then ck_bad "port $p (the panel's) is held by $out" "Stop that service, or choose another port: --panel-port N."
    else ck_warn "port $p is held by $out" "The panel uses it by default (added now or later): stop that service, or use --panel-port N."; fi
  fi

  # Firewalls.
  if unit_active firewalld; then ck_ok "firewalld is running: the installer opens the ports OxPanel needs in its default zone"
  else ck_warn "firewalld is not running: the installer opens no port" "Open 80 and 443 (and 25, 465, 587, 993, 995 with email, 53 with DNS hosting, the panel's port) in the firewall you use. To use firewalld: dnf install firewalld; systemctl enable --now firewalld"; fi
  out=""
  for u in iptables ip6tables nftables ufw csf lfd; do if unit_active "$u"; then out="${out:+$out, }$u"; fi; done
  if [ -n "$out" ]; then ck_warn "another firewall is active: $out" "The installer changes only firewalld: open the ports listed above in it yourself, or use firewalld alone."; fi

  # rpcbind (port 111).
  if rpcbind_present && rpcbind_running; then
    out="$(nfs_in_use)"
    if [ -n "$out" ]; then ck_ok "rpcbind runs (port 111): this server uses NFS ($out), so the installer leaves it"
    elif [ "$(keep_rpcbind_choice)" = yes ]; then ck_ok "rpcbind runs (port 111): --keep-rpcbind, the installer leaves it"
    elif [ "$ours" -eq 1 ]; then ck_warn "rpcbind runs and listens on port 111, but this server does not use NFS" "Only NFS needs it. The installer of 0.5.5 and later switches it off: sudo oxpanel-update (keep it: --keep-rpcbind)."
    else ck_ok "rpcbind runs (port 111): the installer stops, disables and masks it (only NFS needs it; --keep-rpcbind keeps it)"; fi
  elif rpcbind_present && rpcbind_masked; then ck_ok "rpcbind is off (masked): nothing listens on port 111"
  else ck_ok "rpcbind is not running (port 111 closed)"; fi

  ck_head "Network"
  resolver_report
  v=""; [ "$(resolv_nameservers_all)" -le 3 ] || v=" (the first three: the system ignores the others)"
  if [ "$RESOLV_N" -eq 0 ]; then
    ck_bad "/etc/resolv.conf names no resolver" "This server cannot look up any name: packages, certificates and mail need it." "Add the provider's resolvers (nameserver lines), or set them with nmcli (handbook section 10, \"The panel says a name does not resolve, but DNS is correct\")."
  elif [ -z "$RESOLV_OK" ]; then
    ck_bad "no resolver in /etc/resolv.conf answers$v" \
      "$(printf '%s' "$RESOLV_DEAD" | sed 's/^/not answering: /' | paste -sd';' - | sed 's/;/; /g')" \
      "This server cannot look up any name: packages, certificates and mail need it. Put working resolvers in /etc/resolv.conf (the provider's, or e.g. 9.9.9.9)."
  elif [ -n "$RESOLV_DEAD" ]; then
    u="$(printf '%s\n' "$RESOLV_DEAD" | awk '{print $1}' | paste -sd' ' -)"
    mapfile -t fix < <(resolver_fix_lines "$u" "$RESOLV_OK")
    ck_warn "a resolver in /etc/resolv.conf does not answer: $u (answering: $RESOLV_OK)$v" \
      "$(printf '%s' "$RESOLV_DEAD" | sed 's/^/not answering: /' | paste -sd';' - | sed 's/;/; /g')" \
      "Every name lookup waits for it first, so lookups are slow. OxPanel engines before 0.5.4 asked only the first resolver, so their mail, DNS and certificate checks failed (\"does not resolve\")." \
      "${fix[@]}"
  else
    ck_ok "resolvers in /etc/resolv.conf: $RESOLV_OK answer$v"
  fi
  ck_url warn "outbound HTTPS (certificates)" "${OXPANEL_CHECK_HTTPS_URL:-https://acme-v02.api.letsencrypt.org/directory}" "Without it no site, mail or panel name gets its certificate (they stay on a self-signed one)."
  if [ "$mail_on" -eq 1 ]; then
    u="${OXPANEL_MAIL_PORT25_CHECK:-gmail-smtp-in.l.google.com}"
    if [ "$u" = off ]; then ck_ok "outbound port 25: not checked (switched off)"
    elif port25_open "$u"; then ck_ok "outbound port 25: $u answers (mail to other servers can leave)"
    else ck_warn "outbound port 25 is blocked: $u does not answer on it" "Mail to other servers stays in the queue. Many providers block port 25 on new servers: ask them to open it."; fi
  fi
  epel_for=""
  if [ "$OPT_FAIL2BAN" = yes ] && ! installed fail2ban-server; then epel_for="fail2ban"; fi
  if [ "$OPT_MAIL" = yes ]; then epel_for="${epel_for:+$epel_for, }email"; fi
  if [ "$OPT_DB_BROWSER" = yes ] && ! installed phpMyAdmin; then epel_for="${epel_for:+$epel_for, }the database browser"; fi
  if [ -n "$epel_for" ] && ! installed epel-release; then
    ck_url bad "EPEL (for $epel_for)" "${OXPANEL_CHECK_EPEL_URL:-https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=x86_64}" "The install would stop when it installs those packages."
  fi
  if [ "$OPT_MAIL" = yes ] && ! installed rspamd; then
    ck_url bad "Rspamd's repository (email)" "${OXPANEL_CHECK_RSPAMD_URL:-https://rspamd.com/rpm-stable/centos-9/x86_64/repodata/repomd.xml}" "The install would stop when it installs the spam filter."
  fi

  ck_head "Names (public DNS)"
  case "$(host_fqdn)" in *.*) ck_name warn "the server's name" "$(host_fqdn)";; esac
  if [ "$mail_on" -eq 1 ]; then
    n="$(ck_mail_name)"
    if ! printf '%s' "$n" | grep -Eq "$HOSTNAME_RE"; then
      ck_bad "email needs the mail server's name (the installer stops)" "Add --mail-hostname mail.example.net (it must resolve to this server)."
    else
      ck_name bad "the mail name" "$n"
      if [ -n "$LAST_HIT" ]; then
        v="$(getent -s dns hosts "$LAST_HIT" 2>/dev/null | awk '{print tolower($2)}' | sed 's/\.$//' | head -1)"
        if [ "$v" = "$n" ]; then ck_ok "reverse DNS of $LAST_HIT is $n"
        else ck_warn "reverse DNS of $LAST_HIT is ${v:-missing}, not $n" "Other mail servers distrust or refuse mail from it. Set the reverse name (PTR) of $LAST_HIT to $n at your provider."; fi
      fi
    fi
  fi
  if [ "$dbb_on" -eq 1 ]; then
    n="$(ck_dbb_name)"
    if ! printf '%s' "$n" | grep -Eq "$HOSTNAME_RE"; then ck_bad "the database browser needs its own name (the installer stops)" "Add --db-browser-hostname db.example.net (it must resolve to this server)."
    elif [ "$n" = "$(ck_mail_name)" ] && [ "$mail_on" -eq 1 ] || [ "$n" = "$OPT_PANEL_HOSTNAME" ]; then ck_bad "the database browser's name $n is also the mail or panel name (the installer stops)" "Give it a name of its own: --db-browser-hostname db.example.net"
    else ck_name bad "the database browser's name" "$n"; fi
    if [ "$OPT_MARIADB" != yes ] && ! installed mariadb-server; then ck_bad "the database browser needs MariaDB (the installer stops)" "Install without --no-mariadb."; fi
    if [ "$OPT_PHP" != yes ] && ! installed php-fpm; then ck_bad "the database browser needs PHP-FPM (the installer stops)" "Install without --no-php."; fi
  fi
  if [ -n "$OPT_PANEL_HOSTNAME" ]; then ck_name bad "the panel's name" "$OPT_PANEL_HOSTNAME"; fi
  if [ "$OPT_DNS" = yes ]; then
    if ! printf '%s' "$OPT_DNS_NAMESERVERS" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(,[a-z0-9]([a-z0-9.-]*[a-z0-9])?)*$'; then ck_bad "DNS hosting needs the name servers' names (the installer stops)" "Add --dns-nameservers ns1.example.net,ns2.example.net"
    else for u in ${OPT_DNS_NAMESERVERS//,/ }; do ck_name warn "name server" "$u"; done; fi
    printf '%s' "$OPT_DNS_CONTACT" | grep -Eq '^[a-z0-9._-]+@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' || ck_bad "DNS hosting needs the zones' contact (the installer stops)" "Add --dns-contact hostmaster@example.net"
    [ -n "$OPT_DNS_IPV4$OPT_DNS_IPV6" ] || ck_bad "DNS hosting needs this server's public address (the installer stops)" "Add --dns-ipv4 ADDR and/or --dns-ipv6 ADDR (never guessed)."
  fi
  if [ -n "$OPT_PUBLIC_IPV4" ] && ! valid_public_ipv4 "$OPT_PUBLIC_IPV4"; then ck_bad "--public-ipv4 '$OPT_PUBLIC_IPV4' is not a public IPv4 address (the installer stops)" "Give the address customers reach this server at."; fi
  if [ -n "$OPT_PUBLIC_IPV6" ] && ! valid_public_ipv6 "$OPT_PUBLIC_IPV6"; then ck_bad "--public-ipv6 '$OPT_PUBLIC_IPV6' is not a public IPv6 address (the installer stops)" "Give the address customers reach this server at."; fi

  ck_head "Storage"
  base="$(home_base)"
  read -r target fstype opts <<<"$(fs_of "$base")"
  ck_ok "customers' homes: $base, on $target ($fstype)"
  if [ "$OPT_QUOTA" = yes ]; then
    case "$fstype" in
      xfs)
        if printf '%s' "$opts" | tr ',' '\n' | grep -Eqx 'usrquota|uquota'; then ck_ok "disk limits: XFS user quotas are already on"
        else ck_warn "disk limits: XFS switches user quotas on only at boot: one reboot after the install" "Add --reboot to reboot at the end, or reboot yourself; until then a disk limit on a customer is refused."; fi;;
      ext4)
        if ext4_quota_option "$opts" && ext4_quota_on "$target"; then ck_ok "disk limits: ext4 user quotas are already on"
        else
          v="$(ext4_quota_refusal "$target")"
          if [ -n "$v" ]; then ck_bad "disk limits: the installer would stop" "$v"
          else ck_ok "disk limits: ext4, switched on during the install (no reboot)"; fi
        fi;;
      *) ck_bad "disk limits need XFS or ext4; $target is $fstype" "Install without --quota (everything else works; a disk limit on a customer is refused), or put the homes on XFS or ext4 (--home-base PATH).";;
    esac
  fi

  ck_head "Packages"
  if [ -n "$epel_for" ] && ! installed epel-release && [ "$OPT_EPEL" != yes ]; then
    ck_bad "$epel_for need EPEL, which is not allowed (the installer stops)" "Add --enable-epel."
  fi
  out="$FLAG_DIR/packages.out"
  set +e
  (
    set -e
    find_engine_rpm
    if [ -n "$ENGINE_RPM" ]; then say "      engine package: $ENGINE_RPM"
    elif stage_selected engine; then repo_resolve_engine; fi
    verify_packages
    check_panel_requirements
  ) >"$out" 2>&1
  rc=$?
  set -e
  while IFS= read -r line; do
    case "$line" in
      "ERROR: "*) ck_bad "${line#ERROR: }";;
      "WARNING: "*) ck_warn "${line#WARNING: }";;
      "") ;;
      *) say "  $line";;
    esac
  done <"$out"
  if [ "$rc" -eq 0 ]; then
    if grep -q 'signature ok: ' "$out"; then ck_ok "the OxPanel packages to install are signed by the release key$(grep -q 'panel requirement met' "$out" && echo ', and the panel fits the engine')"
    elif grep -q 'the engine is up to date' "$out"; then ck_ok "the engine is up to date: no package to install"
    else ck_ok "no OxPanel package in this run"; fi
  elif ! grep -q '^ERROR: ' "$out"; then ck_bad "the package checks failed (exit $rc)" "$(tail -1 "$out")"; fi

  say ""
  if [ "$CK_BAD" -eq 0 ]; then
    say "RESULT: preflight ok"
    if [ "$CK_WARN" -eq 0 ]; then say "CHECK: ready"; else say "CHECK: ready, $(plural "$CK_WARN" warning)"; fi
    return 0
  fi
  say "CHECK: not ready: $(plural "$CK_BAD" problem), $(plural "$CK_WARN" warning)"
  return 1
}

# After the engine stage of a run from the repository: when the new package
# brought an installer other than this one, the rest of the run is done by it
# (it knows the new version's host steps). Same arguments; what this run
# changed so far is carried over into its RESULT.
maybe_reexec() {
  local carry
  [ "$ENGINE_FROM_REPO" -eq 1 ] && [ -z "${OXPANEL_INSTALLER_REEXEC:-}" ] && [ -r "$PKG_INSTALLER" ] || return 0
  [ "$(sha256sum <"$PKG_INSTALLER" | cut -c1-64)" != "$SELF_SUM" ] || return 0
  carry="$(mktemp -d)"
  cp "$CHANGE_FILE" "$carry/changes"; cp "$WARN_FILE" "$carry/warnings"
  say "      continuing with the installer of the new package ($PKG_INSTALLER, $(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$PKG_INSTALLER" 2>/dev/null))"
  rm -rf "$FLAG_DIR"
  OXPANEL_INSTALLER_REEXEC="$carry" exec bash "$PKG_INSTALLER" "${ORIG_ARGS[@]}"
}
ORIG_ARGS=()

main() {
  ORIG_ARGS=("$@")
  parse_args "$@"
  [ "$(id -u)" -eq 0 ] || { echo "ERROR: run as root (sudo ./install.sh)" >&2; exit 1; }
  # An update never asks anything (oxpanel-update runs it unattended).
  if [ "$OPT_UPDATE" -eq 1 ]; then OPT_YES=1; fi
  if [ -n "$OPT_TO" ] && [ "$OPT_UPDATE" -ne 1 ]; then echo "ERROR: --to goes with --update (oxpanel-update --to VERSION)" >&2; exit 1; fi
  if [ "$OPT_CHECK" -eq 1 ]; then
    # --check changes nothing on the host: no state directory, not even the log.
    LOG=/dev/null
  else
    mkdir -p "$STATE_DIR"; chmod 0700 "$STATE_DIR"
    : >>"$LOG"; chmod 0600 "$LOG"
  fi
  load_answers
  # A release bundle that contains the panel installs it (--no-panel: not).
  # Not for a run from the repository: the panel comes from --panel-rpm there.
  if [ -z "$OPT_PANEL_RPM" ] && [ "$OPT_NO_PANEL" != yes ] && [ "$OPT_UNINSTALL" -ne 1 ] && [ -n "$HERE" ] \
     && [ "$OPT_UPDATE" -ne 1 ] && [ -z "$OPT_REPO_URL" ]; then
    local f
    for f in "$HERE"/oxpanel-panel-[0-9]*.rpm; do
      if [ -e "$f" ]; then OPT_PANEL_RPM="$f"; OPT_PANEL_ACCOUNT=yes; fi
    done
  fi
  if [ "$OPT_NO_PANEL" = yes ]; then OPT_PANEL_RPM=""; fi
  if [ "$OPT_YES" -ne 1 ] && [ -t 0 ] && [ -t 1 ]; then INTERACTIVE=1; fi
  # Read from a pipe (curl ... | bash), the rest of the script is still in
  # stdin: no command of this run may read it. (Unattended then: see above.)
  if [ ! -t 0 ]; then exec </dev/null; fi
  FLAG_DIR="$(mktemp -d)"; CHANGE_FILE="$FLAG_DIR/changes"; WARN_FILE="$FLAG_DIR/warnings"; : >"$CHANGE_FILE"; : >"$WARN_FILE"
  trap 'rm -rf "$FLAG_DIR"' EXIT
  # Continued from an older installer (maybe_reexec): take over its changes.
  if [ -n "${OXPANEL_INSTALLER_REEXEC:-}" ] && [ -d "$OXPANEL_INSTALLER_REEXEC" ] && [ "$(stat -c '%u %a' "$OXPANEL_INSTALLER_REEXEC")" = "0 700" ]; then
    cat "$OXPANEL_INSTALLER_REEXEC/changes" >>"$CHANGE_FILE" 2>/dev/null || true
    cat "$OXPANEL_INSTALLER_REEXEC/warnings" >>"$WARN_FILE" 2>/dev/null || true
    rm -rf "$OXPANEL_INSTALLER_REEXEC"
  fi
  local origin=""
  if [ -n "$SELF" ] && [ "$(readlink -f "$SELF" 2>/dev/null)" = "$PKG_INSTALLER" ]; then origin=", from $(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$PKG_INSTALLER" 2>/dev/null)"; fi
  [ -n "$HERE" ] || origin=", read from a pipe: unattended"
  say "OxPanel installer $INSTALLER_VERSION ($(date -u +%FT%TZ)$origin); log: $([ "$OPT_CHECK" -eq 1 ] && echo "none (--check writes nothing)" || echo "$LOG")"
  test_key_banner

  if [ "$OPT_UNINSTALL" -eq 1 ]; then do_uninstall; exit 0; fi
  if [ "$OPT_UPDATE" -eq 1 ]; then
    installed oxpanel-daemon || die "nothing to update: OxPanel is not installed here (install it: curl -fsSL $REPO_URL_DEFAULT/install.sh | sudo bash)"
    apply_update_choices
  fi

  # --check (not an update): every check, reported one by one (doctor).
  if [ "$OPT_CHECK" -eq 1 ] && [ "$OPT_UPDATE" -ne 1 ]; then
    if doctor; then exit 0; else exit 1; fi
  fi
  say "[preflight] checking the host"
  preflight
  find_engine_rpm
  if [ -n "$ENGINE_RPM" ]; then say "      engine package: $ENGINE_RPM"
  elif stage_selected engine; then repo_resolve_engine; fi
  # Signatures and checksums of every package to install, before any change.
  verify_packages
  check_panel_requirements
  if [ "$OPT_UPDATE" -eq 1 ]; then
    local last; last="$(sed -n 's/^version=//p' "$STATE_DIR/status" 2>/dev/null | tail -1)"
    if [ -n "$last" ] && [ "$last" != "$(cur_version)" ]; then
      note "the engine was changed to $(cur_version) outside this installer (its last run finished with $last): this run completes the installer's steps for it"
    fi
  fi
  if [ "$OPT_CHECK" -eq 1 ]; then say "RESULT: preflight ok"; exit 0; fi

  # Decisions come first so that the rest can run unattended.
  decide OPT_FAIL2BAN "Login banning: fail2ban watches sshd's log in the journal and blocks an address
for an hour (longer for repeat offenders) after 5 failed SSH/SFTP logins. It guards tenants' SFTP
passwords against guessing. fail2ban is not in AlmaLinux's own repositories but in EPEL." "Install and enable fail2ban?"
  if [ "$OPT_FAIL2BAN" = yes ] && ! installed epel-release && ! installed fail2ban-server; then
    decide OPT_EPEL "Enabling EPEL: EPEL (Extra Packages for Enterprise Linux) is a community repository run by
the Fedora project. Enabling it adds a package source that dnf will use for updates from now on, with packages
that Red Hat and AlmaLinux do not vouch for. OxPanel installs only fail2ban from it, but the repository stays
enabled afterwards (fail2ban needs its updates). Disable it later with: dnf config-manager --set-disabled epel" "Enable EPEL?"
    [ "$OPT_EPEL" = yes ] || die "fail2ban needs EPEL, and EPEL was not allowed. Run again with --enable-epel, or with --no-fail2ban."
  fi
  if [ "$OPT_FAIL2BAN" = yes ] && [ "$INTERACTIVE" -eq 1 ] && [ -z "$OPT_IGNORE_IP" ]; then
    printf '\nAddresses fail2ban must never ban (comma separated; your session address %s is added automatically): ' "$(session_addr)" >&2
    read -r OPT_IGNORE_IP || OPT_IGNORE_IP=""
  fi
  check_quota_offer
  decide_dns
  decide_mail
  decide_db_browser
  decide_public
  remember_php_network
  remember_choice swap "$(swap_choice)"
  remember_choice keep_rpcbind "$(keep_rpcbind_choice)"
  say "decisions: fail2ban=${OPT_FAIL2BAN:-no} epel=${OPT_EPEL:-no} quota=${OPT_QUOTA:-no} reboot=${OPT_REBOOT:-no} mariadb=$OPT_MARIADB php=$OPT_PHP php_network=$(php_network_choice) swap=$(swap_choice) keep_rpcbind=$(keep_rpcbind_choice) nodejs=$OPT_NODEJS dns=$(dns_wanted && echo yes || echo no) mail=$(mail_wanted && echo yes || echo no) db_browser=$(dbb_wanted && echo yes || echo no)$([ "$INTERACTIVE" -eq 1 ] && echo ' (interactive)' || echo ' (unattended)')"

  if ! installed php-fpm && [ ! -e "$STATE_DIR/php-fpm-installed-by-installer" ]; then : >"$STATE_DIR/php-fpm-installed-by-installer"; fi
  # The panel's name as the setup tool kept it before anything here changed
  # (the panel stage may upgrade the panel, whose package then derives one).
  # (No panel, no file: under pipefail a failed sed would end the run.)
  PANEL_NAME_BEFORE="$(sed -n 's/^NAME=//p' /etc/oxpanel-panel/setup.conf 2>/dev/null | tail -1 || true)"
  stage swap     "swap file (when the server has no swap)"       stage_swap
  stage nodejs   "Node.js 22 module stream"                      stage_nodejs
  stage engine   "OxPanel engine package"                        stage_engine
  if stage_selected engine; then maybe_reexec; fi
  stage selinux  "SELinux booleans and the OxPanel policy module" stage_selinux
  stage nginx    "Nginx enabled"                                  stage_nginx
  stage mariadb  "MariaDB (tenant databases)"                     stage_mariadb
  stage php      "PHP-FPM, shared pool masked"                    stage_php
  stage panel    "panel hook (optional)"                          stage_panel
  stage daemon   "oxpanel-daemon service"                         stage_daemon
  stage dns      "DNS hosting (optional): BIND as oxpanel-dns"    stage_dns
  stage mail     "email (optional): Postfix, Dovecot, Rspamd, Roundcube" stage_mail
  stage db-browser "database browser (optional): phpMyAdmin with single sign-on" stage_db_browser
  stage panelweb "panel: HTTPS, service, first administrator (optional)" stage_panelweb
  stage firewall "firewalld: ports 80 and 443 (53 with DNS, mail ports with email, the panel's port)" stage_firewall
  stage rpcbind  "rpcbind off (only NFS needs it)"               stage_rpcbind
  stage fail2ban "login banning with fail2ban (optional)"         stage_fail2ban
  stage quota    "disk quotas (optional)"                         stage_quota
  stage verify   "final verification"                             stage_verify
  finish
}

# DNS hosting: asked (interactive) or taken from flags; the operator's values are
# required and never guessed; the distribution's named is never stopped unasked.
decide_dns() {
  local n
  if [ -z "$OPT_DNS" ] && dns_in_block; then return 0; fi
  decide OPT_DNS "DNS hosting: this host can be the authoritative name server of its customers' domains
(BIND, run by OxPanel as oxpanel-dns.service; zones are created for sites by themselves). You need two
name-server host names under a domain you control and this host's public address(es); port 53 (TCP and
UDP) is opened in firewalld." "Set up DNS hosting?"
  [ "$OPT_DNS" = yes ] || return 0
  if [ "$INTERACTIVE" -eq 1 ]; then
    if [ -z "$OPT_DNS_NAMESERVERS" ]; then printf 'Name servers (comma separated, e.g. ns1.example.net,ns2.example.net): ' >&2; read -r OPT_DNS_NAMESERVERS || true; fi
    if [ -z "$OPT_DNS_CONTACT" ]; then printf 'SOA contact (e.g. hostmaster@example.net): ' >&2; read -r OPT_DNS_CONTACT || true; fi
    if [ -z "$OPT_DNS_IPV4" ] && [ -z "$OPT_DNS_IPV6" ]; then
      printf "This host's PUBLIC IPv4 address (empty for none): " >&2; read -r OPT_DNS_IPV4 || true
      printf "This host's PUBLIC IPv6 address (empty for none): " >&2; read -r OPT_DNS_IPV6 || true
    fi
  fi
  printf '%s' "$OPT_DNS_NAMESERVERS" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(,[a-z0-9]([a-z0-9.-]*[a-z0-9])?)*$' \
    || die "DNS hosting needs the name servers' host names: --dns-nameservers ns1.example.net,ns2.example.net"
  printf '%s' "$OPT_DNS_CONTACT" | grep -Eq '^[a-z0-9._-]+@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' \
    || die "DNS hosting needs the SOA contact: --dns-contact hostmaster@example.net"
  [ -n "$OPT_DNS_IPV4" ] || [ -n "$OPT_DNS_IPV6" ] || die "DNS hosting needs this host's public address: --dns-ipv4 and/or --dns-ipv6 (never guessed)"
  if [ -n "$OPT_DNS_IPV4" ]; then printf '%s' "$OPT_DNS_IPV4" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || die "--dns-ipv4: '$OPT_DNS_IPV4' is not an IPv4 address"; fi
  if [ -n "$OPT_DNS_IPV6" ]; then printf '%s' "$OPT_DNS_IPV6" | grep -Eq '^[0-9a-fA-F:]+$' || die "--dns-ipv6: '$OPT_DNS_IPV6' is not an IPv6 address"; fi
  if grep -Eq "^[[:space:]]*OXPANEL_DNS=" "$ENV_FILE" 2>/dev/null && ! dns_in_block && ! env_block_current | grep -q '^OXPANEL_DNS='; then
    die "$ENV_FILE already configures DNS hosting outside the installer's block; change it there, or remove those lines and run again"
  fi
  if stock_named_on; then
    n="$(grep -cE '^[[:space:]]*zone[[:space:]]' /etc/named.conf 2>/dev/null || echo 0)"
    if [ "$OPT_DISABLE_STOCK_NAMED" != yes ]; then
      if [ "$INTERACTIVE" -eq 1 ] && ask "The distribution's named.service is running or enabled ($n zone statement(s) in /etc/named.conf); it would hold port 53. Stop and disable it?"; then
        OPT_DISABLE_STOCK_NAMED=yes
      else
        die "the distribution's named.service is running or enabled ($n zone statement(s) in /etc/named.conf, which may serve real zones). It would hold port 53. Move what it serves, then run again with --disable-stock-named (nothing was changed)."
      fi
    fi
  fi
}

# Email: asked (interactive) or taken from flags. The mail host name is never
# invented: it is the host's own fully-qualified name unless one is given.
decide_mail() {
  local fqdn mem
  if [ -z "$OPT_MAIL" ] && mail_in_block; then
    # A run that does not mention email keeps what the block says.
    [ -n "$OPT_MAIL_HOSTNAME" ] || OPT_MAIL_HOSTNAME="$(mail_block_value OXPANEL_MAIL_HOSTNAME)"
    if [ -z "$OPT_MAIL_WEBMAIL" ] && [ "$(mail_block_value OXPANEL_MAIL_WEBMAIL)" = false ]; then OPT_MAIL_WEBMAIL=no; fi
    if [ -z "$OPT_MAIL_ANTIVIRUS" ] && [ "$(mail_block_value OXPANEL_MAIL_ANTIVIRUS)" = true ]; then OPT_MAIL_ANTIVIRUS=yes; fi
    if [ -z "$OPT_MAIL_RESOLVER" ] && [ "$(mail_block_value OXPANEL_MAIL_RESOLVER)" = false ]; then OPT_MAIL_RESOLVER=no; fi
    return 0
  fi
  decide OPT_MAIL "Email: mailboxes, forwarders, autoresponders and webmail for the customers' domains
(Postfix and Dovecot from AlmaLinux, Rspamd from rspamd's own signed repository, Roundcube from EPEL).
OxPanel takes over Postfix's and Dovecot's configuration. You need a host name for the mail server that
resolves to this host (ideally its reverse DNS name); ports 25, 465, 587, 993 and 995 are opened in firewalld." "Set up email?"
  [ "$OPT_MAIL" = yes ] || return 0
  [ -n "$OPT_MAIL_WEBMAIL" ] || OPT_MAIL_WEBMAIL=yes
  if [ -z "$OPT_MAIL_HOSTNAME" ]; then
    fqdn="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    case "$fqdn" in *.*) OPT_MAIL_HOSTNAME="$(printf '%s' "$fqdn" | tr '[:upper:]' '[:lower:]')";; esac
    if [ "$INTERACTIVE" -eq 1 ]; then
      printf 'Mail host name [%s]: ' "${OPT_MAIL_HOSTNAME:-none}" >&2
      read -r fqdn || fqdn=""
      if [ -n "$fqdn" ]; then OPT_MAIL_HOSTNAME="$fqdn"; fi
    fi
  fi
  printf '%s' "$OPT_MAIL_HOSTNAME" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$' \
    || die "email needs the mail server's host name: --mail-hostname mail.example.net (got '${OPT_MAIL_HOSTNAME}')"
  decide OPT_MAIL_ANTIVIRUS "Antivirus: ClamAV can scan every message (through Rspamd). It needs about 1 GB of memory
and downloads its signatures daily." "Scan mail with ClamAV?"
  if [ "$OPT_MAIL_ANTIVIRUS" = yes ]; then
    mem="$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
    warn "ClamAV needs about 1 GB of memory (this host has ${mem} MB in total)"
  fi
  if grep -Eq '^[[:space:]]*OXPANEL_MAIL=' "$ENV_FILE" 2>/dev/null && ! mail_in_block && ! env_block_current | grep -q '^OXPANEL_MAIL='; then
    die "$ENV_FILE already configures email outside the installer's block; change it there, or remove those lines and run again"
  fi
  local mta; mta="$(other_mta || true)"
  if [ -n "$mta" ]; then
    die "$mta.service is running or enabled: it would hold port 25. OxPanel's email uses Postfix; stop and disable $mta (systemctl disable --now $mta), then run again (nothing was changed)."
  fi
  if ! installed epel-release; then
    decide OPT_EPEL "Enabling EPEL: Rspamd (the spam filter and DKIM signer, from rspamd's own repository) needs
libraries from EPEL, and Roundcube and ClamAV are in EPEL. EPEL (Extra Packages for Enterprise Linux) is a
community repository run by the Fedora project; it stays enabled afterwards so those packages get updates.
Disable it later with: dnf config-manager --set-disabled epel" "Enable EPEL?"
    [ "$OPT_EPEL" = yes ] || die "email needs EPEL, and EPEL was not allowed. Run again with --enable-epel, or without --mail."
  fi
}

# The database browser: asked (interactive) or taken from flags; off with
# --yes unless --db-browser. Its host name is never invented without a dot.
decide_db_browser() {
  local fqdn
  if [ -z "$OPT_DB_BROWSER" ] && dbb_in_block; then
    # A run that does not mention it keeps what the block says.
    [ -n "$OPT_DB_BROWSER_HOSTNAME" ] || OPT_DB_BROWSER_HOSTNAME="$(env_block_current | sed -n 's/^OXPANEL_DB_BROWSER_NAME=//p' | tail -1)"
    return 0
  fi
  decide OPT_DB_BROWSER "Database browser: phpMyAdmin (from EPEL) for the customers' databases. Customers open it from
the panel and are signed in with a temporary database account that reaches only their own databases.
It is served under a host name of its own (e.g. db.<this host>) over HTTPS; that name must resolve to
this host. OxPanel takes over phpMyAdmin's configuration (sign-on only)." "Set up the database browser?"
  [ "$OPT_DB_BROWSER" = yes ] || return 0
  if [ -z "$OPT_DB_BROWSER_HOSTNAME" ]; then
    fqdn="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    case "$fqdn" in *.*) OPT_DB_BROWSER_HOSTNAME="db.$(printf '%s' "$fqdn" | tr '[:upper:]' '[:lower:]')";; esac
    if [ "$INTERACTIVE" -eq 1 ]; then
      printf 'Database browser host name [%s]: ' "${OPT_DB_BROWSER_HOSTNAME:-none}" >&2
      read -r fqdn || fqdn=""
      if [ -n "$fqdn" ]; then OPT_DB_BROWSER_HOSTNAME="$fqdn"; fi
    fi
  fi
  printf '%s' "$OPT_DB_BROWSER_HOSTNAME" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$' \
    || die "the database browser needs its host name: --db-browser-hostname db.example.net (got '${OPT_DB_BROWSER_HOSTNAME}')"
  if [ "$OPT_DB_BROWSER_HOSTNAME" = "$OPT_MAIL_HOSTNAME" ] || [ "$OPT_DB_BROWSER_HOSTNAME" = "$OPT_PANEL_HOSTNAME" ]; then
    die "--db-browser-hostname must be a name of its own (not the mail host name or the panel's)"
  fi
  if [ "$OPT_MARIADB" != yes ] && ! installed mariadb-server; then die "the database browser needs MariaDB (run without --no-mariadb)"; fi
  if [ "$OPT_PHP" != yes ] && ! installed php-fpm; then die "the database browser needs PHP-FPM (run without --no-php)"; fi
  if grep -Eq '^[[:space:]]*OXPANEL_DB_BROWSER=' "$ENV_FILE" 2>/dev/null && ! env_block_current | grep -q '^OXPANEL_DB_BROWSER='; then
    die "$ENV_FILE already configures the database browser outside the installer's block; change it there, or remove those lines and run again"
  fi
  if ! installed epel-release && ! installed phpMyAdmin; then
    decide OPT_EPEL "Enabling EPEL: phpMyAdmin is in EPEL (Extra Packages for Enterprise Linux), a community repository
run by the Fedora project; it stays enabled afterwards so phpMyAdmin gets its updates.
Disable it later with: dnf config-manager --set-disabled epel" "Enable EPEL?"
    [ "$OPT_EPEL" = yes ] || die "the database browser needs EPEL, and EPEL was not allowed. Run again with --enable-epel, or without --db-browser."
  fi
}

# The disk-quota question, asked only where it makes sense.
check_quota_offer() {
  local base target fstype opts
  base="$(home_base)"
  read -r target fstype opts <<<"$(fs_of "$base")"
  if [ "$fstype" = ext4 ]; then
    if ext4_quota_option "$opts" && installed quota && ext4_quota_on "$target"; then return 0; fi
    decide OPT_QUOTA "Disk quotas: per-customer disk limits need user quotas on $target (ext4, which holds tenant homes).
They are switched on now, while the host runs: no reboot, nothing unmounted or stopped. This installs the
package quota, adds $EXT4_QUOTA_OPTS to the line of $target in /etc/fstab (a copy is kept),
remounts it, counts once what every user owns (quotacheck reads the whole file system) and switches quotas
on; every boot switches them on again. Nothing is lost or reformatted. Without it everything works except
that a disk limit on a customer is refused." "Switch disk quotas on?"
    return 0
  fi
  if [ "$fstype" != xfs ] || printf '%s' "$opts" | tr ',' '\n' | grep -qx usrquota; then return 0; fi
  decide OPT_QUOTA "Disk quotas: per-customer disk limits need XFS user quotas on $target (which holds tenant homes).
XFS enables them only when the file system is mounted, so this changes the boot configuration
($([ "$target" = / ] && echo "the kernel argument rootflags=uquota, via grubby" || echo "the mount options of $target in /etc/fstab")) and takes effect after a reboot. Nothing is
lost or reformatted. Without it everything works except that a disk limit on a customer is refused." "Prepare disk quotas?"
  if [ "$OPT_QUOTA" = yes ]; then
    decide OPT_REBOOT "Reboot: the quota setting needs one. I can reboot the machine myself at the very end, after
everything else is installed and checked, or leave it to you and tell you exactly what remains." "Reboot automatically at the end if needed?"
  fi
}

# How to run this installer again: this file, or (read from a pipe) the copy
# that came with the engine package.
again_cmd() { if [ -n "$HERE" ]; then printf '%s/install.sh' "$HERE"; else printf '%s' "$PKG_INSTALLER"; fi; }

finish() {
  local n w reboot=no
  n="$(wc -l <"$CHANGE_FILE")"; w="$(wc -l <"$WARN_FILE")"
  if flag_is reboot-required; then reboot=yes; fi
  say ""
  if [ "$w" -gt 0 ]; then say "Warnings ($w):"; sed 's/^/  - /' "$WARN_FILE"; fi
  if [ -s "$FLAG_DIR/panel-admin" ]; then
    # Printed to the terminal only, never to the log.
    printf '\nThe panel: %s\n' "$("$PANEL_SETUP" url)"
    printf '  administrator:      %s\n' "$(cat "$FLAG_DIR/panel-admin")"
    printf '  one-time password:  %s\n' "$(cat "$FLAG_DIR/panel-admin-password" 2>/dev/null)"
    printf '  It is shown only now. Sign in, then choose a new password and set up two-factor authentication.\n\n'
    say "panel administrator created; its one-time password was printed on the terminal (not logged)"
  elif panel_installed && [ -e /etc/nginx/conf.d/00-oxpanel-panel.conf ]; then
    say "The panel: $("$PANEL_SETUP" url)"
  fi
  if panel_installed && [ -e /etc/nginx/conf.d/00-oxpanel-panel.conf ]; then
    say "The panel's certificate: $(panel_certificate_line)"
    say "  (your own instead: oxpanel-panel-setup certificate --cert FULLCHAIN.pem --key KEY.pem)"
  fi
  printf 'result=ok\nversion=%s\nchanges=%s\nwarnings=%s\nreboot_required=%s\nfinished=%s\n' "$(cur_version)" "$n" "$w" "$reboot" "$(date -u +%FT%TZ)" >"$STATE_DIR/status"
  # What a full run decided about the optional base components, for --update.
  if [ -z "$OPT_ONLY" ]; then printf 'mariadb=%s\nphp=%s\nnodejs=%s\nphp_network=%s\nswap=%s\nkeep_rpcbind=%s\n' "$OPT_MARIADB" "$OPT_PHP" "$OPT_NODEJS" "$(php_network_choice)" "$(swap_choice)" "$(keep_rpcbind_choice)" >"$CHOICES_FILE"; fi
  if [ -n "$(repo_marker root)" ]; then
    say "Updates come from $(repo_marker root) (channel $(repo_marker channel)): sudo oxpanel-update   (oxpanel-update --check: only look)"
  fi
  if [ "$reboot" = yes ]; then
    say "RESULT: ok changes=$n warnings=$w reboot_required=yes"
    if [ "$OPT_REBOOT" = yes ]; then
      say "Rebooting now so that disk quotas take effect. After the reboot run this installer again:"
      say "    sudo $(again_cmd)$([ "$OPT_YES" -eq 1 ] && echo ' --yes') --quota"
      say "it notices that quotas are active and finishes the verification."
      systemctl reboot
    else
      say ""
      say "What remains: a reboot, so that disk quotas take effect. Everything else is installed and running."
      say "  1. reboot when it suits you:   sudo systemctl reboot"
      say "  2. afterwards run again:       sudo $(again_cmd)$([ "$OPT_YES" -eq 1 ] && echo ' --yes') --quota"
      say "     (it notices that quotas are active and finishes the verification; 'oxpanel-ctl host info' then shows disk_quota=true)"
    fi
  else
    say "RESULT: ok changes=$n warnings=$w reboot_required=no"
  fi
}

main "$@"
