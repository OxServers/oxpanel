Name:           oxpanel-daemon
Version:        0.5.5
# A test build may set another release number (the acceptance rig builds
# 0.5.5-2 to have something to update to): rpmbuild --define "oxpanel_release 2".
Release:        %{?oxpanel_release}%{!?oxpanel_release:1}%{?dist}
Summary:        OxPanel engine: tenants, Nginx sites, apps and databases over a local gRPC API
License:        Apache-2.0
URL:            https://github.com/OxServers/oxpanel
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
# Rust toolchain: 1.88 or newer (Cargo.toml rust-version; tested with the
# version pinned in rust-toolchain.toml). Use `rustup`, or the rust-toolset
# module only if it is at least 1.88.

Requires:       nginx
# Certificates are checked, and ACME keys and signing requests made, with OpenSSL;
# the ACME client trusts the system's CA bundle.
Requires:       openssl
Requires:       ca-certificates
Requires:       shadow-utils
Requires:       util-linux
Requires:       acl
Requires:       coreutils
Requires:       logrotate
# Backups: the archiver and its compressor (run as the tenant).
Requires:       tar
Requires:       gzip
# PHP is optional: without php-fpm, virtual hosts are static only.
Recommends:     php-fpm
# PHP scheduled tasks run PHP's command-line interpreter; without it they are
# refused (other tasks still work). URL tasks use curl (curl-minimal is enough).
# One-click apps (engine 0.4.0) need both too, and MariaDB with php-mysqlnd
# (installed by install.sh); without them installing is reported unavailable.
# Their account (oxpanel-apps) and cache (/var/lib/oxpanel-apps) come from the
# sysusers.d and tmpfiles.d files below.
Recommends:     php-cli
# Likewise optional: Node.js applications need Node.js 22 or newer. AlmaLinux 9
# only offers that as a module stream, so these are satisfied (and installed)
# only after `dnf module enable nodejs:22`. (Python 3 is part of the base system.)
Recommends:     nodejs >= 1:22
Recommends:     npm
# SFTP access for tenants needs sshd (normally installed already); disk
# quotas need xfs_quota and /home on XFS or ext4 with user quotas (see the
# handbook; on ext4 the quota tools switch them on at every boot). Without
# them, those features are reported unavailable.
Recommends:     openssh-server
Recommends:     xfsprogs
Recommends:     quota
# Tenant databases are optional too, and a database server is a decision for
# the operator (HANDBOOK §3.5 installs, hardens and starts it), so these are
# only suggested: dnf does not install them by itself.
Suggests:       mariadb-server
Suggests:       php-mysqlnd
# DNS hosting (off until OXPANEL_DNS=true): BIND from AppStream, run by OxPanel
# as oxpanel-dns.service, and the public suffix list that decides the apex of
# automatic zones. Without them DNS hosting is reported unavailable.
Recommends:     bind
Recommends:     publicsuffix-list
# Email (off until OXPANEL_MAIL=true): Postfix, Dovecot and its Sieve plugin
# from AppStream. Only suggested, so that nothing of email is installed before
# the operator asks for it (dnf installs weak "Recommends" by default):
# install.sh --mail installs them, with the filter and DKIM signer (rspamd,
# from rspamd's own signed repository) and the webmail (roundcubemail, from
# EPEL), after adding those repositories (an operator's decision).
Suggests:       postfix
Suggests:       dovecot
Suggests:       dovecot-pigeonhole
# The database browser (off until OXPANEL_DB_BROWSER=true): phpMyAdmin from
# EPEL, installed by install.sh --db-browser only (an operator's decision).
Suggests:       phpMyAdmin
Requires:       policycoreutils
Requires:       policycoreutils-python-utils
Requires:       libselinux-utils
%{?systemd_requires}
%{?sysusers_requires_compat}

%description
The open-source core of OxPanel. A root-privileged daemon that provisions
isolated hosting tenants (dedicated POSIX accounts, private homes, systemd
slices carrying cgroups-v2 limits) and manages Nginx virtual hosts, exposing
the operations over gRPC on a UNIX socket authenticated by peer credentials.

%prep
%autosetup -n oxpanel-%{version}

%build
cargo build --release --locked -p oxpanel-daemon -p oxpanel-ctl -p oxpanel-acme

%install
install -D -m 0755 target/release/oxpanel-daemon %{buildroot}%{_sbindir}/oxpanel-daemon
install -D -m 0755 target/release/oxpanel-ctl    %{buildroot}%{_bindir}/oxpanel-ctl
install -D -m 0755 target/release/oxpanel-acme   %{buildroot}%{_libexecdir}/oxpanel/oxpanel-acme
# The installer of this version and the update command that runs it
# (oxpanel-update: the newest package from the repository, then the
# installer's steps; docs/HANDBOOK.md section 12).
install -D -m 0755 install.sh %{buildroot}%{_datadir}/oxpanel/install.sh
install -D -m 0755 packaging/oxpanel-update %{buildroot}%{_sbindir}/oxpanel-update
# OxPanel's sendmail under the name Dovecot's autoresponders run (the daemon
# binary acts as sendmail when called by that name).
ln -s ../../sbin/oxpanel-daemon %{buildroot}%{_libexecdir}/oxpanel/sendmail
install -D -m 0644 packaging/systemd/oxpanel-daemon.service %{buildroot}%{_unitdir}/oxpanel-daemon.service
install -D -m 0644 packaging/systemd/oxpanel-dns.service %{buildroot}%{_unitdir}/oxpanel-dns.service
install -D -m 0644 packaging/systemd/oxpanel-mail-policy.service %{buildroot}%{_unitdir}/oxpanel-mail-policy.service
install -D -m 0644 packaging/systemd/oxpanel-webmail.service %{buildroot}%{_unitdir}/oxpanel-webmail.service
install -D -m 0644 packaging/systemd/oxpanel-mail-resolver.service %{buildroot}%{_unitdir}/oxpanel-mail-resolver.service
install -D -m 0644 packaging/systemd/oxpanel-db-browser.service %{buildroot}%{_unitdir}/oxpanel-db-browser.service
install -D -m 0644 packaging/php.d/90-oxpanel-mail.ini %{buildroot}%{_sysconfdir}/php.d/90-oxpanel-mail.ini
install -D -m 0644 packaging/sysusers.d/oxpanel.conf %{buildroot}%{_sysusersdir}/oxpanel.conf
install -D -m 0644 packaging/tmpfiles.d/oxpanel.conf %{buildroot}%{_tmpfilesdir}/oxpanel.conf
install -D -m 0640 packaging/daemon.env %{buildroot}%{_sysconfdir}/oxpanel/daemon.env
install -D -m 0644 packaging/logrotate.d/oxpanel %{buildroot}%{_sysconfdir}/logrotate.d/oxpanel
install -D -m 0644 packaging/selinux/oxpanel.cil %{buildroot}%{_datadir}/oxpanel/selinux/oxpanel.cil
install -D -m 0644 packaging/fail2ban/oxpanel-sshd.local %{buildroot}%{_datadir}/oxpanel/fail2ban/oxpanel-sshd.local
install -D -m 0644 packaging/fail2ban/oxpanel-mail.local %{buildroot}%{_datadir}/oxpanel/fail2ban/oxpanel-mail.local
install -D -m 0644 packaging/fail2ban/filter.d/oxpanel-webmail.conf %{buildroot}%{_datadir}/oxpanel/fail2ban/filter.d/oxpanel-webmail.conf
install -d -m 0755 %{buildroot}%{_sysconfdir}/pki/oxpanel-host
install -d -m 0755 %{buildroot}%{_sysconfdir}/oxpanel/host-certificates.d

%pre
%sysusers_create_compat packaging/sysusers.d/oxpanel.conf

%post
%systemd_post oxpanel-daemon.service
%tmpfiles_create oxpanel.conf
# Sites live under tenant homes: let the web server traverse and read them, and
# let a tenant's PHP (which runs in the web-server domain) write the tenant's own
# site (uploads, caches). File ownership still decides whose files those are.
if /usr/sbin/selinuxenabled 2>/dev/null; then /usr/sbin/setsebool -P httpd_enable_homedirs=on httpd_read_user_content=on httpd_unified=on || :; fi
# Customers' PHP may open connections out (updates, payment and mail APIs),
# unless the operator chose install.sh --no-php-network (remembered there).
if /usr/sbin/selinuxenabled 2>/dev/null && ! grep -qsx 'php_network=no' /var/lib/oxpanel-installer/choices; then /usr/sbin/setsebool -P httpd_can_network_connect=on || :; fi

# The domain tenant applications run in, and the label of their socket directories.
if /usr/sbin/selinuxenabled 2>/dev/null; then /usr/sbin/semodule -i %{_datadir}/oxpanel/selinux/oxpanel.cil || :; fi
# The ACME challenge directory was created (by tmpfiles above) before the module
# that labels it for the web server was loaded.
if /usr/sbin/selinuxenabled 2>/dev/null; then /usr/sbin/restorecon -R /var/lib/oxpanel-acme /etc/pki/oxpanel /etc/pki/oxpanel-host /etc/oxpanel/host-certificates.d || :; fi
# DNS hosting directories exist only once DNS hosting was used (the daemon
# creates and labels them); an upgrade relabels them with the current module.
if /usr/sbin/selinuxenabled 2>/dev/null; then for d in /var/lib/oxpanel-dns /etc/named/oxpanel; do [ -d "$d" ] && /usr/sbin/restorecon -R "$d" || :; done; fi
# Email directories likewise exist only once email was switched on.
if /usr/sbin/selinuxenabled 2>/dev/null; then for d in /var/lib/oxpanel-mail /etc/oxpanel-webmail /var/lib/oxpanel-webmail; do [ -d "$d" ] && /usr/sbin/restorecon -R "$d" || :; done; fi
# The database browser's directories likewise exist only once it was switched on.
if /usr/sbin/selinuxenabled 2>/dev/null; then for d in /etc/oxpanel-db-browser /var/lib/oxpanel-db-browser; do [ -d "$d" ] && /usr/sbin/restorecon -R "$d" || :; done; fi

%preun
%systemd_preun oxpanel-daemon.service
%systemd_preun oxpanel-dns.service
%systemd_preun oxpanel-mail-policy.service
%systemd_preun oxpanel-webmail.service
%systemd_preun oxpanel-mail-resolver.service
%systemd_preun oxpanel-db-browser.service

%postun
%systemd_postun_with_restart oxpanel-daemon.service
# On removal (not upgrade) take the policy module out again.
if [ "$1" -eq 0 ] && /usr/sbin/selinuxenabled 2>/dev/null; then /usr/sbin/semodule -r oxpanel 2>/dev/null || :; fi

%files
%license LICENSE
%doc oxpanel-daemon/README.md
%{_sbindir}/oxpanel-daemon
%{_sbindir}/oxpanel-update
%{_bindir}/oxpanel-ctl
%dir %{_libexecdir}/oxpanel
%{_libexecdir}/oxpanel/oxpanel-acme
%{_libexecdir}/oxpanel/sendmail
%{_unitdir}/oxpanel-daemon.service
%{_unitdir}/oxpanel-dns.service
%{_unitdir}/oxpanel-mail-policy.service
%{_unitdir}/oxpanel-webmail.service
%{_unitdir}/oxpanel-mail-resolver.service
%{_unitdir}/oxpanel-db-browser.service
# PHP's mail() through OxPanel's sendmail. The directory belongs to PHP.
%config(noreplace) %{_sysconfdir}/php.d/90-oxpanel-mail.ini
%{_sysusersdir}/oxpanel.conf
%{_tmpfilesdir}/oxpanel.conf
%dir %attr(0750,root,oxpanel) %{_sysconfdir}/oxpanel
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/oxpanel/daemon.env
# Host certificates: registrations (written by consumers such as the panel)
# and the certificates the engine obtains for them.
%dir %attr(0755,root,root) %{_sysconfdir}/oxpanel/host-certificates.d
%dir %attr(0755,root,root) %{_sysconfdir}/pki/oxpanel-host
%config(noreplace) %{_sysconfdir}/logrotate.d/oxpanel
%dir %{_datadir}/oxpanel
%dir %{_datadir}/oxpanel/selinux
%{_datadir}/oxpanel/selinux/oxpanel.cil
%{_datadir}/oxpanel/install.sh
%dir %{_datadir}/oxpanel/fail2ban
%{_datadir}/oxpanel/fail2ban/oxpanel-sshd.local
%{_datadir}/oxpanel/fail2ban/oxpanel-mail.local
%dir %{_datadir}/oxpanel/fail2ban/filter.d
%{_datadir}/oxpanel/fail2ban/filter.d/oxpanel-webmail.conf

%changelog
* Sat Dec 12 2026 OxPanel contributors - 0.5.5-1
- AlmaLinux 9.9: the file manager, file jobs, archives, error pages and
  one-click apps failed with "Function not implemented": systemd 252-79
  makes RestrictSUIDSGID=yes refuse openat2(), which confines every file
  operation in a customer's home. The directive is gone from the
  engine's unit, the file jobs' units and the app installer's worker;
  the engine still never sets a set-uid or set-gid bit (modes masked).
- "systemctl is-active" answering "not active" (the stock named.service)
  is no longer logged as a failed command.
- Mail on port 25 from the server itself (the loopback, IPv4 or IPv6, or
  its own addresses) is checked as mail from outside (SPF, DMARC,
  blocklists): a customer's code could hand another customer's mailbox a
  forged sender past those checks. The proper doors are unchanged.
- The installer creates a swap file on a server with no swap (2 GB up to
  2 GB of memory, the memory up to 4 GB, 4 GB above; never below 10 GB
  free; --swap-size, --no-swap), and stops, disables and masks rpcbind
  unless the server uses NFS (--keep-rpcbind). Both run on updates too;
  install.sh --check reports them.
* Sat Dec 12 2026 OxPanel contributors - 0.5.4-1
- The engine's DNS checks (mail deliverability and the mail host's
  reverse DNS, the DNS delegation check) ask every nameserver of
  /etc/resolv.conf in turn (at most three, as the system) until one
  answers, instead of the first alone. NOERROR and NXDOMAIN are answers;
  no response within 2 s, a network error, SERVFAIL, REFUSED and other
  codes move on. The resolver that answered is asked first by the rest of
  a check; when none responds at all, the rest of the check is not sent.
  A dead first nameserver (a provider image's leftover) made 0.5.3 report
  that names "do not resolve" although public DNS was right.
- When no resolver answers, the checks say so and name them, instead of
  blaming the name. The certificate pre-check says the same when the C
  library's lookup timed out. OXPANEL_DNS_CHECK_RESOLVER stays one resolver.
- install.sh --check asks each nameserver of /etc/resolv.conf (Network):
  all answer, [!] with the dead ones and how to remove them, or [✗] when
  none answers. The installer itself warns and goes on.
- Customers' PHP may open connections out: the installer and the package
  switch the SELinux boolean httpd_can_network_connect on (WordPress
  updates, payment and mail APIs). install.sh --no-php-network leaves it as
  it is and is remembered (php_network=no); --php-network switches it on
  again. install.sh --check reports it.
- install.sh --check: "port 80 is held by …: the installer stops" (one pair
  of parentheses).
- serde 1.0.230 (1.0.229 was withdrawn by its authors).
* Tue Dec 08 2026 OxPanel contributors - 0.5.3-1
- install.sh --check: is this server ready for the planned install? One
  line per check ([✓] fine, [!] warning, [✗] problem, with what to do)
  under System, Other software, Network, Names, Storage and Packages;
  the last line is CHECK: ready / ready, N warnings / not ready (exit 1).
  Changes nothing on the host. oxpanel-update --check is unchanged.
- install.sh: a run that does not name --fail2ban (oxpanel-update, adding
  the panel or another part later) says that login banning set up earlier
  is running and left as it is; 0.5.2 said, wrongly, that it was not
  requested. Nothing else in the installer's behaviour changes.
- serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659); pin-project-lite
  0.2.19 (0.2.17 was yanked).
- Handbook: the installation step by step; adding the panel to a server
  installed without it.
* Mon Dec 07 2026 OxPanel contributors - 0.5.2-1
- Database browser: Nginx now hands phpMyAdmin's js/messages.php to PHP
  (with index.php and url.php; every other PHP file of the package stays
  refused). Every phpMyAdmin page loads it before its other scripts; from
  0.4.0 to 0.5.1 it answered 404, so no JavaScript ran and the list of
  databases stayed empty. The engine rewrites the browser's Nginx file when
  it starts and reloads Nginx, so an update corrects a server by itself.
* Sun Dec 06 2026 OxPanel contributors - 0.5.1-1
- Install and update from the signed OxPanel repository (static files:
  <root>/<channel>/el9/<arch>/, metadata signed by the release key):
  curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash. install.sh
  checks the newest package against the pinned key before any change and
  installs the file it checked; --repo-url, --channel stable|testing.
- oxpanel-update (new, with the installer in /usr/share/oxpanel/install.sh):
  the newest engine from the repository, then every installer step, run by
  the new package's installer; --check, --to VERSION (rollback within a
  minor version), --panel-rpm FILE (the panel after the engine, its engine
  requirement checked first). The repository file is written with
  enabled=0, so dnf upgrade never updates OxPanel without its host steps.
- install.sh works when read from a pipe (it stopped at its first line).
* Wed Dec 02 2026 OxPanel contributors - 0.5.0-1
- Disk limits on ext4: user quotas on an ext4 file system holding the homes
  (the root file system included) are set, read and reconciled with
  xfs_quota -f; host info reports whether they are switched on.
  install.sh --quota switches them on without a reboot (journalled quota
  file, remount, quotacheck, quotaon). Recommends the quota package.
- Site fixes: script-free folders (WordPress upload folders by default for
  new sites; oxpanel-ctl web no-scripts-all for existing ones), blocked
  paths, application folders, /.well-known/ served as static files, tasks
  on the minute; at start-up, ACME client units of a previous run are
  stopped and their pre-check reports removed.
- Signed packages: install.sh checks every OxPanel package against the
  release key (pinned, in an rpm database of its own) and SHA256SUMS.asc
  before installing anything; unsigned packages need --allow-unsigned.
  make sign signs a release bundle; the public key ships in it.
- install.sh --check writes nothing on the host (no state directory, no
  log); it used to create /var/lib/oxpanel-installer and the log file.
* Mon Nov 30 2026 OxPanel contributors - 0.4.0-1
- Web tools per site: redirects, custom error pages, password-protected
  folders and an IP blocker, all rendered into the site's Nginx server block
  and checked with nginx -t before a reload.
- Database browser (optional, install.sh --db-browser): phpMyAdmin from EPEL
  in its own service and account, opened from the panel with a single-use
  sign-on that sees only the account's databases through a temporary
  database account.
- One-click apps, WordPress first: downloaded in a transient unit by its own
  account, checksum verified, unpacked and installed as the customer's
  account; installations listed, removed, administrator password reset,
  automatic updates switched.
- Email: Rspamd is restarted (not reloaded) when its listeners change, so
  the TCP ports of the package's default configuration close on hosts where
  Rspamd was already running (seen with rspamd 4.3.1).
* Sun Nov 15 2026 OxPanel contributors - 0.3.1-1
- Email limits: the host's default sending limits are low (30 recipients an
  hour per account, 20 per mailbox) and set with SetMailDefaults or
  oxpanel-ctl mail defaults-set; an account's limits come from its account
  layer, then its plan layer, then the host default, which accounts follow
  live. Unlimited is only ever an explicit choice. Engine 0.3.0 records are
  converted when read (exactly the old defaults follow the new default).
- The mail filter's own DNS resolver (oxpanel-mail-resolver.service, Unbound
  on 127.0.0.1:5336), set up by install.sh --mail unless --no-mail-resolver:
  blocklists answer it, unlike public resolvers; resolv.conf is untouched.

* Sat Nov 14 2026 OxPanel contributors - 0.3.0-1
- Email, an optional component (install.sh --mail): Postfix, Dovecot and
  Rspamd configured entirely by the engine; mail domains (local, external or
  off), mailboxes stored in the account's home with their own size limits,
  forwarders, catch-alls and autoresponders; passwords stored only as bcrypt
  hashes; DKIM signing with a 2048-bit key per domain, rotatable; MX, SPF,
  DKIM, DMARC and client-settings records kept in hosted DNS zones (or
  listed for the customer to create); TLS-only client protocols.
- A mail policy service (oxpanel-mail-policy.service): a mailbox sends only
  as its own address; sites send through OxPanel's sendmail as an address at
  one of their account's domains; hourly limits per account and per mailbox;
  suspended accounts cannot log in or send and their mail is deferred.
- Webmail: Roundcube (EPEL) as webmail.<domain>, its own account, PHP-FPM
  master and SQLite database (oxpanel-webmail.service), HTTPS only.
- Mail queue, deliverability checks, mail drift in Reconcile, mail in
  backups (it lives in the home) and in the deletion of a customer.

* Fri Nov 13 2026 OxPanel contributors - 0.2.0-1
- HTTPS: certificates (uploaded, or from an ACME authority through the new
  oxpanel-acme client), Automatic HTTPS for every site, HTTP-to-HTTPS
  redirect and HSTS, External Account Binding (ZeroSSL, Google).
- PHP-FPM per tenant, Node.js (22 or newer) and Python applications behind
  Nginx, per-site access and error logs with rotation.
- SFTP access for tenants (keys, opt-in passwords) confined by an sshd
  drop-in; XFS user disk quotas (disk and inode limits).
- Tenant databases and database users on MariaDB, with grants.
- Backup and restore jobs, with database dumps; retained backups of deleted
  tenants; retention in days.
- A database trash (deleted databases kept 30 days by default, restorable
  under a new name) and the deletion of a customer with everything it has,
  in one step and optionally after a final backup (a job).
- A file manager: list, read, edit, upload, move, copy, delete, compress and
  extract a tenant's files, always as the tenant and beneath its home.
- Engine: more drift kinds in Reconcile, per-peer API scopes, the OxPanel
  SELinux module (oxpanel_app_t), a fail2ban jail template under
  /usr/share/oxpanel/fail2ban. The one-command installer (install.sh)
  ships beside the package, not in it.
- Upgrade from 0.1.0: records written by 0.1.0 load unchanged and the daemon
  re-renders its configuration when it starts.

* Sat Sep 05 2026 OxPanel contributors - 0.1.0-1
- Initial packaging.
