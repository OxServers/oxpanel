# OxPanel engine handbook

Installation, configuration and operation of `oxpanel-daemon` v0.5.5 on
AlmaLinux 9. Every command in this handbook has been run as written; where a
step is only verifiable on a real host (SELinux, `PrivateNetwork`) that is said.

Contents

1. [How it fits together](#1-how-it-fits-together)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Configuration](#4-configuration)
5. [Access control](#5-access-control)
6. [Using `oxpanel-ctl`](#6-using-oxpanel-ctl)
7. [Using the gRPC API from the panel](#7-using-the-grpc-api-from-the-panel)
8. [What the engine puts on disk](#8-what-the-engine-puts-on-disk)
9. [Day-2 operations](#9-day-2-operations)
10. [Troubleshooting](#10-troubleshooting)
11. [Development and testing](#11-development-and-testing)
12. [Upgrading and uninstalling](#12-upgrading-and-uninstalling)
13. [Security notes for operators](#13-security-notes-for-operators)

---

## 1. How it fits together

```
 panel-api (Go, proprietary)        oxpanel-ctl (admin CLI)
   runs as a member of group           runs as root or a member
   `oxpanel`                           of group `oxpanel`
            └──────────────┬──────────────┘
                           │ gRPC over /run/oxpanel/oxpanel.sock
                           │ peer identity = SO_PEERCRED
                 ┌─────────▼──────────┐
                 │   oxpanel-daemon   │  root, hardened systemd unit
                 └──┬───────┬───────┬─┘
      useradd/ACLs  │       │ units │  nginx -t / reload
                    ▼       ▼       ▼
             /home/<t>   systemd   /etc/nginx/oxpanel.d/<domain>.conf
             0700        slices    /etc/nginx/conf.d/00-oxpanel.conf
```

The engine owns three things and nothing else: tenant accounts (plus their
homes and systemd slices), the files in `/etc/nginx/oxpanel.d/` (plus one
include file in `conf.d`), and its own records in `/var/lib/oxpanel/`. It will
not touch an account, unit or Nginx file it has no record for.

## 2. Requirements

| | |
|---|---|
| OS | AlmaLinux 9 (RHEL 9 family). Other systemd + Nginx distributions are untested. |
| Init | systemd (cgroups v2, the default on EL9). |
| Web server | `nginx` from AppStream, with the stock `/etc/nginx/nginx.conf` (it must `include /etc/nginx/conf.d/*.conf;`, which the stock file does). |
| Tools | `shadow-utils` (useradd/userdel), `util-linux` (setpriv), `acl` (setfacl), `coreutils` (mkdir, du), `policycoreutils` (restorecon); on SELinux-enabled hosts also `policycoreutils-python-utils` (semanage) and `libselinux-utils` (selinuxenabled). The RPM pulls all of these in. |
| SELinux | Enforcing is supported and is the target; the daemon detects it at start-up and labels tenant content accordingly. The booleans `httpd_enable_homedirs` and `httpd_read_user_content` must be on (the RPM sets them; the source install block sets them), because document roots live under tenant homes. `httpd_can_network_connect` lets customers' PHP (which runs in the web server's domain) open connections out: WordPress updates and plugins, payment and mail APIs, a database elsewhere. The installer and the RPM switch it on (engine 0.5.4); `install.sh --no-php-network` leaves it as it is. |
| Network | None for the daemon: the API is a local UNIX socket and the daemon has no network access at all under its unit. Only the ACME client (`oxpanel-acme`, run in a transient unit) connects out, to the certificate authority over HTTPS. The engine's checks (mail records, reverse DNS, a domain's delegation) ask the resolvers of `/etc/resolv.conf`, each in turn until one answers: keep only working ones there (§10, "The panel says a name does not resolve, but DNS is correct"). |
| Ports | Nginx on 80, and on 443 for sites with a certificate. OxPanel does not manage the firewall: open both (`sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload`). ACME HTTP-01 validation needs port 80 reachable from the internet. |
| SFTP (optional) | `openssh-server` with the stock `/etc/ssh/sshd_config`, which includes `/etc/ssh/sshd_config.d/*.conf` (the AlmaLinux default). OxPanel adds one drop-in there and never edits `sshd_config`. Without sshd, `host info` shows `sftp=false` and adding a key is refused. |
| Disk quotas (optional) | Tenant homes on **XFS mounted with user quotas** (`uquota`, needs a reboot) or on **ext4 with user quotas switched on** (no reboot), and `xfsprogs` (ext4 also the package `quota`). The operator switches them on once (§9.1, or `install.sh --quota`); without them `host info` shows `disk_quota=false` and a disk limit is refused with the change to make. |
| Databases (optional) | `mariadb-server` 10.4 or newer (AlmaLinux 9 ships 10.5) and, for PHP sites, `php-mysqlnd`. Not installed by the RPM: the installer does it (§3.0), or see §3.5. Without them the database RPCs refuse cleanly. |

**A clean server.** Install OxPanel on a plain AlmaLinux 9: the operating system
as it comes, with no other control panel and no web, mail, DNS or database
server already set up on it. Many providers offer images with a control panel
included ("AlmaLinux 9 + *some panel*"): do not choose those, choose the plain
operating system (often called "AlmaLinux 9" or "AlmaLinux 9 minimal").

Why it matters: another control panel already owns the ports OxPanel needs (80
and 443 for websites, 25 and the other mail ports, 53 for DNS), and it replaces
the web, mail and PHP software of the system with builds of its own, which
OxPanel does not know. Such images also often come with SELinux switched off,
and OxPanel relies on SELinux to keep customers apart. Removing the other panel
afterwards rarely leaves a clean system: reinstalling the server with the plain
image is quicker and safer.

You do not have to check this by hand: `install.sh --check` (step 2 of "Step by
step", §3.0) looks at all of it, says what it found and what to do, and changes
nothing. What the installer itself does when it meets these things:

- Apache (`httpd`) enabled or running, or another program on port 80: it stops
  before changing anything (`--force` goes on regardless; not recommended).
- SELinux disabled or permissive: it warns and goes on (nothing is confined
  then); `--check` counts a disabled SELinux as a problem.
- With `--mail`: Sendmail or Exim running or enabled stops it.
- With `--dns`: the distribution's own `named` running or enabled stops it, unless
  you add `--disable-stock-named` (then it is stopped and disabled).
- A MariaDB that was already installed is left exactly as it is, also if it
  listens on the network (`--harden-existing-mariadb` hardens it).
- Another control panel, a program on port 443, or another firewall are not
  stopped for by the installer; `--check` reports them.

### 2.1 Before you install: the server's own DNS records

The server needs a few names of its own, and they must **answer before the
installer runs**: during the install the engine asks the certificate authority
for the HTTPS certificates of these names, and the authority checks each name by
connecting to it. A name that does not point to the server yet gets no
certificate (the engine tries again by itself later; until then the browser
warns about a self-signed certificate).

Pick one name for the server, for example `host1.example.net` (the examples
below use it; `203.0.113.10` stands for the server's public IPv4 address). Create
the records where the zone of that name is hosted (your registrar or DNS
provider), not on the server:

| Type | Name | Value | Used for | Needed when |
|---|---|---|---|---|
| A | `host1.example.net` | `203.0.113.10` | the server's name; the panel (`https://host1.example.net:8443/`) and its certificate | always |
| A | `mail.host1.example.net` | `203.0.113.10` | the name mail programs and other mail servers use (`--mail-hostname`) | with `--mail` |
| A | `db.host1.example.net` | `203.0.113.10` | the database browser (`--db-browser-hostname`) | with `--db-browser` |
| A | `ns1.host1.example.net`, `ns2.host1.example.net` | `203.0.113.10` | the name servers customers point their domains to (`--dns-nameservers`) | with `--dns` |
| AAAA | each name above | the server's IPv6 address | the same, over IPv6 | only if the server has a working public IPv6 address |
| PTR (reverse DNS) | `203.0.113.10` | `mail.host1.example.net` | other mail servers refuse or mark as spam mail from an address whose reverse name is missing or different | with `--mail` |

Notes:

- **The reverse record (PTR) is not set in your zone.** It belongs to the owner
  of the address: set it in the control panel of the company the server is
  rented from, or ask their support. It must be exactly the mail host name.
- **Set the server's own name** to the first record before installing:
  `sudo hostnamectl set-hostname host1.example.net` (`hostname -f` must print it).
- **Name servers for `--dns`** also need *glue*: at the registrar of
  `example.net`, register `ns1.host1.example.net` and `ns2.host1.example.net` as
  name servers with the server's address (§9.2).
- **Outgoing mail** needs outbound port 25 open. Many providers block it on new
  servers; ask them. The installer warns when it is blocked.

Check the records from any computer before you start (each must print the
server's address, the last one the mail host name):

```sh
dig +short host1.example.net
dig +short mail.host1.example.net
dig +short db.host1.example.net
dig +short -x 203.0.113.10
```

The matching installer options (§3.0):

```sh
--mail --mail-hostname mail.host1.example.net \
--db-browser --db-browser-hostname db.host1.example.net \
--public-ipv4 203.0.113.10
```

**Records of customers' domains are a different matter** and come after the
install. With DNS hosting on this server (§9.2) the engine creates them by
itself when a site or mailbox is added. With the domain's DNS hosted elsewhere,
the customer creates them there: an A record for the site, and for mail the MX,
SPF, DKIM and DMARC records the panel's Email page (or `oxpanel-ctl mail check
<domain>`, §9.3) lists with their exact values.

## 3. Installation

### 3.0 The installer (recommended)

On a fresh AlmaLinux 9 host (x86_64, SELinux enforcing recommended) one command
does everything §3.1 to §3.5 and §9.1 describe by hand. There are two ways to get
OxPanel onto the server; both end in the same installed host.

**Who runs it: root.** The installer changes the whole server, so it must run as
root. The commands in this section are written with `sudo`:

- Signed in as `root` (the usual case on a new VPS), they work exactly as
  written; `sudo` then changes nothing. If `sudo` is not installed, leave the
  word out: `curl -fsSL https://repo.oxpanel.io/install.sh | bash`.
- Signed in as a normal user, that user must be allowed to use `sudo`. On
  AlmaLinux that means being a member of the group `wheel`
  (as root: `usermod -aG wheel alice`; then that user signs in again). `sudo` asks for
  the user's own password.
- Started without root, the installer stops at once and changes nothing, not
  even its log file. It prints:

  ```
  ERROR: run as root (sudo ./install.sh)
  ```

**Run it inside `tmux`.** The installer runs in your SSH session. If the
connection drops, the session ends and takes the installer with it: it stops in
the middle of the step it was doing (for example while `dnf` installs packages)
and does not finish. Running the same command again is safe: the installer
checks every step and does what is still missing (if `dnf` was the one
interrupted, `sudo dnf check` shows whether it left anything half done). To avoid the
interruption in the first place, start a `tmux` session first (`sudo dnf install
tmux`, then `tmux`), and run the installer in it. If the connection drops,
the installer keeps running; sign in again and type `tmux attach` to see it.
(`screen` works the same way, if you already have it; on AlmaLinux 9 it comes
from EPEL.)

#### Step by step: a new server from start to finish

This is the whole installation in order, with the exact commands. The parts
after it explain each piece in detail. The examples use a server named
`server1.example.net` with the public address `203.0.113.10`, administered from
the address `203.0.113.5`: put your own in their place.

**Step 1. Prepare the server.** The server must be a plain AlmaLinux 9 with no
other control panel ("A clean server", §2; step 2 checks it). Set the DNS
records of §2.1 first, if you want email or the database browser. Then sign in
and bring the system up to date:

```sh
sudo dnf -y update
sudo dnf -y install tmux
sudo reboot
```

Sign in again and start a `tmux` session, so a dropped connection cannot stop
the installer:

```sh
tmux new -s install
```

**Step 2. Check the server.** Before anything is installed, let the installer
look at the server and say whether it is ready. Give it the same options you
will give the install in step 3 (the table there), so it checks exactly what
that install needs; without options it checks the basic server:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --check
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --check \
  --enable-epel --fail2ban --quota --public-ipv4 203.0.113.10 \
  --mail --mail-hostname server1.example.net \
  --db-browser --db-browser-hostname db.server1.example.net
```

It changes nothing on the server: it installs nothing, writes no file and no
log. It prints one line per check, grouped under short headings:

- `[✓]` fine.
- `[!]` a warning: the installation can go on, but read the line: it says what
  it means for you (for example, the provider blocks outgoing mail).
- `[✗]` a problem: the installation would stop, or the part you asked for would
  not work (for example, a name that does not point at the server gets no
  certificate).

Under every `[!]` and `[✗]` one or two indented lines say what was found and
exactly what to do. (In a terminal without UTF-8 the marks are `[ok]`, `[!!]`
and `[XX]`.) The last line sums it up: `CHECK: ready`, `CHECK: ready, 2 warnings`,
or `CHECK: not ready: 2 problems, 1 warning`. Fix the problems and run the same
command again until it says `ready`; then go on to step 3.

A server that is ready: the real output of the check above (with email, the
database browser, disk limits and login banning) on a fresh AlmaLinux 9 test
server. Its names were only in `/etc/hosts` there, so they are warnings, and on
XFS disk limits need one reboot. (The test server's own lines about its test
signing key are left out.)

```
OxPanel installer 0.5.5 (2026-12-12T10:41:39Z); log: none (--check writes nothing)
Checking whether this server is ready for OxPanel (nothing is changed).

System
  [✓] running as root
  [✓] AlmaLinux 9.8 (Olive Jaguar), x86_64
  [✓] SELinux: Enforcing
  [✓] customers' PHP: the install lets it connect out (httpd_can_network_connect, now off; --no-php-network leaves it)
  [✓] memory: 3911 MB
  [✓] free space on /var: 18200 MB
  [✓] systemd with cgroup v2
  [✓] the clock is synchronised
  [✓] host name: oxpanel-acc.test

Other software (a clean server)
  [✓] no other hosting control panel found
  [✓] no Apache httpd
  [✓] ports 80 and 443: free, or OxPanel's own Nginx
  [✓] no other mail server
  [✓] no other DNS server
  [✓] no other database server
  [✓] firewalld is running: the installer opens the ports OxPanel needs in its default zone

Network
  [✓] resolvers in /etc/resolv.conf: 10.0.2.3 answer
  [✓] outbound HTTPS (certificates): https://mirrors.almalinux.org/mirrorlist/9/baseos answers
  [✓] outbound port 25: not checked (switched off)
  [✓] EPEL (for fail2ban, email, the database browser): https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=x86_64 answers
  [✓] Rspamd's repository (email): https://rspamd.com/rpm-stable/centos-9/x86_64/repodata/repomd.xml answers

Names (public DNS)
  [!] the server's name oxpanel-acc.test is only in /etc/hosts
        public DNS does not know it, so other computers cannot reach it (nor the certificate authority).
        Create its A record pointing at this server's public address (handbook section 2.1).
  [!] the mail name mail.oxacc.test is only in /etc/hosts
        public DNS does not know it, so other computers cannot reach it (nor the certificate authority).
        Create its A record pointing at this server's public address (handbook section 2.1).
  [!] the database browser's name db.oxacc.test is only in /etc/hosts
        public DNS does not know it, so other computers cannot reach it (nor the certificate authority).
        Create its A record pointing at this server's public address (handbook section 2.1).

Storage
  [✓] customers' homes: /home, on / (xfs)
  [!] disk limits: XFS switches user quotas on only at boot: one reboot after the install
        Add --reboot to reboot at the end, or reboot yourself; until then a disk limit on a customer is refused.

Packages
        engine package: /root/acc/release/oxpanel-daemon-0.5.5-1.el9.x86_64.rpm
        SHA256SUMS.asc: good signature by 52FE DF86 3BDB 94EA C992  7948 44B4 1F5A FBDF 8E26
        checksum ok: oxpanel-daemon-0.5.5-1.el9.x86_64.rpm
        signature ok: oxpanel-daemon-0.5.5-1.el9.x86_64.rpm (key 52FE DF86 3BDB 94EA C992  7948 44B4 1F5A FBDF 8E26)
  [✓] the OxPanel packages to install are signed by the release key

RESULT: preflight ok
CHECK: ready, 4 warnings
```

A server that is not ready, on the same test server: Apache running, another
program on port 25, SELinux switched to permissive, a database browser name that
is not in DNS, and port 25 to the outside blocked. This terminal had no UTF-8,
so the marks are the plain ones; the `[ok]` lines and the package lines are
left out:

```
OxPanel installer 0.5.5 (2026-12-12T10:41:48Z); log: none (--check writes nothing)
Checking whether this server is ready for OxPanel (nothing is changed).

System
  [!!] SELinux is Permissive: OxPanel works, but nothing is enforced
        Switch it on: setenforce 1, and SELINUX=enforcing in /etc/selinux/config (stays after a reboot).

Other software (a clean server)
  [XX] Apache httpd is enabled or running (the installer stops)
        OxPanel serves sites with Nginx on 80 and 443. If nothing on it is needed: systemctl disable --now httpd
  [XX] port 80 is held by httpd (httpd.service): the installer stops
        Stop and disable that service (systemctl disable --now UNIT).
  [XX] mail ports in use by other programs: port 25: python3 (oxacc-p25.service)
        Postfix and Dovecot could not listen there. Stop and disable those services (systemctl disable --now UNIT).

Network
  [!!] outbound port 25 is blocked: port25.oxacc.invalid does not answer on it
        Mail to other servers stays in the queue. Many providers block port 25 on new servers: ask them to open it.

Names (public DNS)
  [!!] the server's name oxpanel-acc.test is only in /etc/hosts
        public DNS does not know it, so other computers cannot reach it (nor the certificate authority).
        Create its A record pointing at this server's public address (handbook section 2.1).
  [!!] the mail name mail.oxacc.test is only in /etc/hosts
        public DNS does not know it, so other computers cannot reach it (nor the certificate authority).
        Create its A record pointing at this server's public address (handbook section 2.1).
  [XX] the database browser's name nosuch.oxacc.invalid does not resolve
        Create its A record (and AAAA with a public IPv6 address) pointing at this server (handbook section 2.1), wait until it answers, then check again.

CHECK: not ready: 4 problems, 4 warnings
```

What it looks at:

| Heading | Checks |
|---|---|
| System | root; AlmaLinux 9 on x86_64; SELinux (disabled is a problem, permissive a warning); enough memory for what you asked (1 GB for the basic server, 2 GB with email, 3 GB with the mail virus scanner); free space; systemd with cgroup v2; the clock synchronised; a full host name |
| Other software | another hosting control panel; Apache; programs holding ports 80, 443, the mail ports, 53, 3306 or the panel's 8443 (with the program and its service); another mail or DNS server; a MariaDB already installed; firewalld and other firewalls |
| Network | outgoing HTTPS (certificates); with email, outgoing port 25; EPEL and the spam filter's package source, when needed |
| Names (public DNS) | the server's name, the mail name and the reverse name of its address, the database browser's name, the panel's and the name servers' names: each must point at this server. A name only in `/etc/hosts` is a warning (only this server sees it); behind NAT, give `--public-ipv4` so the address can be compared |
| Storage | the file system of the customers' homes; with `--quota`, XFS (one reboot, step 5) or ext4 (no reboot) |
| Packages | the OxPanel packages to install are signed by the release key; the repository's list of packages is signed; the panel fits the engine; EPEL allowed when a part needs it |

On a server where OxPanel is already installed, the same check works with
`sudo bash /usr/share/oxpanel/install.sh --check …` (for example before adding
email); it says so, and does not count OxPanel's own services as other software.
For updates, `sudo oxpanel-update --check` is the tool: it says what an update
would change.

**Step 3. Install the engine.** Choose one of the two commands below. Both ask
nothing and both can be run again safely.

*Without options: the basic server.*

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash
```

| You get | You do not get |
|---|---|
| the engine (`oxpanel-daemon`, `oxpanel-ctl`, `oxpanel-update`) | email |
| Nginx, with ports 80 and 443 opened in firewalld | the database browser |
| MariaDB, reachable only from the server itself | login banning (fail2ban) |
| PHP (PHP-FPM) | disk limits for customers |
| Node.js 22 | DNS hosting |
| the SELinux settings OxPanel needs | the panel |

Nothing in the right column is lost: each part can be switched on later with one
command (step 6 and "Switching on an optional feature later").

*With options: choose the parts you want.* Options go after `bash -s --`. Add
only the lines you need; each is independent of the others unless the table says
otherwise.

| Option | What it adds | What it needs |
|---|---|---|
| `--enable-epel` | allows the extra package source EPEL | nothing; required by the three options marked EPEL |
| `--fail2ban` | bans addresses that guess SSH/SFTP (and mail) passwords | EPEL |
| `--ignore-ip 203.0.113.5` | addresses login banning must never ban (yours) | `--fail2ban`; the address you are signed in from is added by itself |
| `--quota` | disk limits for customers | homes on XFS or ext4; on XFS one reboot (step 5) |
| `--public-ipv4 203.0.113.10` | the address the panel tells customers to point their domains at | nothing; it is never guessed |
| `--mail` | mailboxes, forwarders, spam filter, webmail | EPEL; the DNS records of §2.1 |
| `--mail-hostname server1.example.net` | the name mail servers and mail programs use for this server | `--mail`; the name must point here and be the address's reverse DNS name. Left out, the server's own full name is used |
| `--db-browser` | phpMyAdmin for customers' databases, opened from the panel | EPEL |
| `--db-browser-hostname db.server1.example.net` | the browser's own name | `--db-browser`; the name must point here. Left out, `db.` + the server's full name is used |
| `--dns` with `--dns-nameservers`, `--dns-contact`, `--dns-ipv4` | this server as the name server of customers' domains | all four together (see the stage table below) |

A complete example, with everything except DNS hosting:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- \
  --enable-epel --fail2ban --ignore-ip 203.0.113.5 \
  --quota --public-ipv4 203.0.113.10 \
  --mail --mail-hostname server1.example.net \
  --db-browser --db-browser-hostname db.server1.example.net
```

`sudo bash /usr/share/oxpanel/install.sh --help` lists every option once the
engine is installed.

**Step 4. Read the last line.** The run takes a few minutes and ends with one
line that says how it went:

```
RESULT: ok changes=31 warnings=0 reboot_required=no
```

- `RESULT: ok` means every step finished. The number after `changes=` is how many
  things were set up; it differs from server to server.
- `warnings=` above 0: scroll up and read the lines that start with `WARNING`.
  A warning does not stop the installation (for example: the provider blocks
  outgoing port 25, so mail cannot be sent to other servers yet).
- `reboot_required=yes` appears with `--quota` on XFS: go to step 5.
- A line starting with `ERROR` instead: the installer stopped there. Fix what it
  names and run the same command again; finished steps are skipped.

The whole run is also in `/var/log/oxpanel-install.log`.

**Step 5. Finish disk limits (only with `--quota` on XFS).** XFS switches disk
limits on only when the server starts, so one reboot is needed:

```sh
sudo reboot
```

Sign in again and let the installer finish that one part:

```sh
sudo bash /usr/share/oxpanel/install.sh --yes --only quota --quota
```

It ends with `RESULT: ok … reboot_required=no`. On ext4 there is no reboot and
no step 5: the limits are on when step 3 ends.

**Step 6. Add the panel (optional, now or any time later).** The panel is a
separate package that you copy to the server as a file, for example into
`/root`. Then:

```sh
sudo oxpanel-update --panel-rpm /root/oxpanel-panel-0.6.0-1.el9.x86_64.rpm
```

It ends by printing the panel's address, the administrator's name `admin` and a
one-time password, then `RESULT: ok changes=5 warnings=0 reboot_required=no`.
**The password is shown only on the screen, once**: copy it before closing the
window. Open `https://server1.example.net:8443/`, sign in, choose a new password
and set up two-factor authentication. ("Adding the panel later", below, shows
the full output.)

To install the engine and the panel in one go instead, copy the panel file to
the server before step 3 and add `--panel-rpm /root/oxpanel-panel-0.6.0-1.el9.x86_64.rpm`
to the options there (and to the check of step 2, which then checks the panel
package too).

**Step 7. Check the installed server.**

```sh
cat /var/lib/oxpanel-installer/status     # result=ok, and what the last run did
sudo oxpanel-ctl host info                # the engine answers; version, disk_quota=true with limits
sudo oxpanel-ctl host reconcile           # drifts=0: the server matches the engine's records
sudo oxpanel-update --check               # "the engine is up to date"
```

**Later.** Update with `sudo oxpanel-update` (§12). Switch on a part you left
out with the installer and `--only` ("Switching on an optional feature later"),
for example email on a server installed without it:

```sh
sudo bash /usr/share/oxpanel/install.sh --yes --only mail,firewall --mail --mail-hostname server1.example.net --enable-epel
```

#### From the OxPanel repository (the usual way, engine 0.5.1 and later)

The OxPanel repository at `https://repo.oxpanel.io/` holds the signed engine
packages and the installer. One line installs the newest release:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash
```

What happens: `curl` downloads `install.sh` and hands it to `bash`. The script
looks up the newest `oxpanel-daemon` in the repository, downloads it and checks
it against the OxPanel release key **built into the script** (fingerprint
`6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E`), together with the
repository's own signed index. Only when everything checks does it change the
host: it saves the key as `/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel`, writes
`/etc/yum.repos.d/oxpanel.repo` (for later updates), installs the very package it
checked and runs every installer step. Read from a pipe like this, the installer
asks nothing: it uses the safe defaults, exactly like `--yes`. Options go after
`bash -s --`:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --mail --mail-hostname mail.example.net --enable-epel
```

**The careful way: download, check, then run.** If you prefer to read and check
the script before it runs as root (and to answer its questions yourself):

```sh
curl -fsSLO https://repo.oxpanel.io/install.sh
curl -fsSLO https://repo.oxpanel.io/install.sh.asc
curl -fsSLO https://repo.oxpanel.io/RPM-GPG-KEY-oxpanel
gpg --show-keys RPM-GPG-KEY-oxpanel     # the fingerprint must be 6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E
gpg --dearmor < RPM-GPG-KEY-oxpanel > oxpanel.gpg
gpgv --keyring ./oxpanel.gpg install.sh.asc install.sh   # must say: Good signature from "OxServers Packages ..."
less install.sh                         # read it if you like
sudo bash install.sh                    # interactive; --help lists every option
```

Compare the fingerprint with the one in this handbook or the project's
`README.md`, not with anything from the same download.

If anything is wrong, nothing is changed and the message says why, for example
`ERROR: the OxPanel repository … cannot be used: its metadata is not signed by
the OxPanel release key …` or `… cannot be reached …`, always ending with
`Nothing was installed or changed.` Packages from the repository are never
installed unsigned (`--allow-unsigned` is for local files only).

Other repository settings: `--channel testing` installs from the testing
channel (a release before it reaches everyone; for test servers), and
`--repo-url https://mirror.example.net` (or the environment variable
`OXPANEL_REPO_URL`) uses a copy of the repository elsewhere. Both are remembered
in `/etc/yum.repos.d/oxpanel.repo` for later updates. Updating is one command,
`sudo oxpanel-update` (§12).

**The panel** is not in the public repository: it is copied to the server as a
file and named on the command line, and the engine still comes from the
repository:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --panel-rpm /root/oxpanel-panel-0.6.0-1.el9.x86_64.rpm
```

The panel package is checked against the release key like the engine, and its
engine requirement (`Requires: oxpanel-daemon >= …`) against the engine version
being installed, before anything changes.

**Adding the panel later.** A server installed without the panel (only the
engine, perhaps with email, the database browser and login banning) gets it
later with one command. Copy the panel package to the server (for example to
`/root`), then:

```sh
sudo oxpanel-update --panel-rpm /root/oxpanel-panel-0.6.0-1.el9.x86_64.rpm
```

What happens, step by step:

1. The engine is looked up in the repository. If it is already the newest, it is
   left alone (`the engine is up to date`); if a newer one is there, it is
   installed first.
2. The panel package is checked against the release key (`signature ok:
   oxpanel-panel-…`) and its engine requirement against the engine (`panel
   requirement met: …`). An unsigned panel, or one signed by another key, is
   refused here and **nothing is changed** (`ERROR: … is not signed …` or
   `ERROR: … FAILED the signature check …`, both ending `Nothing was installed`).
3. The panel is installed, the `panelapi` account is checked, the panel is put on
   HTTPS on its own port 8443, started, and 8443/tcp is opened in firewalld. Email,
   the database browser and login banning stay exactly as they were, and the panel
   sees them at once.
4. The first administrator is created. Its one-time password is printed **only on
   the screen** (never in the log). The run ends like this:

   ```
   The panel: https://mail.example.net:8443/
     administrator:      admin
     one-time password:  <printed here, once>
     It is shown only now. Sign in, then choose a new password and set up two-factor authentication.

   panel administrator created; its one-time password was printed on the terminal (not logged)
   The panel's certificate: self-signed (automatic certificate: pending — …)
     (your own instead: oxpanel-panel-setup certificate --cert FULLCHAIN.pem --key KEY.pem)
   Updates come from https://repo.oxpanel.io (channel stable): sudo oxpanel-update   (oxpanel-update --check: only look)
   RESULT: ok changes=5 warnings=0 reboot_required=no
   ```

   Write the password down before you close the window. Open the address (with
   email on, the panel is named after the mail host name; any name or address of
   the server works on port 8443), sign in as `admin` with that password, choose
   a new password and set up two-factor authentication. Until the panel's name
   points at this server and its automatic certificate arrives, the browser warns
   about the self-signed certificate.

`sudo oxpanel-update --check --panel-rpm FILE` does the checks of steps 1 and 2
and changes nothing. Running the same command again later changes nothing
(`RESULT: ok changes=0`) and prints no new password. The package's own installer
does the same: `sudo bash /usr/share/oxpanel/install.sh --yes --panel-rpm FILE`,
and so does the hosted installer with `--update`:
`curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --update --panel-rpm FILE`.
All three end with the same lines. In all of them login banning set up earlier
stays on; engine 0.5.2's installer then says, wrongly, `not requested (--fail2ban):
SSH/SFTP password guessing is limited only by sshd's own penalties` in its
`[fail2ban]` stage (later versions say `set up earlier and left as it is`);
`sudo fail2ban-client status sshd` shows that it is running.

#### From a release folder

The release is also a folder (`make dist` builds it and `make sign` signs it; see
§11 and `docs/SIGNING.md`): the engine RPM, `install.sh`, this handbook, the
release key `RPM-GPG-KEY-oxpanel`, a `SHA256SUMS` file and its signature
`SHA256SUMS.asc`. Copy it to the server and run the installer in it:

```sh
cd oxpanel-0.5.5-release                 # the directory with install.sh and the RPM
sha256sum -c SHA256SUMS                  # catches a damaged copy (the installer checks the signatures)
sudo ./install.sh                        # interactive: asks the few questions it has
sudo ./install.sh --yes                  # unattended, with the safe defaults
sudo ./install.sh --help                 # every option
```

The script is plain bash: read it before you run it as root. With an RPM beside
it (or given on the command line) it uses that and downloads nothing; without
one it installs from the repository as above.

**Signatures (0.5.0).** Before anything is installed, every OxPanel package of the
run (the engine RPM, from the folder or the repository, and the panel RPM) must carry a signature by the OxPanel
release key, fingerprint `6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E`. The
key is built into `install.sh` with that fingerprint pinned; `RPM-GPG-KEY-oxpanel`
beside the script must be the same key, or the run stops. The check uses an rpm
database of the installer's own that holds only that key (keys the host already
trusts do not count, and the host's rpm database is not changed). When
`SHA256SUMS.asc` is there it must be a good signature of `SHA256SUMS` by the same
key (gpg, in a keyring of its own), and then the package's checksum is checked.
The preflight shows `signature ok: <package> (key 6966 D27B …)` for each package;
`--check` does the same checks and changes nothing.

- **An unsigned package** (a development build, `make dist` without `make sign`)
  is refused: `ERROR: … is not signed. … Nothing was installed. To install an
  unsigned build you trust, run again with --allow-unsigned.` With
  `--allow-unsigned` (answers file: `allow_unsigned=yes`) it is installed, and each
  such package is a warning in the final `RESULT:` line. The decision is per
  package: a signed engine next to an unsigned panel RPM (`--panel-rpm`) is
  still checked against the release key, and only the panel is let through, with
  its warning. A release made with `make dist PANEL_RPM=… && make sign` has both
  packages signed and needs no option.
- **A package signed by another key, or changed after signing**, is always
  refused (`… FAILED the signature check …`), with or without `--allow-unsigned`.
- **A replaced `RPM-GPG-KEY-oxpanel`**, or a `SHA256SUMS` that does not match
  `SHA256SUMS.asc`, stops the run before anything is installed.

The fingerprint is also in the repository's `README.md` and at
`https://oxservers.com/keys/RPM-GPG-KEY-oxpanel`; compare it from there, not only
from the download. With `--repo-url` the installer writes the key to
`/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel` and the repository with `gpgcheck=1` and
`repo_gpgcheck=1` against it (`docs/SIGNING.md`).

**Stages.** Each is announced, logged to `/var/log/oxpanel-install.log` and says
whether it changed anything. The manual equivalent is in the section named.

| Stage | What it does | By hand |
|---|---|---|
| preflight | root, AlmaLinux 9, x86_64, SELinux mode, 2 GiB free on `/var`; asks each resolver of `/etc/resolv.conf` and warns (and goes on) when one does not answer; stops if Apache `httpd` is enabled/running or something other than Nginx owns port 80 (`--force` overrides); notes an existing Nginx `default_server` and turns the engine's own off; checks the signature and checksum of every OxPanel package of the run (above) | §2 |
| swap | only on a server with no swap at all: creates the swap file `/swapfile` (2 GB with up to 2 GB of memory, as much as the memory up to 4 GB, 4 GB above; `--swap-size`), private to root (mode 0600), labelled for SELinux, switched on and written into `/etc/fstab`. Existing swap is never touched; no file when it would leave less than 10 GB free (a warning) or where swap files cannot work (a container, btrfs; the run says so). `--no-swap` (answers file `swap=no`) creates none and is remembered. Below: "A swap file, when the server has no swap" | — |
| nodejs | enables the `nodejs:22` module stream, installs `nodejs` and `npm` (an older Node.js already installed is left alone unless `--switch-nodejs`) | §3.2 |
| engine | `dnf install` of the RPM (an upgrade if one is installed; never a downgrade), plus `openssh-server` and `xfsprogs` | §3.1 |
| selinux | the booleans `httpd_enable_homedirs`, `httpd_read_user_content`, `httpd_unified`; `httpd_can_network_connect` (customers' PHP may connect out) unless `--no-php-network` (answers file `php_network=no`), which leaves it as it is and is remembered in `/var/lib/oxpanel-installer/choices` until `--php-network`; loads the `oxpanel` policy module | §3.2 |
| nginx | `nginx -t`, then enable and start | §3.1 |
| mariadb | installs `mariadb-server`, starts it, removes anonymous accounts and the `test` database, writes `/etc/my.cnf.d/oxpanel-local.cnf` (`skip-networking`), restarts; checks there is no listener on 3306. **An already-installed MariaDB is left exactly as it is** (`--harden-existing-mariadb` to harden it) | §3.5 |
| php | `php-fpm`, `php-cli` (scheduled PHP tasks) and `php-mysqlnd`; masks the shared `php-fpm.service` unless it is running (then it warns; `--mask-php-fpm`) | §9 (PHP) |
| panel | optional hook, see below | §5 |
| daemon | enable and start `oxpanel-daemon`; waits for the socket | §3.1 |
| dns | optional (`--dns` with `--dns-nameservers`, `--dns-contact`, `--dns-ipv4`/`--dns-ipv6`, or the answers-file keys `dns`, `dns_nameservers`, `dns_contact`, `dns_ipv4`, `dns_ipv6`; the values are never guessed): installs `bind`, `bind-utils` and `publicsuffix-list`, writes the `OXPANEL_DNS_*` lines into its block of `daemon.env`, restarts the daemon, which starts `oxpanel-dns.service`, and asks the server a question on 127.0.0.1:53. **A running or enabled `named.service` stops the run before any change** (it may serve real zones and would hold port 53); `--disable-stock-named` stops and disables it. A later run that does not mention DNS keeps it; `--no-dns` takes the lines out (zones and keys stay) | §9.2 |
| db-browser | optional (`--db-browser`, `--db-browser-hostname`, answers-file keys `db_browser`, `db_browser_hostname`; off with `--yes` unless asked for): installs phpMyAdmin from EPEL (EPEL must be allowed), empties its location in Nginx's default server, writes `OXPANEL_DB_BROWSER` and `OXPANEL_DB_BROWSER_NAME` into its block of `daemon.env` and restarts the daemon, which takes over phpMyAdmin's configuration and starts `oxpanel-db-browser.service`; asks for its certificate at once. A later run that does not mention it keeps it; `--no-db-browser` takes the lines out | §9.6 |
| firewall | only if `firewalld` is running: opens `http` and `https` (and `dns`, 53/tcp and 53/udp, with DNS hosting) in the default zone, permanent and runtime. A firewall is never stopped or disabled; other firewalls are yours | §2 |
| rpcbind | stops, disables and masks `rpcbind.service` and `rpcbind.socket` (port 111): only NFS needs them. Left on when the server uses NFS (an NFS mount, an NFS line in `/etc/fstab`, or `nfs-server` enabled) or with `--keep-rpcbind` (answers file `keep_rpcbind=yes`, remembered). Below: "rpcbind switched off" | — |
| fail2ban | optional, see below | §9 |
| quota | optional, see below | §9.1 |
| verify | `oxpanel-daemon --check-config`, `oxpanel-ctl host info`, `oxpanel-ctl host reconcile` | §3.4 |

**Idempotent and resumable.** Run it twice and the second run changes nothing and
says so (`RESULT: ok changes=0 …`). If a stage fails (no network, a broken Nginx
configuration) fix the cause and run the same command again: finished stages find
nothing to do and the run resumes at the failure. The outcome of the last run is in
`/var/lib/oxpanel-installer/status` (`result=`, `changes=`, `warnings=`,
`reboot_required=`).

**Questions and unattended use.** Interactive runs ask the questions below. Every
one can be answered on the command line or in an answers file (`--answers FILE`,
lines `key=value`, `#` comments; the keys are `fail2ban`, `epel`, `quota`, `reboot`,
`mariadb`, `php`, `nodejs`, `ignore_ip`, `home_base`, `panel_rpm`, `panel_account`,
`panel_scopes`, `harden_existing_mariadb`, `mask_php_fpm`, `switch_nodejs`,
`public_ipv4`, `public_ipv6`, `allow_unsigned`, `php_network`, `swap`, `swap_size`, `keep_rpcbind`, and those of DNS hosting and email below; options on
the command line win). `--yes` (or running without a terminal) asks nothing and
takes the safe defaults: **no EPEL, no fail2ban, no change of the boot
configuration, no reboot**, nothing destructive.

```sh
sudo ./install.sh --yes --fail2ban --enable-epel --quota --reboot
printf 'fail2ban=yes\nepel=yes\nquota=yes\nreboot=no\nignore_ip=203.0.113.5\n' > answers
sudo ./install.sh --yes --answers answers
```

**A swap file, when the server has no swap.** Swap is disk space the system may
use when memory runs short. Without any, a short peak (a package update, a big
import, a mail virus scanner loading) makes the kernel stop a program to free
memory, often MariaDB; with a little swap the server only slows down for a
moment. Many cloud images come without swap, so every run of the installer
(and so `oxpanel-update`) creates `/swapfile` on a server that has none: 2 GB
on a server with up to 2 GB of memory, as much as the memory between 2 and
4 GB, and 4 GB on bigger servers (`--swap-size 3G` chooses another size). The
file can be read by root only, carries SELinux's label for swap files, and is
listed in `/etc/fstab`, so it is used again after a reboot. The installer
never touches swap that is already there (a partition, a file, or swap in
memory), never fills the disk (no file when less than 10 GB would be left
free: a warning says so), and makes none where a swap file cannot work (a
container, or a btrfs root: the run says why). `--no-swap` keeps the server
without one; that choice is remembered, and `--swap` undoes it. Check with
`swapon --show`. To remove the file: `sudo swapoff /swapfile`, delete its line
in `/etc/fstab`, `sudo rm /swapfile`, and run the installer with `--no-swap`
once (otherwise the next update creates it again). `install.sh --check` says
what the installer would do.

**rpcbind switched off.** `rpcbind` answers on port 111 and tells anyone who
asks which "RPC" services run on the server; it is on in many AlmaLinux images
because the NFS tools need it. Nothing in OxPanel uses it, and an open port 111
is a classic finding of security scans (it was also used to amplify network
floods). Every run of the installer (and so `oxpanel-update`) stops it,
disables it and masks it (so nothing starts it again by accident). It stays on
when the server uses NFS (an NFS file system is mounted or listed in
`/etc/fstab`, or `nfs-server` is enabled), and with `--keep-rpcbind`
(remembered; when an earlier run had switched it off, it is switched back on).
`--no-keep-rpcbind` switches it off again. `install.sh --check` reports it, and
`--uninstall` leaves it off (and says how to switch it back on).

**This host's public addresses.** `--public-ipv4 ADDR` / `--public-ipv6 ADDR` (or
`public_ipv4=` / `public_ipv6=` in the answers file) write `OXPANEL_PUBLIC_IPV4` /
`OXPANEL_PUBLIC_IPV6` into the installer's block; the engine reports them in
`GetHostInfo` (`public_ipv4=` in `oxpanel-ctl host info`) so that the panel can tell
customers where to point their domains. They are never guessed from the interfaces
(behind NAT those are private); `--dns-ipv4`/`--dns-ipv6` fill them when they are not
given, and without either the engine reports DNS hosting's addresses, else nothing. A
loopback, unspecified or multicast address is refused before anything changes (the
engine would refuse to start with it). A later run that does not mention them keeps them.

#### Switching on an optional feature later

On a host that is already installed, run the installer again with the feature's
options and `--only` naming the stages it needs (one stage, or a comma-separated
list; they run in the usual order, after the preflight checks), so nothing else
is touched. Each command is idempotent: run it again after fixing whatever it
reports; a second run says `changes=0`.

**Where the installer is.** It depends on how the server was installed:

- **Installed from the repository** (the one-line `curl … | sudo bash`): there is
  no `install.sh` in your current folder. The installer came with the engine
  package and lives at **`/usr/share/oxpanel/install.sh`**. Wherever the examples
  below say `sudo ./install.sh`, type `sudo bash /usr/share/oxpanel/install.sh`
  instead. For example, the database browser added later to a server installed
  from the repository:

  ```sh
  sudo bash /usr/share/oxpanel/install.sh --yes --only db-browser --db-browser --db-browser-hostname db.example.net --enable-epel
  ```

  It installs phpMyAdmin, switches the browser on and ends with
  `RESULT: ok changes=N warnings=0 reboot_required=no`; the same command again
  ends with `RESULT: ok changes=0 …`. Email and the other parts already on the
  server stay as they are.
- **Installed from a release folder**: go into that folder (`cd
  oxpanel-0.5.5-release`) and use `sudo ./install.sh` as written.

```sh
# DNS hosting: BIND as oxpanel-dns, port 53 opened. Needs the two name servers,
# the SOA contact and this host's public address (it also becomes the address
# the panel shows customers).
sudo ./install.sh --yes --only dns,firewall --dns --dns-nameservers ns1.example.net,ns2.example.net --dns-contact hostmaster@example.net --dns-ipv4 203.0.113.10

# Email: Postfix, Dovecot, Rspamd, Roundcube; the mail ports opened. EPEL must be allowed.
sudo ./install.sh --yes --only mail,firewall --mail --mail-hostname mail.example.net --enable-epel

# The database browser: phpMyAdmin with single sign-on, under its own name
# (which must resolve to this host for its certificate). EPEL must be allowed.
sudo ./install.sh --yes --only db-browser --db-browser --db-browser-hostname db.example.net --enable-epel

# Disk quotas, homes on ext4: switched on at once, while the host runs (no reboot).
sudo ./install.sh --yes --only quota --quota
# Disk quotas, homes on XFS: the boot setting, then a reboot ...
sudo ./install.sh --yes --only quota --quota --reboot
# ... and after the reboot, the same stage finds them active and finishes.
sudo ./install.sh --yes --only quota --quota

# Login banning: fail2ban from EPEL, the SSH jail (and the mail jails when email is on).
# --ignore-ip: the addresses you administer from (optional).
sudo ./install.sh --yes --only fail2ban --fail2ban --enable-epel --ignore-ip 203.0.113.5

# The public addresses only (the engine is restarted to read them).
sudo ./install.sh --yes --only daemon --public-ipv4 203.0.113.10 --public-ipv6 2001:db8::10
```

With login banning already on, switching email on later needs the mail jails
too: add `fail2ban` to `--only` and `--fail2ban` to the options
(`--only mail,firewall,fail2ban ... --fail2ban`). A run that does not mention a
feature keeps it as it is; `--no-dns`, `--no-mail` switch one off again.

**Login banning with fail2ban (optional).** Guards tenants' SFTP passwords and
every other SSH login against guessing. fail2ban is not in AlmaLinux's own
repositories but in **EPEL** (Extra Packages for Enterprise Linux), a community
repository run by the Fedora project. Enabling it adds a package source dnf will
use from then on, for packages Red Hat and AlmaLinux do not vouch for; OxPanel
installs only `fail2ban-server` (and its firewall and SELinux companions) from it,
but the repository stays enabled so fail2ban receives updates
(`dnf config-manager --set-disabled epel` turns it off again). The installer
therefore asks, and without `--enable-epel` (or `epel=yes`) it refuses to install
fail2ban rather than assume. The jail it writes
(`/etc/fail2ban/jail.d/50-oxpanel-sshd.local`, template
`/usr/share/oxpanel/fail2ban/oxpanel-sshd.local`) reads sshd's messages from the
**journal** (no log file, so nothing to label for SELinux), bans an address for an
hour (longer for repeat offenders, up to a week) after 5 failed logins in 10
minutes, and uses firewalld's rich rules when firewalld is running, nftables
otherwise.

*It must never ban you.* The jail's `ignoreip` always contains loopback and the
address of the session that runs the installer (read from sshd's environment of the
installer's process tree; the installer warns if it cannot tell). Add every other
address you administer the host from with `--ignore-ip 203.0.113.5,198.51.100.0/24`
(or edit the `ignoreip =` line in the jail file and `systemctl reload fail2ban`). An
address on the list is never banned, so keep it short. To lift a ban: `fail2ban-client
set sshd unbanip ADDRESS`; to look: `fail2ban-client status sshd`.

**Disk quotas (optional).** Per-customer disk limits need user quotas on the file
system that holds the homes (§9.1): XFS or ext4. The installer looks at which it is.

*ext4* (the usual single-disk VPS: `/home` on an ext4 root file system): the
quotas are switched on during the run, on the mounted file system, without a
reboot and without stopping anything. The installer installs the package
`quota`, adds `usrjquota=aquota.user,jqfmt=vfsv1` to the file system's line in
`/etc/fstab` (a copy is kept as `/etc/fstab.oxpanel-installer.bak`), remounts it,
counts once what every user owns (`quotacheck`, which reads the whole file system
while it stays in use), gives the quota file its SELinux label and switches quotas
on (`quotaon`); every boot switches them on again. It records
`reboot_required=no` and checks `disk_quota=true` through the engine. It refuses,
and changes nothing, when the file system has no `/etc/fstab` line or when a quota
file it did not create is already there (§9.1).

*XFS*: XFS turns quotas on only at mount time, so the installer must change the
boot configuration and a reboot is unavoidable. It detects which case applies: on the default layout (`/home` on the
root file system) it runs `grubby --update-kernel=ALL --args=rootflags=uquota`; when
the homes are on a file system of their own it adds `uquota` to that file system's
`/etc/fstab` line (a copy is kept as `/etc/fstab.oxpanel-installer.bak`). Nothing is
reformatted or lost. With `--reboot` the installer finishes everything else first
and then reboots; otherwise it prints exactly what remains and records
`reboot_required=yes`:

```
What remains: a reboot, so that disk quotas take effect. Everything else is installed and running.
  1. reboot when it suits you:   sudo systemctl reboot
  2. afterwards run again:       sudo ./install.sh --quota
```

After the reboot run the same command again: it notices that quotas are active,
confirms `disk_quota=true` through the engine and finishes. On a host whose homes
are on neither XFS nor ext4 it says so and changes nothing.

**Installing the panel (optional).** The panel (web interface and panel API) is a
separate, proprietary product with its own RPM, `oxpanel-panel`. A release bundle
that includes it (§11: `make dist PANEL_RPM=…`) installs it by itself; otherwise
`sudo ./install.sh --panel-rpm oxpanel-panel-X.rpm` (`--no-panel` ignores a bundled
one). The `panel` stage installs or upgrades the package and makes sure the
`panelapi` account exists and is a member of group `oxpanel` (§5; the package
creates it with sysusers, the installer repairs it otherwise; `--panel-account` does
only the account). The `panelweb` stage then runs the package's
`oxpanel-panel-setup enable`, starts `oxpanel-panel.service`, creates the first
administrator and checks that the panel answers over HTTPS:

* **Where it is served.** By default on a **port of its own, 8443** (HTTPS, any host
  name or address: `https://<host>:8443/`), so it never competes with customers' sites
  for a name on 443 and the engine's catch-all servers stay as they are; firewalld
  gets `8443/tcp`. `--panel-port N` picks another port (labelled `http_port_t` for
  SELinux if needed). `--panel-hostname panel.example.net` serves it instead under a
  host name of its own on 80/443 (no extra port; the name must point at this host;
  its server block is read before OxPanel's own, so a customer site with the same
  name can never capture it). The block is `/etc/nginx/conf.d/00-oxpanel-panel.conf`,
  outside the engine's directory, so `host reconcile` never reports it.
* **Certificate.** Since engine 0.3.2 the engine obtains a certificate for the
  panel's own name by itself (a *host certificate*, §9.4), once the name points at
  this host: the panel 0.2.2 registers it when it is enabled, and the installer
  starts a certificate run right after (`oxpanel-ctl cert auto run`). The name is
  `--panel-hostname`, else the mail host name (with email), else the host's
  fully-qualified name (`hostname -f`, when it has a dot); in port mode it is passed
  as `--name` to a setup tool that knows the option (an older panel installs as
  before); a name the panel already had before the run is kept (change it with
  `oxpanel-panel-setup enable --port PORT --name NAME`). The installer's last lines say which certificate the panel serves. Until
  the automatic one exists, a self-signed one (`/etc/pki/oxpanel-panel/`) is made at
  install so the panel works at once (browsers warn). Install a real one with
  `oxpanel-panel-setup certificate --cert fullchain.pem --key key.pem` (checked against
  the key and the host name, `nginx -t`, rolled back if refused). In host-name mode
  `/.well-known/acme-challenge/` of the panel's name is served from
  `/var/lib/oxpanel-panel-acme`, so any ACME client works with a webroot, e.g.
  `certbot certonly --webroot -w /var/lib/oxpanel-panel-acme -d panel.example.net`
  with a deploy hook that runs the command above. Which certificate the panel
  serves is the panel's decision (its setup tool, `oxpanel-panel-setup status`): a
  certificate installed with `certificate --cert/--key` from panel 0.2.2 on always
  wins; otherwise the automatic one once it exists; otherwise what was there before
  (one installed by hand with an older panel, or the self-signed one).
  `oxpanel-panel-setup certificate --automatic` returns to the automatic one.
* **The first administrator** (`--panel-admin NAME`, default `admin`) gets a random
  one-time password, **printed at the end of the run and never written to the log**;
  the first sign-in forces a new password and two-factor enrolment. A later run finds
  the administrator and creates nothing. Lost access: `panel-api reset-password` (see
  the panel's README).
* **How it is wired.** The panel API listens on a UNIX socket,
  `/run/oxpanel-panel/panel.sock` (directory `panelapi:nginx 2750`, socket `0660`): only
  Nginx can reach it — not tenants' code, which can reach any loopback TCP port — and no
  process can take its address over while the panel restarts. Nginx adds a secret header
  the panel requires (generated at install; `/etc/oxpanel-panel/secret.env` and the
  root-only `/etc/nginx/oxpanel-panel-proxy.inc`) and the client's address. The panel
  runs as `panelapi` in its own SELinux domain `oxpanel_panel_t` (the package's policy
  module `oxpanel-panel`), the only domain whose socket the web server may connect to.

`--uninstall` removes the panel package (its Nginx block and SELinux module go with it)
and closes its port, but **keeps its database** (`/var/lib/oxpanel-panel`: people,
plans, audit log), configuration and certificate, and says so; a reinstall continues
with them. `--uninstall --purge-panel` deletes them too. The panel needs all
engine scopes, so none are set; for a deployment that wants fewer,
`--panel-scopes read+vhost` writes `OXPANEL_PEER_SCOPES=<panelapi uid>:read+vhost`
in the installer's block of `/etc/oxpanel/daemon.env` (§5). That block, between the
`# BEGIN oxpanel-installer` and `# END oxpanel-installer` lines, is the only part of
the file the installer writes.

**Upgrading** is the same command with a newer RPM beside the script:
`sudo ./install.sh --yes`. Tenants, sites, limits and records survive (§12).
**Uninstalling:** `sudo ./install.sh --uninstall` (§12).

The sections below are the same steps by hand, and the reference for what the
installer does.

### 3.1 From the RPM

Build the package once on any AlmaLinux 9 machine (or in the project's
container image) and install it on the hosting nodes.

**Build the RPM**

```sh
# build host: AlmaLinux 9 with a Rust toolchain
sudo dnf install -y rpm-build systemd-rpm-macros gcc git
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal   # toolchain pinned by rust-toolchain.toml
source ~/.cargo/env

git clone https://github.com/OxServers/oxpanel.git && cd oxpanel
mkdir -p ~/rpmbuild/{SOURCES,SPECS}
git archive --prefix=oxpanel-0.2.0/ -o ~/rpmbuild/SOURCES/oxpanel-daemon-0.2.0.tar.gz HEAD
cp packaging/oxpanel-daemon.spec ~/rpmbuild/SPECS/
rpmbuild -bb ~/rpmbuild/SPECS/oxpanel-daemon.spec
ls ~/rpmbuild/RPMS/x86_64/          # oxpanel-daemon-0.2.0-1.el9.x86_64.rpm (+ debuginfo)
```

**Install on a hosting node**

```sh
sudo dnf install ./oxpanel-daemon-0.2.0-1.el9.x86_64.rpm   # pulls nginx, acl, policycoreutils-python-utils, …
sudo systemctl enable --now nginx
sudo systemctl enable --now oxpanel-daemon
```

The package switches on the SELinux booleans the sites need (§2), and from 0.5.4
also `httpd_can_network_connect`, so customers' PHP may connect out, on every
install and upgrade. To keep customers' PHP off the network on a server installed
from the RPM alone, switch it off and record that choice where the package and the
installer read it:

```sh
sudo setsebool -P httpd_can_network_connect off
sudo mkdir -p /var/lib/oxpanel-installer && echo php_network=no | sudo tee -a /var/lib/oxpanel-installer/choices
```

The package installs:

| Path | Purpose |
|---|---|
| `/usr/sbin/oxpanel-daemon` | the engine |
| `/usr/bin/oxpanel-ctl` | admin CLI |
| `/usr/lib/systemd/system/oxpanel-daemon.service` | hardened unit |
| `/usr/lib/sysusers.d/oxpanel.conf` | creates the `oxpanel` group |
| `/usr/lib/tmpfiles.d/oxpanel.conf` | `/etc/oxpanel` (`root:oxpanel 0750`) |
| `/etc/oxpanel/daemon.env` | configuration (`%config(noreplace)`, `0640`) |
| `/usr/libexec/oxpanel/oxpanel-acme` | ACME client, started by the daemon in a transient unit as `oxpanel-acme` |

### 3.2 From source, on the target host

```sh
sudo dnf module enable -y nodejs:22        # Node.js applications need version 22 or newer
sudo dnf install -y gcc git nginx shadow-utils util-linux acl policycoreutils policycoreutils-python-utils libselinux-utils logrotate tar gzip openssl ca-certificates php-fpm php-cli nodejs npm
# SELinux: sites live under tenant homes, so the web server must be allowed to traverse and read them;
# customers' PHP (the web server's domain) may connect out (updates, payment and mail APIs).
if sudo selinuxenabled; then sudo setsebool -P httpd_enable_homedirs=on httpd_read_user_content=on httpd_unified=on httpd_can_network_connect=on; fi
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal && source ~/.cargo/env

git clone https://github.com/OxServers/oxpanel.git && cd oxpanel
cargo build --release --locked -p oxpanel-daemon -p oxpanel-ctl -p oxpanel-acme

sudo install -m0755 target/release/oxpanel-daemon /usr/sbin/oxpanel-daemon
sudo install -m0755 target/release/oxpanel-ctl    /usr/bin/oxpanel-ctl
sudo install -Dm0755 target/release/oxpanel-acme  /usr/libexec/oxpanel/oxpanel-acme
sudo install -Dm0644 packaging/systemd/oxpanel-daemon.service /etc/systemd/system/oxpanel-daemon.service
sudo install -Dm0644 packaging/sysusers.d/oxpanel.conf        /usr/lib/sysusers.d/oxpanel.conf
sudo install -Dm0644 packaging/tmpfiles.d/oxpanel.conf        /usr/lib/tmpfiles.d/oxpanel.conf
sudo install -Dm0640 packaging/daemon.env                     /etc/oxpanel/daemon.env
sudo install -Dm0644 packaging/logrotate.d/oxpanel            /etc/logrotate.d/oxpanel
sudo install -Dm0644 packaging/selinux/oxpanel.cil            /usr/share/oxpanel/selinux/oxpanel.cil
# SELinux: the domain tenant applications (Node.js, Python) run in, and the label of the ACME challenge directory.
if sudo selinuxenabled; then sudo semodule -i /usr/share/oxpanel/selinux/oxpanel.cil; fi
sudo systemd-sysusers && sudo systemd-tmpfiles --create oxpanel.conf
sudo systemctl daemon-reload
sudo systemctl enable --now nginx oxpanel-daemon
```

This is exactly the sequence the integration test performs
(`tests-integration/run-inside.sh`).

### 3.3 Building without a toolchain on the workstation

The repository ships a container image of the target OS. On any machine with
podman:

```sh
make image      # builds localhost/oxpanel-dev:alma9 (rustup, gcc, nginx, systemd, cargo-deny)
make release    # cargo build --release inside the image
```

The binaries land in the named volume `oxpanel-target`; copy them out with

```sh
podman run --rm --security-opt label=disable -v oxpanel-target:/t:ro -v "$PWD:/out" \
  localhost/oxpanel-dev:alma9 cp /t/release/oxpanel-daemon /t/release/oxpanel-ctl /out/
```

They are built against AlmaLinux 9's glibc and run on any AlmaLinux 9 host.

### 3.4 Verify the installation

```sh
sudo oxpanel-daemon --check-config          # validates config + host prerequisites, exits 0
systemctl status oxpanel-daemon             # active (running), "listening socket=/run/oxpanel/oxpanel.sock"
ls -l /run/oxpanel/oxpanel.sock             # srw-rw---- root oxpanel
sudo oxpanel-ctl tenant list                # empty on a fresh host, exit 0
journalctl -u oxpanel-daemon -n 20          # "preflight selinux=true|false", "listening"
```

### 3.5 Tenant databases (optional): MariaDB

Tenants can have MariaDB databases once a MariaDB server runs on the host.
The daemon talks to it as `root` over the local UNIX socket (root
authenticates through `unix_socket`, the AlmaLinux default, so there is no
administrative password to store). A fresh MariaDB gives every local user an
anonymous account and a shared `test` database; remove them, and keep the
server off the network — tenant database users can only connect locally
anyway (`'user'@'localhost'`), and with `skip-networking` there is no TCP
listener at all (applications connect to `localhost`, i.e. the socket, not
to `127.0.0.1`):

```sh
sudo dnf install -y mariadb-server php-mysqlnd
sudo systemctl enable --now mariadb
# What mysql_secure_installation does, without the prompts: no anonymous
# accounts, no `test` database open to everyone.
sudo mariadb --no-defaults --user=root <<'SQL'
DELETE FROM mysql.global_priv WHERE User='';
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
DROP DATABASE IF EXISTS test;
FLUSH PRIVILEGES;
SQL
printf '[mysqld]\nskip-networking\n' | sudo tee /etc/my.cnf.d/oxpanel-local.cnf >/dev/null
sudo systemctl restart mariadb
sudo oxpanel-ctl host info | grep '^database_engine='   # database_engine=mariadb available=true version=10.5…
```

PHP-FPM instances that were already running load `php-mysqlnd` the next time
they start (`systemctl restart 'oxpanel-php-*'`). Nothing in OxPanel has to be
restarted: availability is checked on every request. If the server stops,
database requests fail with `FAILED_PRECONDITION` and `host reconcile` reports
it; sites keep running.

## 4. Configuration

All configuration is read from the environment at start-up; the unit loads
`/etc/oxpanel/daemon.env`. Every value has a default, so an empty file is
valid. After editing: `sudo systemctl restart oxpanel-daemon`.

| Variable | Default | Meaning |
|---|---|---|
| `OXPANEL_SOCKET_PATH` | `/run/oxpanel/oxpanel.sock` | Listening socket. Its directory is created by systemd (`RuntimeDirectory=oxpanel`). |
| `OXPANEL_SOCKET_GROUP` | `oxpanel` | Group owning the socket (mode `0660`) and implicitly allowed to call the API. Empty = socket is root-only (`0600`). Must exist. |
| `OXPANEL_ALLOWED_UIDS` | *(empty)* | Comma-separated numeric uids allowed to call the API. |
| `OXPANEL_ALLOWED_GIDS` | *(empty)* | Comma-separated numeric gids allowed (primary or supplementary group of the peer's account). The socket group is always included. |
| `OXPANEL_ALLOW_ROOT_PEER` | `true` | Whether uid 0 may call the API regardless of the lists. |
| `OXPANEL_PEER_SCOPES` | *(empty)* | Confine peers to parts of the API: `uid:scope+scope,uid:scope`. Scopes: `read`, `vhost`, `tenant`, `delete`, `all`. See §5. |
| `OXPANEL_UID_MIN` / `OXPANEL_UID_MAX` | `20000` / `29999` | Inclusive uid range for tenants (lowest free id is used). `UID_MIN` must be ≥ 1000. |
| `OXPANEL_HOME_BASE` | `/home` | Tenant homes are `<base>/<username>`. |
| `OXPANEL_STATE_DIR` | `/var/lib/oxpanel` | Records. Created by systemd (`StateDirectory=oxpanel`, `0700`). |
| `OXPANEL_NGINX_CONF_DIR` | `/etc/nginx/oxpanel.d` | One `<domain>.conf` per virtual host. |
| `OXPANEL_NGINX_INCLUDE_FILE` | `/etc/nginx/conf.d/00-oxpanel.conf` | Include stanza (+ catch-all server). Must not be inside the conf dir. |
| `OXPANEL_NGINX_DEFAULT_SERVER` | `true` | Install the catch-all `default_server` (`return 444`). Set `false` only if the host already defines its own default server. |
| `OXPANEL_SYSTEMD_UNIT_DIR` | `/etc/systemd/system` | Where tenant slice units and drop-ins are written. |
| `OXPANEL_NGINX_LOG_DIR` | `/var/log/nginx/oxpanel` | Per-site `<domain>.access.log` / `<domain>.error.log`. If you change it, change `/etc/logrotate.d/oxpanel` too. |
| `OXPANEL_PHP_CONF_DIR` | `/etc/oxpanel-php` | One PHP-FPM configuration per tenant that uses PHP. World-readable (each tenant's FPM reads its own); holds no secrets. |
| `OXPANEL_WEB_USER` | `nginx` | Account the web-server workers run as; receives ACL grants on document roots. Must exist, must not be root, must not be inside the tenant uid range. |
| `OXPANEL_TENANT_GROUP` | `oxpanel-tenants` | Group every tenant is put in; OxPanel's sshd drop-in confines its members to chrooted SFTP. Created by the package; must exist. |
| `OXPANEL_SFTP_PASSWORD_GROUP` | `oxpanel-sftp-password` | Group of the tenants with an SFTP password (the only ones offered password login). Created by the package; must exist. |
| `OXPANEL_SFTP_PASSWORDS` | `true` | Whether tenants may be given SFTP passwords (opt-in per tenant). `false` = keys only (§9). |
| `OXPANEL_SSHD_DROPIN_FILE` | `/etc/ssh/sshd_config.d/60-oxpanel.conf` | The sshd drop-in OxPanel owns; its directory must be included by `sshd_config`. |
| `OXPANEL_SFTP_KEYS_DIR` | `/etc/oxpanel-sftp` | Per-tenant SFTP keys files (root-owned). |
| `OXPANEL_BACKUP_DIR` | `/var/lib/oxpanel-backups` | Backup store: `<dir>/<tenant>/<backup id>/`, root-only. Must not be inside `OXPANEL_HOME_BASE` and must be writable under the unit's `ReadWritePaths` (anything below `/var/lib` is). |
| `OXPANEL_BACKUP_KEEP` | `7` | Complete backups kept per tenant (1–365); older ones are removed when a new one completes. |
| `OXPANEL_DB_TRASH_DAYS` | `30` | Days a deleted database stays in its tenant's trash before it is purged (1–366); checked at start-up and hourly. |
| `OXPANEL_BACKUP_MIN_FREE_BYTES` | `1073741824` | Space that must stay free on the backup file system: a backup that could eat into it is refused, and no archive may grow into it. |
| `OXPANEL_BACKUP_TIMEOUT_SECS` | `21600` | Upper bound for one backup or restore job (≥ 60). |
| `OXPANEL_COMMAND_TIMEOUT_SECS` | `60` | Upper bound for any single external command (`useradd`, `nginx -t`, …). |
| `OXPANEL_TLS_DIR` | `/etc/pki/oxpanel` | Certificates and private keys of sites (root `0700`). |
| `OXPANEL_ACME_DIR` | `/var/lib/oxpanel-acme` | Working directories shared with the ACME client. Created by `tmpfiles.d/oxpanel.conf` and labelled by the SELinux module: change those too if you move it. Must not overlap `OXPANEL_TLS_DIR`. |
| `OXPANEL_ACME_DIRECTORY_URL` | Let's Encrypt production | ACME directory, `https://` only (staging: `https://acme-staging-v02.api.letsencrypt.org/directory`). |
| `OXPANEL_ACME_CA_FILE` | *(system trust store)* | PEM bundle the ACME client trusts for the authority's HTTPS (private/test CA). Must be readable by `oxpanel-acme` and outside `/home` and `/root`. |
| `OXPANEL_ACME_EMAIL` | *(none)* | Contact address registered with the ACME account. |
| `OXPANEL_ACME_EAB_FILE` | *(none)* | External Account Binding for authorities that require it: a root-owned `0600` file with `kid=…` and `hmac_key=…` lines. Passed to the client as a systemd credential. |
| `OXPANEL_AUTO_HTTPS` | `true` | Automatic HTTPS: every site gets a certificate by itself (§6). `false` switches it off for the whole host; single sites opt out with `vhost set --no-auto-https`. |
| `OXPANEL_ACME_RENEW_DAYS` | `30` | Renew ACME certificates this many days (1–60) before expiry; checked 5 minutes after start and every 12 hours. |
| `OXPANEL_TASK_MAX_PER_TENANT` | `20` | Most scheduled tasks one tenant may have (0–1000; 0 = none). |
| `OXPANEL_TASK_MIN_INTERVAL_MINUTES` | `5` | Shortest "every N minutes" interval a task may have (1–1440). |
| `OXPANEL_TASK_MAX_TIMEOUT_SECS` | `3600` | Longest time limit a task may be given (10–86400; a task's own default is 300). |
| `OXPANEL_PHP_MAX_MEMORY_MB` | `1024` | Highest `memory_limit` a site may set (MiB). The tenant's `MemoryMax` is the real ceiling either way. |
| `OXPANEL_PHP_MAX_UPLOAD_MB` | `256` | Highest `upload_max_filesize` and `post_max_size` (MiB). |
| `OXPANEL_PHP_MAX_EXECUTION_SECS` / `OXPANEL_PHP_MAX_INPUT_TIME_SECS` | `300` / `300` | Highest `max_execution_time` / `max_input_time`. |
| `OXPANEL_PHP_MAX_INPUT_VARS` | `10000` | Highest `max_input_vars`. Lowering any maximum takes effect at the next daemon start (sites are re-rendered clamped). |
| `OXPANEL_BACKUP_SCHEDULES` | `true` | Whether the engine starts scheduled backups at all. `false` keeps every schedule but runs none. |
| `OXPANEL_BACKUP_SCHEDULE_DEFAULT` | `off` | Schedule of tenants that have none of their own: `off`, `daily` or `weekly`. **`daily` is recommended for production** (§9). |
| `OXPANEL_BACKUP_WINDOW` | `01-05` | UTC hours (inclusive) in which the engine places backups whose hour nobody chose. |
| `OXPANEL_BACKUP_SCHEDULE_CHECK_SECS` | `300` | How often the scheduler looks for due backups (5–3600); it also looks at start-up. |
| `OXPANEL_LOG` | `info` | `tracing` filter: `info`, `debug`, `oxpanel_daemon=trace`, … |
| `OXPANEL_DRY_RUN` | `false` | Use the in-memory fake OS (development only — see §11). |

Rules enforced at start-up (`--check-config` reports them):

- every path must be absolute, below `/`, without `.`/`..` components, and use
  only `A-Z a-z 0-9 / . _ -` (paths are interpolated into Nginx directives and
  SELinux regular expressions);
- `OXPANEL_NGINX_INCLUDE_FILE` may not live inside `OXPANEL_NGINX_CONF_DIR`;
- `OXPANEL_UID_MIN` ≥ 1000 and ≤ `OXPANEL_UID_MAX`;
- `OXPANEL_BACKUP_DIR` may not live inside `OXPANEL_HOME_BASE`.

Example `/etc/oxpanel/daemon.env` for a node whose panel API runs as user
`panelapi` and whose homes live on a dedicated volume:

```sh
OXPANEL_HOME_BASE=/srv/homes
OXPANEL_UID_MIN=30000
OXPANEL_UID_MAX=39999
OXPANEL_LOG=info
# panelapi is in group oxpanel; nothing else needed for access.
```

## 5. Access control

Who may call the API is decided by the **kernel-reported identity of the
connecting process** (`SO_PEERCRED`), checked against:

1. uid 0, if `OXPANEL_ALLOW_ROOT_PEER=true` (default);
2. `OXPANEL_ALLOWED_UIDS`;
3. the peer's effective gid, or any group of the peer's **account** in the
   account database, matching `OXPANEL_ALLOWED_GIDS` or the socket group.

Point 3 means membership is decided by `/etc/group` (or SSSD), not by the
groups a process happens to carry. A process that merely set supplementary
group `oxpanel` on itself is refused; an account that is a member of `oxpanel`
is accepted even from a process that dropped the group.

**Set up the panel's service account**

```sh
sudo useradd -r -G oxpanel -s /sbin/nologin panelapi
# run the Go panel-api as `panelapi`; it can now open /run/oxpanel/oxpanel.sock
```

**Give an administrator the CLI**

```sh
sudo usermod -aG oxpanel alice     # alice re-logs in, then: oxpanel-ctl tenant list
```

Unauthorised connections are closed before any protocol data is read and are
logged as `rejected connection reason="uid=… gid=… is not in the allow-list"`.

Tenants themselves must never be in the `oxpanel` group.

**Confining a peer to part of the API (scopes)**

Authentication decides *who* may connect; `OXPANEL_PEER_SCOPES` decides *what*
a connected peer may call. A uid that is listed may call only the RPCs in its
scopes; a uid that is not listed (including root) may call everything.

| Scope | RPCs |
|---|---|
| `read` | `GetTenant`, `ListTenants`, `ListVirtualHosts`, `ReadVirtualHostLog`, `GetTenantUsage`, `GetHostInfo`, `Reconcile`, `GetAutoHttpsStatus`, `ListSftpKeys`, `ListDatabases`, `ListDatabaseUsers`, `ListBackups`, `GetJob`, `ListRetainedBackups` |
| `vhost` | `ConfigureVirtualHost`, `RemoveVirtualHost`, `RestartApp`, `InstallAppDependencies`, `InstallCertificate`, `RemoveCertificate`, `RequestCertificate`, `RenewCertificates`, `RunAutoHttps`, `AddSftpKey`, `RemoveSftpKey`, `SetSftpPassword`, `ClearSftpPassword`, `CreateDatabase`, `DeleteDatabase`, `CreateDatabaseUser`, `SetDatabaseUserPassword`, `DeleteDatabaseUser`, `GrantDatabaseAccess`, `RevokeDatabaseAccess` (customers manage their own sites, certificates, SFTP access and databases) |
| `tenant` | `CreateTenant`, `UpdateTenantLimits`, `UpdateTenantOwner`, `SuspendTenant`, `ResumeTenant`, `CreateBackup`, `RestoreBackup`, `RetainBackup` |
| `delete` | `DeleteTenant`, `DeleteBackup`, `RestoreRetainedBackup` (a retained backup of a deleted tenant is reached only with this scope) |

```sh
# The customer-facing tier runs as its own account and can never create,
# resize, suspend or delete a tenant, even if it is fully compromised.
sudo useradd -r -G oxpanel -s /sbin/nologin panelweb
echo "OXPANEL_PEER_SCOPES=$(id -u panelweb):read+vhost" | sudo tee -a /etc/oxpanel/daemon.env
sudo systemctl restart oxpanel-daemon
```

A refused call returns `PERMISSION_DENIED` ("this peer is not permitted to call
DeleteTenant (scope 'delete' required)") and is logged with the peer's uid and
pid. It is refused before input validation and before anything touches the OS.
Scopes limit RPC classes, not objects: which tenant a customer may touch is
still the panel API's decision.

## 6. Using `oxpanel-ctl`

```
oxpanel-ctl [--socket PATH] <command>        # --socket defaults to $OXPANEL_SOCKET_PATH or /run/oxpanel/oxpanel.sock

tenant create <username> [--owner LABEL] [--memory SIZE] [--cpu-weight N] [--io-weight N] [--tasks-max N]
tenant get    <username>
tenant list   [--owner LABEL]
tenant set-limits <username> [--memory SIZE] [--cpu-weight N] [--io-weight N] [--tasks-max N]
tenant set-owner  <username> <LABEL|''>
tenant suspend <username>
tenant resume  <username>
tenant usage   <username>
tenant delete <username> [--remove-home]

host info
host reconcile

vhost set     <domain> --tenant <username> [--root RELATIVE_PATH] [--alias DOMAIN]... [--php]
              [--app node|python [--app-root RELATIVE_PATH] [--app-entry FILE]]
vhost log     <domain> [--error | --app] [--bytes SIZE]
vhost restart-app  <domain>
vhost install-deps <domain>
vhost remove  <domain>
vhost list    [--tenant <username>]

db create     <tenant>_<suffix> --tenant <username> [--engine mariadb]
db list       [--tenant <username>]
db delete     <name>
db user-create <tenant>_<suffix> --tenant <username> [--engine mariadb]   # password: one line on stdin
db user-list  [--tenant <username>]
db user-passwd <name>                                                     # password: one line on stdin
db user-delete <name>
db grant      <user> <database>
db revoke     <user> <database>
```

Sizes accept `k`, `m`, `g`, `t` suffixes (binary units) or plain bytes.
Exit status: `0` success, `1` API error (message on stderr, e.g.
`error: FailedPrecondition: nginx rejected the configuration: …`), `2` usage,
`3` when `host reconcile` found differences, `4` when `vhost install-deps` ran
and the installer failed.

**Examples**

```sh
# A tenant with 512 MiB, a quarter of a CPU's weight and at most 200 tasks
sudo oxpanel-ctl tenant create acme --owner reseller-north --memory 512M --cpu-weight 25 --tasks-max 200
# created=true
# tenant=acme owner=reseller-north uid=20000 gid=20000 home=/home/acme state=TENANT_STATE_READY slice=oxpanel-tenant-acme.slice memory_max=536870912 cpu_weight=25 io_weight=0 tasks_max=200 created_at=1788600162

# Running it again is a no-op
sudo oxpanel-ctl tenant create acme --owner reseller-north --memory 512M --cpu-weight 25 --tasks-max 200
# created=false ...

# A site with an alias; the document root /home/acme/public_html is created for the tenant
sudo oxpanel-ctl vhost set acme.example --tenant acme --alias www.acme.example
# changed=true
# domain=acme.example tenant=acme document_root=public_html aliases=www.acme.example config=/etc/nginx/oxpanel.d/acme.example.conf

# A second site in a sub-directory
sudo oxpanel-ctl vhost set shop.acme.example --tenant acme --root sites/shop

# Everything a reseller owns
sudo oxpanel-ctl tenant list --owner reseller-north

# Resize: set-limits replaces ALL limits, so repeat the ones you want to keep
sudo oxpanel-ctl tenant set-limits acme --memory 1G --cpu-weight 25 --tasks-max 200
# changed=true ...

# Non-payment: every site of the tenant answers 503 until resumed; files are untouched
sudo oxpanel-ctl tenant suspend acme
sudo oxpanel-ctl tenant resume acme

# Move the customer to another reseller
sudo oxpanel-ctl tenant set-owner acme reseller-south

# What is it using right now?
sudo oxpanel-ctl tenant usage acme
# tenant=acme memory_current=0 cpu_usage_nsec=0 tasks_current=0 disk_usage=28672 measured_at=1794571200

# The host, and whether the records still match it
sudo oxpanel-ctl host info
sudo oxpanel-ctl host reconcile        # drifts=0

# A PHP site: the tenant gets its own PHP-FPM, running as the tenant inside its limits
sudo oxpanel-ctl vhost set blog.acme.example --tenant acme --root blog --php
systemctl status oxpanel-php-acme.service
# Switch PHP off again (the pool is removed when no site of the tenant uses it)
sudo oxpanel-ctl vhost set blog.acme.example --tenant acme --root blog

# A Node.js application. It must listen on the socket path it gets in PORT:
#   require('http').createServer(handler).listen(process.env.PORT)
sudo oxpanel-ctl vhost set app.acme.example --tenant acme --app node
#   code goes to /home/acme/apps/app.acme.example/ (entry: app.js), as the tenant
sudo oxpanel-ctl vhost install-deps app.acme.example      # npm install --omit=dev, as the tenant
sudo oxpanel-ctl vhost restart-app  app.acme.example      # after putting new code in place
sudo oxpanel-ctl vhost log app.acme.example --app         # what the application printed

# A Python application in its own virtualenv; static files from apps/api/public
sudo oxpanel-ctl vhost set api.acme.example --tenant acme --app python \
     --app-root apps/api --app-entry main.py --root apps/api/public
sudo oxpanel-ctl vhost install-deps api.acme.example      # pip install -r requirements.txt

# HTTPS with your own certificate (chain: certificate first, then intermediates;
# the key unencrypted). Refused if the key does not match, the certificate has
# expired or does not cover the domain; aliases it does not cover are listed.
sudo oxpanel-ctl cert install acme.example --chain acme.example.chain.pem --key acme.example.key
# domain=acme.example certificate=present source=uploaded ... names=acme.example,www.acme.example uncovered=- ...

# Or from Let's Encrypt (HTTP-01: every name must point at this host, port 80 open).
# Renewed automatically 30 days before expiry; `cert renew` does it now.
sudo oxpanel-ctl cert request acme.example
sudo oxpanel-ctl cert show acme.example

# Automatic HTTPS (on by default) does what other panels call automatic SSL:
# a few seconds after a site is created or gets a new alias, the engine checks
# that each name points here and asks the authority for a certificate covering
# the names that do. Nothing to call; but you can look and nudge:
sudo oxpanel-ctl cert auto status acme.example
# domain=acme.example auto_https=partial covered=acme.example,www.acme.example pending=- skipped=old.acme.example ...
#   skipped name=old.acme.example failures=1 next_attempt=1794560000 reason=the name does not resolve
sudo oxpanel-ctl cert auto run acme.example     # now, ignoring back-off (without a domain: every site)
sudo oxpanel-ctl vhost set acme.example --tenant acme --no-auto-https   # this site: hands off

# Redirect HTTP to HTTPS; HSTS (browsers remember it for a year — only when HTTPS is there to stay)
sudo oxpanel-ctl vhost set acme.example --tenant acme --alias www.acme.example --redirect-https --hsts
sudo oxpanel-ctl cert remove acme.example     # back to HTTP only (redirect and HSTS stop with it)

# SFTP: give the tenant a key (its id_*.pub line). It can then `sftp acme@host`
# — SFTP only, no shell, no forwarding, inside its own home (/home/acme)
sudo oxpanel-ctl sftp add-key acme --key-file acme_laptop.pub --label laptop
# changed=true
# fingerprint=SHA256:… type=ssh-ed25519 label=laptop added_at=1794571200
sudo oxpanel-ctl sftp list-keys acme
sudo oxpanel-ctl sftp remove-key acme SHA256:…    # no new logins with it; sessions continue
sudo oxpanel-ctl sftp remove-key acme SHA256:… --end-sessions   # …and end the tenant's sessions
# Or a password (opt-in per tenant), read from stdin — never as an argument
sudo oxpanel-ctl sftp set-password acme < acme.pw   # password=set
sudo oxpanel-ctl sftp clear-password acme [--end-sessions]

# A disk limit (needs quotas on the host, §9.1): 5 GiB and 200 000 files
sudo oxpanel-ctl tenant set-limits acme --memory 1G --cpu-weight 25 --tasks-max 200 --disk 5G --inodes 200000

# The end of a site's access log, or its error log
sudo oxpanel-ctl vhost log acme.example
sudo oxpanel-ctl vhost log acme.example --error --bytes 64K

# A database for the shop and a user for it (§3.5 first). Names start with
# "<tenant>_"; the password is read from standard input, never an argument.
sudo oxpanel-ctl db create acme_shop --tenant acme
printf '%s\n' "$SHOP_DB_PASSWORD" | sudo oxpanel-ctl db user-create acme_shopapp --tenant acme
sudo oxpanel-ctl db grant acme_shopapp acme_shop
sudo oxpanel-ctl db list --tenant acme        # database=acme_shop tenant=acme engine=mariadb size=…
#   in the application: host "localhost", user "acme_shopapp", database "acme_shop"

# Deleting a database moves it to the tenant's trash (no dump, instant): its
# grants are revoked, the sessions of its users end, the name is free at once.
# It is purged after 30 days (OXPANEL_DB_TRASH_DAYS); the trash does not count
# against the disk limit but is capped (--db-trash, default = the disk limit)
sudo oxpanel-ctl db delete acme_shop          # deleted=true trash_id=t1794571200999 purge_at=1797163200
sudo oxpanel-ctl db trash-list acme
# t1794571200999 acme_shop size=16384 deleted_at=1794571200 purge_at=1797163200 objects=3
# total=16384 cap=5368709120
# Bring it back — always under a NEW name (refused if it exists), with no
# grants: grant it again. Views, triggers, routines and events come back; one
# that cannot be re-created is printed with its reason (and its definition is
# in the API response)
sudo oxpanel-ctl db trash-restore acme t1794571200999 acme_shop2
# restored=acme_shop2
sudo oxpanel-ctl db grant acme_shopapp acme_shop2
# Or empty the trash early: one item, or all of them
sudo oxpanel-ctl db trash-purge acme t1794571200999
sudo oxpanel-ctl db trash-purge acme

# Back up the tenant (home, the engine's records and every database), waiting for the job;
# without --wait it prints the job id at once (`backup job <id>` to look again)
sudo oxpanel-ctl backup create acme --wait
# job=j1794571200123 kind=JOB_KIND_BACKUP tenant=acme backup=b1794571200123 state=JOB_STATE_SUCCEEDED ...
sudo oxpanel-ctl backup list acme
# backup=b1794571200123 tenant=acme state=BACKUP_STATE_READY created_at=1794571200 size=52371 domains=acme.example,shop.acme.example members=db-acme_shop.objects.json:…,db-acme_shop.sql.gz:…,home:home.tar.gz:47101,records:records.json:1112
#   database acme_shop size=16384 dump=db-acme_shop.sql.gz objects=db-acme_shop.objects.json
# Put the files back. You must choose what happens to files that exist now:
# --overwrite replaces them, --keep-existing leaves them and restores only
# what is missing. PHP/apps stop meanwhile; apps get their virtualenv and
# dependencies reinstalled (backups leave node_modules and virtualenvs out).
# --wait exits 5 if the job failed.
sudo oxpanel-ctl backup restore acme b1794571200123 --keep-existing --wait
# restored_entries=12 skipped_entries=40
# site=app.acme.example dependencies_ok=true detail=dependencies reinstalled from package.json
# A database comes back separately from the files, always into a NEW name
# (never over an existing database), without grants
sudo oxpanel-ctl backup restore-db acme b1794571200123 acme_shop acme_shopold --wait
# Download one file of a complete backup (a member of `backup list`, or
# manifest.json), 1 MiB per request; the file is created, never overwritten.
# Compare it with the manifest: the SHA-256 is listed there.
sudo oxpanel-ctl backup download acme b1794571200123 home.tar.gz -o /root/acme-home.tar.gz
# bytes=47101
sudo oxpanel-ctl backup download acme b1794571200123 manifest.json | grep sha256
sudo oxpanel-ctl backup delete acme b1794571200123

# Back the tenant up every night by itself (the engine does it, also while the
# panel is down): at 03:MM UTC, the minute chosen by the engine to spread tenants.
# Without --hour the engine picks an hour in OXPANEL_BACKUP_WINDOW.
sudo oxpanel-ctl backup-schedule set acme daily --hour 3
# tenant=acme frequency=daily host_default=false at=03:17UTC weekday=thu(assigned) next_run=1794649020 last_run=0 last_job=- last_result=none enabled_on_host=true
sudo oxpanel-ctl backup-schedule set acme weekly --weekday sun   # or off, or default (the host's)
sudo oxpanel-ctl backup-schedule show acme                       # next run, last result and why

# Scheduled tasks (cron jobs): a script of the tenant's, run as the tenant in its
# limits and sandbox, with a time limit (default 300 s), never twice at once.
# Schedules: "every 15m", "every 2h at :30", "hourly at :05", "daily 03:30",
# "weekly sun 03:30", "monthly 1 03:30" (--tz Europe/Berlin; default UTC).
sudo oxpanel-ctl task set acme wp-cron --url https://acme.example/wp-cron.php --schedule 'every 15m'
sudo oxpanel-ctl task set acme report --php scripts/report.php --arg --full --schedule 'daily 03:30' --tz Europe/Berlin --timeout 600
sudo oxpanel-ctl task set acme sync --python apps/api/sync.py --venv apps/api/.venv --schedule 'every 2h at :10'
sudo oxpanel-ctl task list acme     # last start/end, result (success, exit-code, timeout…), exit status, next run
sudo oxpanel-ctl task run acme report && sudo oxpanel-ctl task log acme report
sudo oxpanel-ctl task delete acme sync

# PHP settings of one site (only these exist; no options = PHP's defaults again).
# The site gets its own PHP pool; Nginx's upload size and timeouts follow.
sudo oxpanel-ctl php set acme.example --memory-limit 256M --upload-max 64M --max-execution-time 120 --timezone Europe/Berlin
# A plan's caps for the tenant (0 / absent = the host maximum)
sudo oxpanel-ctl php limits acme --memory-limit 512M --upload-max 128M

# A final backup kept for 6 months (or --retain-days 1-366) after the
# deletion, then removed automatically
sudo oxpanel-ctl backup create acme --retain-months 6 --wait
sudo oxpanel-ctl backup list-retained
# backup=b1794571300456 tenant=acme state=BACKUP_STATE_READY created_at=... retain_until=1810349000 ...
# After the deletion it is listed with tenant_deleted=true; a new tenant named
# acme never sees it. The customer came back as acme2: restore it there
sudo oxpanel-ctl backup restore-retained b1794571300456 --from acme --to acme2 --overwrite --wait
sudo oxpanel-ctl backup restore-retained-db b1794571300456 --from acme --to acme2 acme_shop acme2_shop --wait
# ...or drop it early
sudo oxpanel-ctl backup delete acme b1794571300456 --tenant-deleted

# The file manager: everything runs AS THE TENANT, beneath its home (a symlink
# out of the home is never followed). Paths are relative to the home.
sudo oxpanel-ctl files ls acme public_html
# dir 0755 4096 1794571500 css
# file 0644 5120 1794571400 index.php
# link 0777 11 1794571400 pw -> /etc/passwd (outside-home)
# total=3 truncated=false
sudo oxpanel-ctl files cat acme public_html/index.php        # 1 MiB per request, any size
echo '<?php phpinfo();' | sudo oxpanel-ctl files write acme public_html/info.php   # editor save, ≤ 192 KiB
sudo oxpanel-ctl files put acme ./site.zip site.zip          # chunked upload, SHA-256 checked
sudo oxpanel-ctl files get acme public_html/index.php ./index.php
sudo oxpanel-ctl files mkdir acme public_html/img --parents
sudo oxpanel-ctl files mv acme public_html/info.php public_html/old/info.php
sudo oxpanel-ctl files chmod acme public_html/.env --private  # 0600: the web server cannot read it
sudo oxpanel-ctl files chmod acme public_html/old --web       # 0755
sudo oxpanel-ctl files find acme "" config                     # names containing "config"
sudo oxpanel-ctl files du acme public_html
# Long operations are jobs (one per tenant); --wait follows them (exit 5 if FAILED)
sudo oxpanel-ctl files extract acme site.zip public_html --wait
# ...skipped '../../etc/cron.d/x': its name contains '..'
# job=f1794571600123 kind=FILE_JOB_KIND_EXTRACT tenant=acme state=JOB_STATE_SUCCEEDED entries=212 bytes=4022113 skipped=1 ...
sudo oxpanel-ctl files compress acme "" backup-site.tar.gz public_html --format tar-gz --wait
sudo oxpanel-ctl files cp acme public_html/old public_html/img --wait
sudo oxpanel-ctl files rm acme public_html/old backup-site.tar.gz --wait
sudo oxpanel-ctl files jobs acme

# Closing a customer's account in one go: sites, certificates, PHP and
# applications, SFTP access, databases, users and the database trash (dropped
# at once), backups that are not retained, the account and its home. The name
# must be given twice; with --final-backup-days a backup of files and
# databases is taken first and kept that long (1-366 days) — nothing is
# deleted unless it completes. A job: --wait follows it (exit 5 if it failed);
# if the daemon stops meanwhile it continues at start-up, and repeating the
# command completes a deletion that stopped half-way.
sudo oxpanel-ctl tenant delete acme --cascade --confirm acme --final-backup-days 90 --wait

# Without --cascade, deleting a tenant is refused while it still has sites,
# databases, users, trash, backups that are not retained, or a running backup,
# restore or file job:
sudo oxpanel-ctl db user-delete acme_shopapp
sudo oxpanel-ctl db delete acme_shop          # to the trash
sudo oxpanel-ctl db trash-purge acme          # and gone
sudo oxpanel-ctl vhost remove shop.acme.example
sudo oxpanel-ctl vhost remove acme.example
for id in $(sudo oxpanel-ctl backup list acme | sed -n 's/^backup=\([^ ]*\).*/\1/p'); do sudo oxpanel-ctl backup delete acme "$id"; done
sudo oxpanel-ctl tenant delete acme --remove-home
```

Limits: `--memory` is `0` (unlimited) or ≥ 16 MiB; `--cpu-weight` and
`--io-weight` are `0` (systemd default, 100) or 1–10000; `--tasks-max` is `0`
(default) or ≥ 1; `--disk` is `0` (unlimited) or ≥ 1 MiB and `--inodes` `0` or
≥ 100 (both kernel quotas, refused on a host without them). Names: user names `^[a-z][a-z0-9_-]{2,31}$` (reserved system
names refused); domains lower-case ASCII labels (punycode `xn--` allowed, no
wildcards, no IP literals); `--root` is relative, with components made of
`A-Z a-z 0-9 . _ -` only; `--owner` is `^[a-z0-9][a-z0-9_.-]{0,63}$`.
File-manager paths are relative to the home (no leading `/`, no `.` or `..`,
at most 3072 bytes and 64 components); names it creates must be visible text
(no newline, control or invisible characters, no leading or trailing space).
Its bounds are set with `OXPANEL_FILES_UPLOAD_MAX_BYTES` (4 GiB),
`OXPANEL_FILES_JOB_MAX_BYTES` (8 GiB), `OXPANEL_FILES_EXTRACT_MAX_RATIO`
(200), `OXPANEL_FILES_EXTRACT_MAX_ENTRIES` (100000),
`OXPANEL_FILES_LIST_MAX_ENTRIES` (100000), `OXPANEL_FILES_WALK_MAX_ENTRIES`
(200000) and `OXPANEL_FILES_JOB_TIMEOUT_SECS` (7200); see
`docs/superpowers/specs/2026-11-14-files-design.md`.
Database and database-user names are `<tenant>_<suffix>` with a suffix of 1–24
characters `a-z 0-9` (so `acme_shop_wp` belongs to tenant `acme_shop`, never to
`acme`); passwords are 8–128 characters without control characters.

**Uploading content:** give the tenant an SFTP key (`sftp add-key`); the
tenant (or its developer) uploads with any SFTP client and lands in its home,
`/home/<tenant>`. Files uploaded that way belong to the tenant and inherit the
default ACL and SELinux label, so Nginx serves them and PHP and applications
can use them without further steps. As root, put files in place as the tenant
so ownership stays correct, e.g.
`sudo setpriv --reuid=acme --regid=acme --clear-groups -- cp -r site/. /home/acme/public_html/`.

## 7. Using the gRPC API from the panel

The contract is `proto/oxpanel/v1/panel.proto` (package `oxpanel.v1`, service
`OxPanelEngine`). Generate a Go client with the standard tooling:

```sh
protoc -I proto --go_out=. --go-grpc_out=. proto/oxpanel/v1/panel.proto
```

Connect over the socket (no TLS; identity is the process's uid/gid):

```go
conn, err := grpc.NewClient("unix:///run/oxpanel/oxpanel.sock",
    grpc.WithTransportCredentials(insecure.NewCredentials()))
client := oxpanelv1.NewOxPanelEngineClient(conn)

resp, err := client.CreateTenant(ctx, &oxpanelv1.CreateTenantRequest{
    Username: "acme", Owner: "reseller-north",
    Limits: &oxpanelv1.ResourceLimits{MemoryMaxBytes: 512 << 20, CpuWeight: 25},
})
```

**Semantics to build on**

| RPC | Idempotency | Notable errors |
|---|---|---|
| `CreateTenant` | identical spec → `created=false`; different spec → `ALREADY_EXISTS`; interrupted → resumed | `INVALID_ARGUMENT` (validation), `FAILED_PRECONDITION` (name belongs to an unmanaged account, or tenant is being deleted), `RESOURCE_EXHAUSTED` (uid range full) |
| `GetTenant` / `ListTenants` | read-only | `NOT_FOUND` |
| `DeleteTenant` | `deleted=false` if absent | `FAILED_PRECONDITION` (still owns virtual hosts, or unmanaged account) |
| `ConfigureVirtualHost` | identical config → `created=false` | `NOT_FOUND` (tenant), `FAILED_PRECONDITION` (name owned by another tenant; tenant not ready; `php=true` but PHP is not installed; **`nginx -t` rejected the result — message contains the nginx output**) |
| `RemoveVirtualHost` | `removed=false` if absent | `FAILED_PRECONDITION` (config invalid after removal — operator attention) |
| `UpdateTenantLimits` | same limits → `changed=false` (unit files are still re-applied, completing an interrupted attempt) | `NOT_FOUND`, `FAILED_PRECONDITION` (tenant not ready), `INVALID_ARGUMENT`. The limits are a full replacement, not a patch |
| `UpdateTenantOwner` | same owner → `changed=false` | `NOT_FOUND`, `FAILED_PRECONDITION`, `INVALID_ARGUMENT` |
| `SuspendTenant` / `ResumeTenant` | already in that state → `changed=false` | `NOT_FOUND`, `FAILED_PRECONDITION` (tenant not ready; `nginx -t` rejected — all files restored, state unchanged) |
| `GetTenantUsage` / `GetHostInfo` | read-only measurements | `NOT_FOUND`; usage runs `du` on the home, so cache it in the panel rather than polling per page view |
| `RestartApp` | restarts every time | `NOT_FOUND`, `FAILED_PRECONDITION` (the site runs no application; tenant suspended) |
| `InstallAppDependencies` | re-runs the installer; **not** under the mutation lock (it can take minutes), other RPCs proceed meanwhile | returns `succeeded=false` plus the installer output when npm/pip fails — show it to the site owner. `FAILED_PRECONDITION` as for `RestartApp`. Allow up to 5 minutes |
| `ReadVirtualHostLog` | read-only; at most 128 KiB of whole lines from the end of the current file | `NOT_FOUND` (no such site). Log lines contain visitor IP addresses: show a site's log only to its owner |
| `Reconcile` | read-only; waits for the mutation lock | — (an empty `drifts` list means records and OS agree) |
| `CreateDatabase` / `CreateDatabaseUser` | existing → `created=false` (a user's password is **not** changed by a repeat; use `SetDatabaseUserPassword`); interrupted → completed | `INVALID_ARGUMENT` (name not `<tenant>_<suffix>`, password length), `FAILED_PRECONDITION` (MariaDB not installed/running; the name exists on the server but OxPanel did not create it; a hand-written grant pattern would expose the new database), `RESOURCE_EXHAUSTED` (per-tenant cap), `NOT_FOUND` (tenant) |
| `SetDatabaseUserPassword` | sets it every time; re-creates an account that disappeared, with its grants | `NOT_FOUND` (no such user), `FAILED_PRECONDITION` |
| `DeleteDatabase` / `DeleteDatabaseUser` | `deleted=false` if OxPanel has no such object (it never drops one it did not create) | `FAILED_PRECONDITION` (MariaDB unavailable) |
| `GrantDatabaseAccess` / `RevokeDatabaseAccess` | already so → `changed=false`; a grant is re-applied every time (heals a hand-made revoke) | `INVALID_ARGUMENT` (user and database of different tenants), `NOT_FOUND` |
| `ListDatabases` / `ListDatabaseUsers` | read-only; sizes are `0` while MariaDB is down | — |
| any | | `PERMISSION_DENIED` (peer not allowed, or its scopes do not cover the RPC — §5), `DEADLINE_EXCEEDED` (a system command hit `OXPANEL_COMMAND_TIMEOUT_SECS`), `INTERNAL` (redacted; see the journal) |

Guidance for the three panels (root / reseller / customer): the engine is
role-agnostic and authorises the *panel process*, not end users. Enforce in the
panel that a customer only reaches `ConfigureVirtualHost`/`RemoveVirtualHost`
for their own tenant, and a reseller only tenants carrying their `owner`
label; do not forward raw `nginx -t` text to customers.

**Reload timing:** `ConfigureVirtualHost` returns after `nginx -t` succeeded
and the reload was *requested*. Nginx replaces workers asynchronously, so a
request in the next few milliseconds may still hit an old worker. If the panel
needs to confirm a site is live, poll it.

## 8. What the engine puts on disk

| Path | Owner / mode | Content |
|---|---|---|
| `/var/lib/oxpanel/tenants/<username>.json` | `root 0600` | tenant record: uid, gid, home, limits, slice unit, owner, `state` (`provisioning` / `ready` / `deleting`), created time |
| `/var/lib/oxpanel/vhosts/<domain>.json` | `root 0600` | vhost record: tenant, document root, aliases, config path |
| `/home/<username>` | `<t>:<t> 0700` + ACL `user:nginx:--x` | tenant home (`stat` shows `0710` because the ACL mask occupies the group bits; the real group/other entries are `---`) |
| `/home/<username>/<document_root>` | `<t>:<t>` + ACL `user:nginx:r-x`, default ACL | web content |
| `/etc/systemd/system/oxpanel-tenant-<name>.slice` | `root 0644` | tenant slice with limits (`-` in names escaped as `\x2d`) |
| `/etc/systemd/system/user-<uid>.slice.d/50-oxpanel.conf` | `root 0644` | the same limits for login sessions |
| `/etc/nginx/conf.d/00-oxpanel.conf` | `root 0644` | `include /etc/nginx/oxpanel.d/*.conf;` + catch-all default server |
| `/etc/nginx/oxpanel.d/<domain>.conf` | `root 0644` | the server block |
| `/var/log/nginx/oxpanel/<domain>.{access,error}.log` | directory `root 0750` | per-site logs; rotated by `/etc/logrotate.d/oxpanel`, removed with the site |
| `/etc/oxpanel-php/<username>.conf` | `root 0644` | PHP-FPM configuration of a tenant with a PHP-enabled site |
| `/etc/systemd/system/oxpanel-php-<name>.service` | `root 0644` | that tenant's PHP-FPM unit (`User=<tenant>`, in the tenant slice) |
| `/run/oxpanel-php/<username>/php.sock` | `<t>:<t>` + ACL `user:nginx:rw-` | socket Nginx passes PHP requests to |
| `/home/<username>/<app root>` | `<t>:<t>`, no web-server ACL | application code (default `apps/<domain>`); Python apps also `.venv/` |
| `/etc/systemd/system/oxpanel-app-<domain>.service` | `root 0644` | the application's unit (`User=<tenant>`, in the tenant slice) |
| `/run/oxpanel-app/<domain>/app.sock` | directory `<t>:<t> 0750` + ACL `user:nginx:--x` | socket Nginx proxies to; created by the application |
| `/usr/share/oxpanel/selinux/oxpanel.cil` | `root 0644` | SELinux module: the `oxpanel_app_t` domain and the socket-directory label |
| `/run/oxpanel/oxpanel.sock` | `root:oxpanel 0660` | API socket |
| `/etc/pki/oxpanel/<domain>.crt`, `.key` | directory `root 0700`; key `0600` | a site's certificate chain (also kept in its record) and private key (only here) |
| `/var/lib/oxpanel-acme/{account,challenges,issued}` | `oxpanel-acme` | the ACME client's account key (`0700`), HTTP-01 tokens (served by Nginx; SELinux `httpd_sys_content_t`), issued chains |
| `/var/lib/oxpanel-acme/csr` | `root 0755` | signing requests the daemon hands to the client (public) |
| `/etc/ssh/sshd_config.d/60-oxpanel.conf` | `root 0600` | `Match Group oxpanel-tenants`: SFTP only, chroot, keys from `/etc/oxpanel-sftp`, no forwarding; applies to tenants only |
| `/etc/oxpanel-sftp/<username>` | `root 0640` + ACL `user:<t>:r--`, directory `0711` | the tenant's SFTP keys (each line `restrict …`); absent while suspended |
| `/var/lib/oxpanel/sftp/<username>/` | `root 0755` | SFTP chroot; contains only `home/<username>`, the tenant's home bind-mounted |
| `/etc/systemd/system/var-lib-oxpanel-sftp-<name>-home-<name>.mount` | `root 0644` | that bind mount (enabled, so it returns after a reboot) |
| group `oxpanel-tenants` | | every tenant account is a member; grants no file access |
| group `oxpanel-sftp-password` | | tenants with an SFTP password; the password itself only as the hash in `/etc/shadow` (the record has a flag) |
| user quota of the tenant's uid (XFS or ext4) | | the disk and inode limit (`xfs_quota -x -c 'report -u -n -b -i' /`; on ext4 `xfs_quota -f -x …`) |
| `/var/lib/oxpanel/databases/<name>.json` | `root 0600` | database record: tenant, engine, `state`, created time |
| `/var/lib/oxpanel/db-users/<name>.json` | `root 0600` | database-user record: tenant, engine, connection limit, granted databases, `state`. **No password and no hash** |
| MariaDB | | databases `<tenant>_<suffix>` (utf8mb4) and accounts `'<tenant>_<suffix>'@'localhost'`; data lives in `/var/lib/mysql`, which OxPanel's backups of `/var/lib/oxpanel` do not include |
| `/var/lib/oxpanel/backups/<id>.json`, `/var/lib/oxpanel/jobs/<id>.json` | `root 0600` | backup records (members, sizes, SHA-256) and backup/restore job records |
| `/var/lib/oxpanel-backups/<tenant>/<id>/` | `root 0700`, files `0600` | one backup: `home.tar.gz`, `records.json`, `manifest.json` (written last; a directory without it is not a backup) |
| `oxpanel-job-<id>.service` | transient | a running backup or restore (in the tenant's slice); gone once the daemon has recorded its result |
| `/var/lib/oxpanel/tasks/<tenant>.<name>.json` | `root 0600` | scheduled task record: what it runs, schedule, time zone, time limit, on/off |
| `/etc/systemd/system/oxpanel-task-<tenant>-<name>.{service,timer}` | `root 0644` | the task's oneshot service (`User=<tenant>`, in the tenant slice) and its timer (enabled into `timers.target`) |
| `/var/lib/oxpanel/backup-schedules/<tenant>.json` | `root 0600` | a tenant's backup schedule and the scheduler's state (last slot, run, job, result) |
| `/var/lib/oxpanel/apps/{installations,jobs}/<id>.json` | `root 0600` | one-click apps: installations (site, folder, database, administrator name, the names placed) and their jobs (step, code, what was created); `jobs/<id>.{request,php}` exist only while a step runs (they hold secrets) |
| `/var/lib/oxpanel-apps/download/` | `oxpanel-apps 0700` | what the download unit wrote, removed once verified |
| `/var/lib/oxpanel-apps/verified/<sha1>.tar.gz` | `root 0644` | verified releases (public software), read by the customers' unpack units |
| `/run/oxpanel-php/<username>/<domain>.sock` | `<t>:<t>` + ACL `user:nginx:rw-` | the own pool of a site with PHP settings (the pool section is in the tenant's `/etc/oxpanel-php/<username>.conf`) |
| SELinux hosts | | `semanage fcontext` equivalence `<docroot> = /usr/share/nginx/html` (labels the tree `httpd_sys_content_t`; a plain rule would be overridden by `file_contexts.homedirs`) |
| `/var/lib/oxpanel/dns-zones/<zone>.json` | `root 0600` | DNS zone record: tenant, serial, the tenant's records, DNSSEC on/off |
| `/etc/named/oxpanel/` | `root:named 0750`, files `0640` | OxPanel's BIND configuration (`named.conf`, `zones.conf`, `rndc.conf`) and keys (`rndc.key`, `transfer.key` — secrets) |
| `/var/lib/oxpanel-dns/{zones,keys,data}` | `root:named 0750`; keys `named 0700` | zone files (and the server's signed copies), DNSSEC keys (private halves `named 0600`), the server's working directory; SELinux `named_cache_t` |
| `/etc/nginx/oxpanel-auth/<domain>/<hash>.htpasswd` | directories `root:nginx 0750`, files `root:nginx 0640` | password files of a site's protected folders (`user:$2y$…` bcrypt hashes; engine 0.4.0) |
| `/home/<username>/.oxpanel/error-pages/<domain>/<code>.html` | `<t>:<t>` + ACL `user:nginx:r-x` (+ default) on the site's directory | a site's custom error pages, written as the account; SELinux equivalence to `/usr/share/nginx/html` per site |

Records are the source of truth for *what OxPanel owns*. Back up
`/var/lib/oxpanel` together with `/home` and `/etc/nginx/oxpanel.d`. The
engine's own per-tenant backups (§9) live on the same host: copy
`/var/lib/oxpanel-backups` off the host if they are to survive losing it.

## 9. Day-2 operations

**Logs**

```sh
journalctl -u oxpanel-daemon -f                 # every request logs rpc, peer uid/pid, arguments, outcome
OXPANEL_LOG=debug                                # in daemon.env: also logs every executed command line
```

**Health**

```sh
systemctl is-active oxpanel-daemon && sudo oxpanel-ctl tenant list >/dev/null && echo OK
```

**Inspect a tenant's limits as systemd sees them**

```sh
systemctl show -p MemoryMax,CPUWeight,TasksMax oxpanel-tenant-acme.slice
```

**Adjusting limits** — `oxpanel-ctl tenant set-limits` (`UpdateTenantLimits`).
The limits given replace the old set entirely and are live as soon as the call
returns. Afterwards a `CreateTenant` replay must carry the *new* limits to be
treated as idempotent. Never edit the unit files by hand: the next change
overwrites them, and `host reconcile` reports the edit as drift.

**Suspending a tenant** — `tenant suspend` / `tenant resume`. Suspension is a
web-serving state: sites answer `503` with `Retry-After: 3600`. The account,
files and limits are unchanged, and `tenant get` shows `suspended=true`.

**Scheduled backups** — the engine starts them itself (`backup-schedule
set`), daily or weekly at a UTC hour and an engine-chosen minute, also while
the panel is down; tenants without their own choice follow
`OXPANEL_BACKUP_SCHEDULE_DEFAULT`, which is `off` as shipped — set it to
`daily` on a production host. They are ordinary backups: the same limits
(one job per tenant, 4 on the host, the free-space reserve) and the same
keep-count, so a series of nightly backups replaces itself; `backup retain`
the one to keep longer. Suspended tenants are backed up too. After the host
was off, the most recent missed slot runs once at start-up. `backup-schedule
show` tells the last result: `failed` with the reason (the next night runs
anyway), `deferred` when the job limit was reached (tried again every check).

**Scheduled tasks** — `task set` writes a oneshot service and a timer per
task (`oxpanel-task-<tenant>-<name>.{service,timer}`); `systemctl
list-timers 'oxpanel-task-*'` shows them all. A task runs as the tenant in its
slice (it counts against the tenant's memory and task limits), in the same
sandbox and SELinux domain as an application, and is killed with everything
it started at its time limit. PHP tasks need `php-cli` (the RPM recommends
it; `host info` shows `php_cli=true`) and use the CLI's `php.ini` — the
per-site PHP settings below apply to the web, not to tasks. Missed runs (the
host was off) are not caught up. Last-run facts come from systemd and start
empty after a reboot; the output stays in the journal (`task log`).

**PHP settings per site** — `php set` changes `memory_limit`,
`upload_max_filesize`, `post_max_size`, `max_execution_time`,
`max_input_time`, `max_input_vars`, `display_errors` and `date.timezone`
for one site, within the host maxima (`OXPANEL_PHP_MAX_*`) and the tenant's
caps (`php limits`). The site gets a pool of its own inside the tenant's FPM
instance, so one site's settings never reach another. They are the defaults
a script starts with, not a security boundary: a script may raise
`memory_limit` with `ini_set` as on any PHP host, and the tenant's
`MemoryMax` is the real limit. `max_execution_time` counts CPU time: a script
waiting on a database or the network is not cut by it (Nginx's FastCGI timeout,
execution time + 30 s, still applies).

**PHP** — needs the `php-fpm` package (the RPM recommends it; `host info` shows
`php=true`). OxPanel uses the PHP version the host has installed; to change it,
switch the AppStream module (`dnf module switch-to php:8.3`) and restart the
pools (`systemctl restart 'oxpanel-php-*'`). Install extensions with dnf
(`php-mysqlnd`, `php-gd`, …) and restart the pools the same way. A tenant's PHP
errors go to the journal: `journalctl -u oxpanel-php-<name>`.

The `php-fpm` package also ships a *shared* pool (`php-fpm.service`, running as
`apache`) and makes Nginx start it. OxPanel never uses it — every tenant has
its own instance — so on a hosting node switch it off:
`sudo systemctl mask --now php-fpm.service`.

**Node.js and Python applications** — need `nodejs` and `npm` (the RPM
recommends them; Python 3 is part of the system); `host info` shows
`node=true node_version=22.x python=true`. **Node.js 22 is the minimum.**
AlmaLinux 9 installs Node.js 16 by default, which is past its end of life, so
enable a current stream first
(`sudo dnf module enable nodejs:22 && sudo dnf install nodejs npm`; on a host
that already has an older one: `sudo dnf module switch-to nodejs:22`). With an
older version installed, `host info` shows `node=false` with the version found,
and enabling a Node.js application is refused. After
changing the Node.js or Python version, restart the applications
(`systemctl restart 'oxpanel-app-*'`).

What an application must do: **listen on the UNIX socket path in `PORT`**
(also in `OXPANEL_SOCKET`). It cannot listen on a TCP port for visitors;
that is what keeps tenants from reaching each other's applications.

```js
// Node.js (Express: app.listen(process.env.PORT) is the same thing)
require('http').createServer((req, res) => res.end('hello')).listen(process.env.PORT);
```
```python
# Python with gunicorn installed through requirements.txt — main.py:
import os, sys
os.execv(os.path.join(sys.prefix, 'bin', 'gunicorn'),
         ['gunicorn', '--bind', 'unix:' + os.environ['PORT'], 'myapp.wsgi:application'])
```

The application runs with `NODE_ENV=production`, the application directory as
its working directory, the tenant's home as `HOME`, and a private `/tmp`. If a
site answers **502**, the application is not listening: `vhost log <domain>
--app` shows why (a crash loop stops after five quick failures;
`vhost restart-app` starts it again). Tenants upload code over SFTP (or you
put it in place as the tenant, as for static content).

**Checking for drift** — `oxpanel-ctl host reconcile` compares every record
with the accounts, homes, unit files and Nginx files, and prints one line per
difference (`kind=… subject=… detail=…`); exit status `3` means drift, so it
drops straight into a cron job or monitoring check. It never repairs anything.
What to do with each finding:

| Kind | Meaning | Fix |
|---|---|---|
| `TENANT_INCOMPLETE` | A create or delete was interrupted. | Repeat the same `tenant create` / `tenant delete`. |
| `TENANT_ACCOUNT_MISSING` / `_MISMATCH` | The account was removed or changed outside OxPanel. | See "Recovering a stuck tenant" below. |
| `TENANT_HOME_INVALID` | Home missing, not a directory, wrong owner, or open to others. | Restore it; `chown`/`chmod 0700`. |
| `TENANT_UNIT_DRIFT` | A slice unit or drop-in was edited or removed. | `tenant set-limits` with the recorded limits rewrites both. |
| `VHOST_CONFIG_DRIFT` | A site's Nginx file was edited or removed. | Repeat `vhost set` for the domain. |
| `VHOST_TENANT_MISSING` | A site record names a tenant without a record. | `vhost remove` the domain. |
| `PHP_POOL_DRIFT` | A tenant's PHP-FPM configuration or unit was edited or removed. | Repeat `vhost set … --php` for one of the tenant's PHP sites. |
| `APP_UNIT_DRIFT` | An application's unit was edited or removed. | Repeat `vhost set … --app …` for the site. |
| `ORPHAN_APP_UNIT` | An application unit no site accounts for. | Inspect and remove by hand. |
| `ORPHAN_PHP_POOL` | A PHP-FPM file no PHP-enabled site accounts for. | Inspect and remove by hand. |
| `SFTP_ACCESS_DRIFT` | A tenant's SFTP keys file or mount unit was edited or removed, a keys file exists while it is suspended, or the account left the `oxpanel-tenants` group. | Repeat `sftp add-key` with one of its keys (or restart the daemon). |
| `ORPHAN_SFTP_ACCESS` | A keys file, mount unit or chroot directory no tenant with keys accounts for. | Inspect and remove by hand (`systemctl disable --now` the mount unit first). |
| `SSHD_CONFIG_DRIFT` | `/etc/ssh/sshd_config.d/60-oxpanel.conf` was edited or removed: tenants may not be confined. | Restart the daemon (it rewrites and validates the file). |
| `DISK_QUOTA_DRIFT` | The kernel's quota for a tenant differs from its recorded limit, or the host no longer enforces quotas. | Repeat `tenant set-limits` with the recorded limits; for the second case see §9.1. |
| `ORPHAN_NGINX_CONFIG` / `ORPHAN_SLICE_UNIT` | A file in OxPanel's directories that no record accounts for. | Inspect and remove by hand; OxPanel will not touch what it did not record. |
| `DATABASE_MISSING` | A recorded database is gone from the server, its record is half-created/half-deleted, or MariaDB cannot be asked at all (subject `mariadb`). | Repeat `db create` (re-creates it **empty**) or `db delete`; start MariaDB. |
| `DATABASE_USER_MISSING` | A recorded database user is gone from the server, or its record is interrupted. | `db user-passwd` re-creates the account with its recorded grants; or repeat `db user-create` / `db user-delete`. |
| `DATABASE_PRIVILEGE_DRIFT` | A database user holds more or less than its record says (a global privilege, a grant on another database, `GRANT OPTION`, an edited connection limit, a lock that does not match the tenant's suspension), or an account OxPanel does not manage can reach a managed database. | Remove what was added by hand (`REVOKE …`); `db revoke` + `db grant` restores OxPanel's own grant. |
| `ORPHAN_DATABASE_OBJECT` | A database or account on the server carries a tenant's prefix (`<tenant>_`) but has no record. | Inspect and remove by hand; OxPanel will not adopt or drop it. |
| `BACKUP_ARCHIVE_MISSING` / `_MODIFIED` | A backup's directory, manifest or member is gone, or a member's size (or the manifest) no longer matches the record. Such a backup cannot be trusted; a restore from it is refused by the checksum. | `backup delete` it. |
| `BACKUP_INCOMPLETE` | A backup record that was never completed and has no running job (or a job without a backup record). | `backup delete` the backup id. |
| `ORPHAN_BACKUP_ARCHIVE` | A directory under the backup store that no record accounts for. | Inspect and remove by hand. |
| `TASK_UNIT_DRIFT` | A scheduled task's service or timer was edited or removed, its timer is enabled although the task is off or the tenant suspended (or the reverse), or a task record names a tenant that does not exist. | Repeat `task set` with the task's settings (or `task delete`). |
| `ORPHAN_TASK_UNIT` | An `oxpanel-task-*` unit that no task record accounts for. | Inspect; `systemctl disable --now` and remove by hand. |
| `ORPHAN_BACKUP_SCHEDULE` | A backup schedule record for a tenant that no longer exists. | Remove `/var/lib/oxpanel/backup-schedules/<tenant>.json`. |

**Backups** — `backup create` starts a job in a transient unit
(`oxpanel-job-<id>.service`, in the tenant's slice, lowest CPU/IO priority)
and returns; the daemon may be restarted meanwhile and picks the job up
again. `tar` runs as the tenant, so files the tenant cannot read (planted by
root, belonging to someone else) are skipped and named in the job's output.
A backup is refused (`RESOURCE_EXHAUSTED`) when the home would not fit with
`OXPANEL_BACKUP_MIN_FREE_BYTES` to spare; at most 4 jobs run on the host and
one per tenant. Only the newest `OXPANEL_BACKUP_KEEP` backups of a tenant are
kept. A tenant with backups cannot be
deleted until they are deleted or *retained* (`backup retain <tenant> <id>
--months 1..12`, or `backup create --retain-months N`): retained backups
outlive the tenant, are hidden from any later tenant of the same name, and
are removed by the daemon when their date passes (at start-up and hourly).
`backup list-retained`, `backup delete … --tenant-deleted` and `backup
restore-retained <id> --from <deleted tenant> --to <tenant>` (needs the
`delete` scope) are the operator's tools for them (`--retain-days 1..366` and
`--days` work as well as months).
Every database of the tenant is in the backup: `mariadb-dump
--single-transaction` (tables, data, views) as root over the socket, inside
the job's sandbox and priorities, plus the triggers, routines and events as
JSON captured by the daemon. A failed dump fails the whole backup. With
databases recorded and MariaDB down, `backup create` is refused. A database
is restored on its own, into a new name only: `backup restore-db <tenant>
<id> <database> <new name>` (or `restore-retained-db` for a deleted tenant's
retained backup). The restored database has no grants. Stored objects are
re-created one by one through the hardened client; one whose definer is not
one of the tenant's users is dropped and listed in the job (`not-recreated`).
Do not feed these dumps to `mariadb` by hand as root unless you trust every
routine in them: see §13.
Backups leave out `node_modules`, Python virtualenvs (any directory holding
a `pyvenv.cfg`, and each Python application's `.venv`) and the `.cache` /
`.npm` caches; `backup list` shows how many directories were left out
(`excluded=`), and the manifest names them. A restore needs an explicit
`--overwrite` or `--keep-existing`; newer files always stay. It stops the
tenant's PHP and applications while it runs, then restores the home's
privacy, SELinux labels and the web server's ACLs, recreates each Python
application's virtualenv and reinstalls every application's dependencies
(like `vhost install-deps`, so the package registry must be reachable unless
dependencies are local), and starts them again. A failed reinstallation is
reported per site (`dependencies_ok=false`) without failing the restore;
fix the cause and run `vhost install-deps`. A
`FAILED` restore of an engine-made backup usually means a member could not be
written as the tenant (e.g. a device node root once put in the home); the
other files were restored — see `backup job <id>`.

**Recovering a stuck tenant** — a record in `provisioning` or `deleting`
resumes on the next identical `CreateTenant`/`DeleteTenant`. A record whose
account has vanished is reported as `INTERNAL` with
"record … exists but the account is gone; manual repair needed": either
recreate the account by hand (`useradd --uid <uid> …`) and re-run, or delete
the record file and clean up units/vhost files yourself.

**Corrupt record** — logged as `corrupt record skipped; repair or remove it`.
Listing continues without it; operations on that one object fail until the
file is fixed or removed.

**Changing the socket group or allowed peers** — edit `daemon.env`, restart.
Existing connections are closed on restart; the panel should reconnect.

**Restarting Nginx by hand** is safe; the daemon re-validates the whole
configuration with `nginx -t` on every change.

**Choosing the certificate authority.** Set it in `/etc/oxpanel/daemon.env`
and `systemctl restart oxpanel-daemon`; `oxpanel-ctl host info` shows
`acme_directory=`. Each directory gets its own ACME account automatically.

```sh
# Let's Encrypt (the default; nothing to set)
#OXPANEL_ACME_DIRECTORY_URL=https://acme-v02.api.letsencrypt.org/directory

# Let's Encrypt staging, for trying things out (certificates are not trusted by browsers)
OXPANEL_ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory

# A provider that requires External Account Binding, e.g. ZeroSSL
# (Google Trust Services: https://dv.acme-v02.api.pki.goog/directory). The provider's
# dashboard gives an "EAB KID" and an "EAB HMAC key":
OXPANEL_ACME_DIRECTORY_URL=https://acme.zerossl.com/v2/DV90
OXPANEL_ACME_EAB_FILE=/etc/oxpanel/acme-eab
OXPANEL_ACME_EMAIL=hostmaster@example.com
```

```sh
sudo install -m 0600 -o root -g root /dev/null /etc/oxpanel/acme-eab
printf 'kid=%s\nhmac_key=%s\n' '<EAB KID>' '<EAB HMAC key>' | sudo tee /etc/oxpanel/acme-eab >/dev/null
```

The daemon refuses an EAB file that is not owned by root or that group or
others can read. The key is given to the ACME client as a systemd credential
(only that unit can read it) and never appears on a command line, in a log or
in an API response. (Typing it into `printf` puts it in your shell history;
paste it into an editor instead if that matters.)

**SFTP access** — every tenant account is in the group `oxpanel-tenants`, and
the daemon keeps `/etc/ssh/sshd_config.d/60-oxpanel.conf` in place whenever
sshd is installed (validated with `sshd -t` before sshd is reloaded; rolled
back if sshd rejects it). For members of that group sshd allows nothing but
SFTP, chrooted into a directory that contains only the tenant's own home, with
keys only OxPanel can change — also for tenants that have no key, so a
compromised site cannot give itself a login by writing
`~/.ssh/authorized_keys`. Root and every other account are not affected.
Check what sshd will do for an account:
`sshd -T -C user=acme,host=x,addr=127.0.0.1 | grep -E 'forcecommand|chroot|passwordauth'`.
Suspending a tenant withdraws its keys file, locks its password hash and ends
its running sessions; `tenant resume` restores them. Removing a key or the
password stops new logins with it; running sessions continue unless
`--end-sessions` is given.

**SFTP passwords** — opt-in per tenant (`sftp set-password`, read from stdin),
allowed by default; `OXPANEL_SFTP_PASSWORDS=false` in `daemon.env` forbids them
host-wide (restart the daemon: the password block leaves the sshd drop-in, so
existing passwords stop working at once; `host reconcile` lists the tenants
that still have one recorded; `sftp clear-password` removes them). Tenants
with a password are in the group `oxpanel-sftp-password`; only that group is
offered password authentication, with the same confinement as keys. The
password exists only as the hash in `/etc/shadow`.

*Brute force.* OpenSSH 9.9 on AlmaLinux 9.8 already refuses an address for a
while after failed logins (`PerSourcePenalties`, default
`authfail:5 … max:600 min:15`), limits unauthenticated connections
(`MaxStartups 10:30:100`) and closes a login after `LoginGraceTime 120`.
OxPanel's drop-in sets `MaxAuthTries 3` for tenants (stock: 6). Everything
global stays yours; for longer, cross-address bans use fail2ban, which the
installer offers (§3.0: `install.sh --fail2ban --enable-epel`; EPEL is where
fail2ban lives, so enabling it is your decision). Its jail,
`/etc/fail2ban/jail.d/50-oxpanel-sshd.local`, reads the journal (`backend =
systemd`), bans after 5 failures in 10 minutes for an hour, growing to a week, and
lists in `ignoreip` loopback, the installing session's address and whatever you
add: put every address you administer from there, or a typo can lock you out
(`fail2ban-client set sshd unbanip ADDRESS` lifts a ban). By hand: install EPEL
and `fail2ban-server`, copy `/usr/share/oxpanel/fail2ban/oxpanel-sshd.local` to
that path and replace its `@…@` placeholders. `pam_faillock` (`authselect
enable-feature with-faillock`) also works but locks every account after
failures, your own included. Watch `journalctl -u sshd` for
"Failed password for <tenant>".

### 9.1 Disk quotas: preparing the host

Disk limits are user quotas on the file system that holds `/home`, on XFS or
on ext4. Switching them on is a one-time host change that the installer makes
only when asked (`--quota`, §3.0) and the daemon never makes. What it takes
depends on the file system (`findmnt -no FSTYPE -T /home`):

| | XFS | ext4 |
|---|---|---|
| What is changed | the kernel argument `rootflags=uquota` (homes on the root file system) or `uquota` in `/etc/fstab` | `usrjquota=aquota.user,jqfmt=vfsv1` in `/etc/fstab`, a quota file `aquota.user` at the top of the file system |
| Reboot | **needed** (for a file system of its own: or unmount and mount it) | **not needed**, also when the homes are on the root file system in use |
| Downtime | the reboot | none: nothing is stopped or unmounted |
| At every boot | the mount option | `quotaon.service` switches quotas on again |
| Tools | `xfsprogs` | `xfsprogs` (the engine uses `xfs_quota -f`) and `quota` |

**XFS.** XFS decides at mount time whether quotas are enforced. By hand, on
the AlmaLinux default layout `/home` is on the root file system, which needs a
kernel argument:

```sh
findmnt -no FSTYPE,OPTIONS -T /home     # xfs …,usrquota → already done
dnf -y install xfsprogs
grubby --update-kernel=ALL --args=rootflags=uquota
```

Then reboot. With `/home` on its own XFS file system instead, add `uquota` to
its options in `/etc/fstab` and remount it (`umount /home && mount /home`,
with nothing using it) or reboot. Afterwards `findmnt -T /home` shows
`usrquota`.

**ext4.** ext4 keeps the figures in a quota file that the journal keeps
consistent across a crash ("journalled quota"). All of it works on a mounted
file system — the root file system of a running single-disk VPS included — so
nothing has to be stopped, unmounted or rebooted. `install.sh --quota` does
exactly this, with checks between the steps; by hand, for homes on the root
file system (for a file system of its own, use its mount point instead of `/`):

```sh
findmnt -no FSTYPE,OPTIONS -T /home     # ext4 …,usrjquota=aquota.user → see quotaon -p below
dnf -y install quota xfsprogs
# Add the options to the line of / in /etc/fstab, keeping a copy:
cp -p /etc/fstab /etc/fstab.bak
awk '$1!~/^#/ && $2=="/" && $3=="ext4" { $4=$4",usrjquota=aquota.user,jqfmt=vfsv1" } {print}' /etc/fstab.bak > /etc/fstab
systemctl daemon-reload
mount -o remount /                     # live: files stay open, processes keep running
quotacheck -cum /                      # counts what every user owns (reads the whole file system once)
restorecon /aquota.user                # AFTER quotacheck: it must be quota_db_t, see below
quotaon -u /
quotaon -p -u /                        # "user quota on / (/dev/…) is on"
```

`quotacheck` and `quotaon` print a warning that external quota files on ext4
are deprecated in favour of the ext4 `quota` feature; it is a recommendation,
not an error. That feature can only be switched on with the file system
**unmounted** (`tune2fs -O quota` refuses otherwise), which for a root file
system means a rescue boot, so the installer never does it. Where you already
have it (`tune2fs -l <device> | grep features` lists `quota`), the installer
adds only `usrquota` to `/etc/fstab`, creates no quota file and needs no
`quotacheck`; the engine works with both.

Three things the installer takes care of, and anyone doing it by hand must too:

- **The label of `aquota.user`.** `quotacheck` writes a new file each time,
  labelled after the directory; it must be `quota_db_t` (`restorecon` after
  every `quotacheck`), or at the next boot SELinux denies `quotaon.service` and
  the quotas stay **off**. While quotas are on, the kernel marks the file
  immutable (`lsattr` shows `i`), and the mark outlives a reboot: to relabel,
  `quotaoff -u /`, `chattr -i /aquota.user`, `restorecon /aquota.user`,
  `quotaon -u /`. (`install.sh --quota` checks the label on every run and does
  this when it is wrong.) The policy labels the file at the top of `/` and
  `/home` (and of a few other places); for a file system mounted elsewhere,
  where `matchpathcon -n /mnt/homes/aquota.user` does not print `quota_db_t`,
  add a rule first:
  `semanage fcontext -a -t quota_db_t '/mnt/homes/aquota\.user'` (the installer
  does, for exactly that file; `--uninstall` leaves it, with the file).
- **The boot-time quotacheck.** After an unclean shutdown systemd's
  `systemd-quotacheck.service` would run `quotacheck` on every file system with
  quota options. Journalled quotas do not need it (proven on the acceptance VM:
  after a hard reset the figures equal `du`), and on a root file system in use
  it cannot work (it remounts read-only, and SELinux denies it) — the boot would
  end "degraded". The installer adds
  `/etc/systemd/system/systemd-quotacheck.service.d/50-oxpanel-quota.conf`, which
  skips it unless the kernel command line says `quotacheck.mode=force`.
- **A quota file that is already there.** Another tool may keep its limits in
  `aquota.user`; `quotacheck -c` would overwrite it. The installer refuses to
  continue (and changes nothing) when it finds one it did not create.

`quotacheck` counts while files change, so the first figures of files written
during those seconds may be a little off; from then on the kernel keeps them
exact. On a large file system the count takes as long as reading every
directory once.

**Either file system.** Afterwards `oxpanel-ctl host info` shows
`disk_quota=true` (its `disk_quota_detail=` line says what was found either
way, and on ext4 whether quotas are switched on). The limit counts everything
the tenant's uid owns on that file system, and a write beyond it fails with
"Disk quota exceeded". `tenant usage` then reports the quota system's figure
instead of walking the home. If quotas are ever off (the XFS option lost, an
ext4 boot where `quotaon.service` failed), the kernel stops enforcing the
limits, `host info` says so, and `host reconcile` reports every tenant with a
disk limit (`DISK_QUOTA_DRIFT`); on ext4 run `install.sh --quota` again, which
recounts (the figures went stale while quotas were off) and switches them on.

### 9.2 DNS hosting: this host as the name server of its customers' domains

With DNS hosting on, the host answers authoritatively for its tenants'
domains: every site gets a zone by itself (for its registrable domain:
`shop.example.co.uk` → `example.co.uk`) with address records pointing at
this host, and customers add their own records (mail, verification, …)
through the panel. The server is BIND, which OxPanel runs as its own
service, `oxpanel-dns.service`, with its own configuration in
`/etc/named/oxpanel` and `/var/lib/oxpanel-dns`; the distribution's
`/etc/named.conf` and `named.service` are not used (leave `named.service`
disabled: both want port 53).

**What you need.** Two name-server host names under a domain you control,
e.g. `ns1.example.net` and `ns2.example.net`; this host's public address(es);
port 53 open for TCP *and* UDP; ideally a second server as secondary (below).

**The easy way: the installer.** It installs BIND, writes the settings below
and opens port 53 in firewalld, in one command:

```sh
# a server installed from the repository:
sudo bash /usr/share/oxpanel/install.sh --yes --only dns,firewall --dns --dns-nameservers ns1.example.net,ns2.example.net --dns-contact hostmaster@example.net --dns-ipv4 203.0.113.10
# a server installed from a release folder (in that folder):
sudo ./install.sh --yes --only dns,firewall --dns --dns-nameservers ns1.example.net,ns2.example.net --dns-contact hostmaster@example.net --dns-ipv4 203.0.113.10
```

By hand, the same:

```sh
# The RPM recommends these; install them if they are missing.
sudo dnf -y install bind bind-utils publicsuffix-list
sudo tee -a /etc/oxpanel/daemon.env >/dev/null <<'EOF'
OXPANEL_DNS=true
OXPANEL_DNS_NAMESERVERS=ns1.example.net,ns2.example.net
OXPANEL_DNS_SOA_CONTACT=hostmaster@example.net
# The PUBLIC addresses: behind NAT, not the interface's private address.
OXPANEL_DNS_IPV4=203.0.113.10
OXPANEL_DNS_IPV6=2001:db8::10
EOF
sudo oxpanel-daemon --check-config && sudo systemctl restart oxpanel-daemon
oxpanel-ctl host info | grep ^dns          # dns=true dns_available=true dns_server_running=true …
sudo firewall-cmd --permanent --add-service=dns && sudo firewall-cmd --reload   # 53/tcp and 53/udp
```

At start the daemon writes the server's configuration, generates its keys,
creates zones for the sites that exist, and starts `oxpanel-dns.service`.
`dns_warning=` lines in `host info` tell you what is missing (one name
server only, no secondary, a stock `named.service` running).

**At the registrar of `example.net`** (the domain of the name servers):
register `ns1.example.net` and `ns2.example.net` as *host records* with
**glue** — `ns1` → `203.0.113.10` (this host), `ns2` → the secondary's
address (or this host's again, see below). Inside the zone of `example.net`
the same names need address records: if `example.net` is hosted here,
`oxpanel-ctl dns zone-create example.net --tenant <operator tenant>` and
`dns record-add example.net --tenant … --name ns1 --type a --value 203.0.113.10`
(and `ns2`). **At the registrar of each customer domain**, its name servers
are set to `ns1.example.net` and `ns2.example.net` — nothing else, no glue.
`oxpanel-ctl dns zone-check <zone> --tenant <t>` then reports
`delegation=DELEGATED`; anything else comes with what to change.

**One server as ns1 and ns2.** Both names may point at this host. That
works — resolvers get their answers — but there is no redundancy: when the
host is down, the domains do not resolve at all, including their mail.
Some registrars refuse two names on one address. `host info` flags it.

**A secondary name server** (any BIND, Knot or PowerDNS server; it need not
be an OxPanel host). Zones reach it by NOTIFY and zone transfer signed with
the TSIG key OxPanel generated, and it learns which zones exist from
OxPanel's catalog zone, so it is configured once. On the primary:

```sh
echo 'OXPANEL_DNS_SECONDARIES=198.51.100.20' | sudo tee -a /etc/oxpanel/daemon.env
sudo systemctl restart oxpanel-daemon
# Copy the key to the secondary over a secure channel (it is a secret: root:named 0640):
sudo scp /etc/named/oxpanel/transfer.key root@198.51.100.20:/etc/named/oxpanel-transfer.key
# The secondary transfers over TCP 53 from this host: allow it if the firewall restricts 53.
```

On a BIND secondary (`/etc/named.conf`, AlmaLinux paths; it must listen
publicly and allow queries — `listen-on port 53 { any; }; allow-query { any; };
recursion no;`):

```
include "/etc/named/oxpanel-transfer.key";      // root:named 0640
server 203.0.113.10 { keys { "oxpanel-transfer"; }; };
options {
    // … your options, plus:
    catalog-zones {
        zone "catalog.oxpanel.invalid"
            default-masters { 203.0.113.10 key "oxpanel-transfer"; }
            zone-directory "/var/named/slaves";
    };
};
zone "catalog.oxpanel.invalid" {
    type slave;
    file "/var/named/slaves/oxpanel-catalog.db";
    masters { 203.0.113.10 key "oxpanel-transfer"; };
};
```

Every zone created on the primary appears on the secondary within seconds,
deleted ones go, and signed zones are served signed. A secondary without
catalog support needs a `zone` statement per zone (`oxpanel-ctl dns
zone-list`). `host reconcile` reports a secondary serving an older serial
(`DNS_SECONDARY_DRIFT`); `dns zone-check` shows each server's serial. To
rotate the key: remove `/etc/named/oxpanel/transfer.key`, restart the daemon
(it makes a new one), copy it to every secondary again.

**Zones and records** (what the panel does through the API):

```sh
oxpanel-ctl dns zone-list --tenant acme
oxpanel-ctl dns zone-show acme.example --tenant acme     # every record; the engine's are protected=true
oxpanel-ctl dns record-add acme.example --tenant acme --name blog --type cname --value acme.blogs.example.net
oxpanel-ctl dns record-add acme.example --tenant acme --name @ --type caa --caa-tag issue --value letsencrypt.org
oxpanel-ctl dns record-update acme.example 7 --tenant acme --name blog --type cname --value new.blogs.example.net
oxpanel-ctl dns record-remove acme.example 7 --tenant acme
oxpanel-ctl dns zone-reset acme.example --tenant acme    # only the engine's records remain
oxpanel-ctl vhost set other.example --tenant acme --no-dns   # this domain's DNS stays elsewhere
```

Names are relative to the zone (`@`, `www`, `_dmarc`); host names absolute.
The engine keeps the SOA, the apex NS records and the address records of
the tenant's sites; they cannot be overwritten (to point a site's name at a
CDN, opt the site out with `--no-dns` or drop that name from the site). A
zone created for a site goes with its last site, unless the customer added
records to it: those keep working (its mail, say) until the zone is
deleted (`dns zone-delete`). A suspended tenant's zones keep answering,
unchanged (its sites answer 503); they can be changed again after resume.
`tenant delete` is refused while the tenant has zones.

**Worked example: mail at an external provider.** OxPanel does not host
mail (yet), so no mail records are created by default. For a provider that
gives these values:

```sh
Z="--tenant acme acme.example"
# Mail servers, by priority
oxpanel-ctl dns record-add $Z --name @ --type mx --priority 10 --value mx1.mailhost.example
oxpanel-ctl dns record-add $Z --name @ --type mx --priority 20 --value mx2.mailhost.example
# SPF (one TXT at the apex; long values are split into 255-byte strings by the engine)
oxpanel-ctl dns record-add $Z --name @ --type txt --value "v=spf1 include:_spf.mailhost.example ~all"
# DKIM: either the key as TXT (save the provider's "v=DKIM1; k=rsa; p=…" in a file) …
oxpanel-ctl dns record-add $Z --name s1._domainkey --type txt --value-file dkim-s1.txt
# … or, if the provider hosts the key, a CNAME
oxpanel-ctl dns record-add $Z --name s2._domainkey --type cname --value s2.domainkey.u123.mailhost.example
# DMARC
oxpanel-ctl dns record-add $Z --name _dmarc --type txt --value "v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.example"
# Domain verification and autodiscovery, if the provider asks for them
oxpanel-ctl dns record-add $Z --name @ --type txt --value "mailhost-verification=4f1c2a"
oxpanel-ctl dns record-add $Z --name _autodiscover._tcp --type srv --priority 0 --weight 1 --port 443 --value autodiscover.mailhost.example
# A domain that sends no mail at all: a null MX
# oxpanel-ctl dns record-add $Z --name @ --type mx --priority 0 --value .
dig +short MX acme.example @203.0.113.10       # check
```

An MX must name a host with an address, never a CNAME; an MX pointing at a
name inside the zone needs that name's A/AAAA record first (the server's
checker refuses it otherwise, with its reason).

**DNSSEC.** Per zone; BIND generates the key, signs, and keeps the
signatures fresh by itself (ECDSA P-256, NSEC3):

```sh
oxpanel-ctl dns dnssec acme.example on --tenant acme
oxpanel-ctl dns zone-show acme.example --tenant acme | grep -E 'dnssec=|^ds=|^dnskey='
# dnssec=signed … ds=acme.example. IN DS 29363 13 2 79D3…   ← give this to the registrar
oxpanel-ctl dns zone-check acme.example --tenant acme      # ds_at_parent=1 ds_matches=true once published
```

The key is kept for as long as the zone is signed (no automatic rollover),
so the DS at the registrar never has to change. **Switching off — in this
order:** remove the DS at the registrar; wait until it has expired from
resolvers' caches (its TTL; one to two days to be safe); then
`dns dnssec <zone> off`. The engine refuses while the parent still
publishes the DS (the domain would stop resolving for every validating
resolver), and refuses without `--force` when it cannot check. Switching on
again creates a new key: a new DS for the registrar.

**Switching DNS hosting off** (`OXPANEL_DNS=false`) stops creating and
changing zones but deletes nothing: the server keeps serving the zones that
exist, and tenants owning zones cannot be deleted. Delete the zones first
(`dns zone-list`, then `dns zone-delete <zone> --tenant <t>`, which works
while BIND is installed), then `systemctl disable --now oxpanel-dns`.

**Backups.** Zones are engine records (`/var/lib/oxpanel/dns-zones`), not
tenant files, so tenant backups do not contain them; back up
`/var/lib/oxpanel` (with the rest of the engine's state) and
`/var/lib/oxpanel-dns/keys` (signing keys: a signed zone restored without
them is signed with a new key, i.e. a new DS at the registrar).

**My domain does not resolve — checklist.**

1. `oxpanel-ctl dns zone-check <zone> --tenant <t>`: `delegation=` and the
   `guidance=` line. `ELSEWHERE`/`PARTIAL`: fix the name servers at the
   registrar (changes take up to the parent's TTL, often hours).
   `NOT_FOUND`: the domain is not registered (or misspelt).
2. `dig @<this host's public address> <zone> SOA` from *another* network:
   no answer → port 53 TCP/UDP closed (`firewall-cmd --list-services`,
   cloud security groups) or `oxpanel-dns` not running
   (`systemctl status oxpanel-dns`, `journalctl -u oxpanel-dns`).
3. `REFUSED` for the zone: it does not exist here (`dns zone-list`) or the
   site opted out (`vhost list` shows `dns_zone=opted-out`); a site inside
   another tenant's zone gets no records (`dns_zone=-`).
4. `SERVFAIL` from public resolvers but answers from this host: a DS at the
   registrar that does not match the zone's key (DNSSEC was switched off or
   on again): `dns zone-check` shows `ds_matches=false`; put the current DS
   at the registrar or remove it.
5. The name servers' own names do not resolve: glue missing at the
   registrar of their domain, or no A record for `ns1`/`ns2` in that zone.
6. `host reconcile`: a zone the server does not serve, a secondary behind.

### 9.3 Email: mailboxes for the customers' domains

Email is an optional component (design record:
`docs/superpowers/specs/2026-11-15-mail-design.md`). Install it with the
installer — on a new host or on an installed one.

*Which `install.sh`:* `sudo ./install.sh` below is for a server installed
from a release folder (run it in that folder). On a server installed from the
repository (the one-line `curl … | sudo bash`) the installer is
`/usr/share/oxpanel/install.sh`: type `sudo bash /usr/share/oxpanel/install.sh`
instead of `sudo ./install.sh` (§3.0, "Where the installer is").

```sh
sudo ./install.sh --only mail --mail --mail-hostname mail.example.net --enable-epel
sudo ./install.sh --only firewall --mail --mail-hostname mail.example.net   # opens 25, 465, 587, 993, 995
```

What that does: Postfix, Dovecot and Pigeonhole from AppStream; Rspamd from
rspamd.com's signed repository (written as `/etc/yum.repos.d/rspamd.repo`,
HTTPS, signatures checked) with its libraries from EPEL; Roundcube from EPEL
(`--no-webmail` leaves it out); ClamAV only with `--mail-antivirus` (about
1 GB of memory). It creates the `_rspamd` account, empties the Roundcube
snippet the EPEL package puts into Nginx's default server, writes
`OXPANEL_MAIL=true` and `OXPANEL_MAIL_HOSTNAME` into `daemon.env` and
restarts the daemon, which renders every configuration file and starts
`postfix`, `dovecot`, `rspamd`, `oxpanel-mail-policy` and `oxpanel-webmail`.
It refuses to run while sendmail or exim is the active mail server.

**OxPanel owns Postfix's `main.cf` and `master.cf` and Dovecot's
`dovecot.conf` while email is on** (the originals are kept once as
`*.oxpanel-orig`). Do not edit them: `oxpanel-ctl host reconcile` reports a
change (`MAIL_CONFIG_DRIFT`) and the next restart of the daemon puts it back.

**Before customers use it:**

- The mail host name must resolve to this host (A/AAAA), and the host's
  address must have it as its reverse name (PTR) — ask the provider of the
  address; many receivers refuse mail otherwise. `oxpanel-ctl mail check
  <domain>` reports both.
- Outbound port 25 must be open at the provider (many clouds block it).
- The certificate of the mail host name (and of every
  `webmail.<domain>`) comes from the ACME authority by itself, through
  Automatic HTTPS, once the names point here and port 80 is reachable;
  until then clients see a self-signed one (`oxpanel-ctl mail host` warns).

Settings (`/etc/oxpanel/daemon.env`, see `packaging/daemon.env`):
`OXPANEL_MAIL_MESSAGE_MAX_BYTES` (25 MiB), `OXPANEL_MAIL_WEBMAIL`,
`OXPANEL_MAIL_ANTIVIRUS`, `OXPANEL_MAIL_RESOLVER` (written by the
installer, see below), `OXPANEL_MAIL_PORT25_CHECK` (the public mail
server whose port 25 `oxpanel-ctl mail host` tries every few hours, to warn
when the provider blocks outbound mail; `gmail-smtp-in.l.google.com` by
default, `off` to never try).

**Which doors are trusted (engine 0.5.5).** Mail reaches Postfix through a
few doors, and the spam filter (Rspamd) is told which one each message used:

- *A site's mail* (PHP's `mail()`, and anything that calls `sendmail`) goes
  through OxPanel's sendmail, which checks that the account may use the
  sender address, counts it against the account's limits and hands it over
  logged in as the account. *Autoresponders* go the same way. *Mailboxes*
  (mail programs on 587 or 465, and webmail) log in with their password.
  These doors are named `ORIGINATING` to the filter: their mail is signed
  with the domain's DKIM key and is not put through the sender checks
  (SPF, DMARC), which are for mail from other servers.
- *Port 25* is for mail from other servers. Every message there is checked
  as mail from outside: SPF, DMARC, block lists. That includes a program on
  this server itself that connects to port 25 (a customer's PHP or Node.js
  code talking SMTP to `127.0.0.1`, `::1` or the server's own address, with
  no login). Before 0.5.5 the filter trusted such mail as "local" and a
  customer could put a message with any sender, for example another
  customer's address, into another customer's mailbox. Now it is checked
  for the address `0.0.0.0` (it belongs to nobody, so no domain's SPF
  allows it): a forged sender fails SPF and DMARC and the message is marked
  as spam, exactly as the same forgery from the Internet would be. Nothing
  ever went out this way: port 25 accepts mail only for this server's own
  domains. In the filter's log such messages carry the symbol
  `OXPANEL_SMTP_FROM_SELF` with the real address.

If a customer's application delivers mail to its own mailboxes by talking
SMTP to `localhost` port 25 without a login, it keeps working, but its mail
is now judged like mail from outside: give it the mailbox's login on port
587 instead (or use PHP's `mail()`). Mail that root sends with `sendmail`
(cron, the `postmaster` alias) does not reach the filter at all
(docs/SECURITY.md, "What the filter decides").

**Email limits.** Every account has four: mailboxes, the largest mailbox,
and recipients per clock hour for the whole account (its mailboxes, sites
and autoresponders together) and for one mailbox. Each comes from the
first of these that sets it: the account's own override (staff), the
account's plan (copied when the plan is assigned; assigning a plan also
ends the account's overrides, as it replaces the account's other limits),
the **host default**. A setting is a number, `unlimited`, or `inherit`
(say nothing); unlimited is never what a left-out value or a plan change
gives. The host default is 30 recipients an hour per account and 20 per
mailbox out of the box, mailboxes and mailbox size unlimited; change it
with `oxpanel-ctl mail defaults-set` (or the panel's Email defaults
screen): every account that follows it follows the new value at once.
Raise it with care: a compromised mailbox or site sends spam at whatever
rate is allowed, and the host's address on a blocklist hurts every
customer. (`OXPANEL_MAIL_RATE_ACCOUNT`, `OXPANEL_MAIL_RATE_MAILBOX`,
`OXPANEL_MAIL_MAX_MAILBOXES`, `OXPANEL_MAIL_MAX_MAILBOX_BYTES` change the
built-in default until a host default is set.)

```sh
oxpanel-ctl mail defaults                       # the host default and the built-in one
oxpanel-ctl mail defaults-set --per-hour-account 100 --per-hour-mailbox 50
oxpanel-ctl mail limits acme                    # effective limits with their source
# tenant=acme max_mailboxes=unlimited(default) max_mailbox_bytes=unlimited(default) per_hour_account=100(default) per_hour_mailbox=50(default)
# plan: max_mailboxes=inherit ...
# account: max_mailboxes=inherit ...
oxpanel-ctl mail limits-set acme --per-hour-account 500   # an override; the rest: inherit
oxpanel-ctl mail limits-set acme --layer plan --max-mailboxes 10   # what a panel does for a plan
oxpanel-ctl mail limits-set acme                # no override any more
```

Upgrading from engine 0.3.0 (whose defaults were 500 and 200 an hour, and
which stored 0 for unlimited): an account that held exactly the old
defaults now follows the host default (30 and 20); an account with values
of its own keeps them as its override (0 becoming an explicit unlimited).
The records are converted when read; nothing else changes. The panel
(0.2.1) then moves values that came from a plan into the plan layer.

**The mail filter's own resolver.** Rspamd checks every message against
DNS blocklists (Spamhaus and others), which refuse questions that come
through public resolvers (Rspamd's log then shows symbols such as
`DBL_BLOCKED_OPENRESOLVER`, and the lists do nothing). `install.sh --mail`
therefore installs Unbound (AlmaLinux) and runs it for the filter only, as
`oxpanel-mail-resolver.service`: recursive, caching, DNSSEC-validating,
listening on 127.0.0.1:5336 only (not 53: the host may run OxPanel's DNS
server or its own resolver there), refusing every other address, as
Unbound's own account, with bounded caches and memory. The engine renders
`/etc/oxpanel-mail-resolver/unbound.conf` and points Rspamd at it;
`/etc/resolv.conf` and the distribution's `unbound.service` are not
touched. Files you put in `/etc/oxpanel-mail-resolver/local.d/*.conf`
(group `unbound`, mode 0640) are included and are yours, e.g. a
`forward-zone` where outbound DNS is blocked. `--no-mail-resolver` keeps
the system's resolver for the filter (for hosts that already have a
suitable local one). When the resolver is down, mail still flows but the
filter's DNS checks fail; `oxpanel-ctl mail host` warns
`[filter_resolver_down]`.

On a host upgraded from 0.3.0 the package upgrade does not set the
resolver up (it does not install packages); the next
`install.sh --mail` run installs Unbound and switches it on
(`OXPANEL_MAIL_RESOLVER=true`). A plain `install.sh` run that only keeps
the existing email settings leaves it as it was. `install.sh --uninstall`
stops it; `--purge-mail` also deletes `/etc/oxpanel-mail-resolver`
(Unbound stays installed).

```sh
# A customer's domain (one of its sites' names, or inside one of its DNS zones)
oxpanel-ctl mail domain-set acme.example --tenant acme
# created=true
# domain=acme.example tenant=acme mode=local mailboxes=0 forwarders=0 catch_all=- dns_hosted=true external_mx=-
#   dkim selector=ox1794700000 published=yes record=v=DKIM1; k=rsa; p=MIIBIj…
# With DNS hosted here, MX, SPF, DKIM, DMARC, webmail/autoconfig CNAMEs and the
# SRV records are in the zone (protected). Otherwise the answer lists them:
#   create @ MX 10 mail.example.net
#   create @ TXT v=spf1 a:mail.example.net ~all
#   …

# A mailbox (password on standard input, never an argument), 2 GiB
echo 'Long-Unique-Passphrase-1' | oxpanel-ctl mail mailbox-set info@acme.example --tenant acme --password --quota 2147483648
# A forwarder, a catch-all, an autoresponder
oxpanel-ctl mail forwarder-set sales@acme.example --tenant acme --to info@acme.example --to boss@gmail.com
oxpanel-ctl mail domain-set acme.example --tenant acme --catch-all info
oxpanel-ctl mail autoreply info@acme.example --tenant acme --subject 'Away' --body 'Back on Monday.'

# The customer's mail goes elsewhere (Google Workspace, Microsoft 365):
oxpanel-ctl mail domain-set acme.example --tenant acme --mode external --mx aspmx.l.google.com --mx alt1.aspmx.l.google.com

# Limits of an account (staff), its usage, the queue
oxpanel-ctl mail limits-set acme --max-mailboxes 20 --max-mailbox-bytes 5368709120 --per-hour-account 300 --per-hour-mailbox 100   # an override (see Email limits)
oxpanel-ctl mail usage acme
oxpanel-ctl mail queue
oxpanel-ctl mail check acme.example     # MX, SPF, DKIM, DMARC, reverse DNS from outside
oxpanel-ctl mail host                   # warnings: [reverse_dns] [port_25] [no_certificate] …

# A new DKIM key. With the zone hosted here: one command, the new key is put in
# the zone, then it signs. With the DNS elsewhere: two steps, the old key signs
# until the new record is visible in public DNS.
oxpanel-ctl mail dkim-rotate acme.example --tenant acme
#   dkim selector=ox1794700000 published=unknown record=…            (still signing)
#   dkim-pending selector=ox1794800000 published=unknown record=v=DKIM1; k=rsa; p=…
#   create ox1794800000._domainkey TXT v=DKIM1; k=rsa; p=…           (publish this)
oxpanel-ctl mail dkim-rotate acme.example --tenant acme   # again, once published:
#   dkim selector=ox1794800000 …          (switched; or dkim-pending … published=no)
# --force switches at once (receivers may fail the signature until the record is seen).
```

Mail clients: IMAPS 993, POP3S 995, SMTP 587 (STARTTLS) or 465 (TLS), user
name = the full address, server = the mail host name. Thunderbird finds this
by itself (`autoconfig.<domain>`). Webmail: `https://webmail.<domain>/`.

**What customers' sites send.** PHP's `mail()` uses OxPanel's sendmail
(`/etc/php.d/90-oxpanel-mail.ini`): the sender (`From:` or `-f`) must be an
address at one of the account's domains; the account's hourly limit
applies. A script that sends without a `From:` header is refused (set one).
Other code (Node.js, Python) sends through submission with a mailbox's
login, like a mail client.

**Where things are.** Mail: `~/mail/<domain>/<local>/` in the customer's
home (counted by its disk quota; included in its backups). Records:
`/var/lib/oxpanel/mail/`. DKIM keys, autoresponder scripts, the policy
service's map and counters: `/var/lib/oxpanel-mail/`. Certificates:
`/etc/pki/oxpanel-mail/`. Roundcube: `/etc/oxpanel-webmail/`,
`/var/lib/oxpanel-webmail/`. Logs: `journalctl -u postfix -u dovecot -u
rspamd -u oxpanel-mail-policy -t oxpanel-webmail`.

**Suspension** stops the account's logins and sending and defers (450)
mail for its domains; senders keep it and retry for days. **Deleting** an
account is refused while it has mailboxes or forwarders, unless it is
deleted with everything it has.

**Turning email off**: `install.sh --no-mail` (or `--uninstall`, with
`--purge-mail` to put Postfix's and Dovecot's own files back and remove
OxPanel's mail state; mailboxes in homes are never removed by it).

### 9.4 Host certificates: names that are not sites (the panel's own)

A program on the host that serves its own name — the panel is the first —
*registers* that name, and the engine obtains and renews a certificate for it
exactly as it does for the mail host name: the reachability check first (a name
that does not resolve to this host, or does not serve the probe, never reaches
the authority), back-off (1 h, 6 h, then daily), renewal 30 days before expiry,
every 15 minutes and on `oxpanel-ctl cert auto run`. The panel (0.2.2 and
later) registers its own name this way and serves the certificate unless the
administrator installed one (§3.0, "Certificate"). Nothing is requested while
Automatic HTTPS is off (`OXPANEL_AUTO_HTTPS=false`) or the ACME client is not
available.

A registration is a root-owned file, not writable by group or others,
`/etc/oxpanel/host-certificates.d/<consumer>.conf` (consumer: a lower-case
letter, then up to 30 lower-case letters, digits or `-`):

```ini
# the panel, in port mode
name=panel.example.net
challenges=engine
redirect_port=8443
```

`challenges=engine`: the engine answers the HTTP-01 challenge for the name on
port 80 itself, in `/etc/nginx/conf.d/oxpanel-host-certificates.conf` (one
server per name that no site, alias or email name already answers; checked with
`nginx -t` and rolled back like every Nginx change); other paths answer 404, or
with `redirect_port` a redirect to `https://<name>:<port>`. `challenges=consumer`:
the consumer's own port-80 server for the name serves
`/var/lib/oxpanel-acme/challenges` under `/.well-known/acme-challenge/`. Any
other line makes the registration *invalid*, and nothing is done for it.

The certificate is written to `/etc/pki/oxpanel-host/<consumer>.crt` (the chain,
`0644`) and `<consumer>.key` (`0600`), both root's, only after it was verified
against its key and the name; then `nginx -t` (the previous pair is put back if
Nginx refuses) and a reload, so a consumer that points `ssl_certificate` at those
paths picks up every renewal by itself. No placeholder is ever written there:
until a real certificate exists the files do not exist. When the registration is
removed, the engine removes the pair at its next run (kept, and retried later,
while Nginx still refers to it).

```sh
sudo oxpanel-ctl cert host            # every registration; or: cert host panel
# consumer=panel
# name=panel.example.net
# state=issued                        # renewing | pending | disabled | invalid
# issuer=CN=R11,O=Let's Encrypt,C=US
# not_after=2027-02-14T09:12:00Z
# next_attempt=
# reason=
# certificate=/etc/pki/oxpanel-host/panel.crt
# key=/etc/pki/oxpanel-host/panel.key
```

`pending` comes with the reason (e.g. "the name does not resolve") and the next
attempt. The periodic run waits for that attempt; `sudo oxpanel-ctl cert auto run`
tries every registered name at once, back-off or not (run it after pointing the
name at this host); a name that still does not resolve stops at the reachability
check and waits longer. `host reconcile` reports a key that is not root-only
(`HOST_CERTIFICATE_KEY_EXPOSED`), a file no registration accounts for
(`ORPHAN_HOST_CERTIFICATE_FILE`) and a challenge file that differs from what the
registrations render (`HOST_CERTIFICATE_CHALLENGE_DRIFT`).

**Login banning in the engine's view.** `oxpanel-ctl host info` prints
`login_banning=true jails=sshd,dovecot,…` when fail2ban runs with OxPanel's jail
files (`/etc/fail2ban/jail.d/50-oxpanel-*.local`), with a plain-words
`login_banning_detail=` line otherwise; the engine only reads the files and asks
systemd whether `fail2ban.service` is active.

### 9.5 Web tools: redirects, error pages, protected folders, blocked addresses

Engine 0.4.0. Four per-site tools a customer manages through the panel (or
an operator with `oxpanel-ctl web …`); nothing to install or switch on. Each
change rewrites the site's server block, checks it with `nginx -t`, reloads,
and puts the old file back if Nginx refuses. A suspended account's sites
cannot be changed (`account_suspended`); while suspended a site answers 503
for everything except a blocked address, which keeps getting 403.

```sh
# Redirects: the whole list at once (no --rule clears it).
sudo oxpanel-ctl web redirects-set example.com \
  --rule "exact /old.html https://example.com/new.html" \
  --rule "prefix /blog https://news.example.com/ 308 keep-path keep-query"
sudo oxpanel-ctl web redirects example.com
# Custom error pages (401 403 404 500 502 503 504; HTML up to 64 KiB).
sudo oxpanel-ctl web error-page-set example.com 404 --file 404.html
sudo oxpanel-ctl web error-page-reset example.com 404
# Password-protected folders ("/" protects the whole site); passwords on stdin.
sudo oxpanel-ctl web folder-set example.com /members --realm "Members"
echo 'a-long-password' | sudo oxpanel-ctl web folder-user-set example.com /members ann
sudo oxpanel-ctl web folder-set example.com /members --disabled   # keep the users, stop asking
# Blocked addresses and networks (the whole list at once; no --entry clears it).
sudo oxpanel-ctl web ip-block-set example.com --entry 192.0.2.0/24=scanner --entry 2001:db8::1
```

What an operator should know:

- **Redirects** are Nginx locations: an exact match wins over a prefix, the
  longest prefix over a shorter one; the order of the list is only for
  display. A redirect may not lie inside (or contain) a protected folder,
  and a whole-site redirect is the site's only rule. Targets on a name the
  engine serves for something else (the mail host name, the panel's name,
  another account's `webmail.` names) and loops are refused.
- **Error pages** are files in the customer's home
  (`~/.oxpanel/error-pages/<domain>/`), so they count against its disk quota
  and come back with a restore of the home. The customer may edit or delete
  them over SFTP; a deleted page makes Nginx show its own
  (`host reconcile` says `ERROR_PAGE_MISSING`). Pages that PHP or an
  application produce themselves (a WordPress 404) are shown as they are.
- **Protected folders** use HTTP Basic authentication: over plain HTTP the
  password crosses the network readable — give the site a certificate and
  turn on the redirect to HTTPS. Password files are in
  `/etc/nginx/oxpanel-auth/` (bcrypt `$2y$` with cost 8 — Nginx checks the
  password on every request, so a higher cost would slow every protected
  page); no customer can read them. Nested folders: the innermost one asks.
  A folder protects the URL path Nginx serves; an application that serves the
  same content under another URL (its own routes) needs its own login.
- **Blocked addresses** are checked before anything else of the site, on
  both ports; the ACME challenges stay reachable (so certificates keep
  renewing). The address is the TCP peer: behind a proxy or CDN in front of
  this host, the blocker sees the proxy.
- **Removal**: removing a site removes its password files and, as the
  account, its error pages. `host reconcile` reports a password file that
  differs from its record (`WEB_AUTH_FILE_DRIFT`) or that nothing accounts
  for (`ORPHAN_WEB_AUTH_FILE`); a restart of the engine writes them again
  from the records.
- **Limits** (constants): 100 redirects, 20 protected folders with 100 users
  each, 500 blocked entries per site; `host info` prints them
  (`web_tools max_redirects=…`).

### 9.6 The database browser: phpMyAdmin with single sign-on (engine 0.4.0)

Customers open phpMyAdmin from the panel and land in their own databases
without typing a password; they never learn one. It is an optional component,
off until you switch it on.

*Which `install.sh`:* `sudo ./install.sh` below is for a server installed
from a release folder (run it in that folder). On a server installed from the
repository (the one-line `curl … | sudo bash`) the installer is
`/usr/share/oxpanel/install.sh`: type `sudo bash /usr/share/oxpanel/install.sh`
instead of `sudo ./install.sh` (§3.0, "Where the installer is").

```sh
sudo ./install.sh --yes --only db-browser --db-browser --db-browser-hostname db.example.net --enable-epel
sudo oxpanel-ctl db-browser status
# db_browser=true available=true host_name=db.example.net certificate_ready=true session_minutes=30 max_sessions=3 upload_max_mb=64
# db_browser_url=https://db.example.net/oxpanel-signon.php
```

**The name.** phpMyAdmin is served under a host name of its own
(`OXPANEL_DB_BROWSER_NAME`; the installer's default is `db.<this host's FQDN>`),
never under the panel's or a site's: a flaw in phpMyAdmin's JavaScript cannot then
reach the panel's session. Point the name at this host (an A/AAAA record); the
engine registers it as the host certificate `db-browser` (§9.4) and obtains its
certificate like the panel's. Until then the name answers `503` on HTTP and the
browser is not offered (`db_browser_reason=waiting for its certificate (…)`); then
HTTP redirects to HTTPS. A site cannot be given the name, and the name must not be
one the engine already serves (a site, email's names, the panel's).

**What is installed and changed.** phpMyAdmin from EPEL (Nginx is its web server;
httpd is not installed). OxPanel runs it with its own PHP-FPM master,
`oxpanel-db-browser.service`, as `oxpanel-dbbrowser` (in the group `apache` only
to read the package's files), without network access and without access to any
home. The engine **takes over `/etc/phpMyAdmin/config.inc.php`** (the package's
file is kept once as `config.inc.php.oxpanel-orig`): the package's configuration
offers a login page for every MariaDB account on the host; OxPanel's signs in only
through the engine. It also empties `/etc/nginx/default.d/phpMyAdmin.conf`, which
would publish phpMyAdmin at `/phpMyAdmin/` in the distribution's default server.
`rpm -V phpMyAdmin` reports both files as changed; that is expected (they are
configuration files; updates leave them as they are). Other files:
`/etc/oxpanel-db-browser/` (its PHP-FPM configuration and the sign-on script),
`/var/lib/oxpanel-db-browser/` (tickets; the browser's PHP sessions under `php/`),
`/etc/nginx/conf.d/oxpanel-db-browser.conf`, the registration
`/etc/oxpanel/host-certificates.d/db-browser.conf`, and the engine's records in
`/var/lib/oxpanel/db-browser/` (sessions, phpMyAdmin's cookie secret).

**How a session works.** The panel calls `OpenDatabaseBrowser` for the account.
The engine creates a temporary MariaDB account (`oxpanel_dbb_<id>`) with a random
password and exactly the account's databases (the same privileges as the
account's own database users, nothing global), hands its password to phpMyAdmin
in a ticket that only the browser's account can read, and returns a token once.
The panel makes the customer's browser POST the token to the sign-on URL within
two minutes; the token works once. The session ends after
`OXPANEL_DB_BROWSER_SESSION_MINUTES` (default 30, 5 to 240), when it is closed
(`CloseDatabaseBrowserSessions`, or "log out" in phpMyAdmin, which ends the
browser side), when the account is suspended or deleted, and at the latest when
the engine next starts: the temporary account is dropped and its connections are
ended. An account has at most `OXPANEL_DB_BROWSER_MAX_SESSIONS` (default 3) at
once; imports are limited to `OXPANEL_DB_BROWSER_UPLOAD_MB` (default 64).

```sh
sudo oxpanel-ctl db-browser open --tenant alice      # url=, token= (shown once), the session
sudo oxpanel-ctl db-browser sessions --tenant alice  # session=… claimed=true databases=…
sudo oxpanel-ctl db-browser close --tenant alice     # closed=1
```

**What the web server runs.** Nginx hands only three of phpMyAdmin's files to
PHP: `index.php` (every page), `url.php` (phpMyAdmin's safe redirect for outside
links) and `js/messages.php` (the texts phpMyAdmin's JavaScript shows, such as
"Do you really want to…"). Its pictures, stylesheets and other JavaScript are
plain files. Every other PHP file of the package (`setup/`, `libraries/`,
`vendor/`, `show_config_errors.php` and so on) answers 403 or 404, signed in or
not. `js/messages.php` needs no session and gives the same fixed texts to anyone
who asks: no account, database or setting of the server is in it, and it opens no
connection to MariaDB.

**Fixed in engine 0.5.2: phpMyAdmin opened, but nothing in it worked.** Engines
0.4.0 to 0.5.1 did not hand `js/messages.php` to PHP (it answered 404). Every page
of phpMyAdmin loads it first, and without it none of phpMyAdmin's JavaScript runs:
the page showed, but the list of databases on the left stayed empty and clicking
around did nothing useful. You can see it in the Nginx access log as
`GET /js/messages.php?… 404`. Updating the engine to 0.5.2 corrects it by itself
(§12): the engine writes the corrected
`/etc/nginx/conf.d/oxpanel-db-browser.conf` when it starts and reloads Nginx.
Customers only need to open the database browser again from the panel (or reload
the page).

**Reconcile** reports `DB_BROWSER_CONFIG_DRIFT` (one of its files changed or
missing, the service down, its files left while it is off),
`DB_BROWSER_SESSION_DRIFT` and `ORPHAN_DB_BROWSER_ACCOUNT` (a temporary account
or ticket without a session); restarting the daemon repairs them.

**Switching it off.** `sudo ./install.sh --yes --only db-browser --no-db-browser`:
the engine ends every session, removes its Nginx server, registration and
certificate and stops the service. phpMyAdmin stays installed with OxPanel's
signon-only configuration (safer than the package's); remove it with
`dnf remove phpMyAdmin` if you want, and put the `.oxpanel-orig` file back only if
you serve phpMyAdmin yourself. `install.sh --uninstall` ends the sessions, stops
the service and removes the browser's server.

### 9.7 One-click apps: WordPress in a customer's site (engine 0.4.0)

The engine installs WordPress into a folder of a customer's PHP site:
`InstallApp` from the panel, or

```sh
oxpanel-ctl apps catalog                       # available=true …
oxpanel-ctl apps install --tenant alice --domain example.com --path blog \
    --title "Alice's blog" --admin-user alice-admin --admin-email alice@example.com --auto-updates
# job=ajob… state=succeeded step=done percent=100 code=-
# installation=inst… version=6.8.3 url=http://example.com/blog admin_url=… admin_user=alice-admin
# admin_password_state=included
# admin_password=…            ← shown once; never again
oxpanel-ctl apps list --tenant alice [--found]
oxpanel-ctl apps reset-password --tenant alice inst…
oxpanel-ctl apps auto-updates --tenant alice inst… on|off
oxpanel-ctl apps remove --tenant alice inst…  # files removed, database into the trash
```

**What it needs.** `php-cli`, PHP-FPM, `curl`, MariaDB with `php-mysqlnd`
(the installer's `php` and `mariadb` stages put them there), and what the RPM
creates: the account `oxpanel-apps` and `/var/lib/oxpanel-apps/{download,verified}`.
`oxpanel-ctl host info` says `apps_available=true`, or what is missing.

**How it runs.** The release and its SHA-1 are downloaded from
`https://wordpress.org/latest.tar.gz(.sha1)` by `curl` in a transient unit
(`oxpanel-apps-fetch-<job>`) as `oxpanel-apps`, which sees no home; the engine
itself has no network. The engine verifies the checksum into
`/var/lib/oxpanel-apps/verified/<sha1>.tar.gz` (reused next time; the four most
recent are kept). Then, **as the customer** (units `oxpanel-apps-files-<job>`
and `oxpanel-apps-php-<job>`, in its slice and quota): the release is unpacked
into the folder, `wp-config.php` written (0600) for a new database and user
`<account>_wp<n>`, and WordPress's own installer run with php-cli. A failure
removes everything the job created and says why (`code`: `download_failed`,
`checksum_mismatch`, `quota_insufficient`, `release_invalid`, `install_failed`,
`interrupted`, …); restarting the engine during a job rolls it back.

**The folder** must be empty or not exist yet (its parent must), below the
document root (`--path ""`: the root itself), reached without symlinks. Only
`en_US` ships; another `--locale` is stored and WordPress fetches the language
pack itself (Dashboard → Updates). With `--auto-updates` a must-use plugin
(`wp-content/mu-plugins/oxpanel-auto-updates.php`) lets every release, plugin
and theme update itself; without it WordPress's default applies (minor and
security releases).

**Hosts without the Internet** (or a local mirror): put the release and its
`.sha1` (the 40 hexadecimal characters) somewhere `oxpanel-apps` can read, not
below `/home`, and set

```sh
OXPANEL_APPS_WORDPRESS_SOURCE=file:///srv/mirror/wordpress-6.8.3.tar.gz
# or another https:// URL whose checksum is the same URL plus .sha1
```

in `/etc/oxpanel/daemon.env`, then `systemctl restart oxpanel-daemon`. The
other settings (`OXPANEL_APPS_MAX_PER_ACCOUNT`, default 10; download size and
time limits; the step time limit) are listed in `packaging/daemon.env`.

**Lifecycle.** A suspended account's installations cannot be changed (their
site answers 503 anyway); a running installation is stopped and rolled back.
Removing a site forgets its installations, but leaves their files in the home
and their databases with the account. Removing an installation deletes only the
files it placed and moves its database into the database trash (restorable for
`OXPANEL_DB_TRASH_DAYS`). WordPress folders the engine did not install are
listed with `--found` and never touched.

### 9.8 Sites moved from Apache: upload folders, blocked paths, application folders, Laravel (engine 0.5.0)

Nginx never reads `.htaccess`. What those files did for the usual moved
sites is a per-site setting here (the panel shows them; `oxpanel-ctl web …`
for an operator). Each change is checked with `nginx -t` and reloaded like
the other web tools (§9.5); a path one tool uses that another tool would
take requests away from is refused with `path_conflict`.

```sh
# Scripts never run in WordPress upload folders (on for new sites) and in folders of your choice.
sudo oxpanel-ctl web no-scripts example.com
sudo oxpanel-ctl web no-scripts-set example.com --folder /files      # keeps the WordPress switch on
# Folders and files nobody may fetch (403), what "Deny from all" did.
sudo oxpanel-ctl web blocked-set example.com --folder /backups --folder /wp-content/wflogs --file /debug.log
# A PHP application in a folder: its own index.php for what is not a file (pretty links).
sudo oxpanel-ctl web app-folders-set example.com --folder /blog
```

- **Upload folders.** A request for `*.php` below any `wp-content/uploads/`
  (at the root or in a folder) and below a script-free folder answers 403
  and never reaches PHP; images and other files there are served as before.
  Sites created from 0.5.0 on start with it on, and the one-click WordPress
  installer turns it on; **sites that existed before the upgrade keep
  running scripts there until you switch them** (see §12, 0.4.0 to 0.5.0).
  `sudo oxpanel-ctl web no-scripts-all` lists every site with its switch and
  the `*.php` files already lying in such folders (searched as the account);
  look at those files first (most are web shells), then
  `sudo oxpanel-ctl web no-scripts-all --apply`.
- **Blocked paths.** A folder blocks itself and everything below it, a file
  exactly that path. Not possible: name or extension patterns
  (`<FilesMatch "\.(sql|log)$">`); block the folder that holds such files.
- **Application folders.** Only on PHP sites. The one-click installer sets
  the folder of a folder installation and removes it with the installation.
  For WordPress moved into a folder, set it by hand; then permalinks work.
- **`/.well-known/`** files (`security.txt`, app links) are served as plain
  files on every site; never a script, never a dot-file below it.

**A moved WordPress site** (document root `public_html`, WordPress in
`/blog`, a security plugin that had `Deny from all` in `wp-content/wflogs`
and `wp-content/backups`):

```sh
sudo oxpanel-ctl vhost set example.com --tenant alice --alias www.example.com --php
sudo oxpanel-ctl web no-scripts example.com            # wordpress_uploads=no-scripts (new site)
sudo oxpanel-ctl web app-folders-set example.com --folder /blog
sudo oxpanel-ctl web blocked-set example.com --folder /blog/wp-content/wflogs --folder /blog/wp-content/backups
```

**A moved Laravel site** (application in `web/app.example.com`, document
root its `public/`, the scheduler every minute):

```sh
sudo oxpanel-ctl vhost set app.example.com --tenant bob --root web/app.example.com/public --php
sudo oxpanel-ctl task minute-limit bob 1               # staff: one task on the minute for this account
sudo oxpanel-ctl task set bob scheduler --php web/app.example.com/artisan --arg schedule:run \
    --schedule "every 1m" --on-the-minute
```

Nothing else is needed for Laravel on SELinux (checked on an enforcing host
by acceptance phase 26, zero denials): PHP-FPM runs in `httpd_t` with
`httpd_unified` on, which lets it write the account's web content above the
document root — `bootstrap/cache` (labelled `httpd_user_content_t` by the
policy's rules for `~/web`) and `storage/logs` (`httpd_user_ra_content_t`:
create, append, rename, truncate and delete all work); `open_basedir` is the
whole home, so the application above `public/` is readable; `artisan` runs as
the account from a task, and files either side creates suit the other.

**Tasks on the minute.** The host minimum (`OXPANEL_TASK_MIN_INTERVAL_MINUTES`,
default 5) and the random start delay of every task stay as they are for
everyone. A task "on the minute" runs every minute at second 0 (what
Laravel's `schedule:run` needs: it runs only what is due in the minute it
starts in); an account may have as many as staff allow it with `task
minute-limit` (0 to 10; 0 by default). `DB_HOST=localhost` (not `127.0.0.1`)
in the application's `.env`: MariaDB listens on its socket only.

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `oxpanel-daemon` exits with status **78** | Configuration error — the message names the variable. Run `oxpanel-daemon --check-config`. |
| exits with **77** `must run as root` | Started outside the unit as a normal user. Use `systemctl start`, or `--dry-run` for development. |
| exits with **69** `required program … is missing` / `SELinux is enforcing but /usr/sbin/semanage is missing` | Install the listed package (`policycoreutils-python-utils` provides `semanage`). |
| `OXPANEL_SOCKET_GROUP 'oxpanel' does not exist` | `sudo systemd-sysusers` (the RPM does this), or create the group. |
| `OXPANEL_WEB_USER 'nginx' does not exist` / `is inside the tenant uid range` / `must not be root` | Install nginx, or point `OXPANEL_WEB_USER` at the real worker account. |
| exits with **78** `SELinux boolean … is off` | `sudo setsebool -P httpd_enable_homedirs=on httpd_read_user_content=on` (the RPM does this in `%post`). Without them `httpd_t` cannot traverse `/home/<tenant>` and every site returns 403. |
| PHP site works but cannot write (uploads fail, "Permission denied") | SELinux boolean `httpd_unified` is off (the daemon warns at start): `sudo setsebool -P httpd_unified on`. |
| `FailedPrecondition: PHP is not installed on this host` | `sudo dnf install php-fpm`; no daemon restart needed. |
| App site answers 502 | The application is not listening on `$PORT`: `oxpanel-ctl vhost log <domain> --app`, then `vhost restart-app`. |
| `FailedPrecondition: the OxPanel SELinux module is not installed` | `sudo semodule -i /usr/share/oxpanel/selinux/oxpanel.cil` (the RPM does this in `%post`). |
| `FailedPrecondition: Node.js (nodejs) is not installed on this host` | `sudo dnf module enable nodejs:22 && sudo dnf install nodejs npm`; no daemon restart needed. |
| `FailedPrecondition: Node.js 16.x is installed, but version 22 or newer is required` | `sudo dnf module switch-to nodejs:22`, then `systemctl restart 'oxpanel-app-*'`. |
| PHP site answers 502 | The tenant's pool is not running: `systemctl status oxpanel-php-<name>`, `journalctl -u oxpanel-php-<name>`. Usually the tenant hit its `MemoryMax`/`TasksMax`. |
| `Failed at step NAMESPACE` / `status=226/NAMESPACE` in the journal | A `ReadWritePaths=` entry points at a directory systemd may not mount on under SELinux (security file types such as `semanage_store_t`). The shipped unit lists parents (`/var/lib`) for this reason; if you customised the unit, revert to that pattern. |
| Start-up fails with `nginx include: nginx rejected the configuration: … duplicate default server` | The host already has a `default_server`. Set `OXPANEL_NGINX_DEFAULT_SERVER=false` (then unknown hosts go to *that* server). |
| Client gets `transport error` / connection closed immediately | Peer not allowed. Check `journalctl -u oxpanel-daemon` for `rejected connection`; add the account to group `oxpanel` (or `OXPANEL_ALLOWED_UIDS`). Remember: account membership, not process groups. |
| `PermissionDenied` on every RPC | Same as above, or the request bypassed the gate (only possible with a custom transport). |
| `FailedPrecondition: user 'x' exists but is not managed by OxPanel` | The name is an existing local account or group. Pick another name; the daemon never adopts accounts. |
| `AlreadyExists: tenant 'x' already exists with a different specification` | Replay with the same limits/owner, or delete and recreate. |
| `FailedPrecondition: tenant 'x' still owns virtual hosts` | Remove the vhosts first. |
| `FailedPrecondition: nginx rejected the configuration: …` | The generated block conflicted with something in the host's Nginx config (the message is `nginx -t`'s output). Nothing was activated; the previous file was restored. |
| `ResourceExhausted: no free UID in range` | Raise `OXPANEL_UID_MAX` or free ids. |
| `DeadlineExceeded` | A tool hung longer than `OXPANEL_COMMAND_TIMEOUT_SECS` (SSSD/NSS lookups are the usual suspect). |
| `Internal` | Details are in the journal only, by design. |
| Site returns 403/404 right after `vhost set` | Reload race (worker swap) — retry after a moment. Persisting 403 with SELinux: check `ausearch -m avc -ts recent`; the docroot should be `httpd_sys_content_t`. |
| `FailedPrecondition: OpenSSL is not installed` | `sudo dnf install openssl` (the RPM requires it). |
| `FailedPrecondition: ACME is not available on this host: …` | The message names what is missing: the client binary, the `oxpanel-acme` account (`systemd-sysusers`) or a directory under `/var/lib/oxpanel-acme` (`systemd-tmpfiles --create oxpanel.conf`). `oxpanel-ctl host info` shows `acme=true` once it is in place. |
| **Why did my site not get a certificate?** | `oxpanel-ctl cert auto status <domain>` says it in plain words. `disabled`: Automatic HTTPS is off for the host (`host info` shows `auto_https=false`) or the site opted out. `suspended`: the tenant is suspended; it catches up on resume. `uploaded`: the site has a valid uploaded certificate, which is never replaced (only an expired one is). `skipped name=… reason=the name does not resolve`: DNS has no record for that name (yet). `…cannot connect to port 80` / `answered "HTTP/1.1 …"` / `serves something else than this server's probe`: the name points at another server, port 80 is closed in the firewall, or something in front (a CDN, a proxy) does not pass `/.well-known/acme-challenge/` through. `the certificate authority refused: …`: the authority's own reason (e.g. a rate limit). Each failing name waits 1 h, 6 h, then 24 h before the next try; fix the cause and run `oxpanel-ctl cert auto run <domain>` to try at once. `certificates cannot be requested on this host`: see the `ACME is not available` row. |
| `cert request` prints `succeeded=false` | The certificate authority's reason follows the client's output, e.g. DNS of a name does not point here, port 80 is closed, or a rate limit. Try `OXPANEL_ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory` while experimenting. A request sent in the same instant as the `vhost set` that created the site can lose the race with Nginx's reload (`connection` error, EOF): repeat it. The site keeps whatever certificate it had. |
| `InvalidArgument: certificate rejected: …` | The message says which check failed (key does not belong, expired, not valid for the domain, encrypted key). Nothing was changed. |
| `openssl s_client -servername <unknown>` fails the handshake | Intended: the 443 catch-all rejects names no site with a certificate owns, so no tenant's certificate is ever shown for them. |
| `curl http://<ip>/` closes the connection | Intended: the catch-all `default_server` returns 444 for hosts no tenant owns. |
| `stat /home/<t>` shows `0710` | Expected with the ACL; `getfacl` shows `group::---` and `other::---`. |
| `FailedPrecondition: disk quotas are not available: …` | The file system holding `/home` does not enforce user quotas; the message says what to change (§9.1). On ext4 after a reboot ("not switched on"): `systemctl status quotaon.service` and `ls -Z /aquota.user` (it must be `quota_db_t`); `install.sh --quota` repairs both. |
| `FailedPrecondition: SFTP is not available on this host: …` | sshd is missing, rejected the drop-in, or would not apply it (e.g. `sshd_config` has no `Include /etc/ssh/sshd_config.d/*.conf`); the message says which. |
| SFTP login fails with "Permission denied (publickey)" | Wrong key, tenant suspended (no keys file), or the key was removed. `journalctl -u sshd` shows sshd's reason. |
| `FailedPrecondition: DNS hosting is not available on this host: …` | The message names what is missing: `OXPANEL_DNS=true` and its settings (§9.2), `dnf install bind`, or `dnf install publicsuffix-list`. |
| A customer's domain does not resolve | See the checklist at the end of §9.2 (`oxpanel-ctl dns zone-check` first). |
| `InvalidArgument: the DNS server rejected the zone: …` | BIND's own checker refused the change (its words follow, e.g. an MX pointing at a name of the zone without an address); nothing was changed or reloaded. |
| `FailedPrecondition: the parent zone still publishes a DS record …` | DNSSEC can only be switched off after the DS is removed at the registrar and has expired from caches (§9.2). |
| The panel says a name does not resolve, or "the server's resolvers do not answer", although DNS is correct | A dead `nameserver` in `/etc/resolv.conf`: see "The panel says a name does not resolve, but DNS is correct" below. |
| On AlmaLinux 9.9 the file manager says "The hosting engine failed" for every folder (and copying, moving, archives, one-click apps and error pages fail too); the engine's journal shows `Function not implemented` (`journalctl -u oxpanel-daemon`: `rpc="ListFiles" error='.': Function not implemented`) | AlmaLinux 9.9's systemd (252-79) makes the sandbox setting `RestrictSUIDSGID=yes` refuse the system call `openat2`, which the engine uses to keep every file operation inside the customer's home. Engines before 0.5.5 had that setting on the engine's unit and on the units of its file jobs and app installer. **Fixed in 0.5.5: update** (`sudo oxpanel-update`). Until you can, a drop-in brings back the simple operations (listing, opening, saving, uploading, renaming, deleting, permissions): `sudo mkdir -p /etc/systemd/system/oxpanel-daemon.service.d && printf '[Service]\nRestrictSUIDSGID=no\n' \| sudo tee /etc/systemd/system/oxpanel-daemon.service.d/50-restrictsuidsgid.conf && sudo systemctl daemon-reload && sudo systemctl restart oxpanel-daemon`. Copying, moving, archives and one-click apps run in units the engine creates itself and keep failing until the update. After updating to 0.5.5, remove the drop-in (`sudo rm /etc/systemd/system/oxpanel-daemon.service.d/50-restrictsuidsgid.conf`, the folder too if it is empty, then `sudo systemctl daemon-reload && sudo systemctl restart oxpanel-daemon`); left in place it changes nothing, as 0.5.5 no longer sets it. The engine still never makes a set-uid or set-gid file: every permission it sets is limited to `0775` (archives `0755`). |
| A customer's WordPress cannot update or install plugins; PHP's `curl`/`fsockopen` fails with "Permission denied" | SELinux denies customers' PHP connections out: `getsebool httpd_can_network_connect` says `off`. Switch it on: `sudo setsebool -P httpd_can_network_connect on` (or `sudo oxpanel-update`, which does it unless the server was installed with `--no-php-network`). `ausearch -m avc -ts recent` shows the denials (`name_connect`, `comm=php-fpm`). |
| SFTP connection is closed before authentication | OpenSSH 9.8+ (AlmaLinux 9.8 ships 9.9) briefly blocks an address after repeated failed logins (`PerSourcePenalties`); it lifts by itself. This applies to the host's whole sshd, not only tenants. |

### The panel says a name does not resolve, but DNS is correct

The engine looks names up through the resolvers of `/etc/resolv.conf`. Some
provider images leave an address there that never answers (a static file,
NetworkManager told not to write it). The system itself falls through to the next
line after a wait, so most things work, only slowly; engines before 0.5.4 asked the
first line alone, so their mail checks said "`mail.example.net` does not resolve to
an address", and the reverse-DNS warning appeared, although the records were right.
From 0.5.4 the engine asks each line in turn, and when none answers its checks say
"the server's resolvers do not answer" and name them. Look:

```sh
cat /etc/resolv.conf
sudo /usr/share/oxpanel/install.sh --check     # Network: a resolver that does not answer is [!], none is [✗]
```

The check asks each `nameserver` alone and names the one that does not answer, for
example `[!] a resolver in /etc/resolv.conf does not answer: 10.0.2.3 (answering:
192.0.2.53)`, with the exact command to remove it. Fix:

- **The file is static** (it does not start with `# Generated by NetworkManager`,
  or `/etc/NetworkManager/conf.d/*.conf` has `dns=none`): remove the dead line,
  e.g. `sudo sed -i '/^nameserver[[:space:]]\+10\.0\.2\.3[[:space:]]*$/d' /etc/resolv.conf`.
- **NetworkManager writes it:** an edit is overwritten; set the connection's
  resolvers instead (the provider's, or e.g. `9.9.9.9 149.112.112.112`):
  `sudo nmcli connection modify "<connection>" ipv4.ignore-auto-dns yes ipv4.dns "<resolvers>"`,
  then `sudo nmcli connection up "<connection>"` (`nmcli connection show --active`
  names the connection).

Then `sudo /usr/share/oxpanel/install.sh --check` again, and the mail checks in the
panel (or `oxpanel-ctl mail check <domain>`). The engine needs no restart.

## 11. Development and testing

```sh
make image         # AlmaLinux 9 dev/test image (one-time)
make check         # rustfmt --check, clippy pedantic -D warnings, tests, cargo-deny, feature traceability, shellcheck of install.sh
make test          # 442 tests (fake OS, no root): unit, property, gRPC surface, crash safety, perf budgets
make traceability  # every row of docs/FEATURES.md maps to tests that exist (docs/traceability.map)
make coverage      # line coverage of the daemon (cargo-llvm-cov; run `make image` once first)
make bench         # engine benchmark against the fake OS (docs/PERFORMANCE.md); never part of `make check`
make integration   # boots systemd in a container, installs from packaging/, runs 681 assertions
                   # (HTTPS/ACME against a local Pebble downloaded at test time; OXPANEL_IT_SKIP_ACME=1 skips it)
make rpm           # build the engine RPM (with oxpanel-acme) from the working tree into dist/rpms/
make rpmlint       # rpm -qpR and rpmlint of that RPM
make dist          # dist/release/: RPM + install.sh + HANDBOOK.md + RPM-GPG-KEY-oxpanel + SHA256SUMS (no tag, no upload)
make dist PANEL_RPM=/path/oxpanel-panel-X.rpm   # the same, with the (proprietary) panel RPM in the bundle;
                   # it is built in the panel's own repository and never kept in this one
make sign          # sign dist/release/ with the release key: the key holder's machine, on the host, not in
                   # podman (gnupg2, rpm-sign); writes SHA256SUMS and SHA256SUMS.asc again (docs/SIGNING.md)
make repo          # add the signed dist/release to the repository tree dist/repo/ (podman, createrepo_c;
                   # CHANNEL=stable|testing; refuses a panel package unless REPO_PANEL=skip; docs/RELEASING.md)
make sign-repo     # sign dist/repo/'s metadata, install.sh and latest.json: the key holder's machine, like make sign
make test-repo-tools  # make sign, make repo and make sign-repo with throwaway keys, refusals included, and dnf
                   # reading the result (host: gnupg2, rpm-sign; podman)
make rpm-old       # RPM of an older commit (OLD_REF=d38bae2) for the upgrade acceptance run
make acceptance    # REAL AlmaLinux 9 VM (KVM, SELinux enforcing): install like a user, run all phases
./scripts/dev.sh cargo <anything>   # run cargo inside the image
```

### Real-host acceptance (`make acceptance`)

The container suite cannot exercise SELinux, the unit's network/hostname
namespaces, a reboot, or the RPM's dependency resolution. `make acceptance`
boots a fresh **AlmaLinux 9 virtual machine** under KVM from the official cloud
image — qemu runs inside a podman container, so nothing is installed on your
workstation; you only need `/dev/kvm` to be readable — and drives it over SSH.

| Variable | Default | Effect |
|---|---|---|
| `INSTALL=git` | *(default)* | The VM runs this handbook's §3.2 "From source" block **verbatim** (cloned from GitHub), then the §3.4 verification block. This is the "user installing from git" test; it exercises what is on the remote, not your working tree. |
| `INSTALL=rpm` | | Builds the RPM from your working tree and `dnf install`s it in the VM. Fast path for uncommitted changes and for the packaging. |
| `INSTALL=installer` | | Builds the release (`make dist`), signs it with a throwaway key made for the run (`scripts/test-sign-dist.sh`, on the workstation: needs `gnupg2` and `rpm-sign`; the phases set `OXPANEL_TEST_RELEASE_KEY_FPR` so that `install.sh` trusts that key, and say so; `upgrade` and `product` do the same), copies its release (built in `dist/acceptance-release`, never `dist/release`, which may hold a release signed with the real key) into the VM, installs firewalld (a host that has a firewall) and runs `install.sh --yes --quota --no-reboot --fail2ban --enable-epel`; asserts the second run changes nothing; phase 15 reboots and runs the installer again. Default phases add 09 (signatures), 16 (fail2ban) and 95 (uninstall). |
| `INSTALL=upgrade` | | Installs the 0.1.0 RPM (built from `OLD_REF`, default `d38bae2`, by `make rpm-old`) by hand, creates tenants and sites, then upgrades with the release's `install.sh` (phase 12). Default phases `10 12 20 30`. |
| `INSTALL=repo` | | The signed repository. Builds the release (0.5.5-1), the same version as release 2 (0.5.5-2, what an update brings) and the previous release (`OLD_REF`, default `v0.5.0`), and arranges them into repository states signed with a throwaway key (`scripts/test-sign-repo.sh`: `make sign`, `make repo`, `make sign-repo` with the test override). The VM serves them to itself over HTTPS (`https://repo.oxacc.test:9443`, a local authority it trusts, static files only and no directory listings, like GitHub Pages); nothing leaves the VM. Phase 08: on the fresh host the one-line install is refused, changing nothing, for changed metadata, metadata signed by another key, a package changed after signing, an unsigned package, a package signed by another key and an unreachable repository; the careful install (`gpgv`) is checked. Phase 10: the one-line install, with the panel from a file (`OLD_PANEL_RPM`). Phase 13: `oxpanel-update` (refused while the metadata is changed; a panel needing a newer engine refused; then the engine and the newer panel from `PANEL_RPM`, in that order), a plain `dnf upgrade` leaving OxPanel alone, rollback to 0.5.5-1 and 0.5.0 and back, uninstall. Default phases `08 10 13`. |
| `INSTALL=repo-upgrade` | | A server of the previous release (`OLD_REF=v0.5.0`) installed from its signed folder (`OLD_FROM=bundle`, the default) or by its own `install.sh --repo-url` from a repository (`OLD_FROM=repo`), switched to the repository by the hosted installer (`--update`) and updated with `oxpanel-update`; sites answer and reconcile is clean throughout. Default phases `10 13 30`. |
| `INSTALL=repo-panel-later` | | The panel added later: needs `PANEL_RPM=…`. The repository is prepared as for `INSTALL=repo`; the panel is test-signed, and also kept unsigned and signed by another key. Phase 10 installs the engine only with the one-line install (`--fail2ban --enable-epel --mail …`), then adds the database browser with `/usr/share/oxpanel/install.sh --yes --only db-browser …`; phase 27 adds the panel by the route `PANEL_LATER_ROUTE` names (`A`, the default: `oxpanel-update --panel-rpm FILE`; `B`: `/usr/share/oxpanel/install.sh --yes --panel-rpm FILE`; `C`: the hosted installer with `--update --panel-rpm FILE`), and runs the other two afterwards. Default phases `10 27 30`. |
| `INSTALL=product` | | The whole product: needs `PANEL_RPM=/path/oxpanel-panel-X.rpm` (built in the panel's repository). Builds the release with the panel in it (`make dist PANEL_RPM=…`) and runs `install.sh --yes --fail2ban --enable-epel --mail --mail-hostname mail.oxacc.test --no-mail-antivirus` on a host with firewalld (email on from the start), keeping the first administrator's one-time password it prints; asserts a second run changes nothing and creates no second administrator. The test host never reaches out: a unit drop-in sets `OXPANEL_MAIL_PORT25_CHECK=off` and points `OXPANEL_ACME_DIRECTORY_URL` at nothing before the engine first starts, and while phase 25 drives email a firewall rule refuses connections to port 25 of any other host. Default phases `10 25 20 30 60 95`. With `KEEP=1` the panel is also reachable from the workstation at `https://127.0.0.1:8443/` and the VM's port 443 at `127.0.0.1:8444` (a browser, or the panel's Playwright suites with `make ui-e2e-host`). |
| `ROOTFS=ext4` | `xfs` | Before anything is installed, phase 05 makes the VM's root an ext4 file system holding `/home` (the cloud image's XFS root copied, labels and all, to a second disk, which becomes the root at a reboot): the commonest VPS layout. Default phases `05 10 14 20 30 60 95` (`INSTALL=installer`), `05 10 12 14 20 30 60` (`INSTALL=upgrade`). |
| `OLD_REF=v0.4.0` | `v0.2.0` | `INSTALL=upgrade`: the release the old RPM (and its installer) is built from. |
| `GIT_REF=<branch or sha>` | current branch | Which commit the git install checks out. CI passes the pushed SHA. |
| `PHASES="10 15 20 24 30 40 50 60 70 80 90"` | all | Subset of phases (below). |
| `KEEP=1` | | Leave the VM running afterwards; the report prints the `ssh` line (`make acceptance-destroy` removes it). |
| `SOAK_N=20` | | Cycles for the soak phase. |
| `CONTINUE=1` | | Run remaining phases after a failure. |
| `TARGET=user@host` | | Use a machine you provide instead of a VM (`TARGET_KEY=path` for the key). Phases 15/60/70/80/90 reboot it, create accounts and attack them, so this needs `I_UNDERSTAND=1`. |

Phases: **05** (`ROOTFS=ext4`) the root file system becomes ext4, then a reboot onto it ·
**09** (installer mode) package signatures, before anything is installed: the signed release passes `--check` with no warning; refused, each with nothing installed and no key added to rpm's database: the same release without the test override (the pinned release key did not sign it), an unsigned engine RPM (accepted by `--check` only with `--allow-unsigned` or `allow_unsigned=yes`, with a warning), one signed by another key (also when the host's rpm database trusts that key, and with `--allow-unsigned`), a signed RPM changed afterwards, a replaced `RPM-GPG-KEY-oxpanel`, a `SHA256SUMS` changed under its old `SHA256SUMS.asc`, and an unsigned `--panel-rpm` (the signed engine is not installed first) ·
**10** install (`dnf install` of the RPM or the handbook's source install; MariaDB set up as in §3.5; services start; `--check-config`) ·
**12** (upgrade mode) upgrade the old engine (`OLD_REF`) to the current release with `install.sh`: first the same release unsigned, as `make dist` leaves it (no test override), is refused with nothing changed (no package, key or file under `/etc/oxpanel` or `/etc/nginx`, the old daemon not even restarted); then the signed release upgrades with no warning; tenants, sites and limits survive, and the new features (SFTP, databases and their trash, backups, the file manager, deleting the tenant in one step) work on the pre-existing tenant ·
**14** (`ROOTFS=ext4`) disk limits on the ext4 root in use: `install.sh --quota` switches quotas on while a process keeps writing in `/home`, with no reboot (or, after `install.sh --yes --quota` in phase 10, checks what it did); the fstab options, the quota file's label, the boot-time quotacheck drop-in; a second run changes nothing; then limits through the engine for files written as the account directly, over SFTP, by PHP and by the file manager, the inode limit, usage equal to `du`, raising, lowering and removing a limit, drift and its repair, deletion, a limit on an account the old engine made (upgrade), zero AVC denials (audit log and kernel log). Phase 60 then checks after the reboot that `quotaon.service` switched them on and the limit holds ·
**15** host preparation for disk quotas: runs §9.1's block (in installer mode the installer already did it, and is run again after the reboot), reboots, checks the quota option is on ·
**16** (installer mode) fail2ban: wrong SFTP passwords from one address of a network namespace get it banned, a correct login from another address works, an address on the ignore list is never banned, no AVC denials ·
**27** (`INSTALL=repo-panel-later`) the panel added to an engine-only server from the repository: an unsigned panel and one signed by another key are refused with nothing changed; the chosen route installs the panel, creates `panelapi`, serves it on 8443 (opened in firewalld), prints the first administrator's one-time password (never logged); the administrator signs in over HTTPS and the panel sees email, the database browser and login banning installed before it; every route run again changes nothing; reconcile clean, no request to a real certificate authority, zero AVC denials ·
**25** (product mode) the panel as a deployed service (unit, `panelapi`, SELinux domain, socket and file modes, Nginx order, firewall, reconcile clean), its transport (HTTPS, HTTP/2, TLS versions, body limits, the proxy secret on the socket), then **the whole product driven through the panel's HTTPS API as a browser does** (`phases/product/drive.py`: cookie, CSRF token, Origin, forced password change, two-factor enrolment; plan, reseller, customer and hosting account; static, PHP and Node.js sites fetched through Nginx; content uploaded over SFTP; certificate upload; the file manager (chunked upload, listing, editor, downloads compared byte for byte and their headers); PHP settings seen by a PHP page; a scheduled task run now; DNS hosting switched on with the installer and a record resolved with `dig`; email (`phases/product/mail.py`: a mail domain whose records appear in the hosted zone, mailboxes with a generated and a chosen password, delivery on port 25 read over IMAPS and POP3S with them, submission on 587 and 465, sending as another mailbox refused, the DKIM signature verified against the key the panel shows, forwarder, catch-all, autoresponder, a plan's mailbox, size and hourly sending limits enforced, an external provider and back, DKIM rotation in one step and in two steps, the deliverability check, the queue as administrator, webmail opened and signed in to with the panel-made password, a suspended account's mail frozen and deferred, another customer refused, mailbox deletion, mail in the backup restored, the account deletion refused with `account_has_mail` and then done in one step leaving nothing behind, and the domain taken up by another account); database used from PHP; backup and restore; suspend and resume; the database trash emptied, then the one-step deletion of the account), and what a tenant's code can reach of the panel (socket, database, secret, key; forged forwarding headers) ·
**19** (rpm and installer modes, after 18) the server's resolvers: a dead first `nameserver` (a black hole on the loopback) ahead of a test resolver that answers the rig's names; `install.sh --check` names it (`[!]`), and a list where none answers (`[✗]`); the installer warns and goes on; the mail check, the mail host's reverse DNS and an Automatic HTTPS name check (the authority switched off) still work, the dead one asked once per check; with none answering the checks say so instead of blaming the name; `/etc/resolv.conf` restored. Nothing leaves the VM ·
**21** (rpm, installer and upgrade modes, after 18) forged mail between customers and the mail server's doors: against a test authority on the loopback (SPF `-all`, DMARC `p=reject`), a customer's PHP page and a program of the account speak SMTP to the server's own port 25 (127.0.0.1, `::1`, the server's own address, and a public address it has) with a forged sender: each is accepted for the hosted mailbox, checked by the filter as mail from outside (`OXPANEL_SMTP_FROM_SELF`; SPF fails, DMARC's reject policy applies, the reader sees `spf=fail`, `dmarc=fail` and the spam mark, the authserv-id is still the mail host name); then every proper door with the filter's verdict printed: PHP `mail()`, submission on 587 and 465, a real webmail send through Roundcube, an autoresponder (each signed, its DKIM signature verified, no sender checks, no spam action, never taken for mail from the server), and a forwarder fed from outside (198.51.100.2, a network namespace) ·
**20** the 1219-check integration suite on the real host (`tests-integration/run-inside.sh`: everything above plus HTTPS and ACME against a local test CA, SFTP, quotas, databases and backups) ·
**24** one-click apps: the fixture "WordPress" release installed for real from a `file://` source (SHA-1, unpacking and php-cli as the account, database), served by Nginx and PHP-FPM, its login checked; list, reset, automatic updates, refusals, removal into the trash, the account's quota exhausted during the unpacking; one real download from wordpress.org, SKIPPED visibly when the VM cannot reach it ·
**26** a Laravel-shaped site (site fixes, §9.8): the document root is `public/`, the application one level up; PHP-FPM reads it and writes `storage/` and `bootstrap/cache/`, every request goes through `public/index.php`, `php artisan` runs as the account from a task on the minute, files written by either side stay usable by the other, zero AVC denials ·
**30** SELinux: enforcing, docroot labels, `semanage` rule lifecycle, site serves, **zero AVC denials** ·
**35** (rpm and installer modes, after 30) customers' PHP connecting out under enforcing: from a customer's PHP page HTTPS on 443 (a TLS handshake), a non-standard port, an SMTP greeting, a database port and `mail()`, to listeners on the VM's own address; all work as installed (`httpd_can_network_connect` on); `--no-php-network` leaves the boolean off, the connections out are denied (only `php-fpm` `name_connect` denials, counted) while `mail()` still works; a later run remembers the choice; `--php-network` switches it on; `--check` reports each state ·
**40** sandbox: private network/UTS/mount namespaces, seccomp, capability bounding set, read-only `/usr` ·
**50** `systemctl restart`, `SIGKILL` + auto-restart, a record forced back to `provisioning` is resumed with exactly one `useradd` ·
**36** (rpm and installer modes) the swap file: in installer mode what the install did is checked first; the swap stage creates `/swapfile` of the size the memory gives (root `0600`, labelled `swapfile_t`, one line in `/etc/fstab`), a second run (even with `--swap-size`) leaves existing swap alone, `--swap-size 1G`, a size that would leave less than 10 GB free (a warning, no file), a `/swapfile` not made by OxPanel left alone, a container (a stand-in `systemd-detect-virt`) skipped with the reason, `--no-swap` remembered and `--swap`; `--check` reports each state ·
**37** (rpm and installer modes) rpcbind: in installer mode the install switched it off (checked first); stopped, disabled and masked (nothing on port 111), a second run changes nothing, `--keep-rpcbind` brings it back and is remembered, an NFS line in `/etc/fstab` keeps it, then off again; `--check` reports each state ·
**60** reboot with two tenants and two sites; everything must come back (also the swap file, and rpcbind stays off) ·
**70** soak: N create/destroy cycles, then nothing may be left behind ·
**80** attacks: from inside a tenant's own PHP, Node.js and Python code, and from the network, try to read
other tenants and the engine, escape through planted links, exhaust memory, tasks and `/tmp`, outlive
suspension or deletion, smuggle requests; every attempt must fail (`docs/SECURITY.md`) ·
**90** performance on the real host: 100 tenants with a site each, time per step and its growth, Nginx reload time, daemon memory
(`docs/PERFORMANCE.md`) ·
**95** (installer mode) `install.sh --uninstall` keeps a tenant's account, home, database, database trash, backup, file-manager job history and site, and installing again finds the tenant with all of them.

Results land in `dist/acceptance/<UTC stamp>/` (`latest` symlink): `report.md`
with a per-phase table and failure context, `phases/*.log`, the VM's journals,
`audit.log`, nginx logs, generated configs and records, and the serial console.
Exit status 0 means every check passed. A full run takes roughly 8 minutes in
RPM mode and 15–20 in git mode (it compiles the daemon inside the VM).

In CI the `acceptance` job runs on every push to `main`, nightly, and on demand,
installing from git at the pushed commit and uploading the run directory as an
artifact.

**Dry-run mode** runs the real daemon and CLI without root against an
in-memory OS, so the panel can be developed on a laptop:

```sh
T=$HOME/ox; mkdir -p $T/nginx/conf.d $T/home $T/systemd
export OXPANEL_DRY_RUN=1 OXPANEL_STATE_DIR=$T/state OXPANEL_HOME_BASE=$T/home \
       OXPANEL_SYSTEMD_UNIT_DIR=$T/systemd OXPANEL_NGINX_CONF_DIR=$T/nginx/oxpanel.d \
       OXPANEL_NGINX_INCLUDE_FILE=$T/nginx/conf.d/00-oxpanel.conf \
       OXPANEL_BACKUP_DIR=$T/backups \
       OXPANEL_SOCKET_PATH=$T/oxpanel.sock OXPANEL_SOCKET_GROUP=
oxpanel-daemon --dry-run &
oxpanel-ctl --socket $T/oxpanel.sock tenant create alice --memory 512M
```

In dry-run the daemon allows its own uid as a peer, writes real files under the
configured directories (records, unit files, Nginx configs) and fakes
`useradd`, `nginx -t`, `systemctl` and friends.

Project rules for contributors are in `oxpanel-daemon/CLAUDE.md`; the
architecture in `oxpanel-daemon/PROJECT_DETAILS.md`.

## 12. Upgrading and uninstalling

### 12.1 Updating a server that uses the repository (0.5.1 and later)

One command does the whole update:

```sh
sudo oxpanel-update --check     # what would change; changes nothing
sudo oxpanel-update             # the update
```

`oxpanel-update` comes with the engine package. It:

1. looks up the newest engine in the repository the server was installed from
   (`/etc/yum.repos.d/oxpanel.repo`: its address and channel), downloads it and
   checks it against the release key in the installer **already on the server**
   (a repository that was tampered with cannot change the key that judges it);
   if anything does not check, it stops and nothing changes;
2. installs that package (the engine restarts and re-renders its configuration);
3. hands over to the installer **that came with the new package**, which runs
   every installer step (§3.0) for the new version: Nginx, SELinux, the
   firewall, the panel's web server and so on, and checks the result
   (`host reconcile`). Its last line is `RESULT: ok changes=N warnings=W …`.

An update keeps what the server has. It asks no questions, adds no optional
feature, and never installs MariaDB, PHP or Node.js on a server that was
installed without them (`--no-mariadb` and the like are remembered in
`/var/lib/oxpanel-installer/choices`). A second `oxpanel-update` with nothing new
changes nothing (`RESULT: ok changes=0`). Read the version's notes below first.

**Nothing updates OxPanel by itself.** The repository file is written with
`enabled=0`, so `dnf upgrade`, `dnf-automatic` and other unattended updates of
the operating system keep working as before but never touch OxPanel: a package
updated without its installer steps could leave the server half updated.
OxPanel changes only when you run `oxpanel-update` (schedule it yourself if you
want it automatic, e.g. a weekly timer running `oxpanel-update`; the default is
no automatic updates). If someone updates the package by hand anyway
(`dnf --enablerepo=oxpanel upgrade oxpanel-daemon`), the engine keeps running;
run `sudo oxpanel-update` afterwards and it completes the installer steps (it
says so).

**The panel from a file.** The panel is not in the public repository. To update
both, give the new panel package to the same command (on a server that has no
panel yet, the same command adds it: see "Adding the panel later" in §3.0):

```sh
sudo oxpanel-update --panel-rpm /root/oxpanel-panel-0.7.0-1.el9.x86_64.rpm
```

The engine is updated first, then the panel, in one run. Before anything
changes, the panel's engine requirement is compared with the engine version the
run will leave: a panel that needs a newer engine than the repository offers is
refused with a message naming both versions (`… needs oxpanel-daemon >= X, but
this run would leave the engine at Y. Update the engine first …`), and so is an
engine version that the installed panel does not accept.

**Going back (rollback).** Every kept version stays in the repository (the five
newest of each channel):

```sh
sudo oxpanel-update --to 0.5.1-1      # a given version, newer or older
```

Going back works within one minor version (0.5.x to 0.5.y): records do not
change format within it. Going back to an older minor version (0.6 to 0.5) is
refused unless `--force-rollback`, because a newer engine may have converted its
records in a way the older one cannot read; restore a backup instead. Versions
before 0.5.1 have no `oxpanel-update`; from such a version, come back with the
hosted installer: `curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --update`.

**Where the installer is.** On a server installed from the repository the
installer is `/usr/share/oxpanel/install.sh` (it comes with the engine package;
`oxpanel-update` runs it with `--update --yes`). There is no `./install.sh`
there: to add a part later, run `sudo bash /usr/share/oxpanel/install.sh --yes
--only …` (§3.0, "Switching on an optional feature later").

**A server installed from a folder** (any version) is switched to the repository
by running the hosted installer once with `--update`:

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --update
```

It installs the newest engine from the repository (checked first), writes the
repository file and runs every step with the new installer, keeping what the
server has. From then on, `sudo oxpanel-update`. (Without `--update` a run of the
hosted installer does the same, but installs the default components, such as
MariaDB, that the server may have been installed without.)

**Check by hand** what the server trusts and runs:

```sh
cat /etc/yum.repos.d/oxpanel.repo                              # address, channel, enabled=0, gpgcheck=1, repo_gpgcheck=1
gpg --show-keys /etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel           # fingerprint 6966 D27B …
rpm -q --qf '%{VERSION}-%{RELEASE} %{RSAHEADER:pgpsig}\n' oxpanel-daemon   # … Key ID 8ce14d07ce547c3e
sudo dnf --enablerepo=oxpanel --showduplicates list oxpanel-daemon   # what the repository offers (dnf checks its signature)
```

### 12.2 Upgrading from a release folder

**Upgrade:** put the new RPM beside `install.sh` and run `sudo ./install.sh --yes`
(§3.0), or install the RPM by hand (`dnf upgrade ./oxpanel-daemon-*.rpm`). The
acceptance rig proves the first path for 0.1.0 to 0.2.0 (`INSTALL=upgrade`: tenants
with a static, a PHP and a Node.js site made with the old engine keep their
accounts, limits and sites, `host reconcile` is clean, and the new features work on
them). The unit restarts automatically and the daemon re-renders its configuration
when it starts, records are versioned (`version` field) and older
records load with defaults for new fields. Backup, restore and file-manager jobs
that are running keep running in their own units and are picked up by the new
daemon; a customer deletion (cascade) that was running continues where it stopped.

**0.2.0 to 0.3.0** adds email (§9.3). The upgrade itself changes nothing for
hosts without email: the package adds two accounts (`oxpanel-mail`,
`oxpanel-webmail`), two units that only start once email is switched on, and
`/etc/php.d/90-oxpanel-mail.ini` (sites' `mail()` goes through OxPanel's
sendmail, which hands the message to Postfix's own sendmail unchanged while
email is off). Switch email on afterwards with `install.sh --mail`. The
acceptance rig proves the upgrade from 0.2.0 (`INSTALL=upgrade`).

**0.3.0 to 0.3.1** lowers the host's default sending limits to 30 and 20
recipients an hour and makes the default a setting (§9.3 "Email limits"):
email limits held exactly at the old defaults follow the new default; other
values stay as account overrides (0 becomes an explicit unlimited). The
package upgrade installs nothing: the filter's own resolver comes with the
next `install.sh --mail` run (Unbound is installed, `OXPANEL_MAIL_RESOLVER=true`
is written, `oxpanel-mail-resolver` starts); a plain `install.sh --yes` run
keeps the email settings it finds. The acceptance rig proves both upgrades:
`INSTALL=upgrade` (from 0.2.0) and `INSTALL=upgrade OLD_REF=v0.3.0` (from 0.3.0
with email set up by its own installer and email limits in its records).

**0.3.1 to 0.3.2** changes nothing on the host by itself. The package creates
two empty directories (`/etc/oxpanel/host-certificates.d`,
`/etc/pki/oxpanel-host`, §9.4) and relabels them; the engine writes nothing
there until a consumer registers a name (the panel 0.2.2 does when it is
enabled). `host reconcile` no longer reports backups made by an older engine as
`BACKUP_ARCHIVE_MODIFIED` (their manifest names the version that wrote it).
`install.sh` gains `--public-ipv4`/`--public-ipv6` and a list for `--only`; a
plain `install.sh --yes` run writes `OXPANEL_PUBLIC_IPV4`/`_IPV6` only when
`--dns-ipv4`/`--dns-ipv6` or the new options are given.

*A panel certificate copied by hand from the mail certificate.* A host where
the engine's certificate for the mail host name was copied onto the panel with
panel 0.2.1 (`oxpanel-panel-setup certificate --cert /etc/pki/oxpanel-mail/<name>.crt
--key /etc/pki/oxpanel-mail/<name>.key`), often with a cron job that repeats the
copy, needs one extra step. After the upgrade that copy counts as a certificate
installed by hand before 0.2.2: it is kept only until the engine's automatic
certificate for the panel's name exists. When the mail host name already
resolves to this host, that happens during the upgrade run itself (the
installer asks the engine for the panel's certificate right after enabling the
panel, and its last lines say "The panel's certificate: automatic (…)"). The
cron job does nothing while the mail certificate is unchanged, but after the
next renewal of the mail certificate it copies it again, and a copy installed
with `certificate --cert` from 0.2.2 on is the administrator's own: it wins over
the automatic certificate for good. So, on such a host:

```sh
# 1. Before the upgrade: remove the cron job that copies the certificate
#    (wherever it is: /etc/cron.weekly/, /etc/cron.d/, root's crontab).
sudo rm -f /etc/cron.weekly/oxpanel-panel-cert
sudo crontab -l 2>/dev/null | grep oxpanel-panel-setup    # nothing left?
# 2. Upgrade engine and panel together: the new bundle, the same options as before.
sudo ./install.sh --yes <the same options as before>
# 3. Check the panel's name (the mail host name, or --panel-hostname), which
#    certificate it serves, and the engine's view of it.
sudo oxpanel-panel-setup status        # name: mail.example.net / certificate: automatic (…, until …)
sudo oxpanel-ctl cert host panel       # state=issued, issuer, not_after
```

If the cron job already ran after the upgrade (status says "installed by the
administrator"), delete it and return to the automatic certificate with
`sudo oxpanel-panel-setup certificate --automatic`.

**0.3.2 to 0.4.0** adds the six tier 1 tools and changes no existing site by
itself: every site keeps exactly the Nginx file it had until a customer sets
one of the web tools (§9.5), and `ConfigureVirtualHost` from an older panel
keeps them. The package adds two system accounts (`oxpanel-dbbrowser`,
`oxpanel-apps`), the apps cache `/var/lib/oxpanel-apps` (§9.7), the unit
`oxpanel-db-browser.service` (inactive) and one SELinux file-context rule; the
engine creates `/etc/nginx/oxpanel-auth` when the first password-protected
folder is set. **The database browser is not installed by an upgrade**: a host
gets phpMyAdmin and its service only from `install.sh --db-browser` (§9.6); a
plain `install.sh --yes` run neither installs nor removes it. One-click apps
need php-cli, curl, MariaDB and php-mysqlnd; `host info` says
`apps_available=false` with the reason until they are there. Panel 0.2.2 keeps
working against engine 0.4.0 (it does not show the new tools); the acceptance
rig proves the upgrade (`INSTALL=upgrade`, from 0.3.2) and the old panel
(`INSTALL=product`). Email: the engine now restarts Rspamd (instead of
reloading it) when the filter's worker files change; a host where Rspamd was
already running when email was switched on (rspamd 4.3.1 keeps its old
listeners across a reload) loses the loopback ports 11332-11334 at the next
change, or at once with `sudo systemctl restart rspamd`.

**0.4.0 to 0.5.0** brings three things: signed packages, disk limits on ext4
(§9.1) and the site fixes (§9.8). Upgrade as before: put the new bundle in
place and run its `sudo ./install.sh --yes` with the options the server was
installed with.

*Signed packages.* From 0.5.0 on the release is signed (`docs/SIGNING.md`)
and `install.sh` installs only OxPanel packages signed by the release key
(§3.0, "Signatures"). A server installed from the unsigned 0.4.0 or older
packages needs no extra step: only the new packages are checked, against the
key built into the new `install.sh`; the preflight shows `SHA256SUMS.asc: good
signature by 6966 D27B …` and `signature ok: oxpanel-daemon-0.5.0-… (key 6966
D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E)`, then the upgrade goes on as
before (`oxpanel-daemon 0.4.0-1.el9 -> 0.5.0-1.el9`). Nothing is imported into
the host's rpm database. A bundle whose packages are not signed is refused
before anything changes (the server keeps running 0.4.0); installing an
unsigned build needs `--allow-unsigned`, and the run warns. A bundle that
includes the panel (`make dist PANEL_RPM=…`) has the panel package signed by
`make sign` too, and the installer checks it the same way. `dnf upgrade
./oxpanel-daemon-*.rpm` by hand checks no signature (dnf does not check local
files), so check one first as `docs/SIGNING.md` shows.

*Disk limits on ext4.* Nothing changes until you ask for it. A host whose
homes are on ext4 reported `disk_quota=false` before and still does after the
upgrade: the quotas are switched on by `sudo ./install.sh --quota` (once;
live, no reboot), after which every existing account can be given a limit
with `tenant set-limits` (accounts without a disk limit keep none). The
package now recommends `quota` (so a plain `dnf` upgrade with weak
dependencies installs it; nothing runs it until quotas are switched on). XFS
hosts see no change: the same commands, the same output.

*Site fixes.* What the upgrade changes by itself: at the first start of the
new engine every site's Nginx file gains one location, `/.well-known/` served
as static files (files customers put there were answered 404 before). What it
does **not** change: sites that existed before keep running `*.php` in
WordPress upload folders (their records have no switch, which reads as off),
so no site's behaviour changes unannounced; tasks keep their schedules and
random delays. After the upgrade, once:

```sh
sudo oxpanel-ctl web no-scripts-all             # every site: the switch, and *.php already in upload folders
# look at the files it lists (as the account, e.g. through the panel's file manager); then
sudo oxpanel-ctl web no-scripts-all --apply     # switch it on for every site that has it off
```

Panel 0.5.0 keeps working against the engine (it does not show the new
tools); `ConfigureVirtualHost` keeps them.

The acceptance rig proves the upgrade from 0.4.0 with a signed release (a
throwaway key): `INSTALL=upgrade OLD_REF=v0.4.0` (XFS), and with
`ROOTFS=ext4` (the old engine on an ext4 root, then quotas switched on and a
limit given to an account the old engine made); phase 12 also checks what the
site fixes change and leave.

**0.5.0 to 0.5.1** changes how OxPanel is installed and updated, not what it
does: the signed repository, the one-line install, `oxpanel-update` (§12.1), and
the installer now comes with the package (`/usr/share/oxpanel/install.sh`, with
`/usr/sbin/oxpanel-update`). Nothing changes on the host until you choose a way:

- to keep updating from folders: copy the 0.5.1 folder and run its
  `sudo ./install.sh --yes` with the options the server was installed with, as
  before;
- to move to the repository: `curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --update`
  once (§12.1), then `sudo oxpanel-update` for every later version.

A 0.5.0 server installed with 0.5.0's own `install.sh --repo-url` has a
repository file in the old form (the package folder as `baseurl`, enabled for
dnf); the 0.5.1 installer replaces it with the new form (`enabled=0`, the
repository's root and channel recorded). 0.5.0's installer stops at its first
line when it is read from a pipe (`curl … | bash`); 0.5.1's does not.

The acceptance rig proves: the one-line install and `oxpanel-update` with a panel
from a file (`INSTALL=repo`), and a 0.5.0 server from its folder, or from a
repository by 0.5.0's own installer, switched to the repository and updated
(`INSTALL=repo-upgrade OLD_REF=v0.5.0 OLD_FROM=bundle|repo`).

**0.5.1 to 0.5.2** corrects one fault: in the database browser (§9.6),
phpMyAdmin opened but its JavaScript did not run, so the list of databases stayed
empty and its pages did not work. Nothing else changes. Update as usual
(`sudo oxpanel-update`, or `sudo ./install.sh --yes` in the 0.5.2 folder); there
is nothing to do by hand. When the new engine starts it rewrites the browser's
Nginx file and reloads Nginx; to check afterwards:

```sh
grep -c 'js/messages' /etc/nginx/conf.d/oxpanel-db-browser.conf    # 1
curl -s -o /dev/null -w '%{http_code}\n' https://db.example.net/js/messages.php   # 200
```

A server without the database browser is not affected. The acceptance rig proves
the update from 0.5.1 with the browser switched on (`INSTALL=upgrade OLD_REF=v0.5.1`:
the old file refuses `js/messages.php`; after the update the page loads all its
scripts and the list of databases shows the account's databases).

**0.5.2 to 0.5.3** brings the server check: `install.sh --check` with the
options of a planned install now reports everything the install needs, one line
per check, and ends with `CHECK: ready` or `CHECK: not ready: …` (§3.0, "Step by
step", step 2). Before, it stopped at the first problem and checked less; it
still changes nothing. `oxpanel-update --check` is unchanged: it says what an
update would do. On a server, the update changes nothing but one message. A run of the
installer that does not name `--fail2ban` (`oxpanel-update`, adding the panel or
another part later) now says in its `[fail2ban]` stage that login banning set up
earlier is running and left as it is (`set up earlier and left as it is: fail2ban
is running with …`); 0.5.2 said, wrongly, `not requested (--fail2ban): … limited
only by sshd's own penalties`, although fail2ban kept running. It also brings
serde_json 1.0.157, the JSON library, which corrects three advisories
(RUSTSEC-2026-0649, -0650 and -0659), and pin-project-lite 0.2.19 (the version
before was withdrawn by its authors), and this handbook gains the installation step by
step (§3.0, "Step by step") and adding the panel to a server installed without
it (§3.0, "Adding the panel later"). Update as usual (`sudo oxpanel-update`, or
`sudo ./install.sh --yes` in the 0.5.3 folder); there is nothing to do by hand.
The acceptance rig proves the update from 0.5.2 from its folder
(`INSTALL=upgrade OLD_REF=v0.5.2`) and from the repository
(`INSTALL=repo-upgrade OLD_REF=v0.5.2 OLD_FROM=bundle|repo`), and the panel added
later (`INSTALL=repo-panel-later`).

**0.5.3 to 0.5.4** corrects the engine's DNS checks and lets customers' PHP
connect out. The engine asked only the first `nameserver` of `/etc/resolv.conf`;
on a server whose first one does not answer (a provider image's leftover), the
mail checks said the mail name did not resolve and the reverse-DNS warning
appeared although DNS was right. Now it asks each in turn (at most three, as the
system does) and, when none answers, says that the server's resolvers do not
answer, naming them (§10, "The panel says a name does not resolve, but DNS is
correct"). `install.sh --check` asks each resolver and names a dead one, and the
installer warns about it. Customers' PHP runs in the web server's SELinux domain,
where connections out were denied (WordPress updates and plugins, payment and mail
APIs, a database on another server); the installer and the package now switch
`httpd_can_network_connect` on, unless `--no-php-network` (remembered; see the
stage table in §3.0). Update as usual (`sudo oxpanel-update`, or `sudo ./install.sh
--yes` in the 0.5.4 folder): there is nothing to do by hand. On a server you do not
update yet, the same by hand: `sudo setsebool -P httpd_can_network_connect on`.
`install.sh --check` on an installed server says whether it is on. Its port-80 line
reads `port 80 is held by httpd (httpd.service): the installer stops`. It also
brings serde 1.0.230 (the version before was withdrawn by its authors). The
acceptance rig proves both on an enforcing VM (phases 19 and 35) and the update
from 0.5.3 (`INSTALL=upgrade OLD_REF=v0.5.3`, `INSTALL=repo-upgrade OLD_REF=v0.5.3`).

**0.5.4 to 0.5.5** repairs the file manager on AlmaLinux 9.9 and closes a way
to forge mail between customers. *AlmaLinux 9.9:* its systemd (252-79) makes the
sandbox setting `RestrictSUIDSGID` refuse the system call the engine uses to keep
every file operation inside a customer's home, so the file manager, copying and
moving, archives, error pages and one-click apps failed ("Function not
implemented" in the engine's journal). 0.5.5 no longer uses that setting on the
engine and its file workers (§10 has the details, and the interim drop-in: if you
added `/etc/systemd/system/oxpanel-daemon.service.d/50-restrictsuidsgid.conf`,
remove it after the update and run `sudo systemctl daemon-reload && sudo systemctl
restart oxpanel-daemon`). *Mail:* a customer's code could hand mail with a forged
sender to another customer's mailbox through the server's own port 25; such mail is
now checked like mail from outside (§9.3, "Which doors are trusted"); mail sent
through sites, mailboxes, webmail and autoresponders is unchanged. A customer's
application that delivers to `localhost` port 25 without a login still works, but
its mail is now judged like mail from outside: give it a mailbox login on 587.
*The server:* the update (like every installer run) creates a swap file when the
server has none and switches rpcbind off unless the server uses NFS (§3.0, "A swap
file, when the server has no swap" and "rpcbind switched off"; `--no-swap` and `--keep-rpcbind` keep things as
they are, and are remembered). The engine no longer logs a warning twice a minute
because the distribution's `named.service` is (rightly) not running. Update as
usual (`sudo oxpanel-update`, or `sudo ./install.sh --yes` in the 0.5.5 folder).
The acceptance rig now runs AlmaLinux 9.9 (VM image, build and integration
image) and proves the update from 0.5.4 (`INSTALL=upgrade OLD_REF=v0.5.4`,
`INSTALL=repo-upgrade OLD_REF=v0.5.4`).

**Uninstall the engine, keep the tenants:** `sudo ./install.sh --uninstall` (on a server
from the repository: `sudo /usr/share/oxpanel/install.sh --uninstall`; asks first;
`--yes` to skip the question). It removes the engine package (and the panel package, if
installed) and what the installer itself added (the fail2ban jail file, the repository
file and its key in `/etc/pki/rpm-gpg`), and **never** touches customers' accounts, homes, databases or backups. It prints
what it left, in short: tenant accounts and homes, `/var/lib/oxpanel` (so installing again
finds every tenant, and the records of jobs in progress, which a reinstalled engine concludes
or continues), MariaDB with its data and its hardening file (and the deleted databases in the
trash, which only the engine purges), `/var/lib/oxpanel-backups`,
`/etc/pki/oxpanel`, the Nginx files of the sites (they keep being served), the sshd drop-in
and the SFTP keys, per-tenant slices, PHP and application units (still running, no longer
manageable; Node.js and Python applications need the OxPanel SELinux module that the
package removal takes out, so they stop until you install again), the disk-quota setup
(§9.1: the mount options, and on ext4 the quota file, its file-context rule if one was
needed and the quotacheck drop-in; the customers' limits stay enforced), and all other
packages and firewall rules. By hand:

```sh
sudo systemctl disable --now oxpanel-daemon
sudo dnf remove oxpanel-daemon
# left in place on purpose: /var/lib/oxpanel, /home/<tenants>, /etc/systemd/system/oxpanel-tenant-*.slice,
# /etc/nginx/oxpanel.d, /etc/nginx/conf.d/00-oxpanel.conf, the accounts themselves, /etc/oxpanel/daemon.env,
# the backups in /var/lib/oxpanel-backups
```

**Remove everything:** delete every tenant through the API first (`tenant delete NAME
--cascade --confirm NAME --wait` removes a tenant with its sites, databases, trash, backups
that are not retained and home in one job) — that is the only path
that cleans up accounts, ACLs, SELinux rules and units consistently — then
uninstall and remove `/var/lib/oxpanel`, `/var/lib/oxpanel-backups`, `/etc/nginx/oxpanel.d`,
`/etc/nginx/conf.d/00-oxpanel.conf`, `/etc/oxpanel`, and the `oxpanel` group.

## 13. Security notes for operators

- The daemon is root; its blast radius is bounded by the unit
  (`packaging/systemd/oxpanel-daemon.service`). Do not "fix" a problem by
  loosening `ReadWritePaths`, capabilities or the syscall filter without
  understanding which tool needs it — the file documents each entry.
- Membership in the `oxpanel` group is equivalent to root-level control of
  tenants. Grant it to service accounts and administrators only, never to
  tenants.
- Keep `/etc/oxpanel/daemon.env` root-readable (`0640`, as installed).
- Private keys of sites live only in `/etc/pki/oxpanel` (root `0700`). They are
  never logged, never returned by the API and never on a command line; the
  ACME client runs as `oxpanel-acme` and cannot read them (it only ever sees
  signing requests). Back up `/etc/pki/oxpanel` with `/var/lib/oxpanel`.
- Never add an administrator or service account to the `oxpanel-tenants`
  group: sshd confines its members to chrooted SFTP with OxPanel's keys.
- Two unit directives cannot be verified in the container-based integration
  test: `PrivateNetwork=` and `ProtectHostname=`. They are standard systemd
  features and expected to work on a real host, but confirm with
  `systemctl status oxpanel-daemon` (no "ignoring" warnings) after the first
  production start.
- The SELinux path (`semanage fcontext`, `restorecon`) is likewise only
  exercised on a real enforcing host; test one tenant and one site there
  before rolling out.
- Databases: the daemon only ever sends SQL on the `mariadb` client's
  standard input, never as an argument, and only a password *hash* (what
  MariaDB stores for `mysql_native_password`), never the password. The hash
  is still a secret (it can be attacked offline): it appears in MariaDB's
  general and binary logs if you enable them, like any `ALTER USER`. Keep
  those logs root-only. Do not give tenants `root` or any account with
  `CREATE USER`/`GRANT OPTION` — OxPanel's isolation between tenants rests on
  the grants it writes.
- Restoring tenant SQL as root is dangerous. A tenant can write a stored
  routine or trigger whose body makes the `mariadb` client split it
  differently from the server (a `--` followed by a control character is a
  comment to the server, not to the client; `\g` in it sends a statement).
  Replayed by `mariadb-dump --routines | mariadb` as root — the usual
  migration recipe — that runs SQL of the tenant's choosing as root
  (demonstrated on MariaDB 10.5). OxPanel's own dumps leave triggers, routines
  and events out of the SQL and re-creates them safely; if you move databases
  by hand, load dumps with `mariadb --binary-mode --sandbox` and without
  `--routines`/`--triggers`/`--events`, or as an account that holds only the
  target database.
- Report security issues privately to the maintainers, not in public issues.
