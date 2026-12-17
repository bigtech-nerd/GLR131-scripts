# CP19 Hardening Scripts

> **Semifinals: use the scripts in [`semifinals/`](semifinals/README.md).** They are the newest versions, with the
> 12/12 state round lessons and the lockdown pre-check. The folders below are kept for reference.

Menu-driven hardening scripts for CP19 practice and competition images, built from the CP-18 and CP-19
answer keys and extended with CIS Level 1 benchmark items. Every scored item in the CP-19 Introductory, Round 1 and
Round 2 vulnerability lists is covered (except the forensics answers).

| Script | Target | Run as |
|---|---|---|
| [`linux/cp_debian12_harden.sh`](linux/cp_debian12_harden.sh) | Debian 12 (bookworm) | `sudo bash cp_debian12_harden.sh` |
| [`linux/cp_mint21_harden.sh`](linux/cp_mint21_harden.sh) | Linux Mint 21 (Ubuntu 22.04 base) | `sudo bash cp_mint21_harden.sh` |
| [`linux/cp_ubuntu_harden.sh`](linux/cp_ubuntu_harden.sh) | Ubuntu 22.04 / 24.04 | `sudo bash cp_ubuntu_harden.sh` |
| [`freebsd/cp19_freebsd_harden.sh`](freebsd/cp19_freebsd_harden.sh) | FreeBSD 13 / 14 | `su -` then `sh cp19_freebsd_harden.sh` |
| [`windows/CP19_Server2022.ps1`](windows/CP19_Server2022.ps1) | Windows Server 2022 | Administrator PowerShell (see below) |
| [`windows/CP19_Windows11.ps1`](windows/CP19_Windows11.ps1) | Windows 11 (also Windows 10) | Administrator PowerShell (see below) |

## Before you run anything

1. **Read the README on the image and answer every forensics question first.** Removing a backdoor, program or
   file can destroy the answer.
2. Note the authorized users and administrators, required groups, services (SSH, RDP, FTP, Apache, MySQL...),
   shares and **required software** (the scripts install missing required packages, e.g. X2Go).
3. Take a VM snapshot if you can.

Nothing is hardcoded to one practice image: each script asks for the README's users, admins and required services.
Every script (Linux, FreeBSD and Windows) first **tries to read the authorized administrators and users from the
README itself**. It finds the README on the Desktop, including a link to a local or web page, and shows the lists
for you to confirm, so a typo can't make it offer to delete a real user. Say no to type the lists yourself.
Every destructive step asks first, and suspicious files are **quarantined** (moved), not deleted.

## Linux (Debian 12 / Mint 21 / Ubuntu)

```bash
sudo bash cp_debian12_harden.sh     # or cp_mint21_harden.sh / cp_ubuntu_harden.sh
```

Pick menu items one at a time, or `A` to run everything in the recommended order. Useful menu options:

* `20` read-only forensics helper (base64/ROT13/hex decoding, media file locations, listening ports)
* `22` CIS Level 1 extras
* `23` application security: browser policies (Firefox / Chromium / Chrome) and LibreOffice macro security High

Services the README requires are **installed if missing, started, protected from removal and hardened**:

* Apache: version hidden, PHP hardened
* MySQL/MariaDB: no anonymous users, no remote root, no test database, localhost only
* Samba: SMB1 off, signing mandatory
* nginx: version hidden, directory listing off
* Postfix/Dovecot: no open relay, VRFY off, no plain-text logins without TLS
* PostgreSQL: localhost only, passwordless (`trust`) logins replaced
* vsftpd: SSL on, and set to the README's mode: local users, anonymous-only (CP19 Mint Training 2: "FTP users must
  logon as anonymous") or both

NFS exports with `no_root_squash` or `insecure` are flagged and fixed ("File Sharing").

If removing a prohibited package would also uninstall something else, the script lists it and asks first. For example,
purging `socat` on Ubuntu also removes `mariadb-server`, and a database the README requires is never removed.

Backdoor checks include trojaned package files (`dpkg --verify`, then reinstall), `/etc/ld.so.preload`, rogue systemd
timers and services, netcat/python listeners, cron jobs, SUID shells and hidden UID-0 accounts.
Backups and logs go to `~/Desktop/backups` and `~/Desktop/logs` of the user who ran `sudo`.

If the script came through Windows and you see `$'\r': command not found`, fix the line endings with:

```bash
sed -i 's/\r$//' cp_*.sh
```

## FreeBSD

New to FreeBSD? Read **[`freebsd/FreeBSD-primer.md`](freebsd/FreeBSD-primer.md)** first. It covers the five big differences
from Linux, a Linux-to-FreeBSD command cheat sheet, where every config file lives, and how each scoring category maps
to FreeBSD.

```sh
su -
sh cp19_freebsd_harden.sh       # plain POSIX sh: FreeBSD has no bash by default
```

The FreeBSD script has the same style of menu, with FreeBSD tools behind it:

* users and admins via `pw` and group `wheel` (lists read from the README); system accounts with login shells are
  offered nologin, and root can get a new strong password
* passwords via `pam_passwdqc` (14+ characters) and `login.conf` (90-day expiry); `nullok` removed from PAM so
  blank passwords can't log in
* services via `rc.conf`/`sysrc`, with sendmail fully off unless mail is required, and ntpd time sync on
* SSH hardening with blacklistd against brute force, plus strong ciphers/MACs/key exchange only
* LightDM guest and automatic login off (SLiM too; SDDM/GDM autologin flagged), and a locked Firefox security policy
* media and password files searched across the **whole** system (the README, forensics files and the script's own
  logs are never offered)
* `pkg` repositories with signature checking turned off are fixed (official repo) or offered for disabling
* the `pf` or `ipfw` firewall (asked, per the README)
* sysctl hardening, including **ASLR, which is off by default on FreeBSD**
* `freebsd-update` + `pkg upgrade` + `pkg audit`, with daily automatic checks
* games and file-sharing tools found by package category (`games/`, `net-p2p/`)
* backdoor hunting with `sockstat`, crontabs, `/usr/local/etc/rc.d`, inetd and `pkg check -s`
* `toor` (FreeBSD's spare root account) kept but with no usable password
* verification by scoring category

## Windows Server 2022 / Windows 11

Newer to Windows? Read **[`windows/Windows-primer.md`](windows/Windows-primer.md)** first. It covers how to run
the script, where every setting lives (with the Linux equivalent), how to fix each scored item by hand, the
penalties to avoid, and forensics one-liners. **[`windows/CP19-coverage.md`](windows/CP19-coverage.md)** maps every
Windows item from the CP-19 Intro, Round 1 and Round 2 images to the menu item that fixes it.

In an **Administrator** PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& "C:\CP19_Server2022.ps1"     # or C:\CP19_Windows11.ps1
```

Both have the same menu. Useful menu options:

* `13` Windows Update: searches, downloads and **installs** missing updates
* `15` read-only forensics helper
* `17` CIS Level 1 extras (Server 2022 profile, or Windows 11 Enterprise profile)
* `18` browser security policies (Firefox / Chrome / Edge)
* `20` file permission audit: system folders and service programs ordinary users can modify, plus unquoted
  service paths ("Operating System Permissions")
* `19` extra malware checks: **web shells** in IIS folders (scripts in upload folders, or pages that launch programs),
  replaced `sethc.exe`/`utilman.exe`, hosts file, WMI persistence, inbound firewall rules for odd programs, and a
  Defender quick scan

When the README requires IIS, **directory browsing is turned off** server-wide, on every site, and in any `web.config`
that turns it back on. The IIS version header is also hidden. RDP **network level authentication** is set even when Remote
Desktop is turned off.

Both scripts **read the authorized administrators and users from the README** and ask you to confirm them, so a typo
can't make the script offer to delete a real user. The README and forensics-question files are never offered for deletion.
Both scripts find accounts with a **blank password**. Each account is probed at most once per 30 minutes, and never the
signed-in user, so re-running can't trip the lockout threshold. Exploit scripts like `shellshock-exploit.py` are found by
name, and every other script in user folders is listed in `C:\CP_Logs\scripts_to_review.txt` to open by hand.

Also set: LibreOffice macro security High (locked by policy and in each user's settings) and a password-protected
screen saver after 15 minutes for every user, including accounts created later. When you keep the IIS FTP server,
anonymous logins follow the README. Without winget (Server 2022), Firefox, Chrome and Notepad++ can be updated from
their official sites, and an installer only runs if its digital signature is valid and from the right publisher.

Windows 11 differences: Remote Desktop is turned **off** unless you say the README requires it (most Win11 keys score
"Remote desktop sharing is turned off"). Apps are updated in place with `winget`.

Logs go to `C:\CP_Logs`, and quarantined files to `C:\CP_Quarantine`. Reboot afterwards: Windows updates, LSA protection
and the SMB1 client change apply after a restart.

## Verification by scoring category

The final verification step (Linux menu `19`, Windows menu `14`) files every check under the scoring categories
(Account Policies, Application Security, Defensive Countermeasures, Local Policies, OS Updates, Malware, Prohibited
Files, Unwanted Software, Service Auditing, Uncategorized OS Settings, User Auditing). It ends with a per-category
summary, so you can see where points are still missing.

## Values worth knowing

* Minimum password length is **14** everywhere (CIS; the answer keys need 12 or more). A password that works with every script:
  14+ characters with upper, lower, digit and symbol, no dictionary words, no runs like `abcd`/`1234`, nothing repeated 4 times.
* Lockout threshold on Windows is **5**. CIS wants 5 or fewer, and CP19 penalizes anything below 5.
* SSH (Linux) and Remote Desktop (Server 2022) are **kept by default**, because removing a required one is a penalty.
  On Windows 11, Remote Desktop defaults to off.
* Files inside kept shares and FTP folders are never deleted (deleting business files is a penalty).

## Testing

* **Linux:** all three scripts were run end-to-end in Debian 12, Mint-like and Ubuntu 22.04 containers with systemd,
  with the answer-key vulnerabilities planted. The planted items included unauthorized and hidden UID-0 users, netcat and
  Python backdoors, a trojaned package binary, `ld.so.preload`, a rogue timer, media files, weak MySQL/PostgreSQL logins,
  an NFS export and nginx/Postfix misconfigurations. Each run also confirms the machine **still works afterwards**:
  * the user can still SSH in with the new password, and sudo works
  * apt works and no package is left broken
  * login shells start clean, and no service newly fails
  * cron and DNS work, and LibreOffice starts

  Each script is run twice (safe to re-run), and every menu item is also run **on its own** in reverse order, to catch
  steps that depend on another step having run first. auditd, AppArmor, time sync and snap can't run inside containers,
  and Mint's `mintupdate-automation` only exists on real Mint, so check those on a real VM.
* **FreeBSD:** ShellCheck (strict POSIX `sh`) and `dash` report no problems. Every config-file edit is unit-tested on
  FreeBSD-format samples (`freebsd/tests/test_helpers.sh`: login.conf, pam.d/passwd and pam.d/system, smb4.conf,
  my.cnf, crontabs, hosts, lightdm.conf, pkg repo files, `pkg`/`sockstat` output, the README reader, and which
  files are protected from deletion). All tests pass under four awk implementations, including BWK awk (the one FreeBSD
  ships), and each edit is run twice to confirm re-runs don't duplicate anything. It has **not yet run on a real
  FreeBSD machine**, so try it on a FreeBSD VM first.
* **Windows (both scripts):** every section was run in a sandbox that redirects registry writes and records system
  changes, while keeping each real cmdlet's parameter checks. That covers the script's own startup, forensics prompt and
  menu loop (option `A`, an invalid choice, `Q`), and every menu item on its own. Windows Update was tested against a
  fake update service, and IIS, web shells, WMI persistence, the hosts file and weak folder permissions against planted
  examples. It produced zero errors, and PSScriptAnalyzer reports no findings.
  Neither has been run on a real Windows Server 2022 or Windows 11 machine yet, so try each on a training VM first.

Use these only on CP19 images or other systems you are authorized to administer.
