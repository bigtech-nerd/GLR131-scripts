# FreeBSD primer for the CP19 FreeBSD round

FreeBSD is a Unix like Linux, and most everyday commands (`ls`, `cd`, `grep`, `find`, `ps`, `kill`, `chmod`, `ssh`)
work the same. What changes is **how the system is run**: services, packages, users, the firewall and updates all
use different tools. This page covers what you need for the round.

## The five big differences

1. **No systemd.** Services are switched on in `/etc/rc.conf` (one `name_enable="YES"` line each) and controlled with
   `service`. Use `sysrc` to edit rc.conf safely.
2. **Base system vs. packages.** The OS itself (kernel, `/bin`, `/usr/bin`, `sshd`, `nc`, ...) is updated with
   `freebsd-update`. Extra software (Apache, Firefox, sudo, ...) comes from `pkg`, and its configs live in
   **`/usr/local/etc`**, not `/etc`.
3. **Admins = group `wheel`.** Only `wheel` members can `su` to root. `sudo` isn't installed by default; if it is, it's
   configured in `/usr/local/etc/sudoers`.
4. **`/home` is really `/usr/home`.** `/home` is a link to it.
5. **The default shell is `sh`** (root may use `csh`/`tcsh`). There's no `bash` unless someone installed it.

## Linux → FreeBSD cheat sheet

| Task | Linux | FreeBSD |
|---|---|---|
| Become root | `sudo -i` | `su -` (you must be in `wheel`) |
| List services that start at boot | `systemctl list-unit-files --state=enabled` | `service -e` |
| Start / stop / status | `systemctl start x` | `service x start` / `stop` / `status` |
| Disable at boot | `systemctl disable x` | `sysrc x_enable=NO` (then `service x stop`) |
| Show rc.conf settings | | `sysrc -a` |
| Install / remove software | `apt install x` / `apt purge x` | `pkg install x` / `pkg delete x` |
| List installed software | `dpkg -l` | `pkg info` (`pkg info -e x` = is it installed?) |
| Update software | `apt update && apt upgrade` | `pkg update && pkg upgrade` |
| Update the OS | (same as above) | `freebsd-update fetch install` |
| Known-vulnerable packages | | `pkg audit -F` |
| Which package owns a file | `dpkg -S file` | `pkg which file` |
| Add / delete user | `adduser` / `deluser` | `adduser` or `pw useradd x -m` / `pw userdel x -r` |
| Change password | `passwd x` | `passwd x` |
| Add user to group | `usermod -aG g x` | `pw groupmod g -m x` |
| Remove user from group | `gpasswd -d x g` | `pw groupmod g -d x` |
| Create group | `groupadd g` | `pw groupadd g` |
| Lock an account | `passwd -l x` | `pw lock x` |
| Password hashes | `/etc/shadow` | `/etc/master.passwd` (edit with `vipw` only) |
| Password expiry | `chage -M 90 x` | `pw usermod x -p +90d` |
| Listening ports + programs | `ss -tulpn` | `sockstat -46l` |
| Program behind a PID | `ls -l /proc/PID/exe` | `procstat -b PID` |
| Firewall | `ufw enable` | `pf` (`/etc/pf.conf`) or `ipfw` |
| Firewall status | `ufw status` | `pfctl -si` / `pfctl -sr` (pf), `ipfw list` (ipfw) |
| Kernel settings | `sysctl -w a=b`, `/etc/sysctl.conf` | `sysctl a=b`, `/etc/sysctl.conf` (same idea) |
| Logs | `journalctl`, `/var/log/auth.log` | `/var/log/messages`, `/var/log/auth.log`, `/var/log/security` |
| Cron jobs | `crontab -l -u x`, `/etc/cron.d` | same, plus files in `/var/cron/tabs/` |
| Hash a file | `md5sum` / `sha256sum` | `md5 file` / `sha256 file` |
| Base64 decode | `base64 -d` | `b64decode -r` or `openssl base64 -d` |
| Text editor | `nano` | **`ee`** (easiest: Esc opens the menu), or `vi` |

## Where things live

| What | File |
|---|---|
| Services that start at boot, hostname, firewall on/off | `/etc/rc.conf` |
| SSH server | `/etc/ssh/sshd_config` (restart: `service sshd restart`) |
| Password rules (strength) | `/etc/pam.d/passwd` (`pam_passwdqc` line) |
| Password expiry, hash type, umask | `/etc/login.conf` (run `cap_mkdb /etc/login.conf` after editing) |
| Who may `su` | `/etc/pam.d/su` (`pam_group.so ... group=wheel`) |
| sudo | `/usr/local/etc/sudoers` (edit with `visudo`) |
| pf firewall rules | `/etc/pf.conf` (test: `pfctl -nf /etc/pf.conf`) |
| Old-style network services (telnet, ftp) | `/etc/inetd.conf` |
| Apache / nginx / MySQL / Samba / vsftpd | `/usr/local/etc/apache24/`, `/usr/local/etc/nginx/`, `/usr/local/etc/mysql/`, `/usr/local/etc/smb4.conf`, `/usr/local/etc/vsftpd.conf` |
| Startup scripts for packages (backdoors hide here) | `/usr/local/etc/rc.d/` |
| Single-user mode password | `/etc/ttys` (`console ... insecure` = asks for root's password) |

## How the scored items map to FreeBSD

| Category | What to do | How |
|---|---|---|
| User Auditing | Remove unauthorized users | `pw userdel name -r` |
| User Auditing | Admins / not admins | `pw groupmod wheel -m name` / `pw groupmod wheel -d name` |
| User Auditing | Hidden root accounts | `awk -F: '$3==0' /etc/passwd`: only `root` and `toor` are normal. `toor` is FreeBSD's spare root account and should have no usable password (`pw usermod toor -h -`) |
| Account Policies | Password length/strength | `pam_passwdqc` in `/etc/pam.d/passwd` |
| User Auditing | System accounts that can log in | `awk -F: '$3<1000 && $7!~/nologin/' /etc/passwd`, then `pw usermod name -s /usr/sbin/nologin` |
| Account Policies | Password expiry | `passwordtime=90d` in `/etc/login.conf`, then `cap_mkdb /etc/login.conf` |
| Account Policies | Blank passwords can log in | remove `nullok` from `/etc/pam.d/system` (FreeBSD ships it there) |
| Defensive Countermeasures | Firewall | `sysrc pf_enable=YES` and `service pf start` (or ipfw, if the README says so) |
| Service Auditing | Turn off a service | `sysrc name_enable=NO; service name stop` |
| Service Auditing | Mail | `sysrc sendmail_enable=NONE` (sendmail runs by default!) |
| Application Security | SSH | `PermitRootLogin no`, `PermitEmptyPasswords no`, strong `Ciphers`/`MACs` in sshd_config; check with `sshd -t` |
| Application Security | Firefox | policy file `/usr/local/lib/firefox/distribution/policies.json` |
| Uncategorized OS Settings | Guest / automatic login | `/usr/local/etc/lightdm/lightdm.conf`: `allow-guest=false`, no `autologin-user=` |
| Service Auditing | Time sync | `sysrc ntpd_enable=YES ntpd_sync_on_start=YES; service ntpd start` |
| OS Updates | Package signatures | `/etc/pkg/FreeBSD.conf` must say `signature_type: "fingerprints"`; a repo with `"none"` is a red flag |
| OS Updates | Patch the OS | `freebsd-update fetch install` |
| Application Updates | Update packages | `pkg update && pkg upgrade` |
| Unwanted Software | Remove tools/games | `pkg delete name`. `pkg query '%n %o'` shows each package's category: anything in `games/` or `net-p2p/` is a game or file-sharing tool |
| Prohibited Files | Find media | `find / -iname '*.mp3' -not -path '/usr/share/*'` (not just `/usr/home`: images hide files in `/opt`, `/srv`...) |
| Malware | Backdoors | `sockstat -46l`, crontabs, `/usr/local/etc/rc.d/`, `/etc/rc.local`, `/etc/inetd.conf`. `nc` is part of the base system, so it can't be uninstalled: kill the listener and remove what starts it |
| Uncategorized OS Settings | ASLR | **Off by default on FreeBSD 13/14**: `sysctl kern.elf64.aslr.enable=1` (and add it to `/etc/sysctl.conf`) |
| Uncategorized OS Settings | Hide other users' processes | `sysctl security.bsd.see_other_uids=0` |

## Running the script

```sh
su -                                   # become root (your account must be in wheel)
sh cp19_freebsd_harden.sh              # run with sh, not bash
```

The menu works like the Linux scripts. Answer the forensics questions first, then use `A` to run everything, or run
items one at a time. When it asks for users, it first shows the lists it read from the README: check the spelling
against the README, then say yes (or no to type them). Option `17` is a read-only forensics helper, and `18` shows the results by scoring category.

**Getting the script onto the VM.** The GitHub repo is private, so a plain download link won't work. Options:
* if the VM has `git`: `pkg install -y git` then `git clone` the repo (you will need a GitHub token as the password)
* copy and paste the file through the VM's shared clipboard or shared folder
* from another machine: `scp cp19_freebsd_harden.sh user@vm:`

## Gotchas

* `sed -i` needs an argument on FreeBSD: `sed -i '' -e 's/a/b/' file`. The script handles this itself.
* Don't lock root on FreeBSD: `su` needs root's password. Give root a strong one instead.
* Kernel patches from `freebsd-update` need a reboot. Run `freebsd-update fetch install` again after rebooting.
* `freebsd-update` only works on `-RELEASE` versions. `freebsd-version` shows which one you have.
* After editing `/etc/login.conf`, run `cap_mkdb /etc/login.conf` or nothing changes.
* Use `vipw` (not a text editor) to edit `/etc/master.passwd`, so the password databases are rebuilt.
* The pf firewall blocks inbound traffic only for ports it doesn't list. If the README needs a service, keep it, so
  its port stays open.
