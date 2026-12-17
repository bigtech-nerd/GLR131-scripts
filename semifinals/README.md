# Semifinals scripts

Use these for semifinals. They are the newest versions of every script, with everything learned at the 12/12 state
round and from the CP-18 / CP-19 answer keys. The older copies in `linux/`, `freebsd/` and `windows/` are kept for
reference only.

| Image | Script | Run as |
|---|---|---|
| Debian 12 | [`sf_debian12.sh`](sf_debian12.sh) | `sudo bash sf_debian12.sh` |
| Linux Mint 21 | [`sf_mint21.sh`](sf_mint21.sh) | `sudo bash sf_mint21.sh` |
| Ubuntu 22.04 / 24.04 | [`sf_ubuntu.sh`](sf_ubuntu.sh) | `sudo bash sf_ubuntu.sh` |
| FreeBSD 13 / 14 | [`sf_freebsd.sh`](sf_freebsd.sh) | `su -` then `sh sf_freebsd.sh` |
| Windows Server 2022 | [`SF_Server2022.ps1`](SF_Server2022.ps1) | Administrator PowerShell (below) |
| Windows 11 / 10 | [`SF_Windows11.ps1`](SF_Windows11.ps1) | Administrator PowerShell (below) |

Each menu title says **SEMIFINALS**, so you can tell at a glance you are running the right set.

## Order of work

1. Read the README on the image. Answer **every forensics question first** (removing things can destroy answers).
2. Note authorized users/admins, required groups, services (SSH, RDP, FTP, SMB, Apache, mail...), shares and
   required software.
3. Snapshot the VM if you can.
4. Run the script. On Windows and FreeBSD it starts with the **lockdown check** (below). Fix what it lists first.
5. Run menu items one at a time, or `A` for everything in the recommended order. Every destructive step asks.
6. Run **Verification** last and look at every FAIL.

## Windows

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& "C:\SF_Server2022.ps1"      # or C:\SF_Windows11.ps1
```

Start PowerShell with **Run as administrator**.

**Lockdown check** runs first (Server menu `22`, Windows 11 menu `21`). The state round image was locked on purpose:
privileges removed, Deny entries on registry keys, services, folders and AD objects, GPOs that put settings back. It
lists everything under **CHANGE THESE FIRST** and offers to unlock each one (`yes` / `no` / `all`). On Server it also
spots when you are not in Domain Admins, or are but need to sign out and back in.

Also new:

* Registry writes and quarantines that get "access denied" ask, take ownership and try again.
* Audit policy: every subcategory **and** the 9 old secpol categories set to Success and Failure, then verified.
* Local Group Policy entries that would undo the script's settings are found and removed after asking (backup kept).
* Apache on Windows: `ServerSignature Off`, `ServerTokens Prod`.
* **One error no longer ends the script.** Each section of `A` and each menu item runs on its own: if one hits an
  error, it is shown and saved to `C:\CP_Logs\section_errors.log`, and the script carries on. Send that file to fix it.
* **Password-file check is quiet now.** It lists any file mentioning passwords only in people's own folders (Desktop,
  Documents, Downloads, Public). Elsewhere a file must really look like a credential (`password: ...`,
  `user=.. pass=..`, card or SSN), Microsoft/setup/IIS-log folders are skipped, and files owned by TrustedInstaller or
  SYSTEM are skipped. It shows the count first and asks before going through them.

## Linux (Debian / Mint / Ubuntu)

**Menu `25` = 12/12 round lessons** (also part of `A`). Each change asks first:

* XDMCP off (GDM and LightDM). This scored.
* Desktop lock settings that users cannot read get fixed (a strict umask left `/etc/dconf` root-only).
* Bluetooth and ModemManager off.
* Kernel meta-package present, old kernels, and a warning to **reboot into the newest kernel** (that scored).
* Packages listed by install date, to show what the image creator added even when the logs were wiped.
* Games (ManaPlus scored), including ones installed without a package.
* Hidden admins: UID 0, primary group root/sudo/adm, duplicate IDs. Extra ACLs on the account files.
* Old PAM copies, PAM lines that let anyone in.
* Postfix: TLS-only logins, hidden BCC copies, and **"no longer trusts all network addresses"** (scored), now caught
  even when the open relay is hidden as split ranges, IPv6, a lookup file or `mynetworks_style = class`.
* Chromium dangerous flags and forced extensions, realmd/sssd, disguised media files, polling agents and beacons,
  Apache directory listing, web shells and world-writable web files.

**Menu `26` = app review** (also part of `A`). Lists every app someone can open, flags the ones that might not be
needed, and shows the right way to remove each one:

| Tag | Where it came from | How to remove |
|---|---|---|
| `[apt]` | normal package | terminal: `sudo apt purge <name>` |
| `[snap]` | Snap (Ubuntu App Center) | App Center, or `snap remove <name>` |
| `[flatpak]` | Flatpak (Mint Software Manager / Flathub) | Software Manager, or `flatpak uninstall <id>` |
| `[appimage]` / `[manual]` | copied in by hand, no installer | delete its files (the script moves them to `backups/quarantine`) |

An app is flagged when it was **added after the OS was installed**, is **not from any package**, is a Snap or
Flatpak, or looks like a game, torrent, remote-access, hacking or chat tool. Apps that came with the OS are counted,
not listed (the full list is in `logs/app_review.txt`). Type the numbers to remove; each one is asked again, and
README-required or protected packages are refused.

## FreeBSD

* Menu `20` (also at startup): **lockdown check** for "do not change" file flags (`schg`) and a raised
  `kern.securelevel`, which make even root's edits fail.
* Menu `19`: round lessons (XDMCP, Bluetooth, kernel reboot, hidden admins, ACLs, PAM, Postfix, polling agents,
  disguised files, Apache, web shells).

## Never

* Never touch the scoring client folder or its service. The scripts skip it.
* Never put README passwords into the scripts.
