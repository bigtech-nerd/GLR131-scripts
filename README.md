# CyberPatriot Hardening Scripts

Menu-driven hardening scripts for CyberPatriot practice and competition images, built from the CP-18 and CP-19
answer keys and extended with CIS Level 1 benchmark items.

| Script | Target | Run as |
|---|---|---|
| [`linux/cp_debian12_harden.sh`](linux/cp_debian12_harden.sh) | Debian 12 (bookworm) | `sudo bash cp_debian12_harden.sh` |
| [`linux/cp_mint21_harden.sh`](linux/cp_mint21_harden.sh) | Linux Mint 21 (Ubuntu 22.04 base) | `sudo bash cp_mint21_harden.sh` |
| [`windows/CyberPatriot_Server2022.ps1`](windows/CyberPatriot_Server2022.ps1) | Windows Server 2022 | Administrator PowerShell (see below) |
| [`windows/CyberPatriot_Windows11.ps1`](windows/CyberPatriot_Windows11.ps1) | Windows 11 (also Windows 10) | Administrator PowerShell (see below) |

## Before you run anything

1. **Read the README on the image and answer every forensics question first.** Removing a backdoor, program or
   file can destroy the answer.
2. Note the authorized users and administrators, required groups, services (SSH, RDP, FTP...), shares and software.
3. Take a VM snapshot if you can.

Nothing is hardcoded to one practice image: each script asks for the README's users, admins and required services.
Every destructive step asks first, and suspicious files are **quarantined** (moved), not deleted.

## Linux (Debian 12 / Mint 21)

```bash
sudo bash cp_debian12_harden.sh     # or cp_mint21_harden.sh
```

Pick menu items one at a time, or `A` to run everything in the recommended order. Option `20` is a read-only
forensics helper (base64/ROT13/hex decoding, media file locations, listening ports). Option `22` applies the CIS extras.
Backups and logs go to `~/Desktop/backups` and `~/Desktop/logs` of the user who ran `sudo`.

If the script came through Windows and you see `$'\r': command not found`, fix the line endings with:

```bash
sed -i 's/\r$//' cp_*.sh
```

## Windows Server 2022 / Windows 11

In an **Administrator** PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& "C:\CyberPatriot_Server2022.ps1"     # or C:\CyberPatriot_Windows11.ps1
```

Both have the same menu. Option `15` is a read-only forensics helper, and option `17` applies the CIS Level 1 extras (Server 2022 profile, or
Windows 11 Enterprise profile).

Windows 11 differences: Remote Desktop is turned **off** unless you say the README requires it (most Win11 keys score
"Remote desktop sharing is turned off"). Accounts with a **blank password** are found and fixed. Each account is probed at most
once per 30 minutes, and never the signed-in user, so re-running can't trip the lockout threshold. Exploit scripts like
`shellshock-exploit.py` are found by name, and every other script in user folders is listed in
`C:\CP_Logs\scripts_to_review.txt` to open by hand. Apps are updated in place with `winget`. Logs go to `C:\CP_Logs`, and
quarantined files to `C:\CP_Quarantine`. Reboot afterwards: LSA protection and the SMB1 client change apply after a restart.

## Values worth knowing

* Minimum password length: 12 on Linux (matches the answer keys) and 14 on Windows (CIS).
* Lockout threshold on Windows is **5**. CIS wants 5 or fewer, and CyberPatriot penalizes anything below 5.
* SSH (Linux) and Remote Desktop (Server 2022) are **kept by default**, because removing a required one is a penalty.
  On Windows 11, Remote Desktop defaults to off.
* Files inside kept shares and FTP folders are never deleted (deleting business files is a penalty).

## Testing

* **Linux:** both scripts were run end-to-end in Debian 12 and Ubuntu 22.04 containers with systemd, with the
  answer-key vulnerabilities planted. They pass 65/65 independent checks, and pass again on a second run (safe to re-run).
  auditd and AppArmor can't run inside containers, and Mint's `mintupdate-automation` only exists on real Mint, so check
  those on a real VM.
* **Windows (both scripts):** every section was run in a sandbox that redirects registry writes and records system changes, while
  keeping each real cmdlet's parameter checks. It produced zero errors, and PSScriptAnalyzer reports no findings.
  Neither has been run on a real Windows Server 2022 or Windows 11 machine yet, so try each on a training VM first.

Use these only on CyberPatriot images or other systems you are authorized to administer.
