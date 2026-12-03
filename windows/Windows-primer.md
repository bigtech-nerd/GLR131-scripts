# Windows primer for the CP19 Windows rounds

For team members who are stronger on Linux. It covers how to run the scripts, what each scored item means, where to
check or fix it by hand, and the mistakes that cost points.

## Before you touch anything

1. **Open the README** (shortcut on the desktop). Write down:
   * the **authorized administrators** and **authorized users** (exact spelling)
   * groups the README asks for (e.g. "create group SpiderVerse and add ...")
   * **critical services** (Remote Desktop? IIS web server? FTP? file shares like `AFA`?)
   * **required software**, which must stay installed and in its default folder
2. **Answer every Forensics Question first** (desktop files). Removing a program, file or backdoor can destroy the answer.
   Save each answer in its file, then close it.
3. If you can, **take a VMware snapshot** (VM > Snapshot > Take Snapshot) so a mistake can be undone.

## Running the script

1. Click Start, type **PowerShell**, right-click **Windows PowerShell**, and choose **Run as administrator**.
2. Allow scripts for this window only, then run the script for your image:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& "C:\CP19_Windows11.ps1"        # or C:\CP19_Server2022.ps1
```

3. Answer `helper` at the first question if you want the forensics helper (listening ports, base64 decoding), then `yes`.
4. Use **`A`** to run everything in order, or pick items one at a time. **`14`** (Verification) shows what still fails,
   grouped by scoring category.
5. **Watch the Scoring Report** (desktop) after each step. If points go *down*, you hit a penalty: undo that change.

Every question that deletes or disables something waits for `yes`. If you're not sure, answer `no` and look it up.

## Where things live in Windows (and the Linux idea it matches)

| What | Open with | Linux equivalent |
|---|---|---|
| Users and groups | `lusrmgr.msc` (Win+R) | `/etc/passwd`, `/etc/group` |
| Password + lockout policy, audit policy, user rights, security options | `secpol.msc` | `/etc/login.defs`, PAM, sudoers |
| Group Policy (Remote Desktop, AutoPlay, SmartScreen, updates...) | `gpedit.msc` | various config files |
| Services | `services.msc` | `systemctl` |
| Firewall | `wf.msc`, or Windows Security > Firewall | `ufw` |
| Antivirus (Defender) | Windows Security > Virus & threat protection | (ClamAV) |
| Installed programs | `appwiz.cpl` (Programs and Features) | `dpkg -l` / `apt` |
| File shares | `fsmgmt.msc` (Shared Folders) | Samba `smb.conf` |
| Running programs + their files | Task Manager > Details > right-click > Open file location | `ps`, `/proc` |
| Listening ports + programs | `netstat -abno` (admin), `Get-NetTCPConnection -State Listen` | `ss -tulpn` |
| Scheduled tasks (backdoors hide here) | `taskschd.msc` | cron |
| Startup programs | Task Manager > Startup, `shell:startup`, registry `Run` keys | `~/.bashrc`, rc.local |
| Logs | `eventvwr.msc` | `/var/log`, `journalctl` |
| Windows Update | Settings > Windows Update | `apt upgrade` |

## Scored items and how to fix them by hand

### User Auditing
| Item | Manual fix |
|---|---|
| Remove unauthorized user | `lusrmgr.msc` > Users > right-click > Delete |
| User is not an administrator | `lusrmgr.msc` > Groups > Administrators > remove the user |
| Create a user the README lists | `lusrmgr.msc` > Users > New User |
| Guest account disabled | `lusrmgr.msc` > Users > Guest > Properties > "Account is disabled" |
| User has a password / insecure password | right-click the user > Set Password |
| "User X password expires" | user Properties > untick "Password never expires" |
| Groups (create / add members) | `lusrmgr.msc` > Groups > New Group / Add |

### Account Policies (`secpol.msc` > Account Policies)
| Item | Value the script sets |
|---|---|
| Minimum password length | 14 |
| Password history | 24 |
| Maximum / minimum password age | 90 / 1 days |
| Passwords must meet complexity requirements | Enabled |
| Store passwords using reversible encryption | Disabled |
| Account lockout threshold | **5** (never below 5: that's a penalty) |
| Lockout duration / reset counter | 30 minutes |

### Local Policies (`secpol.msc` > Local Policies)
| Item | Where |
|---|---|
| Audit policy (e.g. Credential Validation, Account Logon) | Advanced Audit Policy Configuration (the script turns on success+failure for everything) |
| "Everyone may not access this computer from the network" | User Rights Assignment > Access this computer from the network |
| "User X can no longer take ownership of files" | User Rights Assignment > Take ownership... |
| Limit local use of blank passwords to console only | Security Options > Accounts: ... > Enabled |
| Do not require CTRL+ALT+DEL | Security Options > Interactive logon: ... > **Disabled** |
| Don't display last signed-in | Security Options > Interactive logon: ... > Enabled |
| Digitally sign communications (always), client and server | Security Options > Microsoft network client/server: ... > Enabled |
| Do not allow anonymous enumeration of SAM accounts | Security Options > Network access: ... > Enabled |
| UAC prompts / enumerate admins on elevation | Security Options > User Account Control: ...; gpedit > Credential User Interface |

### Defensive Countermeasures
| Item | Where |
|---|---|
| Firewall enabled | `wf.msc` > Windows Defender Firewall Properties > all three profiles On |
| Defender doesn't exclude `.exe` | Windows Security > Virus & threat protection > Manage settings > Exclusions |
| SmartScreen warns/blocks | gpedit > Windows Components > File Explorer > Configure Windows Defender SmartScreen |

### Service Auditing (`services.msc`: set Startup type to Disabled, then Stop)
Usually scored as **off**: Simple TCP/IP Services, Remote Registry, Telnet, SNMP, SSDP/UPnP, Xbox services, FTP or
World Wide Web Publishing (only if the README doesn't need them). **Never** turn off a service the README calls critical.

### Uncategorized OS Settings
| Item | Where |
|---|---|
| Remote Desktop off (if not required) | Settings > System > Remote Desktop, or gpedit > Remote Desktop Services > Connections |
| Remote Assistance off | System Properties (`sysdm.cpl`) > Remote tab |
| RDP network level authentication | `sysdm.cpl` > Remote > "Allow connections only from computers running Remote Desktop with NLA" |
| Hidden share (e.g. `USERS$`, `Backup`) removed | `fsmgmt.msc` > Shares > right-click > Stop Sharing (**not** a share the README needs) |
| SMB1 off | "Turn Windows features on or off" > untick SMB 1.0 |
| Screen lock | the script sets a password-protected screen saver after 15 minutes |

### Updates
* **Windows updates:** Settings > Windows Update > install everything, reboot, repeat. The script can also do this (menu 13).
* **Apps** (Chrome, Firefox, Notepad++, LibreOffice...): update **in place**. Help > About, or the app's own updater, or
  `winget upgrade --all` on Windows 11. Don't uninstall and reinstall to another folder, because "not installed at the
  default location" is a penalty.

### Prohibited Files / Unwanted Software / Malware
* **Software:** `appwiz.cpl` > uninstall games, hacking tools, torrent and remote-access tools (Wireshark, Nmap, Burp,
  CCleaner, AnyDesk, TeamViewer, uTorrent...) unless the README requires them. Some are just an `.exe` on a desktop, so delete those.
* **Files:** media (`.mp3`, `.mp4`...) in user folders, plain-text password files, hacking-tool zips (e.g. `brutus*.zip`).
* **Backdoors:** run `netstat -abno` as admin and look for odd programs listening (e.g. `nc.exe`, `bd.exe`, `mfc.exe`
  in System32). Task Manager > right-click > Open file location, **end the process first**, then delete the file. Also
  check Scheduled Tasks, Services and startup entries for the same program.

## Penalties to avoid
* Removing **required software**, or moving it out of its default folder.
* Turning off a **critical service**, such as Remote Desktop on Server, a required share or IIS.
* **Deleting files from a required share** (e.g. business files in `AFA`).
* Lockout threshold **below 5**.
* Deleting yourself or an authorized admin.

## Forensics one-liners (PowerShell)

```powershell
Get-FileHash .\file.txt -Algorithm SHA256                      # hash of a file (also MD5, SHA1)
Get-ChildItem C:\ -Recurse -Filter *.mp3 -ErrorAction SilentlyContinue | Select FullName   # find files
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVsbG8='))                    # base64 decode
Get-NetTCPConnection -State Listen | Select LocalPort, OwningProcess, @{n='Program';e={(Get-Process -Id $_.OwningProcess).Path}}
Get-LocalGroupMember Administrators                            # who is an admin
Get-LocalUser | Select Name, Enabled, LastLogon                # users
Get-ScheduledTask | Where TaskPath -notlike '\Microsoft\*'     # non-Microsoft scheduled tasks
```
