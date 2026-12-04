# CP-19 Windows coverage

Every Windows item scored in the CP-19 Introductory, Round 1 and Round 2 images, the menu item that handles it, and how
it was verified. "Sandbox" means the item was planted in the test harness and the script was confirmed to fix it.
All 33 checks pass for both `CP19_Windows11.ps1` and `CP19_Server2022.ps1`.

## Windows 11 (Intro / Round 1 / Round 2)

| Scored item | Menu | What the script does | Verified |
|---|---|---|---|
| Removed unauthorized users (brumlow, jschmidt, loki, ultron) | 1 | Deletes every local user not in the README lists, after asking each time | Sandbox |
| User X is not an administrator (nleeds, jfoster, bbanner, cbarton) | 1 | Removes non-admins from Administrators (also orphaned SIDs) | Sandbox |
| Created user account tchalla | 1 | Creates README users that are missing | Sandbox |
| Guest account is not enabled | 1 | Disables Guest and DefaultAccount | Sandbox |
| Changed insecure password (hhogan) | 3 | Sets one strong password for all authorized users | Sandbox |
| User jrhodes password expires | 1 | Clears "password never expires" on every authorized user | Sandbox |
| Passwords must meet complexity / reversible encryption off / minimum length | 4 | Complexity on, reversible off, length 14 | Sandbox |
| Microsoft network client: Digitally sign communications (always) | 5 | Enabled (client and server) | Sandbox |
| Do not require CTRL+ALT+DEL [disabled] | 5 | DisableCAD = 0 | Sandbox |
| Firewall protection has been enabled | 6 | All three profiles on, inbound blocked, logging | Sandbox |
| RDP network level authentication enabled | 7 | NLA required, **even when Remote Desktop is turned off** | Sandbox |
| Remote Assistance connections have been disabled | 6, 7 | fAllowToGetHelp = 0 | Sandbox |
| LibreOffice / OpenRocket / Chrome / Notepad++ updated | 13 | winget upgrades in place (incl. WinSCP, OpenRocket), then optional `winget upgrade --all` | Sandbox (recorded) |
| Removed netcat backdoor | 10 | Listener hunt: odd paths, unsigned System32 files (mfc.exe), nc/bd/tini; kills, quarantines, removes the service/task behind it | Sandbox |
| Removed prohibited MP3 files | 12 | Media in user folders (never in a share) | Sandbox |
| Removed Brutus password cracker archive (`C:\Users\Public\Downloads`) | 12 | Hacking-tool archives anywhere under C: | Sandbox |
| Removed Angry IP Scanner / AnyDesk / Minesweeper | 11 | Uninstaller list incl. Store apps | Pattern test |
| Removed Burp Suite / Jellyfin / Nmap | 11 | Uninstaller list | Pattern test |

## Windows Server 2022 (Round 2)

| Scored item | Menu | What the script does | Verified |
|---|---|---|---|
| Removed unauthorized users (azola, apierce) / cdanvers, slang not admin | 1 | As above | Sandbox |
| A secure minimum password length is required | 4 | 14 | Sandbox |
| Everyone may not access this computer from the network | 5, 17 | Right set to Administrators + Authenticated Users | Sandbox |
| Microsoft network server: Digitally sign communications (always) | 5, 6 | Enabled | Sandbox |
| IIS intranet web site directory browsing disabled | 9 | Off server-wide, on every site, and in any web.config that turns it back on (whenever IIS is installed) | Sandbox (fake IIS) |
| Handbook SMB share permissions have been correctly configured | 8 | For a required share: Everyone/Guest → **read-only** (or a group you name), Administrators full; folder permissions reduced to read-only | Sandbox |
| File sharing disabled for hidden share Backup | 8 | Every non-default share is reviewed; not required → sharing stopped (files kept) | Sandbox |
| SMB 1.x removed or disabled | 6 | Server feature and client driver off | Sandbox |
| Windows Defender does not exclude .exe file extensions | 6 | All Defender exclusions reviewed and removed (also policy ones) | Sandbox |
| Notepad++ / WinSCP has been updated | 13 | No winget on Server: downloads from the vendor and runs the installer **only if its signature is valid and from the expected publisher** | Sandbox (recorded) |
| Removed ASPX web shell (`...\uploads\thumb.aspx`) | 10, 19 | Scripts in upload/media folders or pages that start programs, in every IIS site folder | Sandbox |
| Removed plain text file with passwords in it | 12 | Searches every data folder on C:, **including shares** (asks with a warning there); the README and forensics files are never offered | Sandbox |
| Removed SharpHound archive | 12 | Archive list includes AD attack tools (SharpHound, BloodHound, Rubeus, PowerView…) | Sandbox |
| Removed Hashcat / HFS / Space Cadet Pinball / TeamViewer | 11 | Uninstallers, loose .exe files, and **portable tool folders** (`C:\hashcat-6.2.6`, `C:\HFS`, `SpaceCadetPinball`) | Sandbox |

## The 14 scoring categories

| Category | Menu items |
|---|---|
| Forensic Questions | 15 (helper: ports, processes, shares, base64). Answer them first; the README and forensics files are never deleted |
| User Auditing | 1, 2, 3 (README lists read automatically) |
| Account Policies | 4 |
| Local Policies | 5, 17 |
| Defensive Countermeasures | 6, 17 |
| Uncategorized OS Settings | 6, 7, 8, 17, 20 (permissions), screen saver lock |
| Service Auditing | 9 |
| Application Security | 7 (RDP), 8 (shares), 9 (IIS, FTP), 18 (browsers, LibreOffice) |
| Operating System Updates | 13 |
| Application Updates | 13 |
| Policy Violation: Malware | 10, 19 |
| Policy Violation: Prohibited Files | 12 |
| Policy Violation: Unwanted Software | 11 |

## How it is tested

The scripts can't be run for real on the developer's PC, so a sandbox harness runs every function:

* registry writes are redirected into a throwaway key
* each command that changes the system is replaced by a recorder that keeps the real command's parameter checks, so
  wrong parameters still fail
* a fake C: tree holds the planted items

The harness covers:

* the script's startup, forensics prompt and menu loop (A, an invalid choice, Q)
* every menu item on its own
* this CP-19 scenario: users from a README in the competition's format, IIS with a web shell, the Handbook share with
  Everyone Full Control, a hidden Backup$ share, a password list inside a share, a SharpHound zip, and portable
  Hashcat/HFS/Pinball folders

**Not yet run on a real Windows VM**, so try a full run on a practice image before a round.
