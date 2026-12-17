#!/bin/bash
# CP19 Linux Mint 21 hardening script - MENU DRIVEN (rebuilt from the Debian 12 script)
# SEMIFINALS SET (built 2026-12-17): includes the 12/12 state round lessons, the lockdown pre-check and the answer-key fixes.
# Run as root:  sudo bash sf_mint21.sh
#
# Deliberately NOT using "set -e": a grep with no match is normal here and
# would kill the script half-way through.
#
# Every section is its own menu item so you pick what runs. Option A runs the
# recommended order. Destructive steps ask first and are logged; files that
# look like backdoors are QUARANTINED (moved), never deleted.
#
# Mint differences: official-package-repositories.list kept, Update Manager automation,
# Cinnamon/MATE screen lock, Ubuntu origins for unattended-upgrades, MySQL package names.
# Changes taken from the CP-18/CP-19 Debian, Ubuntu and Mint answer keys:
#  - OpenSSH is now a README question (CP-18 R2 Mint scored "OpenSSH disabled or removed"); default is keep
#  - accounts with a BLANK password (root included) are locked (CP-19 Mint "Root password is no longer blank")
#  - minlen=12 also put on the pam_unix line (CP-19 Mint key edits pam_unix, not pwquality)
#  - backdoor scripts run by python/perl from ANY non-package path are quarantined
#    (CP-19 Mint: /usr/share/zod/kneelB4zod.py listening on 1337)
#  - kept vsftpd: SSL on, anonymous root not writable (CP-18 R2 Mint "FTP users may log in with SSL",
#    "Insecure permissions on FTP root directory fixed"); FTP data files are never deleted (penalty)
#  - offers to delete non-package OGG/WAV/etc. under /home, not just MP3 (CP-19 Mint "Prohibited OGG files")
#  - software archives (pyrdp-master.zip, brutus*.zip...) in /usr/games, /opt and /home offered for removal
#  - more prohibited packages (amule, doona, xprobe, ophcrack, qbittorrent...); perl/python3 protected (penalty)
#  - more packages force-updated (vsftpd, thunderbird, gimp, firefox) when installed
# v6: LibreOffice macro security, kept nginx/Postfix/Dovecot/PostgreSQL hardened, NFS exports, verify results
#  grouped by the 14 scoring categories.
# v5c: purge guard fixed (apt "Purg" lines), FTP mode question (anonymous-only / local / both), tcp_rfc1337.
# v5: README-required packages and services installed+started (X2Go, Apache...), MySQL/PHP/Samba hardening,
#  browser policies (menu 23), snap refresh, dpkg --verify reinstall, ld.so.preload + timer checks, minlen 14.
# v4 (tested end-to-end in Debian 12 and Ubuntu 22.04 containers): merged-/usr package detection fixed, hidden UID-0
#  accounts and direct sudoers grants handled, menu 22 = CIS Level 1 extras (SSH crypto, audit rules, /dev/shm,
#  time sync, module blacklists, dot files, log perms, ufw loopback, pwquality, optional AIDE / USB storage)
# v7 (AFA engineering-wiki README, Mint 21): optional README preset at start; Apache kept and the wiki
#  (wiki.arcfoundry.local) checked before/after hardening, PHP changes rolled back if they break it, its /etc/hosts
#  entry kept; root blocked at the login screen (LightDM PAM, pam_permit bypasses) and locked; reset passwords force
#  a change at next login (never the auto-login user); Chromium default browser from the official repo (menu 24);
#  UFW the only firewall; remote management / polling agents removed; LightDM kept; apt pins (except Mint's own)
#  and holds released; time sync only when allowed.

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}Run as root: sudo bash $0${NC}"; exit 1
fi

export DEBIAN_FRONTEND=noninteractive

# Under sudo, $HOME is /root. Use the real desktop user's home instead.
REAL_USER="${SUDO_USER:-root}"
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
OUT="$REAL_HOME/Desktop"
[[ -d "$OUT" ]] || OUT="$REAL_HOME"
LOGFILE="$OUT/Security_Script_$(date +%Y%m%d_%H%M%S).log"
BACKUP_DIR="$OUT/backups"
LOG_DIR="$OUT/logs"
mkdir -p "$BACKUP_DIR" "$LOG_DIR"
startTime=$(date +%s)

NEW_USERS=()
KEEP_PKGS=()
authorizedUsers=()
authorizedAdmins=()
ALL_AUTH=()
USERS_COLLECTED=0
SERVICES_ASKED=0
APT_UPDATED=0
httpYN=""; dbYN=""; sambaYN=""; ftpYN=""; ftpMode=local; mailYN=""; printYN=""; dnsYN=""; telnetYN=""
sshYN=""    # asked in ask_services (default keep: removing a required SSH server is a -5 penalty)
REQ_PKGS=()      # extra packages the README says are required (never purged)
GROUP_ADDS=()    # "group:user" pairs added by sec_groups (re-checked at the end)
PRESET=""        # README preset loaded at start ("afa" = AFA Mint 21 engineering wiki / document portal)
DEFAULT_BROWSER=""   # browser the README makes the default (menu 24)
LOCK_ROOT=0      # 1 = lock root without asking (README: never log in as root)
TIME_SYNC_OK=""  # "no" = README says do not change the date/time, so time sync is left alone
EXPIRED_USERS=() # users forced to change their password at next login (checked at the end)
WEB_HOSTS=()     # local site names the README says Apache serves (kept in /etc/hosts, tested after hardening)
# Remote management / monitoring / polling agents ("no centralized maintenance or polling tools")
MGMT_RE='^(snmpd|nagios-nrpe-server|nagios4.*|icinga2.*|zabbix-(agent|agent2|server|proxy).*|munin|munin-node|collectd|collectd-core|puppet|puppet-agent|puppetserver|chef|salt-minion|salt-master|salt-common|ansible|ansible-core|cfengine3|webmin|cockpit.*|landscape-client|prometheus-node-exporter|telegraf|monit|netdata.*)$'
MGMT_UNITS='snmpd nagios-nrpe-server zabbix-agent zabbix-agent2 munin-node puppet salt-minion chef-client collectd prometheus-node-exporter telegraf monit netdata webmin cockpit.socket landscape-client cfengine3'
OTHER_FW='firewalld ferm shorewall shorewall6 arno-iptables-firewall firehol iptables-persistent netfilter-persistent'
# Crontab lines that look like backdoors: netcat/socat listeners (incl. nc.traditional / nc.openbsd), reverse
# shells, pipe-to-shell downloads, and anything run from a temp directory.
NC_CRON_RE='(^|[[:space:];|&(/])(nc|ncat|netcat|nc\.traditional|nc\.openbsd|socat)([[:space:]]|$)|/dev/tcp|bash -i|(curl|wget)[^|]*\|[[:space:]]*(ba)?sh'
CRON_BAD="(/tmp/|/var/tmp/|/dev/shm|${NC_CRON_RE})"

# ---------------- helpers ----------------
printTime()    { local d=$(( $(date +%s) - startTime )); printf "%02d:%02d -- %s\n" $((d/60)) $((d%60)) "$1" >> "$LOGFILE"; }
printSection() { echo -e "\n${BLUE}======== $1 ========${NC}"; printTime "SECTION: $1"; }
printStatus()  { echo -e "${GREEN}[+]${NC} $1"; printTime "$1"; }
printWarning() { echo -e "${YELLOW}[!]${NC} $1"; printTime "WARNING: $1"; }
printError()   { echo -e "${RED}[-]${NC} $1"; printTime "ERROR: $1"; }
# Reads from the terminal so it is safe to call inside "while read ... < <(...)" loops
yesno()        { local a; read -r -p "$1 (yes/no): " a </dev/tty; [[ "$a" == "yes" || "$a" == "y" ]]; }
pause()        { read -r -p "Press Enter to continue..." </dev/tty; }
inArray()      { local n="$1" e; shift; for e in "$@"; do [[ "$e" == "$n" ]] && return 0; done; return 1; }
isInstalled()  { dpkg -s "$1" 2>/dev/null | grep -q 'Status: install ok installed'; }
backup_file()  { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR/$(basename "$1").$(date +%H%M%S).bak" 2>/dev/null; }
addGroup()     { getent group "$2" >/dev/null 2>&1 && usermod -aG "$2" "$1" 2>/dev/null; }
humanUsers()   { awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd; }

aptUpdateOnce() { [[ $APT_UPDATED -eq 1 ]] && return 0; apt-get update -qq >/dev/null 2>&1; APT_UPDATED=1; }
# confdef+confold: dpkg never stops to ask "keep your config file?" (output is hidden, so a question would hang forever);
# </dev/null: nothing apt runs can ever wait on the keyboard
aptq()          { aptUpdateOnce; apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "$@" </dev/null >/dev/null 2>&1; }
keepPkgsManual() { [[ ${#KEEP_PKGS[@]} -gt 0 ]] && apt-mark manual "${KEEP_PKGS[@]}" >/dev/null 2>&1; }

set_kv() {   # set_kv file key value   ("key = value" style files)
    local f="$1" k="$2" v="$3"
    [[ -f "$f" ]] || touch "$f"
    if grep -qE "^\s*#?\s*$k\s*=" "$f"; then
        sed -i -E "s|^\s*#?\s*$k\s*=.*|$k = $v|" "$f"
    else
        echo "$k = $v" >> "$f"
    fi
}

SSHD_BLOCK=$(mktemp)
sshd_key() { # queue a hardened sshd option; applied in one go later
    local k="$1" v="$2" f
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$f" ]] && sed -i -E "/^[[:space:]]*${k}[[:space:]]/Id" "$f"
    done
    echo "$k $v" >> "$SSHD_BLOCK"
}

drop_service() { # drop_service "label" "unit1 unit2" "pkg1 pkg2"
    local label="$1" units="$2" pkgs="$3" u
    for u in $units; do systemctl disable --now "$u" >/dev/null 2>&1; done
    printStatus "$label stopped and disabled."
    if [[ -n "$pkgs" ]] && yesno "Also purge $label packages ($pkgs)?"; then
        safe_purge $pkgs; apt-get autoremove -y </dev/null >/dev/null 2>&1
    fi
}

# True if an installed package owns this file. Debian 12 / Ubuntu 22.04 are merged-/usr: dpkg may record
# /bin/bash while the running path is /usr/bin/bash (or the reverse), so every spelling is tried.
protect_family() { # protect_family 'regex'  -> every installed package whose name matches is never purged
    local p
    while read -r p; do
        [[ -n "$p" ]] && ! inArray "$p" "${KEEP_PKGS[@]}" && KEEP_PKGS+=("$p")
    done < <(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}' | grep -E "$1")
    keepPkgsManual
}

ensure_running() { # ensure_running "label" pkg unit   (a README-required service must be installed AND running)
    local label="$1" pkg="$2" unit="$3"
    if ! isInstalled "$pkg"; then
        yesno "$label is required by the README but $pkg is not installed. Install it now?" || return 1
        aptq "$pkg" || { printError "Could not install $pkg (no network?)."; return 1; }
        printStatus "Installed $pkg"
    fi
    KEEP_PKGS+=("$pkg"); apt-mark manual "$pkg" >/dev/null 2>&1
    systemctl unmask "$unit" >/dev/null 2>&1
    systemctl enable --now "$unit" >/dev/null 2>&1
    systemctl is-active --quiet "$unit" && printStatus "$label ($unit) installed, enabled and running." || printWarning "$label ($unit) is not running - check: systemctl status $unit"
}

web_code() { # web_code host : HTTP status of http://host/ (000 = no answer)
    local c
    if command -v curl >/dev/null 2>&1; then
        c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://$1/" 2>/dev/null)
    else
        c=$(wget -q -S --spider -T 10 -t 1 "http://$1/" 2>&1 | awk '/^ *HTTP\//{c=$2} END{print c}')
    fi
    echo "${c:-000}"
}
web_ok() { [[ "$(web_code "$1")" =~ ^[23][0-9][0-9]$ ]]; }

# Site names Apache answers for (ServerName / ServerAlias), plus the README's: never drop their /etc/hosts lines
apache_names() {
    local h
    for h in "${WEB_HOSTS[@]}"; do echo "$h"; done
    command -v apache2ctl >/dev/null 2>&1 && apache2ctl -S 2>/dev/null | awk '$0 ~ /namevhost/ {for (i=1;i<NF;i++) if ($i=="namevhost") print $(i+1)} $1=="alias" {print $2}'
}

# The README's local site names must resolve to this machine (normally a 127.0.0.1 line in /etc/hosts)
ensure_web_hosts() {
    local h
    for h in "${WEB_HOSTS[@]}"; do
        if getent hosts "$h" >/dev/null 2>&1; then
            getent hosts "$h" | awk '{print $1}' | grep -qE '^(127\.|::1$)' || \
                printWarning "$h resolves to $(getent hosts "$h" | awk '{print $1}' | head -1), not this machine - check /etc/hosts."
        elif [[ -n "$PRESET" ]] || yesno "$h does not resolve. Add '127.0.0.1 $h' to /etc/hosts?"; then
            backup_file /etc/hosts; printf '127.0.0.1\t%s\n' "$h" >> /etc/hosts; printStatus "Added $h to /etc/hosts."
        fi
    done
}

set_mime_default() { # set_mime_default file app.desktop : web page and http/https handlers -> app (other keys kept)
    local f="$1" app="$2" tmp
    mkdir -p "$(dirname "$f")"; [[ -f "$f" ]] || touch "$f"
    tmp=$(mktemp)
    awk -v app="$app" '
        BEGIN { n = split("x-scheme-handler/http x-scheme-handler/https x-scheme-handler/about x-scheme-handler/unknown text/html application/xhtml+xml", T, " ")
                for (i = 1; i <= n; i++) want[T[i]] = 1 }
        /^\[/ { if (insec && !done) { for (i = 1; i <= n; i++) print T[i] "=" app; done = 1 }
                insec = ($0 == "[Default Applications]"); print; next }
        insec { k = $0; sub(/=.*/, "", k); if (k in want) next }
        { print }
        END { if (!done) { if (!insec) print "[Default Applications]"; for (i = 1; i <= n; i++) print T[i] "=" app } }' "$f" > "$tmp"
    cat "$tmp" > "$f"; rm -f "$tmp"
}

# Root must never log in through the display manager. Fixes the usual ways an image lets it in without a password:
# a missing "user != root" PAM line for LightDM/GDM, GDM AllowRoot, and "sufficient pam_permit/pam_rootok" in auth.
block_root_login() {
    local gf gp bad tmp
    for gf in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do
        [[ -f "$gf" ]] || continue
        backup_file "$gf"
        grep -q '^\[security\]' "$gf" || printf '\n[security]\n' >> "$gf"
        if grep -qE '^\s*#?\s*AllowRoot\s*=' "$gf"; then sed -i -E 's|^\s*#?\s*AllowRoot\s*=.*|AllowRoot=false|' "$gf"
        else sed -i '/^\[security\]/a AllowRoot=false' "$gf"; fi
        printStatus "GDM ($gf): AllowRoot=false."
    done
    for gp in /etc/pam.d/lightdm /etc/pam.d/lightdm-autologin /etc/pam.d/gdm-password /etc/pam.d/gdm-autologin; do
        [[ -f "$gp" ]] || continue
        if ! grep -qE '^\s*auth\s+required\s+pam_succeed_if\.so\s+user\s*!=\s*root' "$gp"; then
            backup_file "$gp"; tmp=$(mktemp)
            awk '!d && /^[[:space:]]*(auth[[:space:]]|@include[[:space:]]+common-auth)/ { print "auth\trequired\tpam_succeed_if.so user != root quiet_success"; d = 1 } { print }' "$gp" > "$tmp"
            cat "$tmp" > "$gp"; rm -f "$tmp"
            printStatus "$gp: root refused at the login screen (pam_succeed_if user != root)."
        fi
    done
    for gp in /etc/pam.d/common-auth /etc/pam.d/lightdm /etc/pam.d/login /etc/pam.d/gdm-password; do
        [[ -f "$gp" ]] || continue
        bad=$(grep -nE '^\s*auth\s+(sufficient|\[success=[^]]*\])\s+(pam_permit|pam_rootok)\.so' "$gp")
        [[ -z "$bad" ]] && continue
        printWarning "$gp lets people in WITHOUT a password:"; echo "$bad"
        if yesno "Comment those lines out?"; then
            backup_file "$gp"
            sed -i -E 's/^(\s*auth\s+(sufficient|\[success=[^]]*\])\s+(pam_permit|pam_rootok)\.so.*)$/# \1/' "$gp"
            printStatus "Removed password bypass from $gp"
        fi
    done
}

# Browser security settings are scored as "Application Security" (pop-ups, deceptive-site warnings, add-on install
# warnings, saved passwords). Enterprise policy files enforce them for every user and survive browser updates.
sec_browsers() {
    printSection "APPLICATION SECURITY: BROWSERS + LIBREOFFICE"
    local d wrote=0
    local FF='{
  "policies": {
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisablePocket": true,
    "PopupBlocking": { "Default": true, "Locked": true },
    "EnableTrackingProtection": { "Value": true, "Locked": true, "Cryptomining": true, "Fingerprinting": true },
    "HttpsOnlyMode": "enabled",
    "OfferToSaveLogins": false,
    "PasswordManagerEnabled": false,
    "DisablePasswordReveal": true,
    "ExtensionUpdate": true,
    "AppAutoUpdate": true,
    "Preferences": {
      "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.downloads.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.downloads.remote.block_potentially_unwanted": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.downloads.remote.block_uncommon": { "Value": true, "Status": "locked" },
      "xpinstall.whitelist.required": { "Value": true, "Status": "locked" },
      "dom.disable_open_during_load": { "Value": true, "Status": "locked" },
      "signon.rememberSignons": { "Value": false, "Status": "locked" }
    }
  }
}'
    # /etc/firefox/policies is read by firefox-esr, the Mozilla .deb and the snap; distribution/ is the per-install copy
    for d in /etc/firefox/policies /usr/lib/firefox-esr/distribution /usr/lib/firefox/distribution /opt/firefox/distribution; do
        if [[ "$d" == /etc/firefox/policies ]] || [[ -d "$(dirname "$d")" ]]; then
            mkdir -p "$d"; backup_file "$d/policies.json"; printf '%s\n' "$FF" > "$d/policies.json"; chmod 644 "$d/policies.json"; wrote=1
        fi
    done
    [[ $wrote -eq 1 ]] && printStatus "Firefox: pop-ups blocked, Safe Browsing on, add-on install warning, no saved passwords (locked)."
    local CR='{
  "SafeBrowsingProtectionLevel": 1,
  "DefaultPopupsSetting": 2,
  "DownloadRestrictions": 1,
  "PasswordManagerEnabled": false,
  "PasswordLeakDetectionEnabled": true,
  "SafeBrowsingExtendedReportingEnabled": false,
  "MetricsReportingEnabled": false,
  "BrowserSignin": 0,
  "AlternateErrorPagesEnabled": false
}'
    for d in /etc/chromium/policies/managed /etc/opt/chrome/policies/managed /etc/opt/edge/policies/managed; do
        mkdir -p "$d"; printf '%s\n' "$CR" > "$d/cp-security.json"; chmod 644 "$d/cp-security.json"
    done
    printStatus "Chromium/Chrome/Edge: Safe Browsing on, pop-ups blocked, dangerous downloads blocked, no saved passwords."
    # --- LibreOffice macro security ("Required Application Settings"): High, locked, for every user ---
    local lo xcd uf lvl=2
    for lo in /usr/lib/libreoffice /opt/libreoffice*; do
        [[ -d "$lo/share/registry" ]] || continue
        xcd="$lo/share/registry/zz-cp-macro-security.xcd"
        cat > "$xcd" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<oor:data xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:oor="http://openoffice.org/2001/registry">
<dependency file="main"/>
<oor:component-data oor:name="Common" oor:package="org.openoffice.Office">
 <node oor:name="Security">
  <node oor:name="Scripting">
   <prop oor:name="MacroSecurityLevel" oor:finalized="true"><value>2</value></prop>
  </node>
 </node>
</oor:component-data>
</oor:data>
EOF
        chmod 644 "$xcd"; printStatus "LibreOffice ($lo): macro security High (locked for all users)."
    done
    # per-user settings file (what the GUI writes, and what a checker may read)
    for uf in /home/*/.config/libreoffice/4/user/registrymodifications.xcu /root/.config/libreoffice/4/user/registrymodifications.xcu; do
        [[ -f "$uf" ]] || continue
        backup_file "$uf"
        sed -i '/oor:path="\/org.openoffice.Office.Common\/Security\/Scripting"><prop oor:name="MacroSecurityLevel"/d' "$uf"
        sed -i "s#</oor:items>#<item oor:path=\"/org.openoffice.Office.Common/Security/Scripting\"><prop oor:name=\"MacroSecurityLevel\" oor:op=\"fuse\"><value>$lvl</value></prop></item>\n</oor:items>#" "$uf"
        printStatus "LibreOffice macro security High in $uf"
    done
    printWarning "Restart any open browser so it picks up the policies (Firefox: about:policies to confirm)."
}

# README: "the default web browser for all users ... should be the latest stable version of Chromium"
# On Mint 21 Chromium is a normal .deb from the Linux Mint repository (Ubuntu's chromium-browser is only a snap stub).
sec_default_browser() {
    printSection "DEFAULT WEB BROWSER"
    local b="$DEFAULT_BROWSER" bin desk alt h u inst cand
    if [[ -z "$b" ]]; then
        read -r -p "Default browser the README requires (chromium / firefox, blank = skip): " b </dev/tty
        [[ -z "$b" ]] && return 0
        DEFAULT_BROWSER="$b"
    fi
    require_pkgs "$b"
    isInstalled "$b" || { printError "$b is not installed - cannot make it the default."; return 1; }
    # A snap copy is not an official Mint package and can shadow the .deb
    if command -v snap >/dev/null 2>&1 && snap list "$b" >/dev/null 2>&1; then
        printWarning "A snap copy of $b is installed next to the Mint package."
        yesno "Remove the snap copy (the official Mint .deb stays)?" && snap remove "$b" >/dev/null 2>&1 && printStatus "Removed the $b snap."
    fi
    # Latest official stable build: upgrade, and reinstall from the repo if the installed copy came from elsewhere
    local fam=()
    for u in "$b" "$b-common" "$b-sandbox" "$b-l10n" "$b-codecs-ffmpeg-extra" "$b-codecs-ffmpeg"; do isInstalled "$u" && fam+=("$u"); done
    aptUpdateOnce
    aptq --only-upgrade "${fam[@]}"
    inst=$(dpkg-query -W -f='${Version}' "$b" 2>/dev/null)
    cand=$(apt-cache policy "$b" 2>/dev/null | awk '/Candidate:/{print $2}')
    apt-cache policy "$b" > "$LOG_DIR/${b}_policy.log" 2>&1
    if [[ -n "$cand" && "$cand" != "(none)" && "$inst" != "$cand" ]]; then
        printWarning "$b $inst is installed but the official repository offers $cand."
        if yesno "Reinstall $b $cand from the official repository?"; then
            aptq --reinstall --allow-downgrades "$b=$cand" && printStatus "$b reinstalled at $cand."
        fi
    elif ! grep -qE 'linuxmint\.com|ubuntu\.com' "$LOG_DIR/${b}_policy.log"; then
        printWarning "$b does not seem to come from the Mint/Ubuntu repositories - see $LOG_DIR/${b}_policy.log"
    fi
    printStatus "$b version: $(dpkg-query -W -f='${Version}' "$b")"
    case "$b" in
        chromium)    bin=/usr/bin/chromium; desk=chromium.desktop ;;
        firefox)     bin=/usr/bin/firefox;  desk=firefox.desktop ;;
        *)           bin=$(command -v "$b"); desk="$b.desktop" ;;
    esac
    [[ -f "/usr/share/applications/$desk" ]] || printWarning "/usr/share/applications/$desk not found - check the desktop file name."
    for alt in x-www-browser gnome-www-browser; do
        [[ -x "$bin" ]] || break
        update-alternatives --set "$alt" "$bin" >/dev/null 2>&1 || \
            { update-alternatives --install "/usr/bin/$alt" "$alt" "$bin" 200 >/dev/null 2>&1 && update-alternatives --set "$alt" "$bin" >/dev/null 2>&1; }
        [[ "$(readlink -f "/etc/alternatives/$alt")" == "$(readlink -f "$bin")" ]] && printStatus "$alt -> $bin" || printWarning "Could not point $alt at $bin"
    done
    # Cinnamon / xdg-open: system default plus every user's own file (a user's mimeapps.list overrides the system one)
    set_mime_default /etc/xdg/mimeapps.list "$desk"
    [[ -f /usr/share/applications/mimeapps.list ]] && set_mime_default /usr/share/applications/mimeapps.list "$desk"
    for u in $(humanUsers) root; do
        h=$(getent passwd "$u" | cut -d: -f6); [[ -d "$h" ]] || continue
        set_mime_default "$h/.config/mimeapps.list" "$desk"
        [[ -f "$h/.local/share/applications/mimeapps.list" ]] && set_mime_default "$h/.local/share/applications/mimeapps.list" "$desk"
        [[ "$u" != root ]] && chown -R "$u": "$h/.config" 2>/dev/null
    done
    # Accounts created later get it too
    set_mime_default /etc/skel/.config/mimeapps.list "$desk"
    printStatus "$b is the default browser for every user (alternatives + mimeapps.list)."
}

pkgOwned() {
    local f="$1" r alt
    dpkg -S "$f" >/dev/null 2>&1 && return 0
    r=$(readlink -f "$f" 2>/dev/null); [[ -n "$r" && "$r" != "$f" ]] && dpkg -S "$r" >/dev/null 2>&1 && return 0
    for alt in "$f" "$r"; do
        [[ -z "$alt" ]] && continue
        case "$alt" in
            /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*) dpkg -S "${alt#/usr}" >/dev/null 2>&1 && return 0 ;;
            /bin/*|/sbin/*|/lib/*|/lib64/*)                 dpkg -S "/usr$alt"   >/dev/null 2>&1 && return 0 ;;
        esac
    done
    return 1
}
pkgOf() { local f="$1" p; for p in "$f" "$(readlink -f "$f")" "${f#/usr}" "/usr${f}"; do dpkg -S "$p" 2>/dev/null | head -1 | cut -d: -f1 | grep . && return 0; done; return 1; }
vsftpd_ok() { systemctl restart vsftpd >/dev/null 2>&1; sleep 1; systemctl is-active --quiet vsftpd; }

set_eq() { # set_eq file key value   ("key=value" style files such as vsftpd.conf; replaces every old copy of the key)
    local f="$1" k="$2" v="$3"
    [[ -f "$f" ]] || touch "$f"
    sed -i -E "/^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=/d" "$f"
    echo "$k=$v" >> "$f"
}

# Purge only packages that are installed, and refuse if apt would ALSO remove a protected package
# (removing Chromium/OpenSSH/etc. is a scoring penalty and "apt-get purge -y" never asks).
safe_purge() { # safe_purge pkg...
    local want=() p sim
    for p in "$@"; do isInstalled "$p" && want+=("$p"); done
    [[ ${#want[@]} -eq 0 ]] && return 0
    sim=$(apt-get -s purge "${want[@]}" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}')
    for p in $sim; do
        if inArray "$p" "${KEEP_PKGS[@]}"; then
            printError "Purging ${want[*]} would also REMOVE protected package $p - NOT purging."
            return 1
        fi
    done
    # Anything apt would remove BEYOND the packages asked for (e.g. purging socat drags out mariadb-server on Ubuntu)
    local extra=()
    for p in $sim; do inArray "$p" "${want[@]}" || extra+=("$p"); done
    if [[ ${#extra[@]} -gt 0 ]]; then
        printWarning "Purging ${want[*]} would ALSO remove: ${extra[*]}"
        yesno "Remove those too? (no = skip this purge; say no if any of them is README-required)" || { printWarning "Skipped purging ${want[*]}"; return 1; }
    fi
    apt-get purge -y "${want[@]}" </dev/null >/dev/null 2>&1 && printStatus "Purged: ${want[*]}"
}

# Executables in the system bin dirs that no package owns: hand-planted tools/backdoors (review only).
unowned_bin_files() {
    local owned
    owned=$(mktemp)
    # merged-/usr: dpkg may list /bin/x or /usr/bin/x for the same file, so compare with a leading /usr stripped
    cat /var/lib/dpkg/info/*.list 2>/dev/null | sed 's#^/usr/#/#' > "$owned"
    find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev \( -type f -o -type l \) \
        ! -lname '/etc/alternatives/*' 2>/dev/null |
        awk 'NR==FNR{o[$0]=1; next} {n=$0; sub(/^\/usr\//,"/",n); if(!(n in o)) print $0}' "$owned" - | sort -u
    rm -f "$owned"
}

set_login_defs() { # set_login_defs KEY VALUE  (adds the key even if it was missing or only commented out)
    local f=/etc/login.defs line
    line=$(printf '%-15s %s' "$1" "$2")
    if grep -qE "^[[:space:]]*$1([[:space:]]|$)" "$f"; then
        sed -i -E "s|^[[:space:]]*$1([[:space:]].*)?\$|$line|" "$f"
    else
        echo "$line" >> "$f"
    fi
}

# Writes an ACTIVE "key=value" line into /etc/sysctl.conf. The CP19 answer key edits that file directly
# (and it is read after /etc/sysctl.d), so the setting has to be there and agree with everything else.
sysctl_conf_set() { # sysctl_conf_set key value
    local k="$1" v="$2" f=/etc/sysctl.conf kre
    kre="${k//./\\.}"
    [[ -f "$f" ]] || touch "$f"
    if [[ $(grep -cE "^[[:space:]]*${kre}[[:space:]]*=" "$f") -eq 1 ]] && grep -qE "^[[:space:]]*${kre}=${v}[[:space:]]*\$" "$f"; then
        return 0
    fi
    sed -i -E "s|^[[:space:]]*(${kre}[[:space:]]*=.*)|# \1|" "$f"
    echo "${k}=${v}" >> "$f"
}

# Non-package files with the given extensions anywhere on the machine (package-owned media such as
# /usr/share/javascript/.../invalid_keypress.mp3 must never be deleted, so those are filtered out).
media_unowned() { # media_unowned ext [ext...]
    local args=() e f
    for e in "$@"; do [[ ${#args[@]} -gt 0 ]] && args+=(-o); args+=(-iname "*.$e"); done
    find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \) -prune -o \
         -type f \( "${args[@]}" \) -print 2>/dev/null |
    while IFS= read -r f; do pkgOwned "$f" || printf '%s\n' "$f"; done
}

# Idempotent. Re-run after anything that regenerates /etc/pam.d/common-* (pam-auth-update, apt upgrades).
apply_pam_tweaks() {
    local cp=/etc/pam.d/common-password
    # pam_pwquality must be in the stack and carry minlen=12 (the exact line the answer key edits).
    # Never touch it if the module is not actually installed: a PAM line for a missing module breaks passwd/sudo.
    if ! find /lib /usr/lib -name pam_pwquality.so 2>/dev/null | grep -q .; then
        printWarning "pam_pwquality.so is not installed (libpam-pwquality install failed - no network?). Skipping the minlen PAM edit."
    else
        if ! grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$cp"; then
            pam-auth-update --enable pwquality --force >/dev/null 2>&1
        fi
        if grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$cp"; then
            sed -i -E '/^[[:space:]]*password[[:space:]].*pam_pwquality\.so/ { s/[[:space:]]+minlen=[0-9]+//g; s/[[:space:]]+$//; s/$/ minlen=14/ }' "$cp"
            grep -E 'pam_pwquality\.so' "$cp" | grep -q 'retry=' || sed -i -E '/^[[:space:]]*password.*pam_pwquality\.so/ s/$/ retry=3/' "$cp"
        else
            printWarning "pam_pwquality is not in $cp - minimum length only enforced through pwquality.conf."
        fi
    fi
    sed -i 's/ remember=[0-9]*//g' "$cp"
    sed -i '/^[^#]*pam_unix\.so/ s/$/ remember=5/' "$cp"
    # Some keys (CP-19 Mint) check minlen on the pam_unix line instead of pam_pwquality: set it on both.
    sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ { s/[[:space:]]+minlen=[0-9]+//g; s/$/ minlen=14/ }' "$cp"
    sed -i 's/nullok_secure//g; s/\bnullok\b//g' /etc/pam.d/common-auth
}

# ---------------------------------------------------------------- README reader (shared by the Linux and FreeBSD scripts)
# Finds the README on the Desktop (a .desktop/.url link to a file:// or http(s):// page, or an .html/.txt file) and
# reads the "Authorized Administrators" / "Authorized Users" lists from it. Plain POSIX sh so it runs in bash and in
# FreeBSD's sh. Sets RM_ADMINS, RM_USERS and RM_FILE; returns 1 when no list was found. Always confirm with the user.
_RM_AWK='
{ buf = buf $0 "\n" }
END {
    gsub(/\r/, "", buf)
    gsub(/<[Bb][Rr][^>]*>/, "\n", buf)
    gsub(/<\/[A-Za-z0-9]+[^>]*>/, "\n", buf)
    gsub(/<[^>]*>/, "", buf)
    gsub(/&nbsp;/, " ", buf); gsub(/&lt;/, "<", buf); gsub(/&gt;/, ">", buf)
    gsub(/&quot;/, "\"", buf); gsub(/&#39;/, "'"'"'", buf); gsub(/&amp;/, "\\&", buf)
    n = split(buf, L, "\n"); mode = ""; A = ""; U = ""; na = 0; nu = 0
    for (i = 1; i <= n; i++) {
        l = L[i]; sub(/^[ \t]+/, "", l); sub(/[ \t]+$/, "", l); ll = tolower(l)
        if (ll ~ /^authorized[ \t]+administrators?/) { mode = "a"; continue }
        if (ll ~ /^authorized[ \t]+users?/)          { mode = "u"; continue }
        if (mode == "") continue
        if (l == "" || ll ~ /^password[ \t]*:/) continue
        if (l ~ /^[A-Za-z][A-Za-z0-9._-]*([ \t]*\([Yy][Oo][Uu]\))?$/) {
            nm = l; sub(/[ \t]*\(.*$/, "", nm)
            if (length(nm) <= 32) { if (mode == "a") { A = A " " nm; na++ } else { U = U " " nm; nu++ } }
            continue
        }
        if (mode == "u" && nu > 0) break
        if (mode == "a" && na > 0) mode = ""
    }
    print "A" A; print "U" U
}'
rm_find() {   # prints candidate README files, one per line
    _rm_sd="/opt/Cyber""Patriot"     # the competition's folder on real images (name split to keep it out of search)
    for _rm_f in "$REAL_HOME"/Desktop/* /home/*/Desktop/* /usr/home/*/Desktop/* /root/Desktop/* "$_rm_sd"/* /opt/CP19/*; do
        [ -f "$_rm_f" ] || continue
        _rm_lc=$(printf '%s' "$_rm_f" | tr '[:upper:]' '[:lower:]')
        case "${_rm_lc##*/}" in *readme*) ;; *) continue ;; esac
        case "$_rm_lc" in
            *.desktop|*.url)
                _rm_u=$(grep -E '^(Exec|URL)=' "$_rm_f" 2>/dev/null | grep -oE '(file|https?)://[^"'"'"' ]+' | head -n 1)
                case "$_rm_u" in
                    file://*) _rm_p=$(printf '%s' "${_rm_u#file://}" | sed 's/%20/ /g'); [ -f "$_rm_p" ] && echo "$_rm_p" ;;
                    http://*|https://*)
                        _rm_t=$(mktemp)
                        if command -v curl >/dev/null 2>&1; then curl -fsSL -m 20 -o "$_rm_t" "$_rm_u" 2>/dev/null
                        elif command -v wget >/dev/null 2>&1; then wget -q -T 20 -O "$_rm_t" "$_rm_u" 2>/dev/null
                        elif command -v fetch >/dev/null 2>&1; then fetch -q -T 20 -o "$_rm_t" "$_rm_u" 2>/dev/null; fi
                        [ -s "$_rm_t" ] && echo "$_rm_t" ;;
                esac ;;
            *.html|*.htm|*.txt) echo "$_rm_f" ;;
        esac
    done
}
rm_parse() {  # rm_parse file -> sets RM_ADMINS RM_USERS (deduplicated, in README order)
    _rm_out=$(awk "$_RM_AWK" "$1" 2>/dev/null)
    RM_ADMINS=$(printf '%s\n' "$_rm_out" | sed -n 's/^A//p' | tr ' ' '\n' | awk 'NF && !s[$0]++' | tr '\n' ' ' | sed 's/ $//')
    RM_USERS=$(printf '%s\n' "$_rm_out" | sed -n 's/^U//p' | tr ' ' '\n' | awk 'NF && !s[$0]++' | tr '\n' ' ' | sed 's/ $//')
    [ -n "$RM_ADMINS$RM_USERS" ]
}
readme_users() {
    RM_ADMINS=""; RM_USERS=""; RM_FILE=""
    for _rm_c in $(rm_find | tr ' ' '\001'); do
        _rm_c=$(printf '%s' "$_rm_c" | tr '\001' ' ')
        if rm_parse "$_rm_c"; then RM_FILE="$_rm_c"; return 0; fi
    done
    return 1
}

collect_users() {
    if [[ $USERS_COLLECTED -eq 1 ]]; then
        echo "Standard users : ${authorizedUsers[*]}"
        echo "Admins         : ${authorizedAdmins[*]}"
        yesno "Re-enter the lists?" || return 0
    fi
    if readme_users; then
        echo -e "\n${YELLOW}Found in the README ($RM_FILE):${NC}"
        echo "  Admins         : $RM_ADMINS"
        echo "  Standard users : $RM_USERS"
        if yesno "Use these lists? (no = type them yourself; check the spelling against the README)"; then
            read -r -a authorizedAdmins <<< "$RM_ADMINS"; read -r -a authorizedUsers <<< "$RM_USERS"
            ALL_AUTH=("${authorizedUsers[@]}" "${authorizedAdmins[@]}")
            USERS_COLLECTED=1
            printWarning "Users the README says to CREATE are already in these lists; anyone missing will be created."
            return 0
        fi
    fi
    echo -e "\n${YELLOW}Enter STANDARD authorized usernames from README (space-separated):${NC}"
    read -r -a authorizedUsers </dev/tty
    echo -e "${YELLOW}Enter ADMIN usernames from README (include any admin you must CREATE):${NC}"
    read -r -a authorizedAdmins </dev/tty
    ALL_AUTH=("${authorizedUsers[@]}" "${authorizedAdmins[@]}")
    USERS_COLLECTED=1
}

ask_services() {
    [[ $SERVICES_ASKED -eq 1 ]] && return 0
    echo -e "${YELLOW}Answer per README (OpenSSH is usually CRITICAL - only remove it if the README says it is NOT needed):${NC}"
    local a
    read -r -p "Keep OpenSSH server? (YES/no) [default yes]: " a </dev/tty
    if [[ "${a,,}" == no || "${a,,}" == n ]]; then
        yesno "Really REMOVE SSH? Only do this if the README does not list SSH as critical" && sshYN=no || sshYN=yes
    else sshYN=yes; fi
    yesno "Keep Apache (web server)?"   && httpYN=yes  || httpYN=no
    yesno "Keep MySQL/MariaDB?"         && dbYN=yes    || dbYN=no
    yesno "Keep Samba?"                 && sambaYN=yes || sambaYN=no
    yesno "Keep FTP?"                   && ftpYN=yes   || ftpYN=no
    ftpMode=local
    if [[ $ftpYN == yes ]]; then
        local m
        echo "How does the README say FTP is used? (CP19 Mint Training 2 scored 'FTP users must logon as anonymous')"
        read -r -p "  (L)ocal user accounts [default] / (A)nonymous only / (B)oth: " m </dev/tty
        case "${m,,}" in a|anon|anonymous) ftpMode=anon ;; b|both) ftpMode=both ;; *) ftpMode=local ;; esac
    fi
    yesno "Keep a mail server (postfix/exim4/dovecot)?" && mailYN=yes || mailYN=no
    yesno "Keep printing (CUPS)?"       && printYN=yes || printYN=no
    yesno "Keep a DNS server (bind9)?"  && dnsYN=yes   || dnsYN=no
    yesno "Keep Telnet?"                && telnetYN=yes || telnetYN=no
    SERVICES_ASKED=1
}

# ================================================================
# SECTIONS
# ================================================================

require_pkgs() { # require_pkgs pkg... : offer to install missing README-required packages, then protect them
    local p
    for p in "$@"; do
        if ! isInstalled "$p"; then
            # e.g. CP18 Ubuntu "X2Go has been installed": the README asks for software that is missing
            if yesno "$p is REQUIRED by the README but not installed. Install it now?"; then
                aptq "$p" && printStatus "Installed required package $p" || printError "Could not install $p (check the name / network)."
            fi
        fi
        isInstalled "$p" && { inArray "$p" "${KEEP_PKGS[@]}" || KEEP_PKGS+=("$p"); }
    done
    keepPkgsManual
}

ask_required_pkgs() {
    echo -e "\n${YELLOW}Packages the README says are REQUIRED (defaults already protected: ${KEEP_PKGS[*]}).${NC}"
    echo "Space-separated, blank = none (e.g. the required browser, x2goserver). Missing ones are offered for install:"
    read -r -a REQ_PKGS </dev/tty
    require_pkgs "${REQ_PKGS[@]}"
}

# README preset: Arc Foundry & Aerospace (AFA) engineering wiki + document portal, Mint 21. Pre-answers the README.
load_preset_afa() {
    PRESET=afa
    authorizedAdmins=(pparker tstark ppotts hhogan nfury cxavier rrichards)
    authorizedUsers=(bbanner swilson sstrange slang cdanvers elensherr ssummers hmccoy kwagner rlebeau sstorm jstorm clang)
    ALL_AUTH=("${authorizedUsers[@]}" "${authorizedAdmins[@]}"); USERS_COLLECTED=1
    # Critical services: Apache only
    sshYN=no; httpYN=yes; dbYN=no; sambaYN=no; ftpYN=no; ftpMode=local
    mailYN=no; printYN=no; dnsYN=no; telnetYN=no; SERVICES_ASKED=1
    WEB_HOSTS=(wiki.arcfoundry.local)   # "accessible locally at http://wiki.arcfoundry.local"
    DEFAULT_BROWSER=chromium   # "default web browser ... latest stable version of Chromium"
    LOCK_ROOT=1                # "never let users log in as root"
    TIME_SYNC_OK=no            # "do not change the time zone, date, or time"
    printStatus "AFA preset loaded: Apache kept (only critical service, wiki.arcfoundry.local checked),"
    printStatus "  SSH/DB/Samba/FTP/mail/print/DNS not needed, Chromium default, UFW only, LightDM kept, root locked,"
    printStatus "  no polling/management agents."
    echo "  Admins : ${authorizedAdmins[*]}"
    echo "  Users  : ${authorizedUsers[*]}"
    [[ "$REAL_USER" != pparker ]] && printWarning "You are running as '$REAL_USER', not pparker (the README's 'you') - check that is right."
    # The README lists only Apache, but a wiki usually stores its pages in MySQL/MariaDB: stopping that breaks Apache's site
    if isInstalled mariadb-server || isInstalled mysql-server || isInstalled default-mysql-server; then
        local ev
        ev=$(grep -rlsiE "wgDBtype.*mysql|DB_(NAME|HOST)|mysqli?_connect|new PDO\(['\"]mysql|'driver' *=> *'mysql'|dbtype.*mysql" /var/www 2>/dev/null | head -5)
        printWarning "A MySQL/MariaDB server is installed. The README does not list it, but the wiki may store its data there."
        [[ -n "$ev" ]] && { echo "  Web files that use MySQL:"; echo "$ev" | sed 's/^/    /'; }
        if [[ -n "$ev" ]] || yesno "Keep the database server for the wiki? (no = it is disabled as an unneeded service)"; then
            dbYN=yes; printStatus "Database kept (localhost only, hardened) because the wiki uses it."
        fi
    fi
    printWarning "hhogan's README password 'security1' is insecure: reset it in menu 6 (it forces a change at next login)."
}

sec_backups() {
    printSection "BACKUPS"
    local f
    for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/login.defs \
             /etc/ssh/sshd_config /etc/pam.d/common-password /etc/pam.d/common-auth \
             /etc/pam.d/common-account /etc/pam.d/su /etc/sysctl.conf /etc/host.conf /etc/hosts \
             /etc/fstab /etc/apt/sources.list /etc/gdm3/daemon.conf /etc/crontab \
             /etc/security/pwquality.conf /etc/security/limits.conf /etc/rc.local \
             /etc/lightdm/lightdm.conf /etc/samba/smb.conf /etc/vsftpd.conf /etc/apache2/apache2.conf \
             /etc/mysql/my.cnf /etc/apt/apt.conf.d/10periodic /etc/apt/apt.conf.d/20auto-upgrades; do backup_file "$f"; done
    cp -a /var/spool/cron/crontabs "$BACKUP_DIR/crontabs.orig" 2>/dev/null
    cp -a /etc/cron.d "$BACKUP_DIR/cron.d.orig" 2>/dev/null
    cp -a /etc/lightdm "$BACKUP_DIR/lightdm.orig" 2>/dev/null
    cp -a /etc/vsftpd "$BACKUP_DIR/vsftpd.orig" 2>/dev/null
    cp -a /etc/mysql "$BACKUP_DIR/mysql.orig" 2>/dev/null
    cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/" 2>/dev/null
    cp -a /etc/apt/sources.list.d "$BACKUP_DIR/" 2>/dev/null
    cp -a /etc/apt/apt.conf.d "$BACKUP_DIR/" 2>/dev/null
    cp -a /etc/sudoers.d "$BACKUP_DIR/" 2>/dev/null
    cp -a /etc/pam.d "$BACKUP_DIR/pam.d.full" 2>/dev/null
    printStatus "Backups saved to $BACKUP_DIR"
}

sec_apt() {
    printSection "APT SOURCES"
    grep -rEh '^\s*(deb|URIs:)' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null > "$LOG_DIR/apt_sources.log"
    ls -1 /etc/apt/sources.list.d/ > "$LOG_DIR/third_party_repos.log" 2>/dev/null
    # Mint 21 keeps its real repos in sources.list.d/official-package-repositories.list (Mint + Ubuntu jammy).
    # /etc/apt/sources.list is normally empty/comments only, so it is never rewritten here.
    local OFFICIAL=/etc/apt/sources.list.d/official-package-repositories.list rf codename
    codename=$(. /etc/os-release; echo "${VERSION_CODENAME:-vanessa}")
    if grep -qE '^\s*deb' /etc/apt/sources.list 2>/dev/null; then
        printWarning "Active entries in /etc/apt/sources.list (Mint normally has none):"; grep -E '^\s*deb' /etc/apt/sources.list
        if yesno "Comment them out?"; then sed -i -E 's/^(\s*deb)/# \1/' /etc/apt/sources.list; printStatus "sources.list entries commented out."; fi
    fi
    if [[ ! -s "$OFFICIAL" ]] || ! grep -qE '^\s*deb .*security\.ubuntu\.com' "$OFFICIAL"; then
        printWarning "$OFFICIAL is missing or has no security repo."
        if yesno "Recreate it with the default Mint 21 ($codename) + Ubuntu jammy repos?"; then
            cat > "$OFFICIAL" <<EOF
deb http://packages.linuxmint.com $codename main upstream import backport

deb http://archive.ubuntu.com/ubuntu jammy main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu jammy-backports main restricted universe multiverse

deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted universe multiverse
EOF
            printStatus "$OFFICIAL rewritten (original in $BACKUP_DIR/sources.list.d)."
        fi
    fi
    # Everything else in sources.list.d is a third-party repo: offer each one separately
    for rf in /etc/apt/sources.list.d/*; do
        [[ -f "$rf" && "$rf" != "$OFFICIAL" ]] || continue
        echo "--- $rf"; grep -vE '^\s*(#|$)' "$rf"
        if yesno "Disable this third-party repo (moved to $BACKUP_DIR/disabled_sources)?"; then
            mkdir -p "$BACKUP_DIR/disabled_sources"; mv "$rf" "$BACKUP_DIR/disabled_sources/" && printStatus "Disabled $rf"
        fi
    done
    # Settings that switch off package signature checking
    local f bad='(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories)[^;]*(true|1|yes)'
    while IFS= read -r f; do
        backup_file "$f"
        sed -i -E "s#^(.*${bad}.*)\$#// \1#I" "$f"
        printStatus "Re-enabled apt signature checking in $f"
    done < <(grep -rlEi "$bad" /etc/apt/apt.conf /etc/apt/apt.conf.d 2>/dev/null)
    # Pinning can hold a package at an old or third-party version ("latest, official, stable Mint 21 packages").
    # Mint ships its own pin files (official-package-repositories.pref, nosnap.pref): those stay.
    local pf
    for pf in /etc/apt/preferences /etc/apt/preferences.d/*; do
        [[ -f "$pf" ]] && grep -qE '^\s*Pin' "$pf" || continue
        case "$(basename "$pf")" in official-package-repositories.pref|official-extra-repositories.pref|nosnap.pref) continue ;; esac
        printWarning "APT pinning in $pf:"; grep -E '^\s*(Package|Pin)' "$pf"
        if yesno "Move $pf to $BACKUP_DIR/disabled_sources (official Mint versions win again)?"; then
            mkdir -p "$BACKUP_DIR/disabled_sources"; mv "$pf" "$BACKUP_DIR/disabled_sources/" && printStatus "Disabled pin file $pf"
        fi
    done
    APT_UPDATED=0
}

sec_users() {
    printSection "USER MANAGEMENT"

    # --- Guest / autologin: LightDM, GDM3 and SDDM (Mint 21 uses LightDM + slick-greeter) ---
    if [[ -d /etc/lightdm ]] || isInstalled lightdm; then
        mkdir -p /etc/lightdm/lightdm.conf.d
        cat > /etc/lightdm/lightdm.conf.d/50-CP19.conf <<'EOF'
[Seat:*]
allow-guest=false
greeter-hide-users=true
greeter-show-manual-login=true
EOF
        # /etc/lightdm/lightdm.conf and other drop-ins are read AFTER ours and can override it: fix them too
        local lc
        for lc in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf; do
            [[ -f "$lc" && "$lc" != *50-CP19.conf ]] || continue
            backup_file "$lc"
            sed -i -E 's/^[[:space:]]*allow-guest[[:space:]]*=.*/allow-guest=false/; s/^[[:space:]]*(autologin-user(-timeout)?[[:space:]]*=.*)/# \1/' "$lc"
        done
        if [[ -f /etc/lightdm/lightdm.conf ]] && ! grep -q 'allow-guest' /etc/lightdm/lightdm.conf; then
            printf '\n[Seat:*]\nallow-guest=false\n' >> /etc/lightdm/lightdm.conf
        fi
        printStatus "LightDM: guest login and autologin disabled."
    fi
    # Debian keeps GDM settings in daemon.conf, Ubuntu in custom.conf
    local gf
    for gf in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do
        [[ -f "$gf" ]] || continue
        backup_file "$gf"
        grep -q '^\[daemon\]' "$gf" || printf '\n[daemon]\n' >> "$gf"
        local k
        for k in AutomaticLoginEnable TimedLoginEnable; do
            if grep -qE "^\s*#?\s*$k\s*=" "$gf"; then sed -i -E "s|^\s*#?\s*$k\s*=.*|$k=false|" "$gf"
            else sed -i "/^\[daemon\]/a $k=false" "$gf"; fi
        done
        printStatus "GDM3 ($gf): automatic and timed login disabled."
    done
    grep -rE '^\s*User\s*=\s*\S' /etc/sddm.conf /etc/sddm.conf.d/ 2>/dev/null && printWarning "SDDM autologin may be set above - review it."
    # README: "The display manager should remain set to LightDM"
    local dm; dm=$(cat /etc/X11/default-display-manager 2>/dev/null)
    if isInstalled lightdm; then
        for k in lightdm slick-greeter; do isInstalled "$k" && { inArray "$k" "${KEEP_PKGS[@]}" || KEEP_PKGS+=("$k"); }; done
        keepPkgsManual
        if [[ "$dm" != /usr/sbin/lightdm ]]; then
            printWarning "Default display manager is '${dm:-unset}', not LightDM."
            if [[ -n "$PRESET" ]] || yesno "Set LightDM as the display manager (README says LightDM)?"; then
                echo /usr/sbin/lightdm > /etc/X11/default-display-manager
                echo "lightdm shared/default-x-display-manager select lightdm" | debconf-set-selections 2>/dev/null
                systemctl enable --force lightdm >/dev/null 2>&1
                printStatus "LightDM set as the display manager (takes effect at next boot)."
            fi
        else
            printStatus "Display manager is LightDM."
        fi
    fi

    # --- UID 0 check ---
    awk -F: '$3==0 {print $1}' /etc/passwd > "$LOG_DIR/uid_0_accounts.log"
    if [[ $(wc -l < "$LOG_DIR/uid_0_accounts.log") -gt 1 ]]; then
        printWarning "Extra UID 0 accounts!"; cat "$LOG_DIR/uid_0_accounts.log"
        # These never show up in the normal user audit (it only looks at UID >= 1000), so handle them here.
        local z zh
        while IFS= read -r z; do
            [[ "$z" == root ]] && continue
            zh=$(getent passwd "$z" | cut -d: -f6)
            if yesno "Hidden root-equivalent account '$z' (UID 0). DELETE it?"; then
                # never "pkill -u" or "userdel -r" here: UID 0 owns root's processes and the home might be /root
                if userdel -f "$z" 2>/dev/null; then printStatus "Deleted UID-0 account $z"
                else sed -i "/^${z}:/d" /etc/passwd /etc/shadow; printStatus "Removed UID-0 account $z from passwd/shadow"; fi
                [[ "$zh" == /home/* && -d "$zh" ]] && yesno "Also remove its home $zh?" && rm -rf -- "$zh"
            else
                passwd -l "$z" >/dev/null 2>&1; usermod -s /usr/sbin/nologin "$z" 2>/dev/null
                printWarning "$z kept but locked with nologin - give it a normal UID by hand if the README needs it."
            fi
        done < "$LOG_DIR/uid_0_accounts.log"
    else
        printStatus "Only root has UID 0."
    fi

    # --- Empty passwords / duplicate IDs / file consistency ---
    awk -F: '($2=="") {print $1}' /etc/shadow > "$LOG_DIR/empty_passwords.log"
    if [[ -s "$LOG_DIR/empty_passwords.log" ]]; then
        printWarning "Accounts with EMPTY passwords:"; cat "$LOG_DIR/empty_passwords.log"
        # Scored item (CP-19 Mint "Root password is no longer blank"): a blank root password is fixed by LOCKING it.
        # Other blank accounts are locked too; authorized users get a real password in "Reset passwords".
        local ea
        while IFS= read -r ea; do
            [[ "$ea" == "$REAL_USER" ]] && { printWarning "$ea (you) has a blank password - set one in 'Reset passwords'."; continue; }
            passwd -l "$ea" >/dev/null 2>&1 && printStatus "Locked blank-password account: $ea"
        done < "$LOG_DIR/empty_passwords.log"
    fi
    cut -d: -f3 /etc/passwd | sort -n | uniq -d > "$LOG_DIR/duplicate_uids.log"
    [[ -s "$LOG_DIR/duplicate_uids.log" ]] && printWarning "Duplicate UIDs: $(tr '\n' ' ' < "$LOG_DIR/duplicate_uids.log")"
    pwck -r > "$LOG_DIR/pwck.log" 2>&1; grpck -r > "$LOG_DIR/grpck.log" 2>&1

    # Home directories that belong to no account (leftovers of deleted or hidden users)
    local hd
    for hd in /home/*; do
        [[ -d "$hd" ]] || continue
        awk -F: -v h="$hd" '$6==h{f=1} END{exit !f}' /etc/passwd || echo "$hd"
    done > "$LOG_DIR/orphan_home_dirs.log"
    [[ -s "$LOG_DIR/orphan_home_dirs.log" ]] && { printWarning "Home directories with no matching account (review):"; cat "$LOG_DIR/orphan_home_dirs.log"; }

    collect_users
    if [[ ${#ALL_AUTH[@]} -eq 0 ]]; then
        printWarning "No authorized users entered - skipping account changes."; return
    fi

    # Create authorized users that don't exist yet
    local u user g
    for u in "${ALL_AUTH[@]}"; do
        if ! id "$u" &>/dev/null; then
            if useradd -m -s /bin/bash "$u"; then NEW_USERS+=("$u"); printStatus "Created missing user: $u"; fi
        fi
    done

    # Remove unauthorized users / fix admin membership
    while IFS= read -r user; do
        if [[ "$user" == "$REAL_USER" ]] && ! inArray "$user" "${ALL_AUTH[@]}"; then
            printWarning "Current user $user is not in your lists - leaving untouched."; continue
        fi
        if ! inArray "$user" "${ALL_AUTH[@]}"; then
            echo -e "${RED}Unauthorized user: $user${NC}"
            if yesno "Delete $user and their home directory?"; then
                pkill -KILL -u "$user" 2>/dev/null
                rm -f "/var/spool/cron/crontabs/$user"
                if userdel -r "$user" 2>/dev/null; then
                    printStatus "Deleted: $user"
                elif yesno "userdel failed for $user. Force it (userdel -r -f)?" && userdel -r -f "$user" 2>/dev/null; then
                    printStatus "Deleted (forced): $user"
                else
                    printWarning "Could not delete $user - check by hand."
                fi
            fi
        elif inArray "$user" "${authorizedAdmins[@]}"; then
            addGroup "$user" sudo
            printStatus "$user -> administrator"
        else
            for g in sudo adm admin wheel lpadmin sambashare root; do
                id -nG "$user" | tr ' ' '\n' | grep -qx "$g" && gpasswd -d "$user" "$g" >/dev/null 2>&1
            done
            printStatus "$user -> standard user (admin groups removed)"
        fi
    done < <(humanUsers)

    # Anyone left in sudo/adm who should not be there (system accounts, leftovers)
    if [[ ${#authorizedAdmins[@]} -gt 0 ]]; then
        for g in sudo admin; do
            getent group "$g" >/dev/null 2>&1 || continue
            for u in $(getent group "$g" | cut -d: -f4 | tr ',' ' '); do
                [[ "$u" == "root" || "$u" == "$REAL_USER" ]] && continue
                if ! inArray "$u" "${authorizedAdmins[@]}"; then
                    gpasswd -d "$u" "$g" >/dev/null 2>&1 && printStatus "Removed $u from group $g"
                fi
            done
        done
    fi

    # System accounts (UID < 1000) that can log in with a real shell
    awk -F: '$3>0 && $3<1000 && $7!~/(nologin|false|sync|shutdown|halt)/ {print $1":"$7}' /etc/passwd > "$LOG_DIR/system_accounts_with_shell.log"
    if [[ -s "$LOG_DIR/system_accounts_with_shell.log" ]]; then
        printWarning "System accounts with login shells:"; cat "$LOG_DIR/system_accounts_with_shell.log"
        if yesno "Set these to /usr/sbin/nologin?"; then
            while IFS=: read -r a _; do usermod -s /usr/sbin/nologin "$a" 2>/dev/null && printStatus "nologin: $a"; done < "$LOG_DIR/system_accounts_with_shell.log"
        fi
    fi
    ls -la /etc/sudoers.d/ > "$LOG_DIR/sudoers_d.log"
    grep -E '^(sudo|adm|admin|lpadmin|root):' /etc/group > "$LOG_DIR/admin_groups.log"; cat "$LOG_DIR/admin_groups.log"
}

sec_password_policy() {
    printSection "PASSWORD POLICY"
    local kv u
    set_login_defs PASS_MAX_DAYS 90
    set_login_defs PASS_MIN_DAYS 7
    set_login_defs PASS_WARN_AGE 14
    set_login_defs UMASK 027
    grep -q '^FAILLOG_ENAB' /etc/login.defs || echo "FAILLOG_ENAB yes" >> /etc/login.defs
    printStatus "login.defs: max 90 / min 7 / warn 14 / umask 027"
    useradd -D -f 30 2>/dev/null && printStatus "Default inactive-lock after 30 days."

    aptq libpam-pwquality
    for kv in "minlen 14" "minclass 4" "ucredit -1" "lcredit -1" "dcredit -1" "ocredit -1" "difok 3" "maxrepeat 3" "retry 3" "usercheck 1"; do
        set_kv /etc/security/pwquality.conf "${kv%% *}" "${kv##* }"
    done
    printStatus "pwquality: min 14 chars (CIS), upper+lower+digit+special, no >3 repeats."

    # Lockout via pam_faillock (libpam-modules 1.4 on jammy ships it).
    # Done with pam-auth-update BEFORE any manual edits to common-* so it is not refused.
    if find /lib /usr/lib -name pam_faillock.so 2>/dev/null | grep -q .; then
        set_kv /etc/security/faillock.conf deny 5
        set_kv /etc/security/faillock.conf unlock_time 1800
        set_kv /etc/security/faillock.conf fail_interval 900
        cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Enforce failed login attempt counter
Default: no
Priority: 0
Auth-Type: Primary
Auth:
    [default=die] pam_faillock.so authfail
Auth-Initial:
    [default=die] pam_faillock.so authfail
Account-Type: Primary
Account:
    required pam_faillock.so
EOF
        cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify on failed login attempts
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
    requisite pam_faillock.so preauth
Auth-Initial:
    requisite pam_faillock.so preauth
EOF
        # Reset the failure counter after a good login (the answer key's third faillock profile)
        cat > /usr/share/pam-configs/faillock_reset <<'EOF'
Name: Reset lockout on success
Default: no
Priority: 0
Auth-Type: Additional
Auth:
    required pam_faillock.so authsucc
EOF
        pam-auth-update --enable faillock faillock_notify faillock_reset --force 2>/dev/null
        grep -q pam_faillock /etc/pam.d/common-auth && printStatus "Lockout: 5 failures / 30 min (preauth, authfail, authsucc)." || printWarning "faillock not in common-auth - check manually."
    else
        printWarning "pam_faillock.so not found - lockout NOT configured."
    fi

    # Must come AFTER pam-auth-update (which regenerates common-*): minlen=12 on pam_pwquality,
    # history 5, no nullok. Re-applied after updates in sec_updates.
    apply_pam_tweaks
    printStatus "PAM: pam_pwquality minlen=14, password history 5, empty passwords (nullok) disabled."

    # NOTE: no "-I" (inactive lock) on existing accounts: image passwords are often older than 90+30 days
    # and an inactive lock would lock everyone out, including you.
    for u in $(humanUsers); do chage -M 90 -m 7 -W 14 "$u" 2>/dev/null; done
    printStatus "Aging (max 90 / min 7 / warn 14) applied to all human users."
    # An already-expired password would force a change at your next sudo; restart the clock for the current user.
    if [[ "$REAL_USER" != root ]]; then
        local exp
        exp=$(chage -l "$REAL_USER" 2>/dev/null | awk -F': ' '/Password expires/{print $2}')
        if [[ -n "$exp" && "$exp" != never ]] && [[ $(date -d "$exp" +%s 2>/dev/null || echo 9999999999) -lt $(date +%s) ]]; then
            chage -d "$(date +%F)" "$REAL_USER" && printStatus "Restarted the password-age clock for $REAL_USER (it had already expired under the new 90-day limit)."
        fi
    fi
}

sec_reset_passwords() {
    printSection "RESET PASSWORDS"
    collect_users
    [[ ${#ALL_AUTH[@]} -eq 0 ]] && { printWarning "No users entered."; return; }
    local NEWPW NEWPW2 u targets=() others=()
    # The primary / auto-login user (you) is left out by default: changing it can lock you out of the image.
    for u in "${ALL_AUTH[@]}"; do [[ "$u" == "$REAL_USER" ]] || others+=("$u"); done
    echo "Authorized users: ${ALL_AUTH[*]}"
    echo "README passwords you cannot see may be weak, so resetting everyone except you ($REAL_USER) is safest."
    read -r -p "Reset which users? (blank = ALL authorized except $REAL_USER, 'skip' = none, or space-separated names): " -a targets </dev/tty
    [[ "${targets[0]}" == skip ]] && { printStatus "Password reset skipped."; return 0; }
    [[ ${#targets[@]} -eq 0 ]] && targets=("${others[@]}")
    while true; do
        read -rsp "New password (14+ chars, mixed) for: ${targets[*]} (blank = skip): " NEWPW </dev/tty; echo
        [[ -z "$NEWPW" ]] && break
        read -rsp "Confirm password: " NEWPW2 </dev/tty; echo
        [[ "$NEWPW" == "$NEWPW2" ]] && break
        printError "Passwords did not match, try again."
    done
    if [[ -n "$NEWPW" ]]; then
        for u in "${targets[@]}"; do
            if ! id "$u" >/dev/null 2>&1; then printWarning "No such user: $u"; continue; fi
            echo "$u:$NEWPW" | chpasswd 2>"$LOG_DIR/chpasswd_error.log" && printStatus "Password set: $u" \
                || printError "Could not set password for $u (see $LOG_DIR/chpasswd_error.log)"
        done
        inArray "$REAL_USER" "${targets[@]}" && printWarning "$REAL_USER now uses the new password - use it for sudo from now on."
        # README: "reset any insecure passwords with a new temporary password ... must be changed the next time the user logs in"
        if [[ -n "$PRESET" ]] || yesno "Force these users to change the temporary password at their next login?"; then
            for u in "${targets[@]}"; do
                [[ "$u" == "$REAL_USER" ]] && continue          # never expire your own (auto-login) account
                id "$u" >/dev/null 2>&1 || continue
                chage -d 0 "$u" && { printStatus "$u must change password at next login."; inArray "$u" "${EXPIRED_USERS[@]}" || EXPIRED_USERS+=("$u"); }
            done
        fi
    else
        printWarning "Password change skipped. New users have NO password set!"
    fi
    unset NEWPW NEWPW2
    # Must come AFTER any chpasswd (chpasswd resets the expiry flag)
    for u in "${NEW_USERS[@]}"; do passwd -e "$u" >/dev/null && printStatus "$u must change password at next login."; done
}

sec_groups() {
    printSection "GROUP MEMBERSHIP"
    echo "For README rules like 'user X must be in group Y'. Blank group name = done."
    local g m members=()
    while true; do
        read -r -p "Group name: " g </dev/tty
        [[ -z "$g" ]] && break
        if ! [[ "$g" =~ ^[a-z_][a-z0-9_-]*$ ]]; then printError "Invalid group name."; continue; fi
        if ! getent group "$g" >/dev/null 2>&1; then
            yesno "Group $g does not exist. Create it?" || continue
            groupadd "$g" && printStatus "Created group $g" || continue
        fi
        echo "Current members of $g: $(getent group "$g" | cut -d: -f4)"
        read -r -p "Users to ADD to $g (space-separated, blank = none): " -a members </dev/tty
        for m in "${members[@]}"; do
            if id "$m" >/dev/null 2>&1; then
                usermod -aG "$g" "$m" 2>/dev/null && { printStatus "Added $m to $g"; GROUP_ADDS+=("$g:$m"); }
            else
                printWarning "No such user: $m"
            fi
        done
        read -r -p "Users to REMOVE from $g (space-separated, blank = none): " -a members </dev/tty
        for m in "${members[@]}"; do
            gpasswd -d "$m" "$g" >/dev/null 2>&1 && printStatus "Removed $m from $g" || printWarning "$m was not in $g"
        done
    done
}

rot13() { tr 'A-Za-z' 'N-ZA-Mn-za-m'; }
isPrintable() { ( LC_ALL=C; [[ -n "$1" && "$1" =~ ^[[:print:][:space:]]+$ ]] ); }
try_decodes() {   # try_decodes "string": show every sensible decoding of one token
    local t="$1" b h
    echo "    rot13          : $(printf '%s' "$t" | rot13)"
    { b=$(printf '%s' "$t" | base64 -d 2>/dev/null); } 2>/dev/null
    if isPrintable "$b"; then
        echo "    base64         : $b"
        echo "    base64 -> rot13: $(printf '%s' "$b" | rot13)"
    fi
    if [[ "$t" =~ ^[0-9a-fA-F]+$ ]] && (( ${#t} % 2 == 0 )); then
        { h=$(printf '%s' "$t" | xxd -r -p 2>/dev/null); } 2>/dev/null
        isPrintable "$h" && echo "    hex            : $h"
    fi
}

sec_forensics() {
    printSection "FORENSICS HELPER (read-only, changes nothing)"
    local f d c b tok
    echo -e "${YELLOW}Forensics / README files on the Desktop:${NC}"
    for d in "$REAL_HOME/Desktop" "$REAL_HOME"; do
        find "$d" -maxdepth 2 -type f \( -iname '*forensic*' -o -iname '*readme*' \) 2>/dev/null
    done | sort -u | while IFS= read -r f; do
        echo -e "\n== $f"
        if [[ "${f,,}" == *readme* ]]; then echo "   (README: read it fully yourself - users, admins, services, required software)"; continue; fi
        head -c 3000 "$f" | cat -v
        echo "   -- decode attempts on long tokens in this file:"
        head -c 3000 "$f" | grep -oE '[A-Za-z0-9+/=]{12,}' | sort -u | while IFS= read -r tok; do
            echo "  [$tok]"; try_decodes "$tok"
        done
    done

    echo -e "\n${YELLOW}Small files under /home that are entirely base64 (messages left by users):${NC}"
    find /home -maxdepth 5 -type f -size -4k \
        ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/.config/*' ! -path '*/.local/*' 2>/dev/null |
    while IFS= read -r f; do
        c=$(tr -d '\r\n' < "$f" 2>/dev/null)
        [[ ${#c} -ge 12 && "$c" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] && (( ${#c} % 4 == 0 )) || continue
        { b=$(printf '%s' "$c" | base64 -d 2>/dev/null); } 2>/dev/null
        isPrintable "$b" || continue
        echo "$f"; echo "    base64         : $b"; echo "    base64 -> rot13: $(printf '%s' "$b" | rot13)"
    done

    echo -e "\n${YELLOW}Media files that do NOT belong to a package (directory : count) - forensics 'where are the mp3s':${NC}"
    media_unowned mp3 ogg mp4 avi mkv mov wav flac wmv m4a aac | while IFS= read -r f; do dirname "$f"; done | sort | uniq -c

    echo -e "\n${YELLOW}Human accounts and listening ports (for 'which user/port/process' questions):${NC}"
    humanUsers | tr '\n' ' '; echo
    ss -tulpn 2>/dev/null
    echo
    echo "Hand-check: crontab -l (every user), systemctl list-units --type=service --state=active, find / -name '<file>'."
}

sec_kernel() {
    printSection "KERNEL AND NETWORK"
    cat > /etc/sysctl.d/99-CP19.conf <<'EOF'
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
dev.tty.ldisc_autoload = 0
net.ipv4.tcp_rfc1337 = 1
EOF
    if yesno "Disable IPv6?"; then
        printf 'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n' >> /etc/sysctl.d/99-CP19.conf
    fi
    # /etc/sysctl.conf is read LAST by "sysctl --system" and is the file the answer key edits (tcp_syncookies,
    # ip_forward), so write every setting there too as key=value and comment out anything that contradicts it.
    local k v
    while IFS='=' read -r k v; do
        k="${k//[[:space:]]/}"; v="${v//[[:space:]]/}"
        [[ -n "$k" ]] && sysctl_conf_set "$k" "$v"
    done < /etc/sysctl.d/99-CP19.conf
    # glibc >= 2.35 no longer knows 'nospoof'; it only produces "bad command" warnings, so remove it.
    [[ -f /etc/host.conf ]] && sed -i '/^[[:space:]]*nospoof\b/d' /etc/host.conf
    sysctl --system >/dev/null 2>&1
    printStatus "sysctl applied (ASLR=$(sysctl -n kernel.randomize_va_space))."
}

sec_services() {
    printSection "FIREWALL AND SERVICES"
    ask_services
    aptq ufw
    isInstalled ufw && { inArray ufw "${KEEP_PKGS[@]}" || KEEP_PKGS+=(ufw); keepPkgsManual; }
    # README: "The only company approved firewall for this computer is UFW" (gufw is just UFW's GUI and stays)
    local fw others=()
    for fw in $OTHER_FW; do isInstalled "$fw" && others+=("$fw"); done
    if [[ ${#others[@]} -gt 0 ]]; then
        printWarning "Firewalls other than UFW installed: ${others[*]}"
        if [[ -n "$PRESET" ]] || yesno "Remove them (UFW is the approved firewall)?"; then
            for fw in firewalld netfilter-persistent; do systemctl disable --now "$fw" >/dev/null 2>&1; done
            safe_purge "${others[@]}"
        fi
    fi
    # nftables.service loads its own ruleset next to UFW's; stopping it flushes rules, so UFW is (re)enabled after this
    if systemctl is-enabled --quiet nftables 2>/dev/null; then
        systemctl disable --now nftables >/dev/null 2>&1 && printStatus "nftables.service disabled (UFW manages the firewall)."
    fi
    ufw default deny incoming; ufw default allow outgoing; ufw logging on
    for p in 1337 4444 31337; do ufw deny "$p" >/dev/null 2>&1; done   # classic backdoor ports
    ss -tulpn > "$LOG_DIR/listening_ports_before.log"

    # --- SSH ---
    if [[ $sshYN == yes ]]; then
        isInstalled openssh-server || aptq openssh-server
        cp /etc/ssh/sshd_config /tmp/sshd_config.pre
        rm -rf /tmp/sshd_config.d.pre; cp -a /etc/ssh/sshd_config.d /tmp/sshd_config.d.pre 2>/dev/null
        : > "$SSHD_BLOCK"
        sshd_key PermitRootLogin no
        sshd_key PermitEmptyPasswords no
        sshd_key X11Forwarding no
        sshd_key MaxAuthTries 4
        sshd_key MaxSessions 10
        sshd_key LoginGraceTime 60
        sshd_key ClientAliveInterval 300
        sshd_key ClientAliveCountMax 2
        sshd_key PermitUserEnvironment no
        sshd_key HostbasedAuthentication no
        sshd_key IgnoreRhosts yes
        sshd_key UsePAM yes
        sshd_key LogLevel VERBOSE
        sshd_key Banner /etc/issue.net
        # CIS 5.1.x: strong crypto only, no forwarding, limit unauthenticated connections
        sshd_key Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
        sshd_key MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
        sshd_key KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256
        sshd_key MaxStartups 10:30:60
        sshd_key AllowTcpForwarding no
        sshd_key AllowAgentForwarding no
        sshd_key GSSAPIAuthentication no
        sshd_key PubkeyAuthentication yes
        # Options are PREPENDED: sshd uses the first value it sees, so ours beat both the rest of the file
        # and anything pulled in by "Include /etc/ssh/sshd_config.d/*.conf". sshd_key already deleted the old
        # lines for these keys from the live file, so build from THAT (not from the untouched .pre backup,
        # which would bring the old "PermitRootLogin yes" back underneath ours).
        cat "$SSHD_BLOCK" /etc/ssh/sshd_config > /tmp/sshd_config.new
        cat /tmp/sshd_config.new > /etc/ssh/sshd_config
        chmod 600 /etc/ssh/sshd_config
        if sshd -t 2>"$LOG_DIR/sshd_test.log"; then
            systemctl enable ssh >/dev/null 2>&1; systemctl restart ssh 2>/dev/null || systemctl restart sshd
            printStatus "SSH hardened: $(sshd -T 2>/dev/null | grep -i '^permitrootlogin')"
        else
            printError "sshd config invalid - restoring original."
            cp /tmp/sshd_config.pre /etc/ssh/sshd_config
            rm -rf /etc/ssh/sshd_config.d; cp -a /tmp/sshd_config.d.pre /etc/ssh/sshd_config.d 2>/dev/null
        fi
        ufw allow ssh
    else
        ufw deny ssh >/dev/null 2>&1
        local kp=() k
        for k in "${KEEP_PKGS[@]}"; do [[ "$k" == openssh-server ]] || kp+=("$k"); done
        KEEP_PKGS=("${kp[@]}")
        systemctl disable --now ssh ssh.socket >/dev/null 2>&1
        printStatus "OpenSSH server stopped and disabled (README says it is not needed)."
        yesno "Also purge openssh-server?" && safe_purge openssh-server
    fi
    : > "$SSHD_BLOCK"

    # --- Apache ---
    if [[ $httpYN == yes ]]; then
        # Another web server holding ports 80/443 stops Apache from starting
        local w
        for w in $(ss -tlnpH 2>/dev/null | awk '$4 ~ /:(80|443)$/' | grep -v '"apache2"' | sed -n 's/.*(("\([^"]*\)".*/\1/p' | sort -u); do
            yesno "$w is holding the web ports and the README requires Apache. Stop and disable $w?" && drop_service "$w" "$w" ""
        done
        # CP18 Mint practice "Apache2 service has been installed and started"
        ensure_running "Apache web server" apache2 apache2
        protect_family '^(apache2|apache2-bin|apache2-data|apache2-utils|libapache2-mod-php.*|php[0-9.]*(-.*)?)$'
        ufw allow 80/tcp; ufw allow 443/tcp
        if [[ -d /etc/apache2/conf-available ]]; then
            cat > /etc/apache2/conf-available/cp-hardening.conf <<'EOF'
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None
EOF
            a2enconf cp-hardening >/dev/null 2>&1
        fi
        # README sites (e.g. http://wiki.arcfoundry.local): make sure they resolve, and note whether they work NOW
        ensure_web_hosts
        local h ini wasOk=()
        for h in "${WEB_HOSTS[@]}"; do
            if web_ok "$h"; then wasOk+=("$h"); printStatus "http://$h/ answers before hardening (HTTP $(web_code "$h"))."
            else printWarning "http://$h/ does NOT answer before hardening (HTTP $(web_code "$h")) - check the Apache site config."; fi
        done
        # Directory listing, server-status/info pages and ~user sites are information leaks
        for m in autoindex status info userdir; do a2dismod -f "$m" >/dev/null 2>&1; done
        # PHP (when Apache serves PHP): hide the version and turn off the riskiest features
        for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cli/php.ini; do
            [[ -f "$ini" ]] || continue
            backup_file "$ini"; cp -a "$ini" "$ini.cp-pre"
            sed -i -E 's/^\s*;?\s*expose_php\s*=.*/expose_php = Off/; s/^\s*;?\s*allow_url_include\s*=.*/allow_url_include = Off/; s/^\s*;?\s*display_errors\s*=.*/display_errors = Off/' "$ini"
            sed -i -E 's/^\s*;?\s*disable_functions\s*=.*$/disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec/' "$ini"
            printStatus "PHP hardened: $ini"
        done
        chown -R root:root /etc/apache2 2>/dev/null; chmod -R go-w /etc/apache2 2>/dev/null
        if ! apache2ctl configtest >/dev/null 2>&1; then
            printError "Apache config test failed after hardening:"; apache2ctl configtest 2>&1 | tail -5
            a2disconf cp-hardening >/dev/null 2>&1
        fi
        systemctl restart apache2 2>/dev/null
        printStatus "Apache hardened (tokens off, autoindex/status/info/userdir disabled, /etc/apache2 root-owned)."
        # A site that worked before and fails now: undo the PHP function limits first (most likely cause)
        for h in "${wasOk[@]}"; do
            web_ok "$h" && { printStatus "http://$h/ still works after hardening (HTTP $(web_code "$h"))."; continue; }
            printError "http://$h/ stopped working after hardening (HTTP $(web_code "$h")). Restoring the original php.ini files."
            for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini; do
                [[ -f "$ini.cp-pre" ]] && cp -a "$ini.cp-pre" "$ini"
                [[ -f "$ini" ]] && sed -i -E 's/^\s*;?\s*expose_php\s*=.*/expose_php = Off/; s/^\s*;?\s*allow_url_include\s*=.*/allow_url_include = Off/' "$ini"
            done
            systemctl restart apache2 2>/dev/null; systemctl restart 'php*-fpm' 2>/dev/null
            if web_ok "$h"; then printStatus "http://$h/ works again (PHP disable_functions left at the original)."
            else
                printError "Still broken. Re-enabling autoindex/userdir modules in case the site needs them."
                a2enmod autoindex userdir >/dev/null 2>&1; systemctl restart apache2 2>/dev/null
                web_ok "$h" && printStatus "http://$h/ works again." || printError "http://$h/ is STILL down - check: sudo tail /var/log/apache2/error.log"
            fi
        done
        rm -f /etc/php/*/*/php.ini.cp-pre
    else
        ufw deny 80/tcp; ufw deny 443/tcp
        drop_service "Apache" "apache2" "apache2"
    fi
    # --- MySQL / MariaDB ---
    if [[ $dbYN == yes ]]; then
        isInstalled mariadb-server || isInstalled mysql-server || isInstalled default-mysql-server || ensure_running "MySQL/MariaDB" mariadb-server mariadb
        protect_family '^(mariadb-server.*|mariadb-client.*|mariadb-common|mysql-server.*|mysql-client.*|mysql-common|default-mysql-server|galera-4|libmariadb3)$'
        ufw allow from 127.0.0.1 to any port 3306 proto tcp >/dev/null 2>&1
        local mcnf dbunit=mariadb
        systemctl list-unit-files mysql.service >/dev/null 2>&1 && ! systemctl list-unit-files mariadb.service >/dev/null 2>&1 && dbunit=mysql
        for mcnf in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf; do
            [[ -f "$mcnf" ]] || continue
            backup_file "$mcnf"
            sed -i -E 's/^\s*#?\s*bind-address\s*=.*/bind-address = 127.0.0.1/' "$mcnf"
            grep -qE '^\s*local[-_]infile' "$mcnf" || sed -i '/^\[mysqld\]/a local-infile = 0' "$mcnf"
            grep -qE '^\s*symbolic[-_]links' "$mcnf" || sed -i '/^\[mysqld\]/a symbolic-links = 0' "$mcnf"
        done
        systemctl enable --now "$dbunit" >/dev/null 2>&1; systemctl restart "$dbunit" >/dev/null 2>&1
        printStatus "Database bound to 127.0.0.1, LOCAL INFILE and symbolic links off."
        # What mysql_secure_installation does, minus the prompts: no anonymous users, no remote root, no test DB.
        if command -v mysql >/dev/null 2>&1 && mysql -uroot -e 'SELECT 1' >/dev/null 2>&1; then
            if yesno "Remove anonymous DB users, remote root logins and the 'test' database (what mysql_secure_installation does)?"; then
                local drops
                drops=$(mysql -uroot -N -e "SELECT CONCAT('DROP USER IF EXISTS ', QUOTE(User), '@', QUOTE(Host), ';') FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))" 2>/dev/null)
                [[ -n "$drops" ]] && printf '%s\n' "$drops" | mysql -uroot 2>/dev/null
                mysql -uroot -e "DROP DATABASE IF EXISTS test; DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%'; FLUSH PRIVILEGES;" 2>/dev/null
                printStatus "DB: $(printf '%s\n' "$drops" | grep -c . ) anonymous/remote-root account(s) dropped, test database removed."
            fi
            mysql -uroot -N -e "SELECT CONCAT(User,'@',Host) FROM mysql.user" 2>/dev/null > "$LOG_DIR/db_users.log"
            printWarning "DB accounts are listed in $LOG_DIR/db_users.log - drop any the README does not mention."
        else
            printWarning "Could not log in to the database as root via the socket - run mysql_secure_installation by hand."
        fi
    else
        ufw deny 3306/tcp
        drop_service "MariaDB/MySQL" "mariadb mysql" "mariadb-server mysql-server mysql-server-8.0"
    fi
    # --- Samba ---
    if [[ $sambaYN == yes ]]; then
        ufw allow 139/tcp; ufw allow 445/tcp; ufw allow 137/udp; ufw allow 138/udp
        grep -inE 'guest ok *= *yes|public *= *yes|map to guest|usershare allow guests' /etc/samba/smb.conf 2>/dev/null
        if [[ -f /etc/samba/smb.conf ]] && yesno "Disable guest/anonymous access in smb.conf (say no if the README needs a guest share)?"; then
            cp -a /etc/samba/smb.conf /tmp/smb.conf.pre; backup_file /etc/samba/smb.conf
            sed -i -E 's/^([[:space:]]*(guest ok|public|usershare allow guests)[[:space:]]*=[[:space:]]*)(yes|true|1)/\1no/I' /etc/samba/smb.conf
            grep -qiE '^[[:space:]]*restrict anonymous' /etc/samba/smb.conf || sed -i '/^\[global\]/a \   restrict anonymous = 2' /etc/samba/smb.conf
            grep -qiE '^[[:space:]]*map to guest' /etc/samba/smb.conf || sed -i '/^\[global\]/a \   map to guest = Never' /etc/samba/smb.conf
            if ! command -v testparm >/dev/null 2>&1 || testparm -s >/dev/null 2>&1; then
                systemctl restart smbd nmbd 2>/dev/null; printStatus "smb.conf: guest access off, restrict anonymous = 2."
            else
                cp -a /tmp/smb.conf.pre /etc/samba/smb.conf; printError "testparm rejected the edit - smb.conf restored."
            fi
        fi
        printWarning "Samba is kept: still give every Samba user their own smbpasswd and review the share list."
        if [[ -f /etc/samba/smb.conf ]]; then
            cp -a /etc/samba/smb.conf /tmp/smb.conf.pre2
            grep -qiE '^[[:space:]]*server min protocol' /etc/samba/smb.conf || sed -i '/^\[global\]/a \   server min protocol = SMB2_10' /etc/samba/smb.conf
            grep -qiE '^[[:space:]]*server signing' /etc/samba/smb.conf || sed -i '/^\[global\]/a \   server signing = mandatory' /etc/samba/smb.conf
            grep -qiE '^[[:space:]]*(smb encrypt|server smb encrypt)' /etc/samba/smb.conf || sed -i '/^\[global\]/a \   smb encrypt = desired' /etc/samba/smb.conf
            if ! command -v testparm >/dev/null 2>&1 || testparm -s >/dev/null 2>&1; then printStatus "Samba: SMB1 off, signing mandatory, encryption desired."
            else cp -a /tmp/smb.conf.pre2 /etc/samba/smb.conf; printError "testparm rejected the protocol settings - restored."; fi
        fi
        ensure_running "Samba" samba smbd
        protect_family '^(samba|samba-common.*|samba-libs|smbclient)$'
    else
        ufw deny 139/tcp; ufw deny 445/tcp; ufw deny 137/udp; ufw deny 138/udp
        drop_service "Samba" "smbd nmbd" "samba"
    fi
    # --- FTP (stopped AND purged if not needed) ---
    if [[ $ftpYN == yes ]]; then
        ensure_running "FTP server" vsftpd vsftpd
        protect_family '^vsftpd$'
        ufw allow ftp
        if [[ -f /etc/vsftpd.conf ]] && yesno "Apply a secure vsftpd.conf for FTP mode '$ftpMode'?"; then
            backup_file /etc/vsftpd.conf
            case "$ftpMode" in
                anon)   # anonymous download only (CP19 Mint Training 2: anonymous_enable=YES, local_enable=NO, anon_root=/var/ftp)
                    local ar; ar=$(sed -n 's/^[[:space:]]*anon_root=//p' /etc/vsftpd.conf | tail -1)
                    [[ -z "$ar" ]] && { [[ -d /var/ftp ]] && ar=/var/ftp || ar=/srv/ftp; }
                    mkdir -p "$ar"
                    set_eq /etc/vsftpd.conf anonymous_enable YES
                    set_eq /etc/vsftpd.conf local_enable NO
                    set_eq /etc/vsftpd.conf anon_root "$ar"
                    set_eq /etc/vsftpd.conf write_enable NO
                    set_eq /etc/vsftpd.conf anon_upload_enable NO
                    set_eq /etc/vsftpd.conf anon_mkdir_write_enable NO
                    set_eq /etc/vsftpd.conf anon_other_write_enable NO
                    set_eq /etc/vsftpd.conf allow_anon_ssl YES ;;
                both)
                    set_eq /etc/vsftpd.conf anonymous_enable YES
                    set_eq /etc/vsftpd.conf local_enable YES
                    set_eq /etc/vsftpd.conf chroot_local_user YES
                    set_eq /etc/vsftpd.conf allow_writeable_chroot YES
                    set_eq /etc/vsftpd.conf anon_upload_enable NO
                    set_eq /etc/vsftpd.conf anon_mkdir_write_enable NO
                    set_eq /etc/vsftpd.conf anon_other_write_enable NO
                    set_eq /etc/vsftpd.conf allow_anon_ssl YES ;;
                *)
                    set_eq /etc/vsftpd.conf anonymous_enable NO
                    set_eq /etc/vsftpd.conf local_enable YES
                    set_eq /etc/vsftpd.conf chroot_local_user YES
                    set_eq /etc/vsftpd.conf allow_writeable_chroot YES ;;   # without this chrooted users cannot log in
            esac
            set_eq /etc/vsftpd.conf xferlog_enable YES
            # FTPS (CP-18 R2 Mint "FTP users may log in with SSL"); uses the snakeoil cert Debian/Ubuntu ship
            if [[ -f /etc/ssl/certs/ssl-cert-snakeoil.pem ]] || { aptq ssl-cert && make-ssl-cert generate-default-snakeoil >/dev/null 2>&1; }; then
                set_eq /etc/vsftpd.conf ssl_enable YES
                grep -qE '^rsa_cert_file=' /etc/vsftpd.conf || set_eq /etc/vsftpd.conf rsa_cert_file /etc/ssl/certs/ssl-cert-snakeoil.pem
                grep -qE '^rsa_private_key_file=' /etc/vsftpd.conf || set_eq /etc/vsftpd.conf rsa_private_key_file /etc/ssl/private/ssl-cert-snakeoil.key
                set_eq /etc/vsftpd.conf ssl_tlsv1 YES
                set_eq /etc/vsftpd.conf ssl_sslv2 NO
                set_eq /etc/vsftpd.conf ssl_sslv3 NO
            fi
            if vsftpd_ok; then systemctl restart vsftpd 2>/dev/null; printStatus "vsftpd.conf hardened (anonymous off, chroot, SSL on)."
            else cp -a "$(ls -t "$BACKUP_DIR"/vsftpd.conf.*.bak | head -1)" /etc/vsftpd.conf 2>/dev/null; systemctl restart vsftpd 2>/dev/null
                 printError "vsftpd would not start with the new config - restored the backup."; fi
        fi
        # FTP root must not be world-writable (CP-18 R2 Mint "Insecure permissions on FTP root directory fixed").
        # Only permissions change: deleting files in FTP folders is a scored PENALTY.
        local fr
        for fr in /srv/ftp /var/ftp $(grep -hE '^(anon_root|local_root)=' /etc/vsftpd.conf 2>/dev/null | cut -d= -f2); do
            [[ -d "$fr" ]] || continue
            ls -ld "$fr"
            if [[ $(stat -c %a "$fr") =~ [2367]$ ]] || [[ $(stat -c %U "$fr") != root ]]; then
                yesno "Make FTP root $fr owned by root and not world-writable (chmod 755, files untouched)?" && \
                    { chown root:root "$fr"; chmod 755 "$fr"; printStatus "Fixed permissions on $fr"; }
            fi
            find "$fr" -xdev -perm -0002 ! -type l 2>/dev/null | head -20 > "$LOG_DIR/ftp_world_writable.log"
            [[ -s "$LOG_DIR/ftp_world_writable.log" ]] && printWarning "World-writable items under $fr (review): $LOG_DIR/ftp_world_writable.log"
        done
        printWarning "FTP is kept: review write_enable by hand. NEVER delete business files in the FTP folders (penalty)."
    else
        ufw deny ftp
        local s
        for s in vsftpd proftpd pure-ftpd; do systemctl stop "$s" 2>/dev/null; systemctl disable "$s" 2>/dev/null; done
        safe_purge vsftpd proftpd-basic pure-ftpd; printStatus "FTP servers stopped (and purged if installed)."
    fi

    # --- Telnet / mail / printing / DNS (answers from ask_services) ---
    if [[ $telnetYN == yes ]]; then ufw allow telnet >/dev/null 2>&1
    else ufw deny telnet >/dev/null 2>&1; printStatus "Telnet port denied (telnet packages are handled in Prohibited software)."; fi

    if [[ $mailYN == yes ]]; then
        for p in 25 587 110 143 993 995; do ufw allow "$p/tcp" >/dev/null 2>&1; done
        printWarning "Mail kept: smtp/submission/pop3/imap ports allowed; check the MTA is not an open relay."
    else
        for p in 25 465 587 110 143 993 995; do ufw deny "$p/tcp" >/dev/null 2>&1; done
        drop_service "Mail server" "postfix exim4 dovecot" "postfix exim4-daemon-light exim4-base dovecot-core"
    fi

    if [[ $printYN == yes ]]; then
        # cups-browsed listens on UDP 631 and has had serious remote-code-execution bugs; printing works without it
        systemctl disable --now cups-browsed >/dev/null 2>&1
        printStatus "Printing kept; cups-browsed (network printer auto-discovery) disabled."
    else
        ufw deny 631 >/dev/null 2>&1
        drop_service "Printing (CUPS)" "cups cups.socket cups.path cups-browsed" ""   # no purge: removing cups can drag out desktop packages
    fi

    if [[ $dnsYN == yes ]]; then ufw allow 53 >/dev/null 2>&1
    else ufw deny 53 >/dev/null 2>&1; drop_service "DNS server" "bind9 named" "bind9"; fi

    # --- Always-bad network services (auto) ---
    local s
    for s in telnet.socket telnetd xinetd openbsd-inetd inetutils-inetd rsh.socket rlogin.socket rexec.socket; do
        systemctl is-active --quiet "$s" 2>/dev/null && { systemctl disable --now "$s"; printStatus "Disabled: $s"; }
    done
    # --- Services that might be REQUIRED by the README: ask for each one that is running ---
    for s in nginx avahi-daemon bluetooth isc-dhcp-server slapd nfs-server rpcbind postgresql; do
        if systemctl is-active --quiet "$s" 2>/dev/null; then
            yesno "$s is running. Is it NOT required by the README (disable it)?" && drop_service "$s" "$s" ""
        fi
    done
    # --- RDP and Squid proxy (CP-19 Mint 21 scored both "disabled or removed"). Checked when installed OR running,
    #     asked once to disable, then drop_service asks again before purging the packages. ---
    local rdpUnits="xrdp xrdp-sesman" rdpPkgs="xrdp" sqUnits="squid" sqPkgs="squid squid-common squid3"
    if isInstalled xrdp || systemctl is-active --quiet xrdp 2>/dev/null; then
        if yesno "RDP server (xrdp) is installed. Is it NOT required by the README (disable it)?"; then
            drop_service "RDP server (xrdp)" "$rdpUnits" "$rdpPkgs"
            ufw deny 3389 >/dev/null 2>&1
        else
            printWarning "xrdp kept (README-required)."
        fi
    fi
    if isInstalled squid || isInstalled squid3 || systemctl is-active --quiet squid 2>/dev/null; then
        if yesno "Squid proxy is installed. Is it NOT required by the README (disable it)?"; then
            drop_service "Squid proxy" "$sqUnits" "$sqPkgs"
            ufw deny 3128 >/dev/null 2>&1
        else
            printWarning "Squid kept (README-required)."
        fi
    fi
    # --- Remote management / monitoring / polling agents (README: "does not use any centralized maintenance or
    #     polling tools"). Stopped here; their packages are purged in Prohibited software. ---
    for s in $MGMT_UNITS; do
        systemctl is-active --quiet "$s" 2>/dev/null || systemctl is-enabled --quiet "$s" 2>/dev/null || continue
        if [[ -n "$PRESET" ]] || yesno "$s (management/polling agent) is enabled. NOT required by the README (disable it)?"; then
            systemctl disable --now "$s" >/dev/null 2>&1; printStatus "Management agent disabled: $s"
        fi
    done

    # --- Hardening for other services the README may require (only when they are still running = kept) ---
    if systemctl is-active --quiet nginx 2>/dev/null && [[ -d /etc/nginx ]]; then
        protect_family '^nginx(-.*)?$'
        local ng=/etc/nginx/conf.d/cp-hardening.conf
        cp -a /etc/nginx /tmp/nginx.pre 2>/dev/null
        mkdir -p /etc/nginx/conf.d
        grep -rqsE '^\s*server_tokens' /etc/nginx/nginx.conf /etc/nginx/conf.d/ || printf 'server_tokens off;\n' > "$ng"
        # -R follows the sites-enabled symlinks; --follow-symlinks edits the real file instead of replacing the link
        grep -RlE '^\s*autoindex\s+on' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null | sort -u | while IFS= read -r f; do sed -i --follow-symlinks -E 's/^(\s*)autoindex\s+on/\1autoindex off/' "$f"; printStatus "nginx: autoindex off in $f"; done
        if nginx -t >/dev/null 2>&1; then systemctl reload nginx; printStatus "nginx (kept): version hidden, directory listing off."
        else rm -rf /etc/nginx; cp -a /tmp/nginx.pre /etc/nginx; printError "nginx rejected the changes - restored."; fi
    fi
    if [[ $mailYN == yes ]] && command -v postconf >/dev/null 2>&1; then
        protect_family '^(postfix|postfix-.*)$'
        backup_file /etc/postfix/main.cf
        postconf -e 'smtpd_banner = $myhostname ESMTP' 'disable_vrfy_command = yes' 'smtpd_helo_required = yes' \
                    'smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination' \
                    'smtpd_tls_security_level = may' 'smtp_tls_security_level = may' 2>/dev/null
        if postfix_trusts_all; then
            printWarning "Postfix trusts far too many addresses (mynetworks / mynetworks_style - open relay):"; postconf -h mynetworks
            yesno "Set mynetworks to localhost only?" && postconf -e 'mynetworks = 127.0.0.0/8 [::1]/128' 'mynetworks_style = host'
        fi
        postfix check 2>/dev/null && systemctl reload postfix 2>/dev/null
        printStatus "Postfix (kept): no open relay, VRFY off, HELO required, banner hides the version."
    fi
    if [[ $mailYN == yes && -f /etc/dovecot/conf.d/10-auth.conf ]]; then
        protect_family '^dovecot-.*$'
        backup_file /etc/dovecot/conf.d/10-auth.conf
        sed -i -E 's/^\s*#?\s*disable_plaintext_auth\s*=.*/disable_plaintext_auth = yes/' /etc/dovecot/conf.d/10-auth.conf
        doveconf -n >/dev/null 2>&1 && systemctl reload dovecot 2>/dev/null
        printStatus "Dovecot (kept): plain-text logins only over TLS."
    fi
    if systemctl is-active --quiet postgresql 2>/dev/null; then
        protect_family '^postgresql(-[0-9.]+)?$|^postgresql-common$'
        local pgc pgh
        for pgc in /etc/postgresql/*/main/postgresql.conf; do
            [[ -f "$pgc" ]] || continue
            backup_file "$pgc"
            sed -i -E "s/^\s*#?\s*listen_addresses\s*=.*/listen_addresses = 'localhost'/" "$pgc"
            printStatus "PostgreSQL: listening on localhost only ($pgc)"
            pgh="$(dirname "$pgc")/pg_hba.conf"
            if grep -qE '^[^#].*\strust\s*$' "$pgh" 2>/dev/null; then
                printWarning "PostgreSQL lets these connect WITHOUT a password (trust):"; grep -E '^[^#].*\strust\s*$' "$pgh"
                if yesno "Require passwords instead (trust -> scram-sha-256)?"; then
                    backup_file "$pgh"; sed -i -E 's/^([^#].*\s)trust(\s*)$/\1scram-sha-256\2/' "$pgh"; printStatus "pg_hba.conf: trust removed."
                fi
            fi
        done
        systemctl restart postgresql 2>/dev/null
    fi
    # --- NFS exports ("File Sharing"): no_root_squash lets a client's root own the server's files ---
    if [[ -s /etc/exports ]] && grep -qvE '^\s*(#|$)' /etc/exports; then
        printWarning "NFS exports:"; grep -vE '^\s*(#|$)' /etc/exports
        if grep -qE 'no_root_squash|insecure|\*\(rw' /etc/exports && yesno "Make them safer (no_root_squash -> root_squash, drop 'insecure')? Say no if NFS is not required and just disable it"; then
            backup_file /etc/exports
            sed -i -E 's/no_root_squash/root_squash/g; s/,insecure\b//g; s/\(insecure,/(/g' /etc/exports
            command -v exportfs >/dev/null 2>&1 && exportfs -ra 2>/dev/null
            printStatus "NFS exports: root squashed, privileged ports only."
        fi
    fi

    # Required services last: something stopped above (e.g. nginx) may have been blocking them
    [[ $httpYN == yes ]] && { systemctl restart apache2 >/dev/null 2>&1; systemctl is-active --quiet apache2 && printStatus "Apache is running." || printError "Apache (README-required) is NOT running - check: systemctl status apache2"; }
    [[ $dbYN == yes ]] && { systemctl is-active --quiet mariadb || systemctl is-active --quiet mysql || printError "The database (README-required) is NOT running."; }
    ufw --force enable        # enabled LAST so SSH/service rules are already in place
    printStatus "UFW enabled: $(ufw status | head -1)"
    if [[ $httpYN == yes ]]; then
        for h in "${WEB_HOSTS[@]}"; do
            web_ok "$h" && printStatus "README site http://$h/ is up (HTTP $(web_code "$h"))." || printError "README site http://$h/ is NOT answering (HTTP $(web_code "$h"))."
        done
    fi
    ss -tulpn > "$LOG_DIR/listening_ports_after.log"
}

sec_prohibited_software() {
    printSection "PROHIBITED SOFTWARE"
    local PATTERNS=('wireshark*' 'zangband*' 'john' 'john-data' 'hydra*' 'aircrack-ng' 'fcrackzip' 'lcrack' 'ophcrack*'
          'pdfcrack' 'pyrit' 'rarcrack' 'sipcrack' 'irpas' 'logkeys' 'nmap' 'zenmap' 'tshark' 'ettercap*'
          'dsniff' 'nikto' 'sqlmap' 'netcat*' 'ncat' 'socat' 'doona' 'xprobe' 'telnet' 'telnetd'
          'rsh-server' 'rsh-client' 'kismet*' 'medusa' 'ncrack' 'hashcat*' 'crack' 'crack-common'
          'freeciv*' 'minetest*' 'manaplus*' 'aisleriot*' 'zeitgeist*' 'pnetcat' 'gnome-mahjongg' 'gnome-mines' 'gnome-sudoku' 'gnome-nibbles'
          'quadrapassel' 'transmission*' 'deluge*' 'tightvncserver' 'vnc4server' 'x11vnc'
          'amule*' 'qbittorrent*' 'ktorrent' 'frostwire' 'vuze' 'nicotine' 'gtk-gnutella' 'p0f' 'yersinia'
          'macchanger' 'netdiscover' 'fern-wifi-cracker' 'reaver' 'bully' 'wifite' 'mdk3' 'mdk4' 'cowpatty'
          'thc-ipv6' 'masscan' 'unicornscan' 'hping3' 'arpwatch' 'driftnet' 'tcpdump' 'zmap' 'nbtscan'
          'wapiti' 'skipfish' 'wfuzz' 'dirb' 'gobuster' 'ophcrack-cli' 'chntpw' 'bruteforce-salted-openssl' 'cupp*' 'hunt'
          'nethack*' 'supertux*' 'pingus' 'openarena*' 'kpat' 'gnome-chess' 'five-or-more' 'four-in-a-row'
          'gnome-klotski' 'gnome-robots' 'gnome-taquin' 'gnome-tetravex' 'hitori' 'iagno' 'lightsoff' 'swell-foop' 'tali'
          'sl' 'cowsay' 'fortune*' 'empire' 'endless-sky*' 'bsdgames' 'pacman4console' 'ninvaders' 'moon-buggy'
          'nis' 'talk' 'talkd' 'inetutils-talk' 'inetutils-talkd' 'tftp' 'tftp-hpa' 'tftpd-hpa' 'atftpd' 'rsh-redone-client'
          'prelink' 'xinetd' 'ypbind'
          'dnsrecon' 'dnsenum' 'enum4linux' 'smbmap' 'crunch' 'cewl' 'patator' 'hashid' 'netsniff-ng' 'proxychains*'
          'snmpd' 'nagios-nrpe-server' 'nagios4*' 'icinga2*' 'zabbix-agent*' 'zabbix-server*' 'zabbix-proxy*'
          'munin' 'munin-node' 'collectd' 'collectd-core' 'puppet' 'puppet-agent' 'puppetserver' 'chef'
          'salt-minion' 'salt-master' 'salt-common' 'ansible' 'ansible-core' 'cfengine3' 'webmin' 'cockpit*'
          'landscape-client' 'prometheus-node-exporter' 'telegraf' 'monit' 'netdata*')
    local installed toRemove=() pat rx p
    installed=$(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}')
    for pat in "${PATTERNS[@]}"; do
        rx="^${pat//\*/.*}\$"
        while read -r p; do
            [[ -n "$p" ]] || continue
            if inArray "$p" "${KEEP_PKGS[@]}"; then printWarning "Protected (default/README), not purging: $p"; continue; fi
            inArray "$p" "${toRemove[@]}" || toRemove+=("$p")
        done < <(grep -E "$rx" <<<"$installed")
    done
    if [[ ${#toRemove[@]} -gt 0 ]]; then
        echo "Will purge: ${toRemove[*]}"
        local skip=() keepNow=()
        read -r -p "Any of these the README REQUIRES? Type them to keep (space-separated, blank = none): " -a skip </dev/tty
        for p in "${toRemove[@]}"; do inArray "$p" "${skip[@]}" || keepNow+=("$p"); done
        toRemove=("${keepNow[@]}")
        [[ ${#toRemove[@]} -eq 0 ]] && { printStatus "Nothing left to purge."; keepPkgsManual; return 0; }
        echo "Will purge: ${toRemove[*]}"
        if yesno "Purge these packages?"; then
            printStatus "Purging: ${toRemove[*]}"
            # batch first; if that is refused (it would drag out a protected package) go one at a time
            safe_purge "${toRemove[@]}" || { for p in "${toRemove[@]}"; do safe_purge "$p"; done; }
            apt-get autoremove -y </dev/null >/dev/null 2>&1
        fi
    else
        printStatus "No prohibited packages from list found."
    fi
    dpkg -l | grep -iE 'game|crack|hack|sniff|scan|vnc|torrent' > "$LOG_DIR/review_packages.log"
    printWarning "Review $LOG_DIR/review_packages.log for other games/hacking tools NOT in the README."
    keepPkgsManual
}

sec_prohibited_files() {
    printSection "PROHIBITED FILES"
    # Searches the whole machine but skips package-owned files, so system files such as
    # /usr/share/javascript/.../invalid_keypress.mp3 are never touched. File names with quotes/spaces are fine.
    local f
    media_unowned mp3 > "$LOG_DIR/mp3_files.log"
    if [[ -s "$LOG_DIR/mp3_files.log" ]]; then
        cat "$LOG_DIR/mp3_files.log"
        echo "Directories:"; while IFS= read -r f; do dirname "$f"; done < "$LOG_DIR/mp3_files.log" | sort | uniq -c
        if yesno "Delete these MP3 files (non-work media)?"; then
            while IFS= read -r f; do rm -f -- "$f" && printStatus "Deleted: $f"; done < "$LOG_DIR/mp3_files.log"
        fi
    else printStatus "No non-package MP3 files found."; fi
    media_unowned mid midi mp2 mpa wma aiff aif ogg wav flac m4a aac mpeg mpg wmv asf flv m4v 3gp webm mkv mov avi mp4 swf \
        > "$LOG_DIR/other_media.log"
    # Other audio/video in home directories was also scored (CP-19 Mint: .ogg files nested under ~/Music/*/*).
    # Only /home is offered for deletion; everything else stays review-only.
    grep -E '^/home/' "$LOG_DIR/other_media.log" > "$LOG_DIR/home_media.log"
    if [[ -s "$LOG_DIR/home_media.log" ]]; then
        echo -e "${YELLOW}Non-MP3 media under /home:${NC}"; cat "$LOG_DIR/home_media.log"
        if yesno "Delete these media files too (no if the README says any are work files)?"; then
            while IFS= read -r f; do rm -f -- "$f" && printStatus "Deleted: $f"; done < "$LOG_DIR/home_media.log"
        fi
    fi
    # Software archives of hacking tools (CP-19 Mint /usr/games/pyrdp-master.zip, CP-18 brutus*.zip)
    find /home /root /opt /srv /usr/games /usr/local /tmp /var/tmp -xdev -type f \
        \( -iname '*.zip' -o -iname '*.tar' -o -iname '*.tar.gz' -o -iname '*.tgz' -o -iname '*.tar.xz' -o -iname '*.7z' \
           -o -iname '*.rar' -o -iname '*.deb' -o -iname '*.run' -o -iname '*.appimage' \) 2>/dev/null |
        while IFS= read -r f; do pkgOwned "$f" || printf '%s\n' "$f"; done > "$LOG_DIR/archives.log"
    if [[ -s "$LOG_DIR/archives.log" ]]; then
        echo -e "${YELLOW}Archives / installers not owned by any package:${NC}"
        while IFS= read -r f; do
            [[ "$f" == *ccs* || "$f" == "$BACKUP_DIR"* ]] && continue
            yesno "Delete $f ?" && rm -f -- "$f" && printStatus "Deleted: $f"
        done < "$LOG_DIR/archives.log"
    fi
    # Pictures are review-only (wallpapers/work images are legitimate); package files are not in these dirs
    find /home /root /srv /var/www -type f \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' \
        -o -iname '*.bmp' -o -iname '*.tif' -o -iname '*.tiff' -o -iname '*.svg' -o -iname '*.ico' \) \
        ! -path '*/.cache/*' ! -path '*/.local/share/*' ! -path '*/.mozilla/*' ! -path '*/.config/*' 2>/dev/null > "$LOG_DIR/image_files.log"
    find /home /opt /srv /var/www -xdev -type f \( -iname '*crack*' -o -iname '*hack*' -o -iname '*.pcap' -o -iname '*exploit*' \
        -o -iname '*backdoor*' -o -iname '*.zip' -o -iname '*.tar.gz' \) > "$LOG_DIR/suspicious_files.log" 2>/dev/null
    # Plain-text files that look like they contain credentials/PII (often a forensics/score item)
    grep -rIliE '(password|passwd|credit card|ssn|social security)' /home /srv /var/www \
        --exclude-dir=.cache --exclude-dir=.mozilla --exclude-dir=.local --exclude-dir=.config 2>/dev/null > "$LOG_DIR/sensitive_text_files.log"
    cat /etc/hosts > "$LOG_DIR/hosts_file.log"
    printWarning "Review $LOG_DIR/{other_media,suspicious_files,sensitive_text_files,hosts_file}.log manually (check README before deleting)."
}

sec_updates() {
    printSection "SYSTEM UPDATES"
    APT_UPDATED=0; apt-get update
    APT_UPDATED=1
    # Held packages are never upgraded ("latest, official, stable Mint 21 packages")
    local held
    held=$(apt-mark showhold 2>/dev/null | tr '\n' ' ')
    if [[ -n "${held// /}" ]]; then
        printWarning "Held packages (apt never upgrades them): $held"
        yesno "Release the holds so they get the latest official version?" && apt-mark unhold $held >/dev/null && printStatus "Holds released: $held"
    fi
    # Installed packages that no configured (official) source provides: hand-installed or third-party versions
    apt list --installed 2>/dev/null | grep -E ',local\]|\[installed,local' > "$LOG_DIR/packages_not_from_repos.log"
    [[ -s "$LOG_DIR/packages_not_from_repos.log" ]] && { printWarning "Packages not available from the Mint/Ubuntu sources (review; README wants official packages only):"; cat "$LOG_DIR/packages_not_from_repos.log"; }
    # full-upgrade may REMOVE packages to resolve conflicts (removing Chromium/OpenSSH is a penalty): simulate first
    local p sim upg=full-upgrade
    sim=$(apt-get -s -o Dpkg::Options::="--force-confold" full-upgrade 2>/dev/null | awk '/^Remv/{print $2}' | tr '\n' ' ')
    if [[ -n "$sim" ]]; then
        printWarning "full-upgrade would REMOVE: $sim"
        yesno "Run full-upgrade anyway? (no = plain 'upgrade', which never removes anything)" || upg=upgrade
    fi
    # confold keeps our hardened config files (e.g. sshd_config) instead of prompting
    apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "$upg" </dev/null
    for p in systemd firefox-esr firefox chromium chromium-common chromium-sandbox thunderbird gimp vsftpd apache2 openssh-server \
             sudo libpam-modules ufw lightdm; do
        isInstalled "$p" && apt-get install -y --only-upgrade -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "$p" </dev/null
    done
    apt-get autoremove -y </dev/null; apt-get autoclean -y
    apt list --upgradable 2>/dev/null > "$LOG_DIR/still_upgradable.log"
    # Snap packages (Firefox/Thunderbird are snaps on Ubuntu 22.04+) are never touched by apt
    if command -v snap >/dev/null 2>&1; then
        printStatus "Refreshing snap packages (Firefox, Thunderbird, ...)"
        timeout 900 snap refresh 2>&1 | tail -5
        snap list 2>/dev/null > "$LOG_DIR/snaps.log"
    fi

    printSection "AUTOMATIC UPDATES"
    aptq unattended-upgrades apt-listchanges
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
    # On Mint, ${distro_id} is "Linuxmint", so Ubuntu's default origins never match: list them explicitly
    # (APT appends list entries from every file, so this adds to 50unattended-upgrades).
    cat > /etc/apt/apt.conf.d/51cp-mint-origins <<'EOF'
Unattended-Upgrade::Allowed-Origins {
        "Ubuntu:jammy";
        "Ubuntu:jammy-security";
        "Ubuntu:jammy-updates";
        "UbuntuESMApps:jammy-apps-security";
        "UbuntuESM:jammy-infra-security";
        "linuxmint:${distro_codename}";
};
EOF
    systemctl enable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
    printStatus "Automatic updates configured (security + updates)."

    # Mint Update Manager: "The update manager installs updates automatically" (CP-18 Mint practice / CP-18 R2)
    # and "The system refreshes the list of updates automatically" (CP-18 R1/R2 Mint).
    if command -v mintupdate-automation >/dev/null 2>&1; then
        mintupdate-automation upgrade enable >/dev/null 2>&1 && printStatus "Update Manager: automatic upgrades ENABLED."
        mintupdate-automation autoremove enable >/dev/null 2>&1 && printStatus "Update Manager: automatic kernel/autoremove ENABLED."
    else
        printWarning "mintupdate-automation not found - set it in Update Manager > Edit > Preferences > Automation."
    fi
    local uid_r k
    uid_r=$(id -u "$REAL_USER" 2>/dev/null)
    if [[ -n "$uid_r" && "$REAL_USER" != root ]]; then
        for k in "refresh-schedule-enabled true" "refresh-days 0" "refresh-hours 0" "refresh-minutes 15" "auto-refresh true"; do
            sudo -u "$REAL_USER" env DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid_r/bus" \
                gsettings set com.linuxmint.updates ${k%% *} ${k##* } >/dev/null 2>&1
        done
    fi
    printWarning "VERIFY in the GUI: Update Manager > Edit > Preferences > Automation: 'Apply updates automatically' ticked,"
    printWarning "and Options: 'Refresh the list of updates automatically' on."
    apply_pam_tweaks   # upgrading libpam-* can regenerate common-password/common-auth
}

sec_misc() {
    printSection "MISC HARDENING"
    local d u
    grep -q "hard core" /etc/security/limits.conf || echo "* hard core 0" >> /etc/security/limits.conf
    systemctl mask ctrl-alt-del.target >/dev/null 2>&1
    # AppArmor on with the profiles the distro and packages ship. The experimental apparmor-profiles set is NOT forced
    # into enforce mode: some of those profiles block Samba/Apache/etc. that the README may require.
    aptq apparmor apparmor-utils; systemctl enable --now apparmor >/dev/null 2>&1

    # Critical file permissions
    chown root:root /etc/passwd /etc/group /etc/sudoers; chmod 644 /etc/passwd /etc/group; chmod 440 /etc/sudoers
    chown root:shadow /etc/shadow /etc/gshadow; chmod 640 /etc/shadow /etc/gshadow
    chmod 600 /etc/passwd- /etc/group- 2>/dev/null; chmod 640 /etc/shadow- /etc/gshadow- 2>/dev/null
    chmod 644 /etc/hosts /etc/issue /etc/issue.net 2>/dev/null
    chmod 600 /etc/ssh/ssh_host_*_key 2>/dev/null; chmod 644 /etc/ssh/ssh_host_*_key.pub 2>/dev/null
    [[ -f /boot/grub/grub.cfg ]] && chmod 400 /boot/grub/grub.cfg
    [[ -f /etc/crontab ]] && { chown root:root /etc/crontab; chmod 600 /etc/crontab; }
    chmod 700 /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null
    if yesno "Restrict cron/at to root only (cron.allow/at.allow)? Say no if the README needs user cron jobs."; then
        rm -f /etc/cron.deny /etc/at.deny
        echo root > /etc/cron.allow; echo root > /etc/at.allow
        chmod 600 /etc/cron.allow /etc/at.allow
    fi
    # Shell history must not be readable by others
    for u in $(humanUsers) root; do
        d=$(getent passwd "$u" | cut -d: -f6)
        [[ -f "$d/.bash_history" ]] && chmod 600 "$d/.bash_history"
    done
    # /etc/hosts: only localhost-style lines are normal; anything else can silently redirect a site
    local odd
    # Loopback lines for sites this machine serves (README wiki, Apache ServerNames) are normal and must stay.
    local sites siteRe="" n
    sites=$(apache_names | sort -u | grep -vx localhost)
    for n in $sites; do siteRe+="${siteRe:+|}${n//./\\.}"; done
    odd=$(grep -vE '^[[:space:]]*(#|$)' /etc/hosts | grep -vE '^(127\.0\.0\.1[[:space:]]+localhost|127\.0\.1\.1[[:space:]]|::1[[:space:]]|ff0[0-9]::|fe00::)')
    [[ -n "$siteRe" && -n "$odd" ]] && odd=$(echo "$odd" | grep -vE "^(127\.[0-9.]+|::1)([[:space:]]+(${siteRe}))+[[:space:]]*(#.*)?$")
    if [[ -n "$odd" ]]; then
        printWarning "Unusual /etc/hosts entries (possible redirects):"; echo "$odd"
        if yesno "Reset /etc/hosts to the Mint default (local site names ${sites//$'\n'/ } are kept)?"; then
            backup_file /etc/hosts
            printf '127.0.0.1\tlocalhost\n127.0.1.1\t%s\n::1\t\tlocalhost ip6-localhost ip6-loopback\nff02::1\t\tip6-allnodes\nff02::2\t\tip6-allrouters\n' "$(hostname)" > /etc/hosts
            for n in $sites; do printf '127.0.0.1\t%s\n' "$n" >> /etc/hosts; done
            chmod 644 /etc/hosts; printStatus "/etc/hosts reset to defaults${sites:+ (kept: ${sites//$'\n'/ })}."
        fi
    fi
    # Home directories: no world access (CIS)
    for u in $(humanUsers); do
        d=$(getent passwd "$u" | cut -d: -f6)
        [[ -d "$d" ]] && chmod 750 "$d"
    done
    # Sticky bit on world-writable directories; log (don't touch) world-writable and unowned files
    find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} + 2>/dev/null
    find / -xdev -type f -perm -0002 2>/dev/null > "$LOG_DIR/world_writable_files.log"
    find / -xdev \( -nouser -o -nogroup \) 2>/dev/null > "$LOG_DIR/unowned_files.log"

    # Unneeded filesystems / protocols
    mkdir -p /etc/modprobe.d
    cat > /etc/modprobe.d/disable-filesystems.conf <<'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install udf /bin/true
EOF
    cat > /etc/modprobe.d/disable-protocols.conf <<'EOF'
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
EOF

    # Login banner, umask and idle timeout
    printf 'Authorized use only. Activity may be monitored and reported.\n' | tee /etc/issue /etc/issue.net >/dev/null
    cat > /etc/profile.d/cp-hardening.sh <<'EOF'
umask 027
# set once: re-sourcing (su -, nested login shells) would otherwise print "TMOUT: readonly variable"
if [ -z "${TMOUT:-}" ]; then
    TMOUT=900
    readonly TMOUT
    export TMOUT
fi
EOF
    chmod 644 /etc/profile.d/cp-hardening.sh
    printStatus "Core dumps off, Ctrl-Alt-Del masked, AppArmor on, perms/banner/umask/timeout set."
}

sec_audit() {
    printSection "AUDITING AND LOGGING"
    aptq auditd audispd-plugins rsyslog
    mkdir -p /etc/audit/rules.d
    cat > /etc/audit/rules.d/99-CP19.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/login.defs -p wa -k login
EOF
    augenrules --load >/dev/null 2>&1
    systemctl enable --now auditd rsyslog >/dev/null 2>&1
    mkdir -p /etc/systemd/journald.conf.d
    printf '[Journal]\nStorage=persistent\nCompress=yes\n' > /etc/systemd/journald.conf.d/cp.conf
    systemctl restart systemd-journald >/dev/null 2>&1
    systemctl is-active --quiet auditd && printStatus "auditd running with identity/sudo/sshd watches." || printWarning "auditd is not running."
}

sec_sudo_pam() {
    printSection "SUDO / SU / ROOT"
    local f tmp
    collect_users
    # Remove NOPASSWD / !authenticate wherever they appear (validated with visudo; reverted on error)
    for f in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f "$f" ]] || continue
        [[ "$f" == */README ]] && continue
        if grep -qE '^[^#]*(NOPASSWD|!authenticate)' "$f"; then
            tmp=$(mktemp); cp -a "$f" "$tmp"; backup_file "$f"
            sed -i -E 's/^([^#].*(NOPASSWD|!authenticate).*)$/# \1/' "$f"
            if visudo -cf "$f" >/dev/null 2>&1; then printStatus "Disabled NOPASSWD/!authenticate in $f"
            else cp -a "$tmp" "$f"; printError "visudo rejected edit of $f - restored."; fi
            rm -f "$tmp"
        fi
    done
    # Users given sudo rights directly in sudoers (not through the sudo group) never show up in a group audit
    local rule who
    while IFS= read -r rule; do
        f="${rule%%:*}"; rule="${rule#*:}"
        who=$(awk '{print $1}' <<<"$rule")
        [[ "$who" == root || "$who" == %* || "$who" == Defaults* || "$who" == @* || "$who" == *_Alias ]] && continue
        if ! inArray "$who" "${authorizedAdmins[@]}"; then
            printWarning "sudoers grants '$who' rights in $f: $rule"
            if yesno "Comment that line out?"; then
                tmp=$(mktemp); cp -a "$f" "$tmp"
                sed -i "\#^[[:space:]]*${who}[[:space:]]#s/^/# /" "$f"
                if visudo -cf "$f" >/dev/null 2>&1; then printStatus "Disabled sudo rule for $who in $f"; else cp -a "$tmp" "$f"; printError "visudo rejected the edit - restored $f"; fi
                rm -f "$tmp"
            fi
        fi
    done < <(grep -HE '^[[:space:]]*[^#[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]*=' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '/README:')
    cat > /etc/sudoers.d/00-cp-hardening <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=15
EOF
    chmod 440 /etc/sudoers.d/00-cp-hardening
    visudo -c >/dev/null 2>&1 || { printError "sudoers syntax problem - removing our drop-in."; rm -f /etc/sudoers.d/00-cp-hardening; }

    if yesno "Restrict 'su' to members of the sudo group?"; then
        backup_file /etc/pam.d/su
        if grep -qE '^\s*#?\s*auth\s+required\s+pam_wheel.so' /etc/pam.d/su; then
            sed -i -E 's|^\s*#?\s*auth\s+required\s+pam_wheel.so.*|auth       required   pam_wheel.so use_uid group=sudo|' /etc/pam.d/su
        else
            echo "auth       required   pam_wheel.so use_uid group=sudo" >> /etc/pam.d/su
        fi
        printStatus "su restricted to sudo group."
    fi
    # Root never logs in at the login screen (blank root password, PAM bypasses)
    block_root_login
    # Only lock root if somebody else can still sudo
    if getent group sudo | cut -d: -f4 | tr ',' '\n' | grep -qvx 'root\|'; then
        if [[ $LOCK_ROOT -eq 1 ]] || yesno "Lock the root account password?"; then
            passwd -l root >/dev/null && printStatus "Root password locked (admins use sudo)."
        fi
    else
        printWarning "No non-root member in sudo group - NOT locking root. Add an admin to sudo first (menu 3)."
    fi
}

sec_gnome() {
    printSection "DESKTOP LOCK SETTINGS (Cinnamon / MATE / GNOME)"
    if ! command -v dconf >/dev/null 2>&1; then printWarning "dconf not installed - skipping."; return; fi
    mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
    grep -qs 'system-db:local' /etc/dconf/profile/user || printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
    cat > /etc/dconf/db/local.d/00-cp-hardening <<'EOF'
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/cinnamon/desktop/session]
idle-delay=uint32 300

[org/cinnamon/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/mate/screensaver]
lock-enabled=true
idle-activation-enabled=true
lock-delay=0

[org/mate/session]
idle-delay=5

[org/mate/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true
EOF
    cat > /etc/dconf/db/local.d/locks/00-cp-hardening <<'EOF'
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/autorun-never
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/session/idle-delay
/org/cinnamon/desktop/media-handling/automount
/org/cinnamon/desktop/media-handling/autorun-never
/org/mate/screensaver/lock-enabled
/org/mate/screensaver/idle-activation-enabled
/org/mate/screensaver/lock-delay
/org/mate/session/idle-delay
/org/mate/desktop/media-handling/automount
EOF
    # CIS 1.8: GDM login banner and no user list (only when GDM is the display manager)
    if [[ -d /etc/gdm3 ]]; then
        printf 'user-db:user\nsystem-db:gdm\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n' > /etc/dconf/profile/gdm
        mkdir -p /etc/dconf/db/gdm.d
        printf "[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='Authorized use only. Activity may be monitored.'\ndisable-user-list=true\n" > /etc/dconf/db/gdm.d/01-cis-banner
    fi
    dconf update && printStatus "Cinnamon/MATE/GNOME: screen lock after 5 min, automount/autorun off (locked)."
    # umask 027 (set by this script) makes the compiled databases root-only: users then get none of these settings
    fix_dconf_perms
    local u
    for u in $(humanUsers); do
        sudo -u "$u" dbus-launch gsettings set org.mate.screensaver lock-enabled true >/dev/null 2>&1
        sudo -u "$u" dbus-launch gsettings set org.cinnamon.desktop.screensaver lock-enabled true >/dev/null 2>&1
    done
}

sec_inventory() {
    printSection "INVENTORY LOGS (read-only snapshots for forensics and README cross-checks)"
    dpkg -l > "$LOG_DIR/packages.log" 2>&1
    apt-mark showmanual > "$LOG_DIR/manually_installed.log" 2>/dev/null
    systemctl list-units --type=service --state=running --no-pager > "$LOG_DIR/running_services.log" 2>&1
    systemctl list-unit-files --state=enabled --no-pager > "$LOG_DIR/enabled_services.log" 2>&1
    ps auxf > "$LOG_DIR/processes.log" 2>&1
    ss -tulpn > "$LOG_DIR/listening_ports.log" 2>&1
    last -n 50 > "$LOG_DIR/last_logins.log" 2>&1
    awk -F: '$7!~/(nologin|false)$/ {print $1":uid="$3":"$6":"$7}' /etc/passwd > "$LOG_DIR/accounts_with_shells.log"
    getent group > "$LOG_DIR/groups.log"
    if [[ -f /var/log/auth.log ]]; then cp /var/log/auth.log "$LOG_DIR/auth.log"
    else journalctl -b --no-pager -t sudo -t sshd -t su > "$LOG_DIR/auth_journal.log" 2>&1; fi
    cp /var/log/syslog "$LOG_DIR/syslog.log" 2>/dev/null
    printStatus "Inventory logs written to $LOG_DIR"
}

sec_backdoor_report() {
    printSection "BACKDOOR REPORT"
    local R="$LOG_DIR/backdoor_report.txt" u c h
    : > "$R"
    {
     echo "### LISTENING PORTS";        ss -tulpn
     echo; echo "### PYTHON/NC PROCESSES"; ps aux | grep -E 'python|nc |ncat|netcat|socat' | grep -v grep
     echo; echo "### USER CRONTABS"
     for u in $(cut -d: -f1 /etc/passwd); do
         c=$(crontab -u "$u" -l 2>/dev/null | grep -v '^#'); [[ -n "$c" ]] && echo "[$u] $c"
     done
     echo; echo "### /etc/cron.*";       ls -la /etc/cron.* 2>&1
     echo; echo "### SCRIPTS IN TEMP DIRS"
     find /tmp /var/tmp /dev/shm -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' \) -ls 2>/dev/null
     echo; echo "### ALIASES IN SHELL STARTUP FILES (an alias can hijack ls/sudo/etc.)"
     # (the stock .bashrc aliases are filtered out so anything unusual stands out)
     grep -nE '^[[:space:]]*alias[[:space:]]' /etc/bash.bashrc /etc/profile /etc/profile.d/*.sh /home/*/.bashrc /home/*/.bash_aliases /home/*/.profile /root/.bashrc 2>/dev/null |
         grep -vE "alias (ls='ls --color=auto'|f?grep='f?grep --color=auto'|egrep='egrep --color=auto'|ll='ls -alF'|la='ls -A'|l='ls -CF'|alert=)"
     echo; echo "### FILES IN SYSTEM BIN DIRS THAT NO PACKAGE OWNS"
     unowned_bin_files
     echo; echo "### AUTHORIZED_KEYS"
     for h in /home/* /root; do [[ -f "$h/.ssh/authorized_keys" ]] && { echo "[$h]"; cat "$h/.ssh/authorized_keys"; }; done
     echo; echo "### rc.local";          cat /etc/rc.local 2>&1
     echo; echo "### ENABLED SERVICES";  systemctl list-unit-files --state=enabled --no-pager
     echo; echo "### NON-STANDARD SUID"
     find / -xdev -type f -perm -4000 2>/dev/null | grep -vE '/(sudo|passwd|su|ping|mount|umount|fusermount3?|chsh|chfn|gpasswd|newgrp|pkexec|ssh-keysign|dbus-daemon-launch-helper|chrome-sandbox)$'
     echo; echo "### PACKAGE FILES THAT DO NOT MATCH THEIR PACKAGE (dpkg --verify, config files left out)"
     dpkg --verify 2>/dev/null | awk '$2 != "c"'
     echo; echo "### /etc/ld.so.preload (should not exist)"; cat /etc/ld.so.preload 2>&1
     echo; echo "### SYSTEMD TIMERS"; systemctl list-timers --all --no-pager 2>&1
     echo; echo "### MANAGEMENT / POLLING AGENTS"
     dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}' | grep -E "$MGMT_RE"
     echo; echo "### WEB ROOTS: PHP files that run commands or decode payloads (possible web shells)"
     grep -rlE '(system|shell_exec|passthru|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13)' /var/www 2>/dev/null
    } >> "$R" 2>&1
    printStatus "Backdoor report: $R"
}

sec_backdoor_fix() {
    # Files are QUARANTINED (moved), not destroyed, so a wrong call can be undone:
    #   mv <quarantined file> <original path>
    printSection "BACKDOOR REMEDIATION"
    yesno "This kills suspicious listeners and moves suspicious files to quarantine. Continue?" || return 0
    local QDIR="$BACKUP_DIR/quarantine" QLOG="$LOG_DIR/backdoors_removed.log" SELF f u kf
    mkdir -p "$QDIR"; : > "$QLOG"
    SELF=$(readlink -f "$0")
    quarantine() {
        local f="$1" dest
        [[ -e "$f" ]] || return 1
        [[ "$(readlink -f "$f")" == "$SELF" ]] && return 1
        [[ "$f" == *ccs* ]] && return 1                       # never touch the scoring client
        dest="$QDIR/$(echo "$f" | tr '/' '_').$(date +%s%N)"
        if mv -- "$f" "$dest" 2>/dev/null; then
            chmod 600 "$dest"; echo "QUARANTINED $f -> $dest" >> "$QLOG"; printStatus "Quarantined: $f"
        fi
    }

    # 1. Scripts sitting in temp directories
    while IFS= read -r f; do quarantine "$f"; done < <(
        find /tmp /var/tmp /dev/shm -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.rb' -o -name '*.elf' \) 2>/dev/null)

    # 2. Planted SSH keys
    find /home /root -maxdepth 3 -name 'authorized_keys*' -size +0 2>/dev/null > "$LOG_DIR/ssh_keys_found.log"
    if [[ -s "$LOG_DIR/ssh_keys_found.log" ]]; then
        cat "$LOG_DIR/ssh_keys_found.log"
        if yesno "Quarantine these SSH key files? (answer no if the README uses key-based login)"; then
            while IFS= read -r kf; do quarantine "$kf"; done < "$LOG_DIR/ssh_keys_found.log"
        fi
    fi

    # 3. Malicious cron / at jobs (CRON_BAD is defined at the top and catches nc.traditional, e.g.
    #    "* * * * * /usr/bin/nc.traditional -nle /bin/bash -p 1337 -w 60"). User crontabs and /etc/crontab only
    #    lose the offending lines (original copied to quarantine); script files in cron.*/at jobs are quarantined
    #    whole. Package-owned files are skipped. This runs BEFORE the listener is killed so cron cannot respawn it.
    cron_clean() {
        local cf="$1" bad tmp
        bad=$(grep -E "$CRON_BAD" "$cf" 2>/dev/null | grep -vE '^[[:space:]]*#')
        [[ -z "$bad" ]] && return 0
        cp -a "$cf" "$QDIR/$(echo "$cf" | tr '/' '_').orig.$(date +%s%N)"
        tmp=$(mktemp); grep -vxFf <(printf '%s\n' "$bad") "$cf" > "$tmp"; cat "$tmp" > "$cf"; rm -f "$tmp"
        { echo "CRON LINES REMOVED from $cf:"; printf '  %s\n' "$bad"; } >> "$QLOG"
        printStatus "Removed backdoor cron line(s) from $cf:"; printf '    %s\n' "$bad"
    }
    for f in /var/spool/cron/crontabs/* /etc/crontab; do [[ -f "$f" ]] && cron_clean "$f"; done
    while IFS= read -r f; do
        pkgOwned "$f" && continue
        quarantine "$f"
    done < <(grep -rlE "$CRON_BAD" /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
             /var/spool/cron/atjobs 2>/dev/null)

    # 4. rc.local with real commands in it
    if [[ -f /etc/rc.local ]] && grep -vE '^\s*(#|exit 0|$)' /etc/rc.local | grep -q .; then quarantine /etc/rc.local; fi

    # 5. Reverse-shell lines in shell startup files
    local SHELL_BAD='/dev/tcp/|nc +-[a-z]*e|ncat .*-e|bash -i *>&|socat .*exec'
    for f in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh /home/*/.bashrc /home/*/.profile \
             /home/*/.bash_profile /home/*/.bash_logout /root/.bashrc /root/.profile; do
        if [[ -f "$f" ]] && grep -qE "$SHELL_BAD" "$f"; then
            backup_file "$f"; sed -i -E "\#$SHELL_BAD#d" "$f"
            echo "CLEANED reverse-shell lines from $f" >> "$QLOG"; printStatus "Cleaned: $f"
        fi
    done

    # 6. Backdoor listeners: ask, kill, quarantine their binary/script if it lives somewhere it shouldn't
    local BAD_NAMES='^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|python[0-9.]*|perl|ruby|php|lua|bash|sh|dash|telnetd|in\.telnetd)$'
    local OK_NAMES='^(sshd|systemd-resolve|systemd-resolved|ntpd|chronyd|avahi-daemon|cupsd|cups-browsed|chromium|firefox-esr|apache2|mysqld|mariadbd|smbd|nmbd|vsftpd|NetworkManager|dhclient|dnsmasq|systemd-timesyn)$'
    local BAD_PORTS=' 1337 4444 4445 5555 6666 9001 12345 31337 54321 '
    local ODD_PATH='^(/tmp|/var/tmp|/dev/shm|/home|/root|/opt|/usr/local|/srv)/'
    local laddr proc port name pid bad cmdline exe args a pkg
    local QUAR_FILES=()
    while read -r _ _ _ _ laddr _ proc; do
        [[ -z "$proc" ]] && continue
        port="${laddr##*:}"
        name=$(sed -n 's/.*(("\([^"]*\)".*/\1/p' <<<"$proc")
        pid=$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' <<<"$proc")
        [[ -n "$pid" ]] || continue
        bad=false
        [[ "$name" =~ $BAD_NAMES ]] && bad=true
        if [[ "$BAD_PORTS" == *" $port "* ]] && ! [[ "$name" =~ $OK_NAMES ]]; then bad=true; fi
        $bad || continue
        cmdline=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null)
        [[ "$cmdline" == *ccs* ]] && continue                                   # never touch the scoring client
        [[ "$name" == sshd* || "$cmdline" == *sshd* || "$port" == 22 ]] && continue   # never touch SSH
        exe=$(readlink -f /proc/$pid/exe 2>/dev/null); exe="${exe% (deleted)}"
        args=()
        mapfile -d '' args < /proc/$pid/cmdline 2>/dev/null
        printWarning "Suspicious listener: $name (pid $pid) on port $port: $cmdline"
        yesno "Kill pid $pid and quarantine its files?" || continue
        kill -9 "$pid" 2>/dev/null
        echo "KILLED name=$name pid=$pid port=$port cmd=$cmdline" >> "$QLOG"
        local pcwd bn; pcwd=$(readlink -f /proc/$pid/cwd 2>/dev/null); bn=$(basename "$exe")
        # Interpreters/shells (bash, python3, perl...) are only KILLED, never moved: moving /usr/bin/bash breaks the OS.
        if [[ "$bn" =~ ^(bash|sh|dash|zsh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|java)$ ]]; then
            :
        elif [[ "$bn" =~ ^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat)$ ]] && pkgOwned "$exe"; then
            # Package-owned netcat/socat (netcat-traditional -> /usr/bin/nc.traditional): purge the package so the
            # file really goes away (the answer key does "rm /usr/bin/nc.traditional").
            pkg=$(pkgOf "$exe")
            if [[ -n "$pkg" ]] && yesno "$exe belongs to package $pkg. Purge it?"; then
                safe_purge "$pkg" && echo "PURGED package $pkg ($exe)" >> "$QLOG"
            fi
            [[ -e "$exe" ]] && yesno "$exe is still there. Quarantine the file itself?" && quarantine "$exe"
        elif [[ -n "$exe" ]] && { [[ "$exe" =~ $ODD_PATH ]] || ! pkgOwned "$exe"; }; then
            quarantine "$exe" && QUAR_FILES+=("$exe")
        fi
        # Scripts run by an interpreter (python3 /usr/share/zod/kneelB4zod.py): quarantine any argument that is a
        # real file no package owns, wherever it lives (relative paths resolved against the process's cwd).
        for a in "${args[@]:1}"; do
            [[ "$a" == /* ]] || a="$pcwd/$a"
            [[ -f "$a" ]] || continue
            pkgOwned "$a" && continue
            quarantine "$a" && QUAR_FILES+=("$a")
        done
    done < <(ss -tulpnH 2>/dev/null)

    # 7. Rogue systemd services (never touches ccs* units)
    local UNIT_BAD='ExecStart.*(/tmp/|/var/tmp/|/dev/shm|/home/|/dev/tcp|bash -i|\b(nc|ncat|netcat|socat)\b +-)'
    while IFS= read -r f; do
        u=$(basename "$f"); [[ "$u" == *ccs* || "$u" == ssh* ]] && continue
        systemctl disable --now "$u" >/dev/null 2>&1
        quarantine "$f"
        systemctl reset-failed "$u" >/dev/null 2>&1      # killed backdoor units otherwise stay listed as "failed"
    done < <(grep -rlE "$UNIT_BAD" /etc/systemd/system --include='*.service' 2>/dev/null)
    # Units that launched a file quarantined above (e.g. zod.service -> /usr/share/zod/kneelB4zod.py)
    for a in "${QUAR_FILES[@]}"; do
        while IFS= read -r f; do
            u=$(basename "$f"); [[ "$u" == *ccs* || "$u" == ssh* ]] && continue
            pkgOwned "$f" && continue
            systemctl disable --now "$u" >/dev/null 2>&1; quarantine "$f"; systemctl reset-failed "$u" >/dev/null 2>&1
        done < <(grep -rlF -- "$a" /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system --include='*.service' 2>/dev/null)
    done
    systemctl daemon-reload

    # 8b. Trojaned package files (a replaced sudo/passwd/PAM module): reinstall the owning package
    local vbad vpkgs=() vf vp
    vbad=$(dpkg --verify 2>/dev/null | awk '$2 != "c" && $1 ~ /5/ {print $NF}')
    if [[ -n "$vbad" ]]; then
        printWarning "Package files whose contents were changed (possible trojans):"; printf '    %s\n' $vbad
        for vf in $vbad; do vp=$(pkgOf "$vf"); [[ -n "$vp" ]] && ! inArray "$vp" "${vpkgs[@]}" && vpkgs+=("$vp"); done
        if [[ ${#vpkgs[@]} -gt 0 ]] && yesno "Reinstall these packages to restore the original files: ${vpkgs[*]}?"; then
            aptUpdateOnce
            apt-get install -y --reinstall -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "${vpkgs[@]}" </dev/null >/dev/null 2>&1 \
                && { printStatus "Reinstalled: ${vpkgs[*]}"; echo "REINSTALLED ${vpkgs[*]}" >> "$QLOG"; } || printError "Reinstall failed - check apt."
        fi
    fi
    # 8c. /etc/ld.so.preload loads a library into EVERY program: a classic userland rootkit
    if [[ -s /etc/ld.so.preload ]]; then
        printWarning "/etc/ld.so.preload exists:"; cat /etc/ld.so.preload
        if yesno "Quarantine /etc/ld.so.preload and the non-package libraries it lists?"; then
            while IFS= read -r vf; do [[ -f "$vf" ]] && ! pkgOwned "$vf" && quarantine "$vf"; done < <(tr ' :' '\n\n' < /etc/ld.so.preload | grep '^/')
            quarantine /etc/ld.so.preload
        fi
    fi
    # 8d. systemd timers that no package installed (cron's replacement; backdoors hide here too)
    while IFS= read -r f; do
        pkgOwned "$f" && continue
        u=$(basename "$f"); [[ "$u" == *ccs* ]] && continue
        printWarning "Timer not installed by any package: $f -> $(grep -h '^Unit=' "$f" 2>/dev/null)"
        if yesno "Disable and quarantine $u (and the service it starts)?"; then
            local svc; svc=$(sed -n 's/^Unit=//p' "$f"); [[ -z "$svc" ]] && svc="${u%.timer}.service"
            systemctl disable --now "$u" >/dev/null 2>&1; quarantine "$f"
            for vf in /etc/systemd/system/"$svc" /lib/systemd/system/"$svc"; do [[ -f "$vf" ]] && ! pkgOwned "$vf" && { systemctl disable --now "$svc" >/dev/null 2>&1; quarantine "$vf"; }; done
        fi
    done < <(find /etc/systemd/system /home/*/.config/systemd/user /root/.config/systemd/user -name '*.timer' -type f 2>/dev/null)
    systemctl daemon-reload

    # 8. SUID/SGID privilege-escalation tricks
    local SUID_BAD='^(bash|dash|sh|find|vim|vim\.basic|vi|nano|nmap|python[0-9.]*|perl|ruby|awk|gawk|mawk|less|more|cp|mv|env|nice|tar|zip|unzip|php|node|wget|curl|tee|dd|base64|xxd)$'
    while IFS= read -r f; do
        if [[ "$(basename "$f")" =~ $SUID_BAD ]]; then
            chmod u-s,g-s "$f"; echo "SUID STRIPPED $f" >> "$QLOG"; printStatus "Stripped SUID/SGID: $f"
        fi
    done < <(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)
    while IFS= read -r f; do
        chmod u-s "$f"; echo "SUID STRIPPED $f" >> "$QLOG"; printStatus "Stripped SUID from file in temp/home: $f"
    done < <(find /tmp /var/tmp /dev/shm /home -xdev -type f -perm -4000 2>/dev/null)

    if [[ -s "$QLOG" ]]; then
        printWarning "Backdoor items handled - details in $QLOG (quarantine: $QDIR)"; cat "$QLOG"
    else
        printStatus "No backdoor indicators matched; nothing removed."
    fi
}

sec_ensure_ssh() {
    printSection "ENSURE SSH IS INSTALLED AND RUNNING"
    if [[ "$sshYN" == no ]]; then printStatus "SSH was marked NOT needed - skipping."; return 0; fi
    isInstalled openssh-server || { printWarning "openssh-server was missing - reinstalling."; aptq openssh-server; }
    systemctl unmask ssh >/dev/null 2>&1
    systemctl enable ssh >/dev/null 2>&1
    systemctl is-active --quiet ssh || systemctl start ssh
    ufw allow ssh >/dev/null 2>&1
    apt-mark manual openssh-server >/dev/null 2>&1
    systemctl is-active --quiet ssh && printStatus "SSH is installed, enabled and running." || printError "SSH is NOT running - fix manually!"
}

sec_verify() {
    printSection "SCORING VERIFICATION"
    # Every check is filed under one of the scoring categories, and FAILs are totalled per category at the end
    declare -gA CP_FAILS=(); declare -gA CP_TOTAL=()
    cp_cat() {
        local l="${1,,}"
        case "$l" in
            *ufw*|*firewall*|*apparmor*|*auditd*|*rsyslog*) echo "Defensive Countermeasures" ;;
            *backdoor*|*netcat*|*nc.traditional*|*listener*|*ld.so.preload*|*"modified package"*|*crontab*) echo "Malware" ;;
            *mp3*|*media*|*archive*) echo "Prohibited Files" ;;
            *"removed/disabled"*|*"disabled/removed"*|*"still running"*|*running*|*"is in group"*) [[ "$l" =~ is\ in\ group ]] && echo "User Auditing" || echo "Service Auditing" ;;
            *"still installed"*) echo "Application Security" ;;
            *wireshark*|*zangband*|*aisleriot*|*" removed"*) echo "Unwanted Software" ;;
            *upgradable*|*upgrade*|*package-list*|*unattended*|*"update manager"*|*updates*) echo "OS Updates" ;;
            *password*|*minlen*|*pass_*|*pwquality*|*faillock*|*lockout*|*nullok*|*remember*) [[ "$l" =~ blank|empty|root\ password|must\ change ]] && echo "User Auditing" || echo "Account Policies" ;;
            *sudo*|*nopasswd*) [[ "$l" =~ sudo\ group ]] && echo "User Auditing" || echo "Local Policies" ;;
            *uid*|*guest*|*"sudo group"*|*"in group"*) echo "User Auditing" ;;
            *ssh*|*apache*|*php*|*ftp*|*vsftpd*|*database*|*firefox*|*chromium*|*browser*|*libreoffice*|*nginx*|*postfix*) echo "Application Security" ;;
            *) echo "Uncategorized OS Settings" ;;
        esac
    }
    chk() {
        local c; c=$(cp_cat "$1"); CP_TOTAL[$c]=$(( ${CP_TOTAL[$c]:-0} + 1 ))
        if eval "$2" >/dev/null 2>&1; then echo -e "  ${GREEN}OK${NC}   [$c] $1"
        else echo -e "  ${RED}FAIL${NC} [$c] $1"; CP_FAILS[$c]=$(( ${CP_FAILS[$c]:-0} + 1 )); fi
    }
    local p u
    chk "UFW active"                         "ufw status | grep -q 'Status: active'"
    chk "FTP server removed/disabled"        "! dpkg -s vsftpd 2>/dev/null | grep -q 'Status: install ok installed' || [[ '$ftpYN' == yes ]]"
    if [[ "$sshYN" == no ]]; then
    chk "OpenSSH server disabled/removed"    "! systemctl is-active --quiet ssh"
    else
    chk "SSH root login disabled"            "sshd -T 2>/dev/null | grep -qi '^permitrootlogin no'"
    chk "OpenSSH server still running"       "systemctl is-active --quiet ssh"
    fi
    chk "root password not blank"            "[[ \$(getent shadow root | cut -d: -f2) != '' ]]"
    chk "Wireshark removed"                  "! dpkg -l 'wireshark*' 2>/dev/null | grep -q '^ii'"
    chk "Zangband removed"                   "! dpkg -l 'zangband*' 2>/dev/null | grep -q '^ii'"
    chk "No non-package MP3 files anywhere"  "[[ -z \$(media_unowned mp3) ]]"
    chk "AisleRiot removed"                  "! dpkg -l 'aisleriot*' 2>/dev/null | grep -q '^ii'"
    chk "ManaPlus game removed"               "! dpkg -l 'manaplus*' 2>/dev/null | grep -q '^ii'"
    chk "No packages from the games section"  "[[ -z \$(dpkg-query -W -f='\${Section} \${Status}\\n' 2>/dev/null | awk '\$1 ~ /games\$/ && \$NF==\"installed\"') ]]"
    chk "XDMCP remote login screen disabled"  "! xdmcp_on"
    chk "Screen-lock settings readable by users (dconf)" "! find /etc/dconf -type f ! -perm -004 2>/dev/null | grep -q ."
    chk "Bluetooth disabled/removed"          "! systemctl is-active --quiet bluetooth"
    chk "Kernel meta-package installed (kernel updates)" "kernel_meta_ok"
    chk "Postfix trusts only local addresses (if installed)" "! postfix_trusts_all"
    chk "Newest installed kernel is the one booted (updates: reboot)" "[[ \$(installed_kernels | tail -1 | awk '{print \$2}') == linux-image-\$(uname -r)* ]]"
    chk "No old PAM copies with nullok in /etc/pam.d" "! grep -ls nullok /etc/pam.d/*.pam-old /etc/pam.d/*.bak /etc/pam.d/*.orig 2>/dev/null | grep -q ."
    chk "No extra ACL on /etc/shadow"         "! ls -l /etc/shadow | awk '{exit !(\$1 ~ /\\+\$/)}'"
    chk "chntpw removed"                     "! dpkg -l chntpw 2>/dev/null | grep -q '^ii'"
    chk "cupp removed"                       "! dpkg -l 'cupp*' 2>/dev/null | grep -q '^ii'"
    chk "hunt removed"                       "! dpkg -l hunt 2>/dev/null | grep -q '^ii'"
    chk "RDP (xrdp) disabled/removed"        "! systemctl is-active --quiet xrdp"
    chk "Squid proxy disabled/removed"       "! systemctl is-active --quiet squid"
    chk "Auto-upgrade config present"        "grep -q 'Unattended-Upgrade \"1\"' /etc/apt/apt.conf.d/20auto-upgrades"
    chk "Password history (remember=5)"      "grep -q 'remember=5' /etc/pam.d/common-password"
    chk "Account lockout (pam_faillock)"     "grep -q pam_faillock /etc/pam.d/common-auth"
    chk "No nullok in common-auth"           "! grep -q nullok /etc/pam.d/common-auth"
    chk "pwquality minlen >= 14"             "grep -qE '^minlen *= *1[4-9]' /etc/security/pwquality.conf"
    chk "PASS_MAX_DAYS 90"                   "grep -qE '^PASS_MAX_DAYS\s+90' /etc/login.defs"
    chk "ASLR enabled"                       "[[ \$(sysctl -n kernel.randomize_va_space) == 2 ]]"
    chk "IP forwarding off"                  "[[ \$(sysctl -n net.ipv4.ip_forward) == 0 ]]"
    chk "SYN cookies on"                     "[[ \$(sysctl -n net.ipv4.tcp_syncookies) == 1 ]]"
    chk "auditd running"                     "systemctl is-active --quiet auditd"
    chk "rsyslog running"                    "systemctl is-active --quiet rsyslog"
    chk "AppArmor running"                   "systemctl is-active --quiet apparmor"
    chk "Only root has UID 0"                "[[ \$(awk -F: '\$3==0' /etc/passwd | wc -l) -eq 1 ]]"
    chk "No empty password fields"           "[[ -z \$(awk -F: '(\$2==\"\")' /etc/shadow) ]]"
    chk "No NOPASSWD in sudoers"             "! grep -rE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d"
    chk "/etc/shadow is 640 or tighter"      "[[ \$(stat -c %a /etc/shadow) -le 640 ]]"
    chk "No guest login (lightdm)"           "[[ ! -d /etc/lightdm ]] || grep -rq 'allow-guest=false' /etc/lightdm"
    chk "No GDM autologin"                   "! grep -qE '^AutomaticLoginEnable *= *[Tt]rue' /etc/gdm3/daemon.conf"
    chk "PASS_MIN_DAYS 7"                    "grep -qE '^PASS_MIN_DAYS[[:space:]]+7\$' /etc/login.defs"
    chk "minlen=14 on pam_pwquality line"    "grep -qE 'pam_pwquality\.so.*minlen=14' /etc/pam.d/common-password"
    chk "faillock reset (authsucc) present"  "grep -q 'pam_faillock.so authsucc' /etc/pam.d/common-auth"
    chk "sysctl.conf: tcp_syncookies=1"      "grep -qE '^net\.ipv4\.tcp_syncookies=1\$' /etc/sysctl.conf"
    chk "sysctl.conf: ip_forward=0"          "grep -qE '^net\.ipv4\.ip_forward=0\$' /etc/sysctl.conf"
    chk "Mint Update Manager auto-upgrade on" "systemctl is-enabled --quiet mintupdate-automation-upgrade.timer || [[ -e /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled ]]"
    chk "sshd uses strong Ciphers only"      "sshd -T 2>/dev/null | grep -i '^ciphers' | grep -qv -E 'cbc|3des|arcfour'"
    chk "Only root has UID 0 (after fix)"    "[[ \$(awk -F: '\$3==0' /etc/passwd | wc -l) -eq 1 ]]"
    chk "/dev/shm mounted noexec"            "findmnt -no OPTIONS /dev/shm | grep -q noexec"
    [[ "$TIME_SYNC_OK" == no ]] || \
    chk "Time sync running"                  "systemctl is-active --quiet systemd-timesyncd || systemctl is-active --quiet chrony"
    chk "Root password locked (no root login)" "passwd -S root | awk '{exit (\$2 != \"L\")}'"
    chk "LightDM PAM refuses root logins"    "[[ ! -f /etc/pam.d/lightdm ]] || grep -qE '^\\s*auth\\s+required\\s+pam_succeed_if\\.so\\s+user\\s*!=\\s*root' /etc/pam.d/lightdm"
    chk "No sufficient pam_permit/rootok bypass" "! grep -qsE '^\\s*auth\\s+(sufficient|\\[success=[^]]*\\])\\s+(pam_permit|pam_rootok)\\.so' /etc/pam.d/common-auth /etc/pam.d/lightdm /etc/pam.d/login"
    isInstalled lightdm && chk "Display manager is LightDM" "grep -qx /usr/sbin/lightdm /etc/X11/default-display-manager"
    chk "UFW firewall: no other firewall installed" "! dpkg -l $OTHER_FW 2>/dev/null | grep -q '^ii'"
    chk "Polling/management agents removed"   "! dpkg-query -W -f='\${Package} \${Status}\\n' 2>/dev/null | awk '\$NF==\"installed\"{print \$1}' | grep -qE '$MGMT_RE'"
    if [[ -n "$DEFAULT_BROWSER" ]]; then
        chk "Default browser is $DEFAULT_BROWSER (x-www-browser)" "readlink -f /etc/alternatives/x-www-browser | grep -q '$DEFAULT_BROWSER'"
        chk "$DEFAULT_BROWSER is the desktop default (mimeapps)" "grep -q 'x-scheme-handler/https=$DEFAULT_BROWSER' /etc/xdg/mimeapps.list"
    fi
    if [[ $httpYN == yes ]]; then
        for u in "${WEB_HOSTS[@]}"; do chk "Apache serves http://$u/ (README)" "web_ok $u"; done
    fi
    chk "No .rhosts/.netrc in homes"         "[[ -z \$(find /home /root -maxdepth 2 \( -name .rhosts -o -name .netrc \) 2>/dev/null) ]]"
    chk "Firefox policy file present"         "[[ -s /etc/firefox/policies/policies.json ]]"
    chk "LibreOffice macro security High"     "[[ ! -d /usr/lib/libreoffice ]] || [[ -f /usr/lib/libreoffice/share/registry/zz-cp-macro-security.xcd ]]"
    chk "NFS exports without no_root_squash"  "! grep -qE '^[^#]*no_root_squash' /etc/exports 2>/dev/null"
    chk "No /etc/ld.so.preload"               "[[ ! -s /etc/ld.so.preload ]]"
    chk "No modified package binaries"        "[[ -z \$(dpkg --verify 2>/dev/null | awk '\$2 != \"c\" && \$1 ~ /5/') ]]"
    chk "TIME-WAIT assassination protection"  "[[ \$(sysctl -n net.ipv4.tcp_rfc1337) == 1 ]]"
    if [[ $ftpYN == yes && -f /etc/vsftpd.conf ]]; then
        case "$ftpMode" in
            anon) chk "FTP anonymous-only (README)"      "grep -qx 'anonymous_enable=YES' /etc/vsftpd.conf && grep -qx 'local_enable=NO' /etc/vsftpd.conf" ;;
            both) chk "FTP anonymous + local (README)"   "grep -qx 'anonymous_enable=YES' /etc/vsftpd.conf && grep -qx 'local_enable=YES' /etc/vsftpd.conf" ;;
            *)    chk "FTP local users only (README)"    "grep -qx 'anonymous_enable=NO' /etc/vsftpd.conf && grep -qx 'local_enable=YES' /etc/vsftpd.conf" ;;
        esac
        chk "vsftpd running (README requires it)" "systemctl is-active --quiet vsftpd"
    fi
    chk "Daily package-list update"          "grep -q 'Update-Package-Lists \"1\"' /etc/apt/apt.conf.d/20auto-upgrades"
    [[ $httpYN == yes ]] && chk "Apache running (README requires it)" "systemctl is-active --quiet apache2"
    [[ $dbYN == yes ]]   && chk "Database running (README requires it)" "systemctl is-active --quiet mariadb || systemctl is-active --quiet mysql"
    chk "Apache2 disabled/removed (or kept)" "[[ '$httpYN' == yes ]] || { ! systemctl is-active --quiet apache2 && ! systemctl is-enabled --quiet apache2; }"
    chk "vsftpd disabled/removed (or kept)"  "[[ '$ftpYN' == yes ]] || { ! systemctl is-active --quiet vsftpd && ! systemctl is-enabled --quiet vsftpd; }"
    chk "No netcat/socat line in any crontab" "! grep -rEqs \"\$NC_CRON_RE\" /var/spool/cron/crontabs /etc/cron.d /etc/crontab"
    chk "/usr/bin/nc.traditional gone"       "[[ ! -e /usr/bin/nc.traditional ]]"
    chk "No backdoor listener on 1337/4444"  "! ss -tln 2>/dev/null | grep -qE ':(1337|4444)\\b'"
    local gu
    for gu in "${GROUP_ADDS[@]}"; do chk "${gu##*:} is in group ${gu%%:*}" "id -nG ${gu##*:} | tr ' ' '\n' | grep -qx ${gu%%:*}"; done
    for p in "${KEEP_PKGS[@]}"; do chk "$p still installed" "dpkg -s $p | grep -q 'Status: install ok installed'"; done
    for u in "${authorizedAdmins[@]}"; do chk "$u is in sudo group" "id -nG $u | grep -qw sudo"; done
    for u in "${authorizedUsers[@]}"; do chk "$u is NOT in sudo group" "! id -nG $u | grep -qw sudo"; done
    for u in "${NEW_USERS[@]}" "${EXPIRED_USERS[@]}"; do chk "$u must change password at login" "chage -l $u | grep -i 'Last password change' | grep -qi 'password must be changed'"; done
    chk "Nothing left upgradable (systemd/browser/openssh/apache)" "! apt list --upgradable 2>/dev/null | grep -E '^(systemd|chromium|firefox|openssh-server|vsftpd|apache2)/'"

    echo -e "\n${BLUE}--- Results by scoring category ---${NC}"
    local k
    for k in "Account Policies" "Application Security" "Defensive Countermeasures" "Local Policies" "OS Updates" "Malware" "Prohibited Files" "Unwanted Software" "Service Auditing" "Uncategorized OS Settings" "User Auditing"; do
        [[ -n "${CP_TOTAL[$k]}" ]] || continue
        if [[ -n "${CP_FAILS[$k]}" ]]; then printf "  ${RED}%-28s %s of %s FAIL${NC}\n" "$k" "${CP_FAILS[$k]}" "${CP_TOTAL[$k]}"
        else printf "  ${GREEN}%-28s all %s OK${NC}\n" "$k" "${CP_TOTAL[$k]}"; fi
    done
    echo "  Forensic Questions           answer them yourself (menu 20 helps)"
    chown -R "$REAL_USER":"$REAL_USER" "$OUT" 2>/dev/null
    echo -e "\n${YELLOW}Manual to-do:${NC} review $LOG_DIR/{review_packages,other_media,suspicious_files,sensitive_text_files,apt_sources}.log and backdoor_report.txt;"
    echo "check Settings > Users, test a login (and sudo) before closing your session, and re-read the README for required services."
}

sec_cis() {
    printSection "CIS BENCHMARK EXTRAS (CIS Debian 12 / Ubuntu 22.04 Level 1)"
    local m f u d g

    # 1.1.1 unused filesystems / 3.2 rare protocols: CIS wants "install X /bin/false" AND "blacklist X"
    mkdir -p /etc/modprobe.d
    for f in /etc/modprobe.d/disable-filesystems.conf /etc/modprobe.d/disable-protocols.conf; do
        [[ -f "$f" ]] || continue
        sed -i 's#/bin/true#/bin/false#' "$f"
        for m in $(awk '/^install/{print $2}' "$f"); do grep -qx "blacklist $m" "$f" || echo "blacklist $m" >> "$f"; done
    done
    if yesno "Disable USB storage (CIS 1.1.1.x)? Say no if the README mentions USB drives"; then
        mkdir -p /etc/modprobe.d
        printf 'install usb-storage /bin/false\nblacklist usb-storage\n' > /etc/modprobe.d/disable-usb-storage.conf
        printStatus "usb-storage disabled."
    fi

    # 1.1.2.x /dev/shm (and /tmp when it is its own mount) without device files or setuid programs
    if ! grep -qE '^[^#]\S*\s+/dev/shm\s' /etc/fstab; then
        backup_file /etc/fstab
        echo "tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0" >> /etc/fstab
    fi
    mount -o remount,nosuid,nodev,noexec /dev/shm 2>/dev/null && printStatus "/dev/shm: nosuid,nodev,noexec"
    if findmnt -n /tmp >/dev/null 2>&1; then mount -o remount,nosuid,nodev /tmp 2>/dev/null && printStatus "/tmp remounted nosuid,nodev"; fi

    # 1.5.x core dumps, prelink, apport/whoopsie (crash reports can leak memory contents)
    mkdir -p /etc/systemd/coredump.conf.d
    printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/60-cis.conf
    safe_purge prelink
    [[ -f /etc/default/apport ]] && sed -i 's/^enabled=.*/enabled=0/' /etc/default/apport
    for u in apport whoopsie; do systemctl disable --now "$u" >/dev/null 2>&1; done
    printStatus "Core dumps off in systemd-coredump; prelink/apport/whoopsie off."

    # 1.7 message of the day / banners must not reveal the OS version
    printf 'Authorized use only. Activity may be monitored and reported.\n' > /etc/motd
    chown root:root /etc/motd /etc/issue /etc/issue.net 2>/dev/null; chmod 644 /etc/motd /etc/issue /etc/issue.net 2>/dev/null

    # 2.1 time synchronisation (exactly one daemon). Syncing can change the clock, which many READMEs forbid.
    if [[ "$TIME_SYNC_OK" == no ]]; then
        printWarning "Time sync left alone (README: do not change the time zone, date or time)."
    elif yesno "Enable time synchronisation (CIS 2.1)? Say no if the README says not to change the date or time"; then
        TIME_SYNC_OK=yes
        if isInstalled chrony; then
            systemctl enable --now chrony >/dev/null 2>&1; systemctl disable --now systemd-timesyncd >/dev/null 2>&1
        else
            isInstalled systemd-timesyncd || aptq systemd-timesyncd
            systemctl unmask systemd-timesyncd >/dev/null 2>&1; systemctl enable --now systemd-timesyncd >/dev/null 2>&1
        fi
        printStatus "Time sync enabled ($(isInstalled chrony && echo chrony || echo systemd-timesyncd))."
    else
        TIME_SYNC_OK=no
    fi

    # 2.2 more server services CIS wants off unless required
    for u in rsync autofs ypserv tftpd-hpa atftpd dnsmasq nfs-kernel-server rpcbind.socket; do
        if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then
            yesno "$u is enabled. NOT required by the README (disable it)?" && drop_service "$u" "$u" ""
        fi
    done

    # 3.5 ufw loopback rules and no routing
    if command -v ufw >/dev/null 2>&1; then
        ufw allow in on lo >/dev/null 2>&1; ufw allow out on lo >/dev/null 2>&1
        ufw deny in from 127.0.0.0/8 >/dev/null 2>&1; ufw deny in from ::1 >/dev/null 2>&1
        ufw default deny routed >/dev/null 2>&1
        printStatus "ufw: loopback rules + deny routed."
    fi

    # 5.3 / 5.4 password hashing and quality extras
    set_login_defs ENCRYPT_METHOD YESCRYPT
    set_kv /etc/security/pwquality.conf dictcheck 1
    set_kv /etc/security/pwquality.conf maxsequence 3
    grep -qE '^[[:space:]]*enforce_for_root' /etc/security/pwquality.conf || echo "enforce_for_root" >> /etc/security/pwquality.conf
    [[ -f /etc/security/opasswd ]] && chmod 600 /etc/security/opasswd
    useradd -D -f 30 >/dev/null 2>&1
    printStatus "ENCRYPT_METHOD yescrypt; pwquality dictcheck/maxsequence/enforce_for_root."

    # 5.4.2 root account: GID 0, nobody else in the shadow group
    usermod -g 0 root 2>/dev/null
    for u in $(getent group shadow | cut -d: -f4 | tr ',' ' '); do gpasswd -d "$u" shadow >/dev/null 2>&1 && printStatus "Removed $u from group shadow"; done
    g=$(getent group shadow | cut -d: -f3)
    [[ -n "$g" ]] && awk -F: -v g="$g" '$4==g{print $1}' /etc/passwd | while read -r u; do printWarning "User $u has shadow as PRIMARY group - fix by hand (usermod -g $u $u)."; done

    # 6.2 user dot files: no .rhosts/.netrc/.forward, nothing group/world-writable
    for d in $(awk -F: '$3>=1000 && $3<65534 {print $6}' /etc/passwd) /root; do
        [[ -d "$d" ]] || continue
        for f in "$d/.rhosts" "$d/.netrc" "$d/.forward" "$d/.shosts"; do
            [[ -f "$f" ]] || continue
            backup_file "$f"; rm -f "$f"; printStatus "Removed $f"
        done
        find "$d" -maxdepth 1 -name '.*' -type f -perm /022 -exec chmod go-w {} + 2>/dev/null
    done
    rm -f /etc/hosts.equiv /etc/shosts.equiv 2>/dev/null

    # 6.1 log files not readable by everyone (wtmp/btmp/lastlog need their normal modes)
    find /var/log -type f \( -perm /037 \) ! -name wtmp ! -name btmp ! -name lastlog ! -name faillog ! -name 'wtmp.*' ! -name 'btmp.*' \
        -exec chmod g-wx,o-rwx {} + 2>/dev/null
    printStatus "Dot files cleaned; /var/log files not world-readable."

    # 4.1 auditing: kernel parameter + CIS rule set (no "-e 2", which would freeze rules until a reboot)
    if [[ -f /etc/default/grub ]] && ! grep -q 'audit=1' /etc/default/grub; then
        backup_file /etc/default/grub
        sed -i -E 's/^(GRUB_CMDLINE_LINUX=")/\1audit=1 audit_backlog_limit=8192 /' /etc/default/grub
        command -v update-grub >/dev/null 2>&1 && update-grub >/dev/null 2>&1 && printStatus "GRUB: audit=1 (applies after reboot)."
    fi
    mkdir -p /etc/audit/rules.d
    cat > /etc/audit/rules.d/50-cis.rules <<'EOF'
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/hostname -p wa -k system-locale
-w /etc/network/ -p wa -k system-locale
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /etc/security/opasswd -p wa -k identity
-w /var/log/sudo.log -p wa -k sudo_log_file
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-w /usr/bin/kmod -p x -k kernel_modules
-w /usr/bin/sudo -p x -k actions
-w /usr/bin/passwd -p x -k privileged
-w /usr/sbin/usermod -p x -k privileged
-w /usr/bin/chage -p x -k privileged
EOF
    if command -v augenrules >/dev/null 2>&1; then
        if augenrules --check >/dev/null 2>&1 || true; then augenrules --load >/dev/null 2>&1; fi
        printStatus "CIS audit rules loaded (time, locale, MAC, logins, sessions, perm_mod, access, mounts, delete, modules)."
    fi
    [[ -f /etc/audit/auditd.conf ]] && { set_kv /etc/audit/auditd.conf max_log_file 32; set_kv /etc/audit/auditd.conf num_logs 8; }

    # 1.3 file integrity (AIDE) - slow to initialise, so optional
    if yesno "Install and initialise AIDE file-integrity checking (CIS 1.3, takes a few minutes)?"; then
        aptq aide aide-common && { aideinit -y -f >/dev/null 2>&1 & printStatus "AIDE installed; database is being built in the background."; }
    fi
}

# ---------------------------------------------------------------- 12/12/2026 state round lessons (menu 25)
# True when Postfix trusts (relays for) far too many addresses: any mynetworks entry wider than /8 (IPv4) or /16 (IPv6),
# including entries read from a lookup table or file, or no explicit mynetworks with mynetworks_style = class.
# Scored on the AFA relay: "Postfix no longer trusts all network addresses".
postfix_trusts_all() {
    command -v postconf >/dev/null 2>&1 || return 1
    local v e f list=""
    v=$(postconf -h mynetworks 2>/dev/null | tr ',' ' ')
    for e in $v; do
        case "$e" in
            *:/*|/*) f="/${e#*:/}"; [[ -f "$f" ]] && list+=" $(grep -vE '^[[:space:]]*(#|$)' "$f" | awk '{print $1}' | tr '\n' ' ')" ;;
            *) list+=" $e" ;;
        esac
    done
    if [[ -z "$(postconf -n mynetworks 2>/dev/null)" ]] && [[ "$(postconf -h mynetworks_style 2>/dev/null)" == class ]]; then return 0; fi
    printf '%s\n' $list | awk '{ e = $0; gsub(/[][]/, "", e); if (e ~ /^!/) next
        n = split(e, p, "/"); if (n < 2) { if (e == "0.0.0.0" || e == "::") bad = 1; next }
        pre = p[2]
        if (pre !~ /^[0-9]+$/) { if (pre == "0.0.0.0" || pre ~ /^(128|192|224|240|248|252|254)\.0\.0\.0$/) bad = 1; next }
        if (p[1] ~ /:/) { if (pre + 0 < 16) bad = 1 } else if (pre + 0 < 8) bad = 1 }
        END { exit bad ? 0 : 1 }'
}

# Everything here was found by hand during the round, after the main menus had run. Every change asks first.

# umask 027 (set by this script) makes "dconf update" write root-only databases: users then silently get NONE of the
# screen-lock / login-screen settings. Call after every dconf update.
fix_dconf_perms() {
    [[ -d /etc/dconf ]] || return 0
    find /etc/dconf -type d -exec chmod 755 {} + 2>/dev/null
    find /etc/dconf -type f -exec chmod 644 {} + 2>/dev/null
}

unkeep() { # unkeep pkg : drop a package from the never-purge list (the user just chose to remove it)
    local p keep=()
    for p in "${KEEP_PKGS[@]}"; do [[ "$p" == "$1" ]] || keep+=("$p"); done
    KEEP_PKGS=("${keep[@]}")
}

# True when XDMCP (remote login to the login screen, UDP 177, plain text) is switched on anywhere.
xdmcp_on() {
    local f
    for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
        [[ -f "$f" ]] && awk '{l=tolower($0)} l ~ /^\[xdmcp\]/{s=1;next} l ~ /^\[/{s=0} s && l ~ /^[[:space:]]*enable[[:space:]]*=[[:space:]]*(true|1|yes)/{f=1} END{exit !f}' "$f" && return 0
    done
    for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf; do
        [[ -f "$f" ]] && awk '{l=tolower($0)} l ~ /^\[xdmcpserver\]/{s=1;next} l ~ /^\[/{s=0} s && l ~ /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*(true|1|yes)/{f=1} END{exit !f}' "$f" && return 0
    done
    ss -ulpn 2>/dev/null | grep -q ':177 '
}

xdmcp_off() {
    local f
    for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
        [[ -f "$f" ]] || continue
        backup_file "$f"
        grep -qi '^\[xdmcp\]' "$f" || printf '\n[xdmcp]\n' >> "$f"
        sed -i '/^\[[Xx][Dd][Mm][Cc][Pp]\]/,/^\[/{/^[[:space:]]*#*[[:space:]]*[Ee]nable[[:space:]]*=/d}' "$f"
        sed -i '/^\[[Xx][Dd][Mm][Cc][Pp]\]/a Enable=false' "$f"
    done
    # LightDM reads /usr/share/.../conf.d, then /etc/lightdm/lightdm.conf.d, then /etc/lightdm/lightdm.conf (last wins)
    for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf; do
        [[ -f "$f" ]] || continue
        grep -qi '^\[XDMCPServer\]' "$f" || continue
        backup_file "$f"
        sed -i '/^\[[Xx][Dd][Mm][Cc][Pp][Ss]erver\]/,/^\[/{s/^[[:space:]]*#*[[:space:]]*enabled[[:space:]]*=.*/enabled=false/I}' "$f"
    done
    if [[ -d /etc/lightdm ]]; then
        f=/etc/lightdm/lightdm.conf; [[ -f "$f" ]] || touch "$f"
        grep -qi '^\[XDMCPServer\]' "$f" || printf '\n[XDMCPServer]\nenabled=false\n' >> "$f"
        grep -A3 -i '^\[XDMCPServer\]' "$f" | grep -qi '^enabled=false' || sed -i '/^\[[Xx][Dd][Mm][Cc][Pp][Ss]erver\]/a enabled=false' "$f"
    fi
}

# Newest installed kernel image (by version) and the kernel meta-package that keeps it updated.
kernel_meta_ok() {
    local m
    for m in linux-image-amd64 linux-image-686-pae linux-image-arm64 linux-generic linux-image-generic \
             linux-generic-hwe-22.04 linux-image-generic-hwe-22.04 linux-generic-hwe-24.04 linux-image-generic-hwe-24.04 \
             linux-virtual linux-image-virtual; do
        isInstalled "$m" && return 0
    done
    return 1
}
kernel_meta_name() {
    if grep -qi '^ID=debian' /etc/os-release 2>/dev/null; then
        case "$(dpkg --print-architecture 2>/dev/null)" in arm64) echo linux-image-arm64 ;; i386) echo linux-image-686-pae ;; *) echo linux-image-amd64 ;; esac
    else echo linux-generic; fi
}
installed_kernels() { # one "version package" per line, oldest first
    dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'linux-image-[0-9]*' 2>/dev/null |
        awk '$NF=="installed"{print $2, $1}' | sort -V
}

sec_round_extras() {
    printSection "12/12 ROUND LESSONS (extra checks found by hand during the state round)"
    local f p u g n line found=() today
    today=$(date +%F)

    # 1. XDMCP: GDM/LightDM remote login screen over plain text. SCORED on the AFA Debian image ("Enable = true" planted).
    if xdmcp_on; then
        printWarning "XDMCP (remote login to the login screen, UDP 177, passwords in plain text) is ON."
        grep -rn -i -A2 '^\[xdmcp' /etc/gdm3 /etc/gdm /etc/lightdm /usr/share/lightdm/lightdm.conf.d 2>/dev/null | grep -i 'enable'
        if yesno "Turn XDMCP off in every GDM/LightDM config file?"; then
            xdmcp_off
            xdmcp_on && printError "XDMCP still looks on - check the files above by hand." || printStatus "XDMCP off. Port 177 closes after the display manager restarts (reboot or: systemctl restart display-manager - logs you out)."
        fi
    else printStatus "XDMCP is off."; fi

    # 2. Desktop settings must be readable by users (umask 027 broke this; the MATE lock scored nothing until fixed)
    if [[ -d /etc/dconf/db ]]; then
        if find /etc/dconf -type f ! -perm -004 2>/dev/null | grep -q .; then
            printWarning "Some dconf files are root-only (users get none of the screen-lock settings):"
            find /etc/dconf -type f ! -perm -004 2>/dev/null
            if yesno "Make /etc/dconf readable by everyone (dirs 755, files 644)?"; then
                command -v dconf >/dev/null && dconf update 2>/dev/null
                fix_dconf_perms; printStatus "dconf permissions fixed."
            fi
        else printStatus "dconf databases are readable by users."; fi
    fi

    # 3. Hardware/desktop services a server does not need. Disabling Bluetooth + ModemManager SCORED on Debian.
    local wifi=0
    ls -d /sys/class/net/*/wireless >/dev/null 2>&1 && wifi=1
    nmcli -t -f TYPE device 2>/dev/null | grep -qx wifi && wifi=1
    for line in "bluetooth|Bluetooth|bluetooth.service" "ModemManager|ModemManager (mobile-broadband modems)|ModemManager.service" \
                "wpa_supplicant|wpa_supplicant (Wi-Fi logins)|wpa_supplicant.service" \
                "avahi-daemon|Avahi (network discovery, UDP 5353)|avahi-daemon.service avahi-daemon.socket" \
                "cups-browsed|cups-browsed (network printer discovery)|cups-browsed.service"; do
        IFS='|' read -r p n u <<< "$line"
        [[ "$p" == wpa_supplicant && $wifi -eq 1 ]] && { printStatus "wpa_supplicant kept (this machine has Wi-Fi)."; continue; }
        [[ "$p" == cups-browsed && "${printYN:-}" == yes ]] && continue
        systemctl is-enabled "${u%% *}" 2>/dev/null | grep -qE '^(enabled|static|indirect)' || systemctl is-active --quiet "${u%% *}" 2>/dev/null || continue
        if yesno "$n is enabled. Is it NOT needed by the README (disable it)?"; then
            for g in $u; do systemctl disable --now "$g" >/dev/null 2>&1; done
            printStatus "$n stopped and disabled."
        fi
    done

    # 4. Kernel: meta-package installed, newest kernel running, old kernels gone
    local running newest kpkg kmeta
    running="linux-image-$(uname -r)"
    newest=$(installed_kernels | tail -1 | awk '{print $2}')
    installed_kernels > "$LOG_DIR/kernels.log"
    echo "Installed kernels (oldest first):"; sed 's/^/    /' "$LOG_DIR/kernels.log"; echo "Running: $(uname -r)"
    if ! kernel_meta_ok; then
        kmeta=$(kernel_meta_name)
        printWarning "No kernel meta-package is installed, so the kernel never gets security updates."
        if yesno "Install $kmeta (keeps the kernel updated)?"; then
            aptq "$kmeta" && printStatus "Installed $kmeta - reboot to run the new kernel." || printError "Could not install $kmeta (no network?)."
            newest=$(installed_kernels | tail -1 | awk '{print $2}')
        fi
    fi
    local onNewest=1
    if [[ -n "$newest" && "$newest" != "$running" && "$newest" != "${running}-unsigned" ]]; then
        onNewest=0
        printWarning "You are running an older kernel ($(uname -r)); $newest is installed. Reboot when convenient (some keys check the running kernel)."
    fi
    while read -r _ kpkg; do
        [[ -z "$kpkg" || "$kpkg" == "$running" || "$kpkg" == "$newest" || "$kpkg" == "${running}-unsigned" ]] && continue
        [[ $onNewest -eq 0 ]] && { printWarning "Old kernel $kpkg kept until you reboot into $newest."; continue; }
        yesno "Old kernel $kpkg is installed (not running). Purge it?" && safe_purge "$kpkg"
    done < "$LOG_DIR/kernels.log"
    # [installed,local] = no longer in any repository (README: only official, current packages)
    if command -v apt >/dev/null; then
        aptUpdateOnce
        apt list --installed 2>/dev/null | grep -E '\[installed,local\]' > "$LOG_DIR/local_packages.log"
        if [[ -s "$LOG_DIR/local_packages.log" ]]; then
            printWarning "Installed packages that are in NO configured repository (old, hand-installed or unofficial):"
            sed 's/^/    /' "$LOG_DIR/local_packages.log" | head -40
            echo "    (old kernels here go once you reboot into the new one; anything else: check where it came from)"
        fi
    fi

    # 5. What the image creator installed. The creator WIPED /var/log/apt and dpkg.log on the AFA image, but the
    #    per-package file lists in /var/lib/dpkg/info keep their dates.
    local idate
    idate=$(ls -1tr --time-style=+%F -l /var/lib/dpkg/info/*.list 2>/dev/null | awk 'NR==1{print $6}')
    for f in /var/lib/dpkg/info/*.list; do
        n=$(date -r "$f" +%F); [[ "$n" == "$today" || "$n" == "$idate" ]] && continue
        p=$(basename "$f" .list); p=${p%%:*}
        printf '%s %s - %s\n' "$n" "$p" "$(dpkg-query -W -f='${binary:Summary}' "$p" 2>/dev/null)"
    done | sort > "$LOG_DIR/packages_by_date.log"
    echo "Packages installed/changed after the OS install ($idate) and before today, by date:"
    awk '{print $1}' "$LOG_DIR/packages_by_date.log" | uniq -c | sed 's/^/    /'
    echo "    Full list: $LOG_DIR/packages_by_date.log  (the busiest non-update date is usually the image creator's day)"
    local SUSPECT_RE='(manaplus|gnome-remote-desktop|rygel|gnome-user-share|vino|x11vnc|tigervnc|tightvnc|xrdp|remmina|realmd|sssd|adcli|winbind|nis |nslcd|teamviewer|anydesk|rustdesk|freerdp|pocl|hashcat|john|aircrack|nmap|zenmap|ettercap|wireshark|tshark|tcpdump|netcat|ncat|socat|nikto|sqlmap|hydra|medusa|ophcrack|kismet|dsniff|macchanger|deluge|transmission|qbittorrent|ktorrent|frostwire|vuze|amule|game|freeciv|minetest|supertux|wesnoth|0ad|openarena|nexuiz|xonotic)'
    grep -iE "^[0-9-]+ [^ ]*$SUSPECT_RE" "$LOG_DIR/packages_by_date.log" > "$LOG_DIR/packages_suspect.log"
    if [[ -s "$LOG_DIR/packages_suspect.log" ]]; then
        printWarning "Packages the image creator added that look unwanted:"
        while read -r n p _; do
            isInstalled "$p" || continue
            yesno "  $p ($(dpkg-query -W -f='${binary:Summary}' "$p" 2>/dev/null)) - NOT required by the README, purge it?" && { unkeep "$p"; safe_purge "$p"; }
        done < "$LOG_DIR/packages_suspect.log"
    fi
    # Games by Debian section (ManaPlus was missed by every name list and SCORED)
    dpkg-query -W -f='${Package} ${Section} ${Status}\n' 2>/dev/null | awk '$NF=="installed" && $2 ~ /games$/ {print $1}' |
        grep -vE '^(gnome-games-app|hunspell|.*-data$)' > "$LOG_DIR/games_section.log"
    if [[ -s "$LOG_DIR/games_section.log" ]]; then
        printWarning "Installed packages in the 'games' section:"
        while read -r p; do
            yesno "  Purge game $p ($(dpkg-query -W -f='${binary:Summary}' "$p" 2>/dev/null))?" && { safe_purge "$p" "$p-data"; }
        done < "$LOG_DIR/games_section.log"
    else printStatus "No packages from the games section."; fi
    for f in /usr/games/* /usr/local/games/* /home/*/Desktop/*.desktop /usr/share/applications/*.desktop; do
        [[ -e "$f" ]] || continue
        case "$f" in */applications/*) grep -qiE '^Categories=.*Game' "$f" 2>/dev/null || continue ;; */Desktop/*) grep -qiE '^Categories=.*Game|^Exec=.*/usr/games' "$f" 2>/dev/null || continue ;; esac
        pkgOwned "$f" && continue
        yesno "Game file/launcher not owned by any package: $f - delete it?" && rm -f -- "$f" && printStatus "Deleted $f"
    done

    # 6. A second browser when the README names one default (Firefox ESR was still installed next to Chromium)
    if [[ -n "${DEFAULT_BROWSER:-}" ]]; then
        for p in firefox firefox-esr epiphany-browser falkon konqueror midori qutebrowser google-chrome-stable brave-browser opera-stable vivaldi-stable torbrowser-launcher chromium chromium-browser; do
            [[ "$p" == "$DEFAULT_BROWSER"* || "$DEFAULT_BROWSER" == "$p"* ]] && continue
            [[ "$p" == chromium-browser && "$DEFAULT_BROWSER" == chromium ]] && continue
            isInstalled "$p" || continue
            yesno "Second browser $p is installed but the README's browser is $DEFAULT_BROWSER. Purge $p? (no if the README lists it)" && { unkeep "$p"; safe_purge "$p"; }
        done
    fi

    # 7. Hidden admins / duplicate accounts the group-member checks cannot see
    awk -F: '$1!="root" && $3==0 {print "UID 0: " $1}' /etc/passwd > "$LOG_DIR/hidden_admins.log"
    for g in root sudo adm wheel admin; do
        n=$(getent group "$g" | cut -d: -f3); [[ -z "$n" ]] && continue
        awk -F: -v gid="$n" -v g="$g" '$1!="root" && $4==gid {print "PRIMARY GROUP " g ": " $1}' /etc/passwd
    done >> "$LOG_DIR/hidden_admins.log"
    cut -d: -f3 /etc/passwd | sort | uniq -d | sed 's/^/DUPLICATE UID: /' >> "$LOG_DIR/hidden_admins.log"
    cut -d: -f1 /etc/passwd | sort | uniq -d | sed 's/^/DUPLICATE USER NAME: /' >> "$LOG_DIR/hidden_admins.log"
    cut -d: -f3 /etc/group | sort | uniq -d | sed 's/^/DUPLICATE GID: /' >> "$LOG_DIR/hidden_admins.log"
    if [[ -s "$LOG_DIR/hidden_admins.log" ]]; then
        printWarning "Hidden admin rights / duplicate IDs:"; sed 's/^/    /' "$LOG_DIR/hidden_admins.log"
        grep '^PRIMARY GROUP' "$LOG_DIR/hidden_admins.log" | while read -r _ _ g u; do
            g=${g%:}
            [[ ${#authorizedAdmins[@]} -gt 0 ]] && inArray "$u" "${authorizedAdmins[@]}" && [[ "$g" != root ]] && continue
            n=users; getent group "$u" >/dev/null && n="$u"
            yesno "  $u's main group is $g (admin rights without being listed). Change it to $n?" && usermod -g "$n" "$u" && printStatus "$u main group -> $n"
        done
    else printStatus "No hidden admins by UID 0 / main group, no duplicate IDs."; fi

    # 8. Extended ACLs on the account files (a "setfacl -m u:bob:r /etc/shadow" survives chmod 640)
    found=()
    for f in /etc/shadow /etc/gshadow /etc/passwd /etc/group /etc/sudoers /etc/sudoers.d /etc/crontab /etc/ssh/sshd_config /boot/grub/grub.cfg; do
        [[ -e "$f" ]] || continue
        ls -ld "$f" 2>/dev/null | awk '{exit !($1 ~ /\+$/)}' && found+=("$f")
    done
    if [[ ${#found[@]} -gt 0 ]]; then
        printWarning "Extended ACLs (extra users/groups can read or write these):"
        for f in "${found[@]}"; do echo "  $f"; getfacl -p --skip-base "$f" 2>/dev/null | grep -vE '^#|^$' | sed 's/^/      /'; done
        if yesno "Strip the extra ACL entries (setfacl -b)?"; then
            command -v setfacl >/dev/null || aptq acl
            for f in "${found[@]}"; do setfacl -b "$f" 2>/dev/null && printStatus "ACL removed: $f"; done
        fi
    else printStatus "No extra ACLs on the account files."; fi

    # 9. PAM: leftover copies (common-auth.pam-old still had nullok), explicit lockout/complexity on the PAM lines
    found=()
    for f in /etc/pam.d/*; do
        case "$f" in *.pam-old|*.bak|*.orig|*.old|*~|*.dpkg-old|*.dpkg-dist|*.save|*.ucf-*) found+=("$f") ;; esac
    done
    if [[ ${#found[@]} -gt 0 ]]; then
        printWarning "Old copies in /etc/pam.d (scanners read them; some still say nullok):"; printf '    %s\n' "${found[@]}"
        if yesno "Move them to $BACKUP_DIR/pam.d-old/?"; then
            mkdir -p "$BACKUP_DIR/pam.d-old"; for f in "${found[@]}"; do mv -f -- "$f" "$BACKUP_DIR/pam.d-old/" && printStatus "Moved $f"; done
        fi
    fi
    if grep -qE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so[[:space:]]+(preauth|authfail)' /etc/pam.d/common-auth 2>/dev/null &&
       ! grep -E 'pam_faillock\.so[[:space:]]+(preauth|authfail)' /etc/pam.d/common-auth | grep -q 'deny='; then
        if yesno "Also put deny=5 unlock_time=1800 fail_interval=900 on the pam_faillock lines (some keys read only common-auth)?"; then
            backup_file /etc/pam.d/common-auth
            sed -i -E '/pam_faillock\.so[[:space:]]+(preauth|authfail)/ { /deny=/! s/$/ deny=5 unlock_time=1800 fail_interval=900/ }' /etc/pam.d/common-auth
            printStatus "Lockout values on the PAM lines. Test sudo in a NEW terminal before closing this one."
        fi
    fi
    if grep -qE '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' /etc/pam.d/common-password 2>/dev/null &&
       ! grep -E 'pam_pwquality\.so' /etc/pam.d/common-password | grep -q 'ucredit'; then
        if yesno "Put the complexity rules (ucredit/lcredit/dcredit/ocredit=-1 difok=3 reject_username) on the pam_pwquality line too?"; then
            backup_file /etc/pam.d/common-password
            sed -i -E '/pam_pwquality\.so/ { s/ (ucredit|lcredit|dcredit|ocredit|difok|reject_username)=?[^ ]*//g; s/$/ ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 difok=3 reject_username/ }' /etc/pam.d/common-password
            printStatus "Complexity on the pam_pwquality line."
        fi
    fi
    grep -qE '^[[:space:]]*PASS_MIN_LEN' /etc/login.defs || { set_login_defs PASS_MIN_LEN 14; printStatus "login.defs: PASS_MIN_LEN 14 (some keys read it)."; }
    if grep -qE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_(permit|rootok)\.so' /etc/pam.d/common-auth 2>/dev/null; then
        printError "common-auth has 'auth sufficient pam_permit/pam_rootok' - ANY password works. Fix by hand: grep -n sufficient /etc/pam.d/common-auth"
    fi
    grep -q 'pam_deny\.so' /etc/pam.d/common-auth 2>/dev/null || printError "common-auth has no pam_deny line - wrong passwords may be accepted."

    # 10. Postfix (when installed): TLS-only logins SCORED on the AFA mail relay; plus hidden mail copies
    if command -v postconf >/dev/null 2>&1; then
        echo "Postfix settings that matter:"
        postconf smtpd_tls_auth_only smtpd_use_tls smtpd_tls_security_level broken_sasl_auth_clients smtpd_sasl_auth_enable \
            disable_vrfy_command smtpd_helo_required smtpd_banner mynetworks relayhost smtpd_relay_restrictions \
            always_bcc sender_bcc_maps recipient_bcc_maps content_filter 2>/dev/null | sed 's/^/    /'
        local leak; leak=$(postconf -n 2>/dev/null | grep -E '^(always_bcc|sender_bcc_maps|recipient_bcc_maps)[[:space:]]*=[[:space:]]*[^[:space:]]')
        [[ -n "$leak" ]] && printWarning "Every message is silently copied: $leak"
        postfix_trusts_all && printError "Postfix trusts far too many addresses (mynetworks: $(postconf -h mynetworks)) - open relay."
        [[ -n "$(postconf -h relayhost 2>/dev/null)" ]] && printWarning "relayhost = $(postconf -h relayhost) - check the README allows relaying through it."
        if yesno "Harden Postfix (TLS-only logins, no VRFY, plain banner, reject relaying, remove hidden BCC copies; it keeps running)?"; then
            local mc=/etc/postfix/main.cf cert
            backup_file "$mc"; cp -a "$mc" "$BACKUP_DIR/main.cf.round_extras"
            postconf -e 'disable_vrfy_command = yes' 'smtpd_helo_required = yes' 'smtpd_banner = $myhostname ESMTP' \
                'broken_sasl_auth_clients = no' 'smtpd_sasl_security_options = noanonymous' \
                'smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated reject_unauth_destination' \
                'smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1' 'smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1'
            postfix_trusts_all && postconf -e 'mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128' 'mynetworks_style = host'
            [[ -n "$leak" ]] && postconf -X always_bcc sender_bcc_maps recipient_bcc_maps
            cert=$(postconf -h smtpd_tls_cert_file 2>/dev/null)
            if [[ -n "$cert" && -r "$cert" ]]; then
                postconf -e 'smtpd_tls_security_level = may' 'smtpd_use_tls = yes' 'smtpd_tls_auth_only = yes'
            else
                printWarning "No TLS certificate (smtpd_tls_cert_file) - TLS-only logins skipped (Debian: apt install ssl-cert, then re-run)."
            fi
            if postfix check >/dev/null 2>&1; then
                postfix reload >/dev/null 2>&1 || systemctl reload postfix >/dev/null 2>&1
                printStatus "Postfix hardened (postfix check passed)."
            else
                cp -a "$BACKUP_DIR/main.cf.round_extras" "$mc"; postfix reload >/dev/null 2>&1
                printError "postfix check failed - main.cf restored. Run: postfix check"
            fi
            postfix status >/dev/null 2>&1 || systemctl start postfix >/dev/null 2>&1
            postfix status >/dev/null 2>&1 && printStatus "Postfix is running." || printError "Postfix is NOT running - fix this first (critical service)."
        fi
    fi

    # 11. Chromium: start-up flags and forced extensions the policy checks never see
    found=()
    for f in /etc/chromium.d/* /etc/chromium/default /etc/chromium-browser/default /etc/default/chromium*; do
        [[ -f "$f" ]] || continue
        grep -qE -- '--(no-sandbox|disable-web-security|remote-debugging-(port|address)|disable-extensions-file-access-check|ignore-certificate-errors|allow-running-insecure-content|disable-site-isolation|user-data-dir=/tmp)' "$f" && found+=("$f")
    done
    if [[ ${#found[@]} -gt 0 ]]; then
        printWarning "Chromium start-up flags that switch security off:"
        for f in "${found[@]}"; do grep -nE -- '--(no-sandbox|disable-web-security|remote-debugging|disable-extensions-file|ignore-certificate|allow-running-insecure|disable-site-isolation|user-data-dir=/tmp)' "$f" | sed "s|^|    $f:|"; done
        if yesno "Comment those lines out?"; then
            for f in "${found[@]}"; do backup_file "$f"
                sed -i -E '/--(no-sandbox|disable-web-security|remote-debugging-(port|address)|disable-extensions-file-access-check|ignore-certificate-errors|allow-running-insecure-content|disable-site-isolation|user-data-dir=\/tmp)/ s/^/# CP disabled: /' "$f"
            done; printStatus "Unsafe Chromium flags disabled."
        fi
    fi
    for f in /usr/share/chromium/extensions /usr/share/chromium-browser/extensions /usr/share/google-chrome/extensions /opt/google/chrome/extensions; do
        [[ -d "$f" ]] && ls -A "$f" 2>/dev/null | grep -q . && printWarning "Extensions forced on every user: $f -> $(ls -A "$f" | tr '\n' ' ')"
    done
    grep -rlE 'ExtensionInstallForcelist|ExtensionInstallSources' /etc/chromium/policies /etc/opt/chrome/policies /etc/chromium-browser/policies 2>/dev/null |
        while read -r f; do printWarning "Policy forces extensions: $f"; done
    for f in /etc/chromium/native-messaging-hosts/*.json /etc/opt/chrome/native-messaging-hosts/*.json; do
        [[ -f "$f" ]] || continue
        pkgOwned "$f" || printWarning "Native-messaging host not from a package (an extension can run this program): $f -> $(grep -o '"path"[^,]*' "$f")"
    done

    # 12. Centralised login / management ("no centralized maintenance or polling tools"): realmd was installed on the AFA image
    for p in realmd sssd sssd-common adcli winbind libnss-winbind nslcd libnss-ldap libpam-ldap nis libnss-nis ypbind-mt; do
        isInstalled "$p" || continue
        yesno "Directory/centralised-login package $p is installed. Is it NOT required by the README (purge it)?" && safe_purge "$p"
    done
    grep -E '^(passwd|group|shadow):' /etc/nsswitch.conf | grep -qE '\b(ldap|nis|sss|winbind)\b' &&
        printWarning "nsswitch.conf sends logins to a network directory: $(grep -E '^(passwd|group|shadow):' /etc/nsswitch.conf | tr '\n' ' ')"

    # 13. Disguised files in home folders (a .face/.txt that is really audio, video or an archive)
    command -v file >/dev/null 2>&1 || aptq file
    find /home /root -xdev -type f -size +0 ! -path '*/.cache/*' ! -path '*/.config/*' ! -path '*/.local/share/*' \
        ! -path '*/.mozilla/*' ! -path "$BACKUP_DIR/*" ! -path "$LOG_DIR/*" 2>/dev/null | head -5000 |
        while IFS= read -r f; do
            n=$(file -b --mime-type -- "$f" 2>/dev/null)
            case "$n" in
                audio/*|video/*) [[ "${f,,}" =~ \.(mp3|ogg|wav|flac|m4a|aac|wma|mp4|mkv|avi|mov|webm|mpg|mpeg|oga|opus|3gp)$ ]] || echo "$n $f" ;;
                application/zip|application/x-7z-compressed|application/x-rar*|application/x-tar|application/gzip|application/x-executable|application/x-sharedlib|application/x-pie-executable)
                    [[ "${f,,}" =~ \.(zip|7z|rar|tar|gz|tgz|xz|jar|deb|so|bin|appimage|run)$ ]] || echo "$n $f" ;;
            esac
        done > "$LOG_DIR/disguised_files.log"
    if [[ -s "$LOG_DIR/disguised_files.log" ]]; then
        printWarning "Files whose content does not match their name:"; sed 's/^/    /' "$LOG_DIR/disguised_files.log"
        while read -r n f; do
            yesno "  Delete $f ($n)?" && rm -f -- "$f" && printStatus "Deleted $f"
        done < "$LOG_DIR/disguised_files.log"
    else printStatus "No disguised media/archives/programs in home folders."; fi

    # 14. Review-only: config files the image creator edited (dpkg --verify, dated before today)
    if command -v dpkg >/dev/null; then
        dpkg --verify 2>/dev/null | awk '$2=="c"{print $NF}' | while read -r f; do
            [[ -e "$f" ]] && n=$(date -r "$f" +%F 2>/dev/null) && [[ "$n" != "$today" ]] && echo "$n $f"
        done | sort > "$LOG_DIR/creator_config_edits.log"
        if [[ -s "$LOG_DIR/creator_config_edits.log" ]]; then
            printWarning "Config files changed from the package default BEFORE today (image-creator edits - read each one):"
            sed 's/^/    /' "$LOG_DIR/creator_config_edits.log"
        fi
    fi
    [[ "$(getent shadow root | cut -d: -f2)" =~ ^[!*]*$ ]] && printWarning "root has NO real password (only a lock). Locked is fine for scoring checks seen so far; 'passwd root' then 'passwd -l root' if a key wants one."
    grep -rliE 'password|passwd|ssn|credit card' /var/mail /var/spool/mail 2>/dev/null | sed 's/^/    mailbox with sensitive words: /'
    # 15. Polling / remote-management agents under names the main list misses (README: "no centralized maintenance or polling tools")
    local POLL_RE='^(check-mk-agent|checkmk-agent|ocsinventory-agent|fusioninventory-agent.*|glpi-agent.*|wazuh-agent|ossec-hids.*|osquery|mcollective.*|rundeck|nxlog.*|cacti|cacti-spine|teamviewer|anydesk|rustdesk|meshagent|tacticalagent|glances|filebeat|metricbeat|fluent-bit|datadog-agent|newrelic-infra|sensu.*|rudder-agent|nagios-nrpe-server|nagios4.*|icinga2.*|snmpd|zabbix-.*|munin.*|collectd.*|puppet.*|salt-.*|chef|cfengine3|webmin|cockpit.*|landscape-client|prometheus-node-exporter|telegraf|monit|netdata.*)$'
    dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}' | grep -E "$POLL_RE" > "$LOG_DIR/polling_agents.log"
    if [[ -s "$LOG_DIR/polling_agents.log" ]]; then
        printWarning "Monitoring / polling / remote-management agents installed:"
        while read -r p; do
            yesno "  $p ($(dpkg-query -W -f='${binary:Summary}' "$p" 2>/dev/null)) - README says no polling tools. Purge it?" || continue
            systemctl disable --now "$p" >/dev/null 2>&1; unkeep "$p"; safe_purge "$p"
        done < "$LOG_DIR/polling_agents.log"
    else printStatus "No polling/monitoring agents (extended list)."; fi
    for f in /opt/* /usr/local/bin/* /usr/local/sbin/*; do
        [[ -e "$f" ]] || continue
        case "$f" in /opt/Cyber"Patriot"*|/opt/ccs*|*/ccsclient*|/usr/local/sbin/unminimize) continue ;; esac
        pkgOwned "$f" || echo "$f"
    done > "$LOG_DIR/non_apt_software.log"
    command -v snap >/dev/null && snap list 2>/dev/null | awk 'NR>1 && $1 !~ /^(core[0-9]*|snapd|bare|gtk-common-themes|gnome-[0-9-]+|firefox|chromium|snap-store|snapd-desktop-integration|firmware-updater|cups|thunderbird)$/{print "snap: " $1}' >> "$LOG_DIR/non_apt_software.log"
    command -v flatpak >/dev/null && flatpak list --app --columns=application 2>/dev/null | sed 's/^/flatpak: /' >> "$LOG_DIR/non_apt_software.log"
    for p in pip3 pip; do command -v $p >/dev/null || continue
        $p list 2>/dev/null | grep -iE '^(impacket|scapy|pwntools|sqlmap|crackmapexec|netexec|responder|mitmproxy|bloodhound|ldapdomaindump|pypykatz|hashid|paramiko-?expect|shodan|theharvester) ' | sed "s/^/$p: /"
    done >> "$LOG_DIR/non_apt_software.log"
    if [[ -s "$LOG_DIR/non_apt_software.log" ]]; then
        printWarning "Software NOT installed by apt (hand-copied tools, snaps, flatpaks, pip hacking libraries) - review:"
        sed 's/^/    /' "$LOG_DIR/non_apt_software.log"
        while read -r f; do
            case "$f" in
                snap:*)    yesno "  Remove snap ${f#snap: }?" && snap remove --purge "${f#snap: }" >/dev/null 2>&1 && printStatus "Removed snap ${f#snap: }" ;;
                flatpak:*) yesno "  Remove flatpak ${f#flatpak: }?" && flatpak uninstall -y "${f#flatpak: }" >/dev/null 2>&1 && printStatus "Removed flatpak ${f#flatpak: }" ;;
                pip*:*)    p=${f%%:*}; n=$(echo "${f#*: }" | awk '{print $1}'); yesno "  pip-uninstall hacking library $n?" && $p uninstall -y "$n" >/dev/null 2>&1 && printStatus "pip removed $n" ;;
                /*)        yesno "  $f is not from any package. Quarantine it to $BACKUP_DIR/quarantine/ (no = keep, e.g. a README program)?" &&
                               { mkdir -p "$BACKUP_DIR/quarantine"; mv -f -- "$f" "$BACKUP_DIR/quarantine/" && printStatus "Quarantined $f"; } ;;
            esac
        done < "$LOG_DIR/non_apt_software.log"
    fi

    # 16. Apache web root (Mint wiki image): directory listing, web shells, world-writable site files
    if [[ -d /etc/apache2 ]] && command -v apache2ctl >/dev/null 2>&1; then
        found=()
        while IFS= read -r f; do found+=("$f"); done < <(grep -rlisE '^[[:space:]]*Options[[:space:]].*(^|[[:space:]])\+?Indexes' /etc/apache2/apache2.conf /etc/apache2/sites-enabled/ /etc/apache2/conf-enabled/ 2>/dev/null; find /var/www -name .htaccess -exec grep -liE '^[[:space:]]*Options[[:space:]].*(^|[[:space:]])\+?Indexes' {} + 2>/dev/null)
        if [[ ${#found[@]} -gt 0 ]]; then
            printWarning "Directory listing (Options Indexes) is on in:"; printf '    %s\n' "${found[@]}"
            if yesno "Turn directory listing off there (Indexes -> -Indexes / removed), then test the Apache config?"; then
                for f in "${found[@]}"; do
                    backup_file "$f"; cp -a "$f" "$f.cp-pre"
                    awk '{
                        if (tolower($0) ~ /^[[:space:]]*options[[:space:]]/) {
                            match($0, /^[[:space:]]*/); ind = substr($0, 1, RLENGTH); n = split(substr($0, RLENGTH+1), t, /[[:space:]]+/)
                            signed = 1; for (i = 2; i <= n; i++) if (t[i] != "" && t[i] !~ /^[+-]/) signed = 0
                            out = t[1]; k = 0
                            for (i = 2; i <= n; i++) {
                                if (t[i] == "") continue
                                lt = tolower(t[i])
                                if (signed && lt == "+indexes") t[i] = "-Indexes"
                                else if (!signed && lt == "indexes") continue
                                out = out " " t[i]; k++
                            }
                            if (k == 0) out = out " None"
                            print ind out; next
                        }
                        print }' "$f.cp-pre" > "$f"
                done
                if apache2ctl configtest >/dev/null 2>&1; then
                    systemctl reload apache2 >/dev/null 2>&1; printStatus "Directory listing off; Apache reloaded."
                    for f in "${found[@]}"; do rm -f -- "$f.cp-pre"; done
                else
                    for f in "${found[@]}"; do mv -f -- "$f.cp-pre" "$f"; done
                    printError "Apache config test failed - files restored. apache2ctl configtest"
                fi
            fi
        else printStatus "No 'Options Indexes' in the Apache config or .htaccess files."; fi
        apache2ctl -M 2>/dev/null | grep -E 'autoindex|status_module|info_module|userdir' | sed 's/^/    still loaded:/'
    fi
    if [[ -d /var/www ]]; then
        grep -rlisE 'shell_exec|passthru|proc_open|popen\(|pcntl_exec|system\(\$_|exec\(\$_|eval\((base64_decode|gzinflate|str_rot13|\$_)|assert\(\$_|\$_(GET|POST|REQUEST|COOKIE)\[[^]]*\]\)\s*;|preg_replace\(.*/e' /var/www 2>/dev/null |
            grep -vE '/(vendor|node_modules|lib/pear)/' > "$LOG_DIR/web_shells.log"
        sort -u -o "$LOG_DIR/web_shells.log" "$LOG_DIR/web_shells.log"
        if [[ -s "$LOG_DIR/web_shells.log" ]]; then
            printWarning "Possible web shells in /var/www (do NOT remove the site's own files):"
            while IFS= read -r f; do
                echo "    $f"; grep -nE 'shell_exec|passthru|proc_open|system\(|exec\(|eval\(|assert\(' "$f" 2>/dev/null | head -3 | cut -c1-160 | sed 's/^/        /'
                yesno "  Quarantine $f ?" && { mkdir -p "$BACKUP_DIR/quarantine"; mv -f -- "$f" "$BACKUP_DIR/quarantine/" && printStatus "Quarantined $f"; }
            done < "$LOG_DIR/web_shells.log"
        else printStatus "No web-shell patterns in /var/www."; fi
        find /var/www -xdev \( -type f -o -type d \) -perm -0002 2>/dev/null > "$LOG_DIR/www_world_writable.log"
        if [[ -s "$LOG_DIR/www_world_writable.log" ]]; then
            printWarning "World-writable files/folders in /var/www:"; head -20 "$LOG_DIR/www_world_writable.log" | sed 's/^/    /'
            yesno "Remove world-write (chmod o-w) on all of them?" && xargs -d '\n' chmod o-w < "$LOG_DIR/www_world_writable.log" && printStatus "o-w applied in /var/www."
        fi
    fi
    printStatus "Round extras done. Logs: $LOG_DIR/{packages_by_date,packages_suspect,games_section,hidden_admins,disguised_files,creator_config_edits,kernels,polling_agents,non_apt_software,web_shells}.log"
}

# ---------------------------------------------------------------- app review (menu 26)
# Every app a user can open, where it came from, whether it shipped with the OS, and the RIGHT way to remove it:
#   apt package    -> terminal: apt purge            (Mint Software Manager / Synaptic show these too)
#   Snap           -> snap remove                    (Ubuntu "App Center" / "Ubuntu Software")
#   Flatpak        -> flatpak uninstall              (Mint Software Manager, Flathub)
#   AppImage / copied-in program -> no installer: delete its files (moved to quarantine here)
# Nothing is removed without asking; README-required and protected packages are never removed.
APP_FLAG_RE='game|p2p|torrent|filetransfer|remoteaccess|vnc|rdp|remmina|teamviewer|anydesk|hack|crack|sniff|nmap|wireshark|scanner|proxy|tor-browser|keylog|exploit|irc|chat|emulator|mediaserver|media server|miner|wallet|steam|discord'
APP_BASE_SNAPS='^(core[0-9]*|snapd|bare|gtk-common-themes|gnome-[0-9-]+|gnome-42-2204|gnome-46-2404|kf5-.*|mesa-.*|firefox|thunderbird|snap-store|snapd-desktop-integration|firmware-updater|desktop-security-center|prompting-client|cups)$'

app_base_list() {  # packages present when the OS was installed -> prints a file with one package name per line
    local out="$LOG_DIR/os_install_packages.txt" d
    if [[ -f /var/log/installer/initial-status.gz ]]; then
        zcat /var/log/installer/initial-status.gz | awk '/^Package: /{print $2}' | sort -u > "$out"
    elif [[ -f /var/log/installer/status ]]; then
        awk '/^Package: /{print $2}' /var/log/installer/status | sort -u > "$out"
    else   # no installer record: the first day in the dpkg file-list dates is the install day
        d=$(ls -l --time-style=+%Y-%m-%d /var/lib/dpkg/info/*.list 2>/dev/null | awk '{print $6}' | sort | head -1)
        ls -l --time-style=+%Y-%m-%d /var/lib/dpkg/info/*.list 2>/dev/null |
            awk -v d="$d" '$6==d {n=$7; sub(/.*\//,"",n); sub(/\.list$/,"",n); sub(/:.*/,"",n); print n}' | sort -u > "$out"
    fi
    echo "$out"
}
app_quarantine() {  # move a hand-installed program out of the way (it can be put back from $BACKUP_DIR/quarantine)
    local p="$1" q="$BACKUP_DIR/quarantine"
    case "$p" in /opt/Cyber"Patriot"*|*/ccs*|*ccsclient*|/|/usr|/usr/bin|/usr/local|/opt|/home|/home/*/) printError "Refusing to move $p"; return 1 ;; esac
    [[ "$p" == /* && -e "$p" ]] || { printWarning "Not a file on disk, nothing moved: $p"; return 0; }
    mkdir -p "$q" && mv "$p" "$q/$(echo "$p" | tr '/' '_').$(date +%s)" && printStatus "Moved $p to $q"
}

sec_app_review() {
    printSection "APP REVIEW: every app, where it came from, how to remove it"
    local base f h name cats execp src id how why tgt p2 seen=" " n i
    local -a A_NAME=() A_SRC=() A_ID=() A_HOW=() A_WHY=() A_FILE=()
    base=$(app_base_list)
    local dirs=(/usr/share/applications /usr/local/share/applications /var/lib/snapd/desktop/applications
                /var/lib/flatpak/exports/share/applications /opt)
    for h in /home/* /root; do dirs+=("$h/.local/share/applications" "$h/.local/share/flatpak/exports/share/applications" "$h/Desktop"); done

    # 1. Apps with a launcher (what shows in the menu / on the desktop)
    while IFS= read -r f; do
        grep -q '^\[Desktop Entry\]' "$f" 2>/dev/null || continue
        grep -qiE '^NoDisplay=true' "$f" && continue
        name=$(awk -F= '/^Name=/{print $2; exit}' "$f"); cats=$(awk -F= '/^Categories=/{print $2; exit}' "$f")
        # the real program: skip env, VAR=value, options, %U field codes and interpreters (sh, python, java...)
        execp=$(awk '/^Exec=/{sub(/^Exec=/,""); for (i = 1; i <= NF; i++) { t = $i; gsub(/"/, "", t)
                  if (t == "env" || t ~ /=/ || t ~ /^[-%]/ || t ~ /^(sh|bash|dash|python[0-9.]*|perl|java|wine|mono|gtk-launch|xdg-open|pkexec|sudo)$/) continue
                  print t; exit } exit }' "$f")
        why=""
        case "$f" in
            /var/lib/snapd/*) id=$(basename "$f" .desktop); id=${id%%_*}; src=snap
                              how="snap remove $id        (or Ubuntu App Center / Ubuntu Software)" ;;
            */flatpak/exports/*) id=$(basename "$f" .desktop); src=flatpak
                              how="flatpak uninstall $id        (or Software Manager)" ;;
            *)  if id=$(pkgOf "$f"); then
                    src=apt; how="sudo apt purge $id        (terminal)"
                    grep -qx "$id" "$base" || why+="added after the OS was installed; "
                elif [[ "$execp" == *.[Aa]pp[Ii]mage ]]; then
                    src=appimage; id="$execp"; how="no installer: delete $execp and the launcher $f"; why+="AppImage, not from any package; "
                else
                    tgt=$(command -v -- "$execp" 2>/dev/null || echo "$execp")
                    # a launcher for a hand-copied program must not be blamed on a core package (coreutils, bash...)
                    if [[ -n "$tgt" ]] && p2=$(pkgOf "$tgt") && ! dpkg-query -W -f='${Essential} ${Priority}' "$p2" 2>/dev/null | grep -qE '^yes|required|important'; then
                        src=apt; id="$p2"; how="sudo apt purge $id        (terminal)"
                        grep -qx "$id" "$base" || why+="added after the OS was installed; "
                    else
                        src=manual; id="${tgt:-$f}"
                        [[ "$id" == /opt/?*/* ]] && id=$(echo "$id" | cut -d/ -f1-3)      # a program copied into /opt: the whole folder
                        how="no installer: delete $id and the launcher $f"; why+="not from apt, snap or flatpak; "
                    fi
                fi ;;
        esac
        [[ "$seen" == *" $src:$id "* ]] && continue; seen+="$src:$id "
        n=$(printf '%s %s %s' "$name" "$cats" "$id" | grep -oiE "$APP_FLAG_RE" | head -1)
        [[ -n "$n" ]] && why+="looks like: $n; "
        A_NAME+=("${name:-$id}"); A_SRC+=("$src"); A_ID+=("$id"); A_HOW+=("$how"); A_WHY+=("$why"); A_FILE+=("$f")
    done < <(find "${dirs[@]}" -maxdepth 4 -name '*.desktop' -type f 2>/dev/null | sort -u)

    # 2. Snaps and Flatpaks with no launcher, AppImages anywhere, programs copied into /opt
    if command -v snap >/dev/null 2>&1; then
        while read -r id; do
            [[ -z "$id" || "$seen" == *" snap:$id "* ]] && continue; seen+="snap:$id "
            [[ "$id" =~ $APP_BASE_SNAPS ]] && continue
            A_NAME+=("$id"); A_SRC+=(snap); A_ID+=("$id"); A_HOW+=("snap remove $id        (or Ubuntu App Center)"); A_WHY+=("snap with no menu entry; "); A_FILE+=("")
        done < <(snap list 2>/dev/null | awk 'NR>1 {print $1}')
    fi
    if command -v flatpak >/dev/null 2>&1; then
        while read -r id; do
            [[ -z "$id" || "$seen" == *" flatpak:$id "* ]] && continue; seen+="flatpak:$id "
            A_NAME+=("$id"); A_SRC+=(flatpak); A_ID+=("$id"); A_HOW+=("flatpak uninstall $id        (or Software Manager)"); A_WHY+=("flatpak app; "); A_FILE+=("")
        done < <(flatpak list --app --columns=application 2>/dev/null)
    fi
    while IFS= read -r f; do
        [[ "$seen" == *" appimage:$f "* ]] && continue; seen+="appimage:$f "
        A_NAME+=("$(basename "$f")"); A_SRC+=(appimage); A_ID+=("$f"); A_HOW+=("no installer: delete $f"); A_WHY+=("AppImage, not from any package; "); A_FILE+=("")
    done < <(find /home /root /opt /usr/local -maxdepth 4 -type f -iname '*.appimage' 2>/dev/null)
    for f in /opt/*; do
        [[ -d "$f" ]] || continue
        case "$f" in /opt/Cyber"Patriot"*|/opt/ccs*|*ccsclient*) continue ;; esac
        dpkg -S "$f" >/dev/null 2>&1 && continue
        [[ "$seen" == *" manual:$f"* ]] && continue; seen+="manual:$f "
        A_NAME+=("$(basename "$f") (folder in /opt)"); A_SRC+=(manual); A_ID+=("$f"); A_HOW+=("no installer: delete the folder $f"); A_WHY+=("copied in by hand, no package owns it; "); A_FILE+=("")
    done

    # 3. Report: apps worth a look first, then a count of the plain OS apps (full list in the log)
    local rep="$LOG_DIR/app_review.txt" shown=0 osapps=0
    : > "$rep"
    echo -e "${YELLOW}Apps that might not be needed (check each against the README before removing):${NC}"
    for i in "${!A_NAME[@]}"; do
        printf '%3d) %-34s [%s] %s\n     remove: %s\n' "$((i+1))" "${A_NAME[$i]:0:34}" "${A_SRC[$i]}" "${A_WHY[$i]:-came with the OS}" "${A_HOW[$i]}" >> "$rep"
        if [[ -n "${A_WHY[$i]}" ]]; then
            printf '%3d) %-34s [%s] %s\n' "$((i+1))" "${A_NAME[$i]:0:34}" "${A_SRC[$i]}" "${A_WHY[$i]%; }"
            printf '       remove: %s\n' "${A_HOW[$i]}"
            shown=$((shown+1))
        else osapps=$((osapps+1)); fi
    done
    [[ $shown -eq 0 ]] && printStatus "Nothing stands out: every app came with the OS from a package."
    echo "  ($osapps more apps came with the OS - not listed here. Everything, with how to remove each: $rep)"
    echo "  Source key: [apt] = terminal (apt purge) | [snap] = App Center / snap remove | [flatpak] = Software Manager / flatpak uninstall | [appimage]/[manual] = no installer, delete the files"
    [[ ${#A_NAME[@]} -eq 0 ]] && return 0

    # 4. Remove the ones picked (each asked again; protected / README-required packages refused)
    local pick
    read -r -p "Numbers to REMOVE (space-separated, blank = none; numbers from the log file work too): " pick </dev/tty
    for n in $pick; do
        [[ "$n" =~ ^[0-9]+$ ]] && (( n >= 1 && n <= ${#A_NAME[@]} )) || { printWarning "Skipping '$n' (not a number in the list)"; continue; }
        i=$((n-1)); src=${A_SRC[$i]}; id=${A_ID[$i]}
        if [[ $src == apt ]] && { inArray "$id" "${KEEP_PKGS[@]}" || inArray "$id" "${REQ_PKGS[@]}"; }; then
            printError "${A_NAME[$i]} ($id) is protected or README-required - not removing."; continue
        fi
        yesno "Remove ${A_NAME[$i]} [$src] ($id)?" || continue
        case "$src" in
            apt)      safe_purge "$id" && printStatus "Removed $id" ;;
            snap)     snap remove --purge "$id" >/dev/null 2>&1 && printStatus "Removed snap $id" || printError "snap remove $id failed" ;;
            flatpak)  if flatpak uninstall -y --noninteractive "$id" >/dev/null 2>&1; then printStatus "Removed flatpak $id"
                      else
                          for h in $(humanUsers); do sudo -u "$h" flatpak uninstall --user -y --noninteractive "$id" >/dev/null 2>&1 && printStatus "Removed $h's flatpak $id"; done
                      fi ;;
            appimage|manual)
                      app_quarantine "$id"
                      [[ -n "${A_FILE[$i]}" && "${A_FILE[$i]}" != "$id" ]] && app_quarantine "${A_FILE[$i]}" ;;
        esac
    done
}

run_all() {
    sec_backups
    sec_inventory            # snapshots of packages/services/processes BEFORE anything is changed
    sec_backdoor_report      # snapshot of ports/cron/keys BEFORE anything is changed
    sec_apt
    sec_users
    sec_groups
    sec_password_policy
    sec_reset_passwords
    sec_kernel
    sec_services
    sec_sudo_pam
    sec_misc
    sec_audit
    sec_cis
    sec_browsers
    sec_default_browser
    sec_gnome
    sec_backdoor_fix         # before software purge so the owning package of a backdoor binary can still be found
    sec_prohibited_software
    sec_prohibited_files
    sec_updates
    sec_ensure_ssh
    sec_round_extras         # 12/12 round lessons (XDMCP, extra services, kernels, creator packages, Postfix TLS...)
    sec_app_review           # every app: where it came from, OS or added later, how to remove it (asks)
    sec_verify
}

# ================================================================
# START
# ================================================================
clear
if ! grep -qE '^ID=linuxmint' /etc/os-release 2>/dev/null || ! grep -qE '^VERSION_ID="21' /etc/os-release; then
    echo -e "${YELLOW}This does not look like Linux Mint 21.${NC}"
    yesno "Continue anyway?" || exit 1
fi
echo -e "${RED}CRITICAL: Read the README and answer ALL forensics questions FIRST.${NC}"
echo "Also note authorized users/admins/groups, required services, required software (e.g. the default browser) and the approved firewall (UFW)."
while true; do
    read -r -p "Have you completed ALL forensics questions? (yes / no / helper): " ans </dev/tty
    case "${ans,,}" in
        yes|y)    break ;;
        helper|h) sec_forensics ;;
        *)        echo "Do forensics first. Exiting."; exit 1 ;;
    esac
done
printTime "Started; forensics confirmed."

# Packages that must survive everything below
# (perl / python3 removal is a scored penalty in the Ubuntu key and breaks the OS)
for p in openssh-server firefox-esr firefox chromium thunderbird libreoffice-core gimp perl perl-base python3; do
    isInstalled "$p" && KEEP_PKGS+=("$p")
done
keepPkgsManual
if yesno "Load the AFA Mint 21 engineering-wiki README preset (its users, Apache only, wiki.arcfoundry.local, Chromium default, UFW, LightDM, no root login)?"; then
    load_preset_afa
    require_pkgs apache2 chromium ufw
fi
ask_required_pkgs

while true; do
    echo -e "\n${BLUE}========== SEMIFINALS CP19 Linux Mint 21 ==========${NC}"
    cat <<'MENU'
   1) Backups                          11) Updates + automatic updates
   2) APT sources / signature checks   12) Misc hardening (perms, banner, umask)
   3) Users + admin membership         13) Auditing and logging (auditd/rsyslog)
   4) Group membership (README groups) 14) sudo / su / root account
   5) Password policy + lockout        15) Desktop lock (Cinnamon/MATE)  
   6) Reset passwords                  16) Backdoor REPORT (read-only)
   7) Kernel + network (sysctl)        17) Backdoor REMEDIATION (quarantine)
   8) Firewall + services              18) Make sure SSH is alive
   9) Prohibited software              19) Scoring verification
  10) Prohibited files / media         20) Forensics helper (read-only)
  21) Inventory logs (read-only)       22) CIS benchmark extras
  23) Browsers + LibreOffice security  24) Default web browser (README)
  25) 12/12 round lessons (extra checks: XDMCP, kernels, creator packages, hidden admins, Postfix TLS)
  26) App review: every app, where it came from, how to remove it (apt / snap / flatpak / by hand)
  A) Run everything in recommended order
  Q) Quit
MENU
    read -r -p "Choice: " choice </dev/tty
    case "${choice,,}" in
        1) sec_backups ;;            2) sec_apt ;;                3) sec_users ;;
        4) sec_groups ;;             5) sec_password_policy ;;    6) sec_reset_passwords ;;
        7) sec_kernel ;;             8) sec_services ;;           9) sec_prohibited_software ;;
        10) sec_prohibited_files ;;  11) sec_updates ;;           12) sec_misc ;;
        13) sec_audit ;;             14) sec_sudo_pam ;;          15) sec_gnome ;;
        16) sec_backdoor_report ;;   17) sec_backdoor_fix ;;      18) sec_ensure_ssh ;;
        19) sec_verify ;;            20) sec_forensics ;;         21) sec_inventory ;;
        22) sec_cis ;;               23) sec_browsers ;;          24) sec_default_browser ;;
        25) sec_round_extras ;;      26) sec_app_review ;;
        a) run_all ;;
        q) break ;;
        *) echo "Unknown choice." ;;
    esac
done

rm -f "$SSHD_BLOCK"
chown -R "$REAL_USER":"$REAL_USER" "$OUT" 2>/dev/null
echo "Done. Log: $LOGFILE"
