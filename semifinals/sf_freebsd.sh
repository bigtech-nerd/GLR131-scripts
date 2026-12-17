#!/bin/sh
# CP19 FreeBSD hardening script - MENU DRIVEN (FreeBSD 13 / 14)
# SEMIFINALS SET (built 2026-12-17): includes the 12/12 state round lessons, the lockdown pre-check and the answer-key fixes.
# Run as root:  sh sf_freebsd.sh      (or: su -  then  sh sf_freebsd.sh)
#
# Plain POSIX sh on purpose: FreeBSD has no bash in the base system.
# Every section is its own menu item. A runs them all in the recommended order. Destructive steps ask first and are
# logged; files that look like backdoors are QUARANTINED (moved), never deleted.
#
# FreeBSD differences handled here (see freebsd/FreeBSD-primer.md):
#  - services live in /etc/rc.conf (sysrc / service), not systemd
#  - users: pw; admins are members of group wheel (su is limited to wheel; sudo, if installed, uses %wheel)
#  - packages: pkg; base system updates: freebsd-update; vulnerable packages: pkg audit
#  - firewall: pf or ipfw (asked); ASLR is OFF by default on 13/14 and is turned on here
#  - "toor" is a standard second UID-0 account: it is kept but its password is disabled
#  - BSD sed needs  -i ''  so files are edited through a temp copy instead

RED=$(printf '\033[0;31m'); GREEN=$(printf '\033[0;32m'); YELLOW=$(printf '\033[1;33m'); BLUE=$(printf '\033[0;34m'); NC=$(printf '\033[0m')

if [ "$(id -u)" -ne 0 ]; then printf '%sRun as root: su -  then  sh %s%s\n' "$RED" "$0" "$NC"; exit 1; fi

REAL_USER="${SUDO_USER:-${DOAS_USER:-root}}"
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
[ -d "$REAL_HOME" ] || REAL_HOME=/root
OUT="$REAL_HOME/Desktop"; [ -d "$OUT" ] || OUT="$REAL_HOME"
STAMP=$(date +%Y%m%d_%H%M%S)
LOGFILE="$OUT/Security_Script_$STAMP.log"
BACKUP_DIR="$OUT/backups"; LOG_DIR="$OUT/logs"; QDIR="$BACKUP_DIR/quarantine"
mkdir -p "$BACKUP_DIR" "$LOG_DIR" "$QDIR"
SELF=$(realpath "$0" 2>/dev/null || echo "$0")

AUTH_USERS=""; AUTH_ADMINS=""; USERS_ASKED=0; NEW_USERS=""; SERVICES_ASKED=0
KEEP_SSH=yes; KEEP_HTTP=no; KEEP_DB=no; KEEP_SAMBA=no; KEEP_FTP=no; FTP_MODE=local; KEEP_MAIL=no; KEEP_PRINT=no; KEEP_NFS=no
FW=pf
KEEP_PKGS="pkg sudo doas openssh-portable firefox firefox-esr chromium libreoffice perl5 python3 python311 python39 bash xorg"

# ---------------------------------------------------------------- helpers
log()   { printf '%s %s\n' "$(date +%H:%M:%S)" "$1" >> "$LOGFILE"; }
step()  { printf '\n%s======== %s ========%s\n' "$BLUE" "$1" "$NC"; log "SECTION: $1"; }
ok()    { printf '%s[+]%s %s\n' "$GREEN" "$NC" "$1"; log "$1"; }
warn()  { printf '%s[!]%s %s\n' "$YELLOW" "$NC" "$1"; log "WARNING: $1"; }
err()   { printf '%s[-]%s %s\n' "$RED" "$NC" "$1"; log "ERROR: $1"; }
# read from the terminal, so it also works inside "while read" loops
ask()   { printf '%s ' "$1"; read -r REPLY </dev/tty; }
yesno() { printf '%s (yes/no): ' "$1"; read -r _a </dev/tty; case "$_a" in [Yy]|[Yy][Ee][Ss]) return 0 ;; *) return 1 ;; esac; }
inlist() { _n="$1"; shift; for _e in "$@"; do [ "$_e" = "$_n" ] && return 0; done; return 1; }   # inlist word $LIST (list unquoted)
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
backup_file() { [ -e "$1" ] && cp -p "$1" "$BACKUP_DIR/$(basename "$1").$(date +%H%M%S).bak" 2>/dev/null; return 0; }
# edit a file with a sed -E expression through a temp copy (BSD sed -i differs from GNU; this keeps owner and mode)
edit() { _f="$2"; [ -f "$_f" ] || return 1; _t=$(mktemp); sed -E "$1" "$_f" > "$_t" && cat "$_t" > "$_f"; rm -f "$_t"; }
# insert a line after / before the first line matching an ERE (awk: BSD sed cannot put \n in a replacement)
# Pattern and text both go through the environment: "awk -v" turns \[ into [ (breaking ^\[global\]) and some awks
# reject a new line in a -v value. In the text, \n becomes a new line, \t a tab and \\ a single backslash.
_INS_AWK='BEGIN{re=ENVIRON["INS_RE"]; txt=ENVIRON["INS_TXT"]; gsub(/\\\\/, "\001", txt); gsub(/\\n/, "\n", txt); gsub(/\\t/, "\t", txt); gsub(/\001/, "\\", txt)}'
ins_after()  { _t=$(mktemp); INS_RE="$1" INS_TXT="$2" awk "$_INS_AWK"' {print} !d && $0 ~ re {print txt; d=1}' "$3" > "$_t" && cat "$_t" > "$3"; rm -f "$_t"; }
ins_before() { _t=$(mktemp); INS_RE="$1" INS_TXT="$2" awk "$_INS_AWK"' !d && $0 ~ re {print txt; d=1} {print}' "$3" > "$_t" && cat "$_t" > "$3"; rm -f "$_t"; }
# key=value / key value style config files: replace every old copy of the key, then append the wanted one
set_kv() { _f="$1"; _k="$2"; _v="$3"; _sep="${4:- = }"; [ -f "$_f" ] || : > "$_f"
           edit "/^[[:space:]]*#?[[:space:]]*${_k}[[:space:]]*(=|[[:space:]])/d" "$_f"; printf '%s%s%s\n' "$_k" "$_sep" "$_v" >> "$_f"; }
pkg_installed() { pkg info -e "$1" 2>/dev/null; }
pkg_owned()     { pkg which -q "$1" >/dev/null 2>&1; }
is_base_file()  { case "$1" in /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/lib/*|/usr/lib/*|/libexec/*|/rescue/*) return 0 ;; esac; return 1; }
human_users()   { awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd; }
svc_off() { # svc_off name [rcvar]  -> stop now and keep it off at boot
    _rv="${2:-${1}_enable}"
    service "$1" onestop >/dev/null 2>&1
    sysrc -q "$_rv=NO" >/dev/null 2>&1
    ok "Service $1 stopped and disabled ($_rv=NO)"
}
svc_on() { sysrc -q "${2:-${1}_enable}=YES" >/dev/null 2>&1; service "$1" restart >/dev/null 2>&1 || service "$1" start >/dev/null 2>&1; }
quarantine() {
    _q="$1"; [ -e "$_q" ] || return 1
    [ "$(realpath "$_q" 2>/dev/null)" = "$SELF" ] && return 1
    case "$_q" in *ccs*|*CCS*) return 1 ;; esac           # never touch the scoring client
    _dest="$QDIR/$(echo "$_q" | tr '/' '_').$(date +%s)"
    if mv "$_q" "$_dest" 2>/dev/null; then chmod 600 "$_dest"; echo "QUARANTINED $_q -> $_dest" >> "$LOG_DIR/quarantine.log"; ok "Quarantined: $_q"; fi
}
# never offer for deletion: the README (it lists passwords), forensics questions, the scoring client, this script,
# and the script's own logs and backups
_SCOREDIR=$(printf '%s%s%s' Cyb er Patriot)
protected_file() {
    case "$1" in "$SELF"|"$LOGFILE"|"$BACKUP_DIR"/*|"$LOG_DIR"/*|*"/$_SCOREDIR/"*|*/CP19/*|*ccs*|*CCS*) return 0 ;; esac
    case "$(lower "${1##*/}")" in *readme*|*forensic*|*scoring*report*) return 0 ;; esac
    return 1
}
# pkg delete with a dry run first: refuse if it would take out a protected package, ask if it takes out anything extra
safe_pkg_delete() {
    _want=""; for _p in "$@"; do pkg_installed "$_p" && _want="$_want $_p"; done
    [ -z "$_want" ] && return 0
    _gone=$(pkg delete -n -y $_want 2>/dev/null | awk '/to be REMOVED/{f=1;next} f&&NF{print $1} /^$/{if(f)exit}' | sed 's/-[0-9][^-]*$//')
    for _p in $_gone; do
        if inlist "$_p" $KEEP_PKGS; then err "Removing$_want would also remove protected package $_p - NOT removing."; return 1; fi
    done
    _extra=""; for _p in $_gone; do inlist "$_p" $_want || _extra="$_extra $_p"; done
    if [ -n "$_extra" ]; then
        warn "Removing$_want would ALSO remove:$_extra"
        yesno "Remove those too? (no = skip; say no if any is README-required)" || { warn "Skipped:$_want"; return 1; }
    fi
    pkg delete -y $_want >/dev/null 2>&1 && ok "Removed packages:$_want"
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
    if [ "$USERS_ASKED" -eq 1 ]; then
        echo "Standard users : $AUTH_USERS"; echo "Admins         : $AUTH_ADMINS"
        yesno "Re-enter the lists?" || return 0
    fi
    if readme_users; then
        printf '\n%sFound in the README (%s):%s\n' "$YELLOW" "$RM_FILE" "$NC"
        echo "  Admins         : $RM_ADMINS"
        echo "  Standard users : $RM_USERS"
        if yesno "Use these lists? (no = type them yourself; check the spelling against the README)"; then
            AUTH_ADMINS="$RM_ADMINS"; AUTH_USERS="$RM_USERS"; USERS_ASKED=1
            warn "Users the README says to CREATE are already in these lists; anyone missing will be created."
            return 0
        fi
    fi
    printf '\n%sEnter STANDARD authorized usernames from README (space-separated):%s\n' "$YELLOW" "$NC"; read -r AUTH_USERS </dev/tty
    printf '%sEnter ADMIN usernames from README (include any admin you must CREATE):%s\n' "$YELLOW" "$NC"; read -r AUTH_ADMINS </dev/tty
    USERS_ASKED=1
}

ask_services() {
    [ "$SERVICES_ASKED" -eq 1 ] && return 0
    printf '%sAnswer per README (SSH is usually CRITICAL - only remove it if the README says it is not needed):%s\n' "$YELLOW" "$NC"
    ask "Keep the SSH server? (YES/no) [default yes]:"; case "$(lower "$REPLY")" in n|no) KEEP_SSH=no ;; *) KEEP_SSH=yes ;; esac
    yesno "Keep a web server (Apache/nginx)?"       && KEEP_HTTP=yes  || KEEP_HTTP=no
    yesno "Keep MySQL/MariaDB/PostgreSQL?"          && KEEP_DB=yes    || KEEP_DB=no
    yesno "Keep Samba (Windows file sharing)?"      && KEEP_SAMBA=yes || KEEP_SAMBA=no
    yesno "Keep FTP?"                               && KEEP_FTP=yes   || KEEP_FTP=no
    if [ "$KEEP_FTP" = yes ]; then
        ask "How does the README say FTP is used? (L)ocal user accounts [default] / (A)nonymous only / (B)oth:"
        case "$(lower "$REPLY")" in a|anon|anonymous) FTP_MODE=anon ;; b|both) FTP_MODE=both ;; *) FTP_MODE=local ;; esac
    fi
    yesno "Keep a mail server (sendmail/postfix/dovecot)?" && KEEP_MAIL=yes || KEEP_MAIL=no
    yesno "Keep printing (CUPS)?"                   && KEEP_PRINT=yes || KEEP_PRINT=no
    yesno "Keep NFS file sharing?"                  && KEEP_NFS=yes   || KEEP_NFS=no
    ask "Which firewall does the README want? (P)F [default] / (I)PFW:"; case "$(lower "$REPLY")" in i|ipfw) FW=ipfw ;; *) FW=pf ;; esac
    SERVICES_ASKED=1
}

# ================================================================ sections
sec_backups() {
    step "BACKUPS"
    for f in /etc/master.passwd /etc/group /etc/rc.conf /etc/sysctl.conf /etc/login.conf /etc/ssh/sshd_config /etc/pf.conf \
             /etc/pam.d/passwd /etc/pam.d/su /etc/pam.d/sshd /etc/crontab /etc/hosts /etc/ttys /etc/inetd.conf /etc/rc.local \
             /boot/loader.conf /usr/local/etc/sudoers /usr/local/etc/doas.conf /etc/periodic.conf /usr/local/etc/vsftpd.conf \
             /usr/local/etc/smb4.conf /etc/exports; do backup_file "$f"; done
    cp -Rp /var/cron/tabs "$BACKUP_DIR/cron_tabs.orig" 2>/dev/null
    cp -Rp /usr/local/etc/rc.d "$BACKUP_DIR/local_rc.d.orig" 2>/dev/null
    ok "Backups saved to $BACKUP_DIR"
}

sec_users() {
    step "USER AUDITING"
    # Extra UID 0 accounts (toor is standard on FreeBSD: kept, but its password is disabled)
    for z in $(awk -F: '$3==0 {print $1}' /etc/passwd); do
        case "$z" in
            root) ;;
            toor) pw usermod toor -h - 2>/dev/null; ok "toor (FreeBSD's spare UID-0 account) kept, password login disabled." ;;
            *) err "Hidden root-equivalent account '$z' (UID 0)."
               if yesno "DELETE $z?"; then pw userdel "$z" 2>/dev/null && ok "Deleted UID-0 account $z"
               else pw lock "$z" 2>/dev/null; warn "$z locked - give it a normal UID by hand if the README needs it."; fi ;;
        esac
    done
    # Empty password fields (master.passwd holds the hashes on FreeBSD)
    for e in $(awk -F: '$2=="" {print $1}' /etc/master.passwd); do
        [ "$e" = "$REAL_USER" ] && { warn "$e (you) has a blank password - set one in 'Reset passwords'."; continue; }
        pw lock "$e" 2>/dev/null && ok "Locked blank-password account: $e"
    done
    # system accounts (UID 1-999) normally have nologin; uucp's uucico "shell" is FreeBSD's default
    awk -F: '$3>0 && $3<1000 && $7!~/(nologin|false|uucico)/ {print $1":"$7}' /etc/passwd | grep -vE '^(toor):' > "$LOG_DIR/system_accounts_with_shell.log"
    while IFS=: read -r sa ssh; do
        [ -n "$sa" ] || continue
        warn "System account '$sa' can log in (shell: ${ssh:-/bin/sh})."
        yesno "Set $sa's shell to nologin? (no if the README says $sa is a real login)" && pw usermod "$sa" -s /usr/sbin/nologin && ok "$sa -> /usr/sbin/nologin"
    done < "$LOG_DIR/system_accounts_with_shell.log"

    collect_users
    [ -z "$AUTH_USERS$AUTH_ADMINS" ] && { warn "No authorized users entered - skipping account changes."; return; }
    ALL="$AUTH_USERS $AUTH_ADMINS"
    for u in $ALL; do
        if ! id "$u" >/dev/null 2>&1; then
            pw useradd "$u" -m -s /bin/sh -c "$u" && { NEW_USERS="$NEW_USERS $u"; ok "Created missing user: $u"; }
        fi
    done
    for u in $(human_users); do
        if [ "$u" = "$REAL_USER" ] && ! inlist "$u" $ALL; then warn "Current user $u is not in your lists - leaving untouched."; continue; fi
        if ! inlist "$u" $ALL; then
            printf '%sUnauthorized user: %s%s\n' "$RED" "$u" "$NC"
            if yesno "Delete $u and their home directory?"; then
                pkill -KILL -U "$u" 2>/dev/null; crontab -r -u "$u" 2>/dev/null
                pw userdel "$u" -r 2>/dev/null && ok "Deleted: $u" || warn "Could not delete $u - check by hand."
            fi
        elif inlist "$u" $AUTH_ADMINS; then
            pw groupmod wheel -m "$u" 2>/dev/null; ok "$u -> administrator (group wheel)"
        else
            for g in wheel operator admin sudo; do
                id -Gn "$u" | tr ' ' '\n' | grep -qx "$g" && pw groupmod "$g" -d "$u" 2>/dev/null
            done
            ok "$u -> standard user (wheel/operator removed)"
        fi
    done
    # anyone else in wheel who is not an admin
    for u in $(getent group wheel | cut -d: -f4 | tr ',' ' '); do
        [ "$u" = root ] || [ "$u" = "$REAL_USER" ] && continue
        inlist "$u" $AUTH_ADMINS || { pw groupmod wheel -d "$u" 2>/dev/null && ok "Removed $u from wheel"; }
    done
    getent group wheel operator > "$LOG_DIR/admin_groups.log"; cat "$LOG_DIR/admin_groups.log"
}

sec_groups() {
    step "GROUPS (README: create group X / add users to X)"
    while :; do
        ask "Group name (blank = done):"; g="$REPLY"; [ -z "$g" ] && break
        if ! getent group "$g" >/dev/null; then yesno "Group $g does not exist. Create it?" || continue; pw groupadd "$g" && ok "Created group $g"; fi
        echo "Members now: $(getent group "$g" | cut -d: -f4)"
        ask "Users to ADD to $g (space-separated, blank = none):"; for m in $REPLY; do pw groupmod "$g" -m "$m" && ok "Added $m to $g"; done
        ask "Users to REMOVE from $g (blank = none):";            for m in $REPLY; do pw groupmod "$g" -d "$m" && ok "Removed $m from $g"; done
    done
}

sec_password_policy() {
    step "PASSWORD POLICY"
    # login.conf default class: SHA-512 hashes, 90-day expiry with 14-day warning, umask 027
    backup_file /etc/login.conf
    edit 's/:passwd_format=[a-z0-9]+:/:passwd_format=sha512:/' /etc/login.conf
    # only the default class's umask (the first umask= after "default:")
    _t=$(mktemp); awk '/^default:/{d=1} d && !u && /:umask=[0-9]+:/ {sub(/:umask=[0-9]+:/, ":umask=027:"); u=1} {print}' /etc/login.conf > "$_t" && cat "$_t" > /etc/login.conf; rm -f "$_t"
    edit '/:(passwordtime|warnpassword)=/d' /etc/login.conf
    # login.conf entries are one long line continued with "\": add the two capabilities right after "default:\"
    ins_after '^default:' '\t:passwordtime=90d:\\\n\t:warnpassword=14d:\\' /etc/login.conf
    cap_mkdb /etc/login.conf && ok "login.conf: sha512, password expires after 90 days (warn 14), umask 027 (cap_mkdb done)."
    # Strength: pam_passwdqc - 14+ characters using 3 or 4 character classes, no dictionary-like/similar passwords
    backup_file /etc/pam.d/passwd
    edit '/pam_passwdqc\.so/d' /etc/pam.d/passwd
    ins_before '^password[[:space:]]+required[[:space:]]+pam_unix\.so' 'password\trequisite\tpam_passwdqc.so\tmin=disabled,disabled,disabled,14,14 similar=deny retry=3 enforce=everyone' /etc/pam.d/passwd
    grep -q pam_passwdqc /etc/pam.d/passwd && ok "pam_passwdqc: 14+ characters, 3-4 character classes, enforced for everyone." || warn "Could not add pam_passwdqc to /etc/pam.d/passwd - edit it by hand."
    # nullok lets accounts with a blank password log in (FreeBSD ships it in /etc/pam.d/system)
    for f in /etc/pam.d/system /etc/pam.d/sshd /etc/pam.d/other /etc/pam.d/login; do
        [ -f "$f" ] && grep -q 'nullok' "$f" || continue
        backup_file "$f"; edit 's/[[:space:]]+nullok([[:space:]]|$)/\1/g' "$f"; ok "Removed nullok (blank-password logins) from $f"
    done
    # Existing human users: expire 90 days from now so the maximum age applies today
    for u in $(human_users); do pw usermod "$u" -p +90d 2>/dev/null; done
    ok "Maximum password age applied to all human users."
    warn "FreeBSD has no account-lockout PAM module: SSH brute force is blocked with blacklistd + MaxAuthTries (Services step)."
}

sec_reset_passwords() {
    step "RESET PASSWORDS"
    collect_users
    ALL="$AUTH_USERS $AUTH_ADMINS"; [ -z "$(echo $ALL)" ] && { warn "No users entered."; return; }
    echo "Authorized users: $ALL"
    ask "Reset which users? (blank = ALL authorized, 'skip' = none, or names):"; t="$REPLY"
    [ "$t" = skip ] && return 0; [ -z "$t" ] && t="$ALL"
    stty -echo 2>/dev/null; ask "New password (14+ chars, upper/lower/digit/symbol):"; p1="$REPLY"; echo
    ask "Confirm password:"; p2="$REPLY"; echo; stty echo 2>/dev/null
    [ -z "$p1" ] && { warn "Skipped - new users have NO password set!"; return; }
    [ "$p1" != "$p2" ] && { err "Passwords did not match."; return; }
    for u in $t; do
        id "$u" >/dev/null 2>&1 || { warn "No such user: $u"; continue; }
        printf '%s\n' "$p1" | pw usermod "$u" -h 0 && { pw usermod "$u" -p +90d 2>/dev/null; ok "Password set: $u"; }
    done
    for u in $NEW_USERS; do pw usermod "$u" -p 1 2>/dev/null && ok "$u must change password at next login."; done
    inlist "$REAL_USER" $t && warn "$REAL_USER now uses the new password."
    unset p1 p2
    # root stays unlocked on FreeBSD (su needs its password), so a weak root password is a scored item
    if yesno "Also give root a new strong password (typed separately; WRITE IT DOWN)?"; then
        stty -echo 2>/dev/null; ask "New root password:"; r1="$REPLY"; echo; ask "Confirm:"; r2="$REPLY"; echo; stty echo 2>/dev/null
        if [ -n "$r1" ] && [ "$r1" = "$r2" ]; then printf '%s\n' "$r1" | pw usermod root -h 0 && ok "root password changed."
        else err "root password NOT changed (blank or did not match)."; fi
        unset r1 r2
    fi
}

sec_kernel() {
    step "KERNEL AND NETWORK (sysctl)"
    backup_file /etc/sysctl.conf; touch /etc/sysctl.conf
    for kv in \
        kern.elf64.aslr.enable=1 kern.elf32.aslr.enable=1 kern.elf64.aslr.pie_enable=1 \
        security.bsd.see_other_uids=0 security.bsd.see_other_gids=0 security.bsd.see_jail_proc=0 \
        security.bsd.unprivileged_read_msgbuf=0 security.bsd.unprivileged_proc_debug=0 \
        security.bsd.hardlink_check_uid=1 security.bsd.hardlink_check_gid=1 kern.randompid=1 \
        net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0 net.inet.ip.redirect=0 net.inet6.ip6.redirect=0 \
        net.inet.icmp.drop_redirect=1 net.inet6.icmp6.rediraccept=0 net.inet.ip.sourceroute=0 net.inet.ip.accept_sourceroute=0 \
        net.inet.tcp.syncookies=1 net.inet.tcp.blackhole=2 net.inet.udp.blackhole=1 net.inet.ip.random_id=1 \
        net.inet.tcp.drop_synfin=1 net.inet.icmp.bmcastecho=0 kern.coredump=0; do
        k="${kv%%=*}"
        edit "/^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=/d" /etc/sysctl.conf
        echo "$kv" >> /etc/sysctl.conf
        sysctl "$kv" >/dev/null 2>&1
    done
    # rc.conf companions
    sysrc -q clear_tmp_enable=YES dumpdev=NO icmp_drop_redirect=YES tcp_drop_synfin=YES >/dev/null 2>&1
    ok "sysctl hardened (ASLR=$(sysctl -n kern.elf64.aslr.enable 2>/dev/null), IP forwarding off, SYN cookies on, other users' processes hidden)."
}

sec_firewall() {
    step "FIREWALL ($FW)"
    ask_services
    tcp="22"; [ "$KEEP_SSH" = no ] && tcp=""
    [ "$KEEP_HTTP" = yes ]  && tcp="$tcp 80 443"
    [ "$KEEP_FTP" = yes ]   && tcp="$tcp 21"
    [ "$KEEP_SAMBA" = yes ] && tcp="$tcp 139 445"
    [ "$KEEP_MAIL" = yes ]  && tcp="$tcp 25 587 110 143 993 995"
    [ "$KEEP_NFS" = yes ]   && tcp="$tcp 111 2049"
    tcp=$(echo $tcp)
    if [ "$FW" = pf ]; then
        backup_file /etc/pf.conf
        {
            echo "# CP19 pf ruleset: block everything inbound except the services the README needs"
            [ -n "$tcp" ] && echo "tcp_services = \"{ $(echo "$tcp" | tr ' ' ',') }\""
            echo "set skip on lo"
            echo "scrub in all"
            echo "block in log all"
            echo "pass out all keep state"
            echo "pass in inet proto icmp icmp-type echoreq keep state"
            [ -n "$tcp" ] && echo "pass in proto tcp to port \$tcp_services flags any keep state"
            [ "$KEEP_SAMBA" = yes ] && echo "pass in proto udp to port { 137, 138 } keep state"
            [ "$KEEP_NFS" = yes ]   && echo "pass in proto udp to port { 111, 2049 } keep state"
        } > /etc/pf.conf.new
        if pfctl -nf /etc/pf.conf.new 2>"$LOG_DIR/pf_check.log"; then
            mv /etc/pf.conf.new /etc/pf.conf; chmod 600 /etc/pf.conf
            kldload -n pf 2>/dev/null
            sysrc -q pf_enable=YES pflog_enable=YES >/dev/null
            service pf restart >/dev/null 2>&1 || service pf start >/dev/null 2>&1
            service pflog start >/dev/null 2>&1
            sysrc -q firewall_enable=NO >/dev/null      # one firewall at a time
            pfctl -si 2>/dev/null | grep -q 'Status: Enabled' && ok "pf enabled. Open TCP ports: ${tcp:-none}" || err "pf did not start - check: service pf status"
        else
            rm -f /etc/pf.conf.new; err "pf rejected the ruleset (see $LOG_DIR/pf_check.log) - firewall NOT changed."
        fi
    else
        ports=""; for p in $tcp; do ports="$ports $p/tcp"; done
        sysrc -q firewall_enable=YES firewall_type=workstation firewall_myservices="$(echo $ports)" firewall_allowservices=any firewall_logdeny=YES >/dev/null
        sysrc -q pf_enable=NO >/dev/null
        service ipfw start >/dev/null 2>&1 || service ipfw restart >/dev/null 2>&1
        ipfw list >/dev/null 2>&1 && ok "ipfw enabled (workstation profile). Open TCP ports: ${tcp:-none}" || err "ipfw did not start - check: service ipfw status"
    fi
}

sec_services() {
    step "SERVICES"
    ask_services
    service -e > "$LOG_DIR/enabled_services_before.log" 2>/dev/null
    sockstat -46l > "$LOG_DIR/listening_before.log" 2>/dev/null
    # --- SSH ---
    if [ "$KEEP_SSH" = yes ]; then
        f=/etc/ssh/sshd_config; backup_file "$f"; cp -p "$f" /tmp/sshd_config.pre
        for kv in "PermitRootLogin no" "PermitEmptyPasswords no" "X11Forwarding no" "MaxAuthTries 4" "LoginGraceTime 60" \
                  "ClientAliveInterval 300" "ClientAliveCountMax 2" "PermitUserEnvironment no" "HostbasedAuthentication no" \
                  "IgnoreRhosts yes" "UseBlacklist yes" "AllowTcpForwarding no" "Banner /etc/issue"; do
            k="${kv%% *}"; edit "/^[[:space:]]*#?[[:space:]]*${k}[[:space:]]/d" "$f"; echo "$kv" >> "$f"
        done
        [ -s /etc/issue ] || echo "Authorized use only. Activity may be monitored and reported." > /etc/issue
        if sshd -t 2>"$LOG_DIR/sshd_test.log"; then
            # strong crypto only, as its own pass: if this sshd rejects a name, only these lines are undone
            cp -p "$f" /tmp/sshd_config.base
            for kv in "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr" \
                      "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256" \
                      "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256"; do
                k="${kv%% *}"; edit "/^[[:space:]]*#?[[:space:]]*${k}[[:space:]]/d" "$f"; echo "$kv" >> "$f"
            done
            if sshd -t 2>>"$LOG_DIR/sshd_test.log"; then ok "SSH: strong Ciphers/MACs/KexAlgorithms only (no CBC, 3DES, SHA-1)."
            else cp -p /tmp/sshd_config.base "$f"; warn "sshd rejected the strong-crypto lines - kept the rest of the SSH hardening."; fi
            sysrc -q sshd_enable=YES blacklistd_enable=YES >/dev/null; service blacklistd start >/dev/null 2>&1
            service sshd restart >/dev/null 2>&1; ok "SSH hardened: root login off, empty passwords off, 4 tries, blacklistd on."
        else cp -p /tmp/sshd_config.pre "$f"; err "sshd rejected the changes - restored sshd_config."; fi
    else
        svc_off sshd
    fi
    # --- web ---
    if [ "$KEEP_HTTP" = yes ]; then
        # shellcheck disable=SC2043  # one known path today; the loop lets "continue" skip it when absent
        for c in /usr/local/etc/apache24/httpd.conf; do
            [ -f "$c" ] || continue; backup_file "$c"; cp -p "$c" /tmp/httpd.pre
            edit '/^[[:space:]]*(ServerTokens|ServerSignature|TraceEnable)[[:space:]]/d' "$c"
            printf 'ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n' >> "$c"
            edit 's/^([[:space:]]*Options[[:space:]].*)[[:space:]]Indexes/\1/' "$c"
            if apachectl configtest >/dev/null 2>&1; then svc_on apache24; ok "Apache: version hidden, directory listing off."
            else cp -p /tmp/httpd.pre "$c"; err "Apache rejected the changes - restored."; fi
        done
        # shellcheck disable=SC2043
        for c in /usr/local/etc/nginx/nginx.conf; do
            [ -f "$c" ] || continue; backup_file "$c"; cp -p "$c" /tmp/nginx.pre
            grep -q 'server_tokens' "$c" || ins_after '^[[:space:]]*http[[:space:]]*[{]' '    server_tokens off;' "$c"
            edit 's/^([[:space:]]*)autoindex[[:space:]]+on/\1autoindex off/' "$c"
            if nginx -t >/dev/null 2>&1; then svc_on nginx; ok "nginx: version hidden, directory listing off."
            else cp -p /tmp/nginx.pre "$c"; err "nginx rejected the changes - restored."; fi
        done
    else
        for s in apache24 nginx lighttpd; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
    fi
    # --- database ---
    if [ "$KEEP_DB" = yes ]; then
        for c in /usr/local/etc/mysql/my.cnf /usr/local/etc/mysql/conf.d/server.cnf; do
            [ -f "$c" ] || continue; backup_file "$c"
            grep -q '^\[mysqld\]' "$c" || printf '\n[mysqld]\n' >> "$c"
            edit '/^[[:space:]]*(bind-address|local[-_]infile)[[:space:]]*=/d' "$c"
            ins_after '^\[mysqld\]' 'bind-address = 127.0.0.1\nlocal-infile = 0' "$c"
        done
        for s in mysql-server mysql; do service "$s" enabled >/dev/null 2>&1 && service "$s" restart >/dev/null 2>&1; done
        if command -v mysql >/dev/null 2>&1 && mysql -uroot -e 'SELECT 1' >/dev/null 2>&1 && yesno "Remove anonymous DB users, remote root logins and the test database?"; then
            mysql -uroot -N -e "SELECT CONCAT('DROP USER IF EXISTS ', QUOTE(User), '@', QUOTE(Host), ';') FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))" 2>/dev/null | mysql -uroot 2>/dev/null
            mysql -uroot -e "DROP DATABASE IF EXISTS test; FLUSH PRIVILEGES;" 2>/dev/null; ok "Database: anonymous/remote-root users and test DB removed."
        fi
        for c in /var/db/postgres/data*/postgresql.conf; do [ -f "$c" ] && edit "s/^[[:space:]]*#?[[:space:]]*listen_addresses[[:space:]]*=.*/listen_addresses = 'localhost'/" "$c" && ok "PostgreSQL: localhost only ($c)"; done
    else
        for s in mysql-server postgresql; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
    fi
    # --- Samba ---
    if [ "$KEEP_SAMBA" = yes ]; then
        c=/usr/local/etc/smb4.conf
        if [ -f "$c" ]; then
            backup_file "$c"
            edit 's/^([[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*)(yes|true)/\1no/' "$c"
            grep -qi 'server min protocol' "$c" || ins_after '^\[global\]' '   server min protocol = SMB2_10\n   restrict anonymous = 2\n   map to guest = Never' "$c"
            testparm -s >/dev/null 2>&1 && service samba_server restart >/dev/null 2>&1; ok "Samba: guest off, SMB1 off, anonymous restricted."
        fi
    else
        service samba_server enabled >/dev/null 2>&1 && svc_off samba_server
    fi
    # --- FTP ---
    if [ "$KEEP_FTP" = yes ]; then
        c=/usr/local/etc/vsftpd.conf
        if [ -f "$c" ]; then
            backup_file "$c"
            case "$FTP_MODE" in
                anon) set_kv "$c" anonymous_enable YES "="; set_kv "$c" local_enable NO "="; set_kv "$c" write_enable NO "="
                      set_kv "$c" anon_upload_enable NO "="; set_kv "$c" anon_mkdir_write_enable NO "=" ;;
                both) set_kv "$c" anonymous_enable YES "="; set_kv "$c" local_enable YES "="; set_kv "$c" chroot_local_user YES "="
                      set_kv "$c" anon_upload_enable NO "=" ;;
                *)    set_kv "$c" anonymous_enable NO "="; set_kv "$c" local_enable YES "="; set_kv "$c" chroot_local_user YES "="
                      set_kv "$c" allow_writeable_chroot YES "=" ;;
            esac
            set_kv "$c" xferlog_enable YES "="
            service vsftpd restart >/dev/null 2>&1; ok "vsftpd set to FTP mode '$FTP_MODE'."
        elif grep -qE '^[[:space:]]*ftp[[:space:]]' /etc/inetd.conf 2>/dev/null; then
            # base ftpd: anonymous logins work only while an account named "ftp" exists
            case "$FTP_MODE" in
                local) id ftp >/dev/null 2>&1 && yesno "Disable anonymous FTP (lock the 'ftp' account)?" && pw lock ftp && ok "Anonymous FTP off." ;;
                *) warn "Base ftpd anonymous FTP needs the 'ftp' account and /var/ftp - leaving it as is." ;;
            esac
            edit 's/^([[:space:]]*ftp[[:space:]].*ftpd[[:space:]]+-l)([[:space:]]|$)/\1l\2/' /etc/inetd.conf   # -ll: log transfers
        fi
        warn "FTP kept: never delete files in the FTP folders (penalty)."
    else
        for s in vsftpd proftpd pure-ftpd; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
        edit 's/^([[:space:]]*ftp[[:space:]])/#\1/' /etc/inetd.conf 2>/dev/null
    fi
    # --- inetd (telnet, old ftp, rsh...) ---
    if [ -f /etc/inetd.conf ] && grep -qE '^[[:space:]]*(telnet|shell|login|exec|tftp|finger|talk|ntalk)[[:space:]]' /etc/inetd.conf; then
        backup_file /etc/inetd.conf
        edit 's/^([[:space:]]*(telnet|shell|login|exec|tftp|finger|talk|ntalk)[[:space:]])/#\1/' /etc/inetd.conf
        ok "inetd: telnet/rsh/tftp/finger lines disabled."
    fi
    if ! grep -qE '^[[:space:]]*[a-z]' /etc/inetd.conf 2>/dev/null; then service inetd enabled >/dev/null 2>&1 && svc_off inetd
    else service inetd restart >/dev/null 2>&1; fi
    # --- mail / print / NFS / misc ---
    if [ "$KEEP_MAIL" = no ]; then
        sysrc -q sendmail_enable=NONE sendmail_submit_enable=NO sendmail_outbound_enable=NO sendmail_msp_queue_enable=NO >/dev/null
        service sendmail onestop >/dev/null 2>&1
        for s in postfix dovecot exim; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
        ok "Mail: sendmail fully off (sendmail_enable=NONE)."
    else
        command -v postconf >/dev/null 2>&1 && postconf -e 'disable_vrfy_command = yes' 'smtpd_helo_required = yes' 'smtpd_banner = $myhostname ESMTP' && service postfix reload >/dev/null 2>&1
        warn "Mail kept: make sure it is not an open relay."
    fi
    # time sync (accurate logs and Kerberos/TLS need the right clock)
    sysrc -q ntpd_enable=YES ntpd_sync_on_start=YES >/dev/null 2>&1
    service ntpd restart >/dev/null 2>&1 || service ntpd start >/dev/null 2>&1
    service ntpd status >/dev/null 2>&1 && ok "Time sync: ntpd running (syncs at boot)." || warn "ntpd did not start - check: service ntpd status"
    [ "$KEEP_PRINT" = no ] && for s in cupsd lpd; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
    if [ "$KEEP_NFS" = no ]; then
        for s in nfsd mountd rpcbind; do service "$s" enabled >/dev/null 2>&1 && svc_off "$s"; done
        sysrc -q nfs_server_enable=NO rpcbind_enable=NO >/dev/null
    elif [ -s /etc/exports ] && grep -q -- '-maproot=root' /etc/exports; then
        backup_file /etc/exports; edit 's/-maproot=root/-maproot=nobody/g' /etc/exports; service mountd reload >/dev/null 2>&1; ok "NFS: remote root mapped to nobody."
    fi
    # anything else enabled that is not obviously part of the system: ask
    for s in $(service -e 2>/dev/null | xargs -n1 basename 2>/dev/null); do
        case "$s" in
            sshd|syslogd|cron|devd|ntpd|ntpdate|pf|pflog|ipfw|blacklistd|auditd|dmesg|motd|cleanvar|newsyslog|savecore|virecover|\
            os-release|hostid|hostid_save|gptboot|kldxref|random|mixer|local_unbound|zfs|zfsd|zvol|zpool|moused|dbus|hald|lightdm|\
            slim|gdm|sddm|xdm|apache24|nginx|mysql-server|postgresql|samba_server|vsftpd|inetd|sendmail|postfix|dovecot|cupsd|\
            nfsd|mountd|rpcbind|ccs*|CCS*|powerd|webcamd|avahi_daemon|vmware_guestd|vboxguest|vboxservice|qemu_guest_agent|growfs|ldconfig|\
            sendmail_submit|sendmail_msp_queue|netif|routing|resolv|ip6addrctl|bgfsck|utx|addswap|serial|statd|lockd|rctl|\
            linux|accounting|securelevel|sysctl|adjkerntz|dumpon|swaplate|ugidfw|bsdstats|fsck|root|mountcritlocal|tmp) ;;
            *) yesno "Service '$s' is enabled. NOT required by the README (disable it)?" && svc_off "$s" ;;
        esac
    done
    sockstat -46l > "$LOG_DIR/listening_after.log" 2>/dev/null
}

sec_software() {
    step "PROHIBITED SOFTWARE"
    PAT='^(nmap|zenmap|john|johnny|hydra|wireshark|wireshark-lite|tshark|ettercap|aircrack-ng|hashcat|ophcrack|fcrackzip|pdfcrack|'\
'rarcrack|medusa|ncrack|nikto|sqlmap|dsniff|kismet|netcat|gnu-netcat|ncat|socat|tcpdump|p0f|yersinia|macchanger|masscan|'\
'hping3|hping|thc-hydra|metasploit|metasploit-framework|responder|mimikatz|bettercap|chntpw|crack|netcat-openbsd|'\
'transmission.*|qbittorrent.*|deluge.*|rtorrent|aria2|amule|ktorrent|frostwire|tightvnc|x11vnc|tigervnc-server|vnc.*server|'\
'logkeys|keylogger)$'
    pkg query '%n %o' 2>/dev/null > "$LOG_DIR/packages.log"
    # games/* and net-p2p/* origins are games and file-sharing tools by FreeBSD's own classification
    cand=$(awk -v pat="$PAT" '$1 ~ pat || $2 ~ /^(games|net-p2p)\// {print $1}' "$LOG_DIR/packages.log" | sort -u)
    del=""
    for p in $cand; do inlist "$p" $KEEP_PKGS && { warn "Protected, not removing: $p"; continue; }; del="$del $p"; done
    if [ -n "$del" ]; then
        echo "Will remove:$del"
        ask "Any of these the README REQUIRES? Type them to keep (blank = none):"; for k in $REPLY; do del=$(echo "$del" | tr ' ' '\n' | grep -vx "$k" | tr '\n' ' '); done
        if [ -n "$(echo $del)" ] && yesno "Remove: $(echo $del)?"; then
            safe_pkg_delete $del || for p in $del; do safe_pkg_delete "$p"; done
            pkg autoremove -y >/dev/null 2>&1
        fi
    else ok "No prohibited packages from the list found."; fi
    grep -iE 'game|crack|hack|sniff|scan|vnc|torrent|proxy|tor ' "$LOG_DIR/packages.log" > "$LOG_DIR/review_packages.log"
    warn "Review $LOG_DIR/review_packages.log for other tools NOT in the README. nc is part of FreeBSD itself (not removable) - backdoors using it are handled in Backdoor remediation."
}

sec_files() {
    step "PROHIBITED FILES"
    # The whole system, not just homes (images hide media in /opt, /srv, /var/www...). No -xdev: with ZFS, /usr/home,
    # /tmp and /var/tmp are separate datasets. Base-system and source trees are skipped; package-owned files are never touched.
    find / \( -path /dev -o -path /proc -o -path /usr/share -o -path /usr/src -o -path /usr/ports -o -path /boot -o -path /rescue \
              -o -path /usr/lib -o -path /usr/obj -o -path /var/db/freebsd-update -o -path "$BACKUP_DIR" -o -path "$LOG_DIR" \) -prune -o \
         -type f \( -iname '*.mp3' -o -iname '*.ogg' -o -iname '*.wav' -o -iname '*.flac' -o -iname '*.m4a' \
         -o -iname '*.aac' -o -iname '*.wma' -o -iname '*.mp4' -o -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.wmv' \) -print 2>/dev/null |
        sort -u | while read -r f; do protected_file "$f" || pkg_owned "$f" || echo "$f"; done > "$LOG_DIR/media.log"
    if [ -s "$LOG_DIR/media.log" ]; then
        cat "$LOG_DIR/media.log"; echo "Folders:"; sed 's#/[^/]*$##' "$LOG_DIR/media.log" | sort | uniq -c
        if yesno "Delete these media files (no if the README says any are work files)?"; then
            while read -r f; do rm -f "$f" && ok "Deleted: $f"; done < "$LOG_DIR/media.log"
        fi
    else ok "No media files in home folders."; fi
    find /usr/home /home /root /opt /usr/local/games /tmp /var/tmp -type f \( -iname '*.zip' -o -iname '*.tar*' -o -iname '*.tgz' -o -iname '*.7z' \
         -o -iname '*.rar' -o -iname '*.pkg' -o -iname '*.txz' \) 2>/dev/null | sort -u |
        while read -r f; do protected_file "$f" || pkg_owned "$f" || echo "$f"; done > "$LOG_DIR/archives.log"
    while read -r f; do yesno "Delete archive $f ?" && rm -f "$f" && ok "Deleted: $f"; done < "$LOG_DIR/archives.log"
    find /usr/home /home /root -type f \( -iname '*exploit*' -o -iname '*shellshock*' -o -iname '*payload*' -o -iname '*backdoor*' -o -iname '*keylog*' \) 2>/dev/null | sort -u |
        while read -r f; do yesno "Delete suspicious file $f ?" </dev/tty && rm -f "$f" && ok "Deleted: $f"; done
    # Plain-text files holding passwords are a scored prohibited file. The README (it lists passwords), forensics
    # questions, this script and its own logs/backups are never offered.
    grep -rIliE '(password|passwd|credit card|social security)' /usr/home /root /tmp /var/tmp /opt /srv 2>/dev/null | grep -v '/\.' |
        while read -r f; do protected_file "$f" || echo "$f"; done > "$LOG_DIR/password_files.log"
    if [ -s "$LOG_DIR/password_files.log" ]; then
        warn "Files that mention passwords (open each one first: delete only files that really store passwords or personal data):"
        while read -r f; do
            printf '  %s\n' "$f"; head -n 3 "$f" 2>/dev/null | cut -c1-100 | sed 's/^/      | /'
            yesno "Delete $f ?" && rm -f "$f" && ok "Deleted: $f"
        done < "$LOG_DIR/password_files.log"
    fi
}

sec_updates() {
    step "SYSTEM AND PACKAGE UPDATES"
    case "$(freebsd-version 2>/dev/null)" in
        *-RELEASE*)
            echo "Base system ($(freebsd-version)): fetching and installing security patches..."
            env PAGER=cat freebsd-update --not-running-from-cron fetch </dev/null > "$LOG_DIR/freebsd-update.log" 2>&1
            env PAGER=cat freebsd-update --not-running-from-cron install </dev/null >> "$LOG_DIR/freebsd-update.log" 2>&1
            tail -3 "$LOG_DIR/freebsd-update.log"
            ok "freebsd-update done (a reboot may be needed for kernel patches; run it again after rebooting)." ;;
        *) warn "freebsd-update only works on -RELEASE versions; this is $(freebsd-version 2>/dev/null). Update the base system by hand." ;;
    esac
    # Repositories with signature checking turned off install whatever the server sends
    for rc in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf; do
        [ -f "$rc" ] && grep -qiE 'signature_type[[:space:]]*:[[:space:]]*"?none' "$rc" || continue
        warn "$rc turns OFF package signature checking:"; grep -iE 'url|signature_type|enabled' "$rc" | sed 's/^/    /'
        if [ "$rc" = /etc/pkg/FreeBSD.conf ]; then
            yesno "Turn signature checking back on for the official FreeBSD repository?" || continue
            backup_file "$rc"
            edit 's/(signature_type[[:space:]]*:[[:space:]]*)"?[Nn][Oo][Nn][Ee]"?/\1"fingerprints"/' "$rc"
            grep -q 'fingerprints[[:space:]]*:' "$rc" || ins_after 'signature_type' '  fingerprints: "/usr/share/keys/pkg",' "$rc"
            ok "Official repository: signature checking on (fingerprints)."
        elif yesno "Disable this repository file (renamed to .disabled; say no if the README needs software from it)?"; then
            backup_file "$rc"; mv "$rc" "$rc.disabled" && ok "Disabled unsigned repository: $rc"
        fi
    done
    grep -qsE 'url[[:space:]]*:' /etc/pkg/FreeBSD.conf && ! grep -qsE 'url[[:space:]]*:[[:space:]]*"(pkg\+)?https?://pkg\.FreeBSD\.org' /etc/pkg/FreeBSD.conf &&
        warn "/etc/pkg/FreeBSD.conf points somewhere other than pkg.FreeBSD.org - check the url line."
    env ASSUME_ALWAYS_YES=yes pkg update -f </dev/null >/dev/null 2>&1
    env ASSUME_ALWAYS_YES=yes pkg upgrade -y </dev/null > "$LOG_DIR/pkg_upgrade.log" 2>&1; tail -3 "$LOG_DIR/pkg_upgrade.log"
    ok "Packages upgraded."
    pkg audit -F > "$LOG_DIR/pkg_audit.log" 2>&1 && ok "pkg audit: no known-vulnerable packages." || { warn "pkg audit lists vulnerable packages:"; tail -5 "$LOG_DIR/pkg_audit.log"; }
    # Automatic: freebsd-update checks daily (cron mode downloads patches and mails root), pkg checks daily via periodic
    grep -q 'freebsd-update cron' /etc/crontab || printf '@daily\t\t\t\troot\tfreebsd-update cron\n' >> /etc/crontab
    set_kv /etc/periodic.conf daily_status_security_pkgaudit_enable '"YES"' "="
    set_kv /etc/periodic.conf security_status_pkgaudit_enable '"YES"' "="
    set_kv /etc/periodic.conf daily_backup_pkg_enable '"YES"' "="
    ok "Daily automatic update checks: freebsd-update cron + pkg audit (periodic)."
}

sec_misc() {
    step "MISC HARDENING (permissions, console, banner)"
    chmod 600 /etc/master.passwd /etc/spwd.db 2>/dev/null; chmod 644 /etc/passwd /etc/pwd.db /etc/group 2>/dev/null
    chown root:wheel /etc/master.passwd /etc/spwd.db /etc/passwd /etc/group 2>/dev/null
    chmod 600 /etc/crontab /etc/pf.conf 2>/dev/null; chmod 700 /var/cron/tabs 2>/dev/null
    chmod 600 /etc/ssh/ssh_host_*_key 2>/dev/null; chmod 644 /etc/hosts 2>/dev/null
    [ -f /usr/local/etc/sudoers ] && chmod 440 /usr/local/etc/sudoers
    for h in /usr/home/*; do [ -d "$h" ] && chmod 750 "$h"; done
    for u in $(human_users) root; do d=$(getent passwd "$u" | cut -d: -f6); [ -f "$d/.sh_history" ] && chmod 600 "$d/.sh_history"; [ -f "$d/.history" ] && chmod 600 "$d/.history"; done
    find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} + 2>/dev/null
    # Single-user mode should ask for root's password: console "insecure" in /etc/ttys
    if grep -qE '^console.*[[:space:]]secure' /etc/ttys && yesno "Require the root password for single-user mode (console 'insecure' in /etc/ttys)?"; then
        backup_file /etc/ttys; edit 's/^(console.*[[:space:]])secure/\1insecure/' /etc/ttys; ok "Single-user mode now asks for the root password."
    fi
    # Odd /etc/hosts entries can silently redirect sites
    odd=$(grep -vE '^[[:space:]]*(#|$)' /etc/hosts | grep -vE '^(127\.0\.0\.1|::1|fe80::1%lo0)[[:space:]]')
    if [ -n "$odd" ]; then warn "Unusual /etc/hosts entries:"; echo "$odd"
        if yesno "Comment them out?"; then
            backup_file /etc/hosts
            _t=$(mktemp); awk '/^[[:space:]]*(#|$)/ || /^(127\.0\.0\.1|::1|fe80::1%lo0)[[:space:]]/ {print; next} {print "# " $0}' /etc/hosts > "$_t" && cat "$_t" > /etc/hosts; rm -f "$_t"
            ok "/etc/hosts cleaned."
        fi
    fi
    # Display managers: no guest session, no automatic login
    for lc in /usr/local/etc/lightdm/lightdm.conf /usr/local/etc/lightdm/lightdm.conf.d/*.conf; do
        [ -f "$lc" ] || continue; backup_file "$lc"
        edit 's/^[[:space:]]*allow-guest[[:space:]]*=.*/allow-guest=false/; s/^[[:space:]]*(autologin-(user|session|user-timeout)[[:space:]]*=.*)/# \1/' "$lc"
    done
    if [ -f /usr/local/etc/lightdm/lightdm.conf ]; then
        grep -q '^allow-guest=false' /usr/local/etc/lightdm/lightdm.conf || printf '\n[Seat:*]\nallow-guest=false\n' >> /usr/local/etc/lightdm/lightdm.conf
        ok "LightDM: guest login and automatic login disabled."
    fi
    [ -f /usr/local/etc/slim.conf ] && grep -qE '^[[:space:]]*auto_login[[:space:]]+yes' /usr/local/etc/slim.conf && {
        backup_file /usr/local/etc/slim.conf; edit 's/^([[:space:]]*auto_login[[:space:]]+)yes/\1no/' /usr/local/etc/slim.conf; ok "SLiM: automatic login disabled."; }
    grep -qsE '^[[:space:]]*User[[:space:]]*=[[:space:]]*[^[:space:]]' /usr/local/etc/sddm.conf /usr/local/etc/sddm.conf.d/* &&
        warn "SDDM automatic login may be on (User= in /usr/local/etc/sddm.conf*) - clear it unless the README needs it."
    grep -qsiE '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*true' /usr/local/etc/gdm/custom.conf &&
        warn "GDM automatic login is on (/usr/local/etc/gdm/custom.conf) - set AutomaticLoginEnable=false."
    # Firefox: locked security policy (pop-ups blocked, Safe Browsing, no saved passwords, HTTPS-only)
    for d in /usr/local/lib/firefox /usr/local/lib/firefox-esr; do
        [ -d "$d" ] || continue
        mkdir -p "$d/distribution"; backup_file "$d/distribution/policies.json"
        cat > "$d/distribution/policies.json" <<'FFEOF'
{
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
}
FFEOF
        chmod 644 "$d/distribution/policies.json"; ok "Firefox policy written: $d/distribution/policies.json (restart Firefox)."
    done
    printf 'Authorized use only. Activity may be monitored and reported.\n' > /etc/issue
    [ -f /etc/motd.template ] && { cp /etc/issue /etc/motd.template; service motd restart >/dev/null 2>&1; }
    sysrc -q syslogd_flags="-ss" >/dev/null && service syslogd restart >/dev/null 2>&1
    ok "Permissions fixed, home folders private, banner set, syslogd not listening on the network."
}

sec_audit() {
    step "AUDITING AND LOGGING"
    sysrc -q auditd_enable=YES >/dev/null; service auditd start >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1
    [ -f /etc/security/audit_control ] && edit 's/^flags:.*/flags:lo,aa,ad,ex/' /etc/security/audit_control && audit -s 2>/dev/null
    service auditd status >/dev/null 2>&1 && ok "auditd running (logins, admin actions, exec)." || warn "auditd did not start."
}

sec_sudo() {
    step "SUDO / DOAS / SU"
    for f in /usr/local/etc/sudoers /usr/local/etc/sudoers.d/*; do
        [ -f "$f" ] || continue
        if grep -qE '^[^#]*(NOPASSWD|!authenticate)' "$f"; then
            cp -p "$f" /tmp/sudo.pre; backup_file "$f"; edit 's/^([^#].*(NOPASSWD|!authenticate).*)$/# \1/' "$f"
            if visudo -cf "$f" >/dev/null 2>&1; then ok "Disabled NOPASSWD/!authenticate in $f"; else cp -p /tmp/sudo.pre "$f"; err "visudo rejected $f - restored."; fi
        fi
    done
    collect_users
    if [ -f /usr/local/etc/sudoers ]; then
        # direct per-user grants bypass the wheel audit
        grep -hE '^[[:space:]]*[a-z_][a-z0-9_-]*[[:space:]]+ALL[[:space:]]*=' /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* 2>/dev/null | awk '{print $1}' | sort -u |
        while read -r w; do
            [ "$w" = root ] && continue
            inlist "$w" $AUTH_ADMINS && continue
            warn "sudoers gives '$w' admin rights directly."
            if yesno "Comment out $w's sudo rule?" </dev/tty; then
                for f in /usr/local/etc/sudoers /usr/local/etc/sudoers.d/*; do [ -f "$f" ] && cp -p "$f" /tmp/sudo.pre && edit "s/^([[:space:]]*${w}[[:space:]].*)$/# \1/" "$f" && { visudo -cf "$f" >/dev/null 2>&1 || cp -p /tmp/sudo.pre "$f"; }; done
                ok "Disabled direct sudo rule for $w"
            fi
        done
        grep -qE '^[[:space:]]*%wheel[[:space:]]+ALL=\(ALL(:ALL)?\)[[:space:]]+ALL' /usr/local/etc/sudoers || warn "sudo is installed but '%wheel ALL=(ALL:ALL) ALL' is not active - admins (wheel) may not be able to use sudo."
    fi
    if [ -f /usr/local/etc/doas.conf ] && grep -q 'nopass' /usr/local/etc/doas.conf; then
        backup_file /usr/local/etc/doas.conf; edit 's/^([^#].*nopass.*)$/# \1/' /usr/local/etc/doas.conf; ok "doas: nopass rules disabled."
    fi
    # su is limited to group wheel by pam_group in /etc/pam.d/su on FreeBSD - make sure that line is active
    if [ -f /etc/pam.d/su ] && ! grep -qE '^auth[[:space:]]+requisite[[:space:]]+pam_group\.so.*group=wheel' /etc/pam.d/su; then
        backup_file /etc/pam.d/su; edit 's/^#[[:space:]]*(auth[[:space:]]+requisite[[:space:]]+pam_group\.so.*)$/\1/' /etc/pam.d/su
        grep -qE '^auth[[:space:]]+requisite[[:space:]]+pam_group\.so' /etc/pam.d/su && ok "su limited to group wheel." || warn "Check /etc/pam.d/su: su should require group wheel."
    fi
    warn "Do NOT lock root on FreeBSD: su needs root's password. Give root a strong password instead (passwd root)."
}

sec_backdoor_report() {
    step "BACKDOOR REPORT (read-only)"
    R="$LOG_DIR/backdoor_report.txt"
    {
        echo "### LISTENING SOCKETS"; sockstat -46l
        echo; echo "### USER CRONTABS"; for f in /var/cron/tabs/*; do [ -f "$f" ] && { echo "[$f]"; grep -v '^#' "$f"; }; done
        echo; echo "### /etc/crontab"; grep -v '^#' /etc/crontab
        echo; echo "### /etc/cron.d /usr/local/etc/cron.d"; cat /etc/cron.d/* /usr/local/etc/cron.d/* 2>/dev/null
        echo; echo "### rc.conf (non-default)"; sysrc -a 2>/dev/null
        echo; echo "### /usr/local/etc/rc.d scripts no package owns"; for f in /usr/local/etc/rc.d/*; do [ -f "$f" ] && ! pkg_owned "$f" && echo "$f"; done
        echo; echo "### /etc/rc.local"; cat /etc/rc.local 2>/dev/null
        echo; echo "### inetd.conf active lines"; grep -vE '^[[:space:]]*(#|$)' /etc/inetd.conf 2>/dev/null
        echo; echo "### loader.conf / loaded kernel modules"; cat /boot/loader.conf 2>/dev/null; kldstat
        echo; echo "### authorized_keys"; for h in /usr/home/* /root; do [ -f "$h/.ssh/authorized_keys" ] && { echo "[$h]"; cat "$h/.ssh/authorized_keys"; }; done
        echo; echo "### SUID/SGID files outside the base system"; find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | while read -r f; do is_base_file "$f" || echo "$f"; done
        echo; echo "### package files that fail their checksum (pkg check -s)"; pkg check -s -a 2>&1 | grep -v '^Checking'
    } > "$R" 2>&1
    ok "Backdoor report: $R"
    warn "For base-system files, 'freebsd-update IDS' compares every file with FreeBSD's signed hashes (slow; RELEASE only)."
}

sec_backdoor_fix() {
    step "BACKDOOR REMEDIATION (quarantine, never delete)"
    yesno "Kill suspicious listeners and quarantine suspicious files?" || return 0
    BADCRON='(^|[[:space:];|&(/])(nc|ncat|netcat|socat)([[:space:]]|$)|/dev/tcp|bash -i|sh -i|(curl|fetch|wget)[^|]*\|[[:space:]]*(ba)?sh|/tmp/|/var/tmp/'
    # 1. cron: drop the bad lines from user crontabs and /etc/crontab, quarantine whole files elsewhere
    for f in /var/cron/tabs/* /etc/crontab; do
        [ -f "$f" ] || continue
        if grep -vE '^[[:space:]]*#' "$f" | grep -qE "$BADCRON"; then
            cp -p "$f" "$QDIR/$(echo "$f" | tr '/' '_').orig.$(date +%s)"
            grep -vE '^[[:space:]]*#' "$f" | grep -E "$BADCRON" | sed 's/^/    removed: /'
            # pattern via the environment: awk -v would turn \| into |, matching any line with "sh" in it
            _t=$(mktemp); CRON_RE="$BADCRON" awk 'BEGIN{re=ENVIRON["CRON_RE"]} /^[[:space:]]*#/ || $0 !~ re' "$f" > "$_t" && cat "$_t" > "$f"; rm -f "$_t"
            ok "Removed backdoor cron line(s) from $f"
        fi
    done
    for f in /etc/cron.d/* /usr/local/etc/cron.d/*; do [ -f "$f" ] && grep -qE "$BADCRON" "$f" && ! pkg_owned "$f" && quarantine "$f"; done
    # 2. scripts in temp folders
    find /tmp /var/tmp -type f \( -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.rb' \) 2>/dev/null | while read -r f; do quarantine "$f"; done
    # 3. listeners: nc/socat/interpreters, or anything on classic backdoor ports
    sockstat -46l -P tcp,udp 2>/dev/null | awk 'NR>1 {print $2, $3, $6}' | sort -u | while read -r cmd pid laddr; do
        port="${laddr##*:}"
        bad=no
        case "$cmd" in nc|ncat|netcat|socat|python*|perl*|ruby*|php*|bash|sh|tcsh|csh|lua*) bad=yes ;; esac
        case "$port" in 1337|4444|4445|5555|6666|9001|12345|31337|54321) case "$cmd" in sshd|httpd|nginx|smbd|mysqld|vsftpd) ;; *) bad=yes ;; esac ;; esac
        [ "$bad" = yes ] || continue
        args=$(ps -o args= -p "$pid" 2>/dev/null)
        case "$args" in *ccs*|*CCS*) continue ;; esac
        warn "Suspicious listener: $cmd (pid $pid) on $laddr: $args"
        yesno "Kill pid $pid and quarantine its files?" </dev/tty || continue
        kill -9 "$pid" 2>/dev/null; echo "KILLED $cmd pid=$pid $laddr $args" >> "$LOG_DIR/quarantine.log"
        exe=$(procstat -b "$pid" 2>/dev/null | awk 'NR>1{print $NF}')
        # interpreters and base tools (nc is in base) are never moved; non-package scripts/binaries they ran are
        for a in $exe $args; do
            case "$a" in /*) ;; *) continue ;; esac
            [ -f "$a" ] || continue
            is_base_file "$a" && continue
            pkg_owned "$a" && continue
            quarantine "$a"
            # rc.d scripts that start it
            for r in /usr/local/etc/rc.d/* /etc/rc.d/*; do [ -f "$r" ] && grep -qF "$a" "$r" && ! pkg_owned "$r" && { svc=$(basename "$r"); sysrc -q "${svc}_enable=NO" >/dev/null 2>&1; quarantine "$r"; }; done
        done
    done
    # 4. rc.local / rc.d scripts no package installed that run network tools
    if [ -f /etc/rc.local ] && grep -qE "$BADCRON" /etc/rc.local; then quarantine /etc/rc.local; fi
    for r in /usr/local/etc/rc.d/*; do [ -f "$r" ] && ! pkg_owned "$r" && grep -qE "$BADCRON" "$r" && { sysrc -q "$(basename "$r")_enable=NO" >/dev/null 2>&1; quarantine "$r"; }; done
    # 5. inetd services that hand out a shell
    if [ -f /etc/inetd.conf ] && grep -vE '^[[:space:]]*#' /etc/inetd.conf | grep -qE '/bin/(sh|csh|tcsh|bash)|nc |socat'; then
        backup_file /etc/inetd.conf; edit 's#^([^#].*(/bin/(sh|csh|tcsh|bash)|nc |socat).*)$#\# \1#' /etc/inetd.conf
        service inetd restart >/dev/null 2>&1; ok "inetd: shell-spawning entries disabled."
    fi
    # 6. SUID/SGID shells and interpreters, and anything SUID in temp/home folders
    find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | while read -r f; do
        case "$(basename "$f")" in sh|csh|tcsh|bash|zsh|ksh|find|vi|vim|nano|ee|python*|perl*|ruby*|awk|less|more|env|tar|cp|mv|nc|socat|dd|tee)
            chmod u-s,g-s "$f" && { echo "SUID STRIPPED $f" >> "$LOG_DIR/quarantine.log"; ok "Stripped SUID/SGID: $f"; } ;;
        esac
        case "$f" in /tmp/*|/var/tmp/*|/usr/home/*|/home/*) chmod u-s,g-s "$f" && ok "Stripped SUID from $f" ;; esac
    done
    # 7. package files whose checksum no longer matches: reinstall the package
    bad=$(pkg check -s -a 2>/dev/null | awk '/checksum mismatch/ {print $1}' | sort -u)
    if [ -n "$bad" ]; then
        warn "Packages with changed files (possible trojans): $bad"
        yesno "Reinstall them from the repository?" && { env ASSUME_ALWAYS_YES=yes pkg install -f -y $bad </dev/null >/dev/null 2>&1 && ok "Reinstalled: $bad"; }
    fi
    [ -s "$LOG_DIR/quarantine.log" ] && { warn "Backdoor actions logged in $LOG_DIR/quarantine.log"; cat "$LOG_DIR/quarantine.log"; } || ok "No backdoor indicators matched."
}

sec_forensics() {
    step "FORENSICS HELPER (read-only)"
    for d in "$REAL_HOME/Desktop" "$REAL_HOME" /usr/home/*/Desktop; do
        find "$d" -maxdepth 1 -type f \( -iname '*forensic*' -o -iname '*readme*' \) 2>/dev/null
    done | sort -u | while read -r f; do echo "== $f"; done
    ask "Paste a string to decode (blank = skip):"
    if [ -n "$REPLY" ]; then
        echo "  rot13 : $(printf '%s' "$REPLY" | tr 'A-Za-z' 'N-ZA-Mn-za-m')"
        b=$(printf '%s' "$REPLY" | openssl base64 -d -A 2>/dev/null); [ -n "$b" ] && { echo "  base64: $b"; echo "  base64->rot13: $(printf '%s' "$b" | tr 'A-Za-z' 'N-ZA-Mn-za-m')"; }
        printf '%s' "$REPLY" | grep -qE '^[0-9a-fA-F]+$' && echo "  hex   : $(printf '%s' "$REPLY" | xxd -r -p 2>/dev/null)"
    fi
    echo; echo "Media files by folder:"; find /usr/home /root -type f \( -iname '*.mp3' -o -iname '*.ogg' -o -iname '*.mp4' -o -iname '*.wav' \) 2>/dev/null | sed 's#/[^/]*$##' | sort | uniq -c
    echo; echo "Listening sockets (user, program, pid, address):"; sockstat -46l
    echo; echo "Useful: md5 <file> / sha256 <file>, find / -name <name>, crontab -l -u <user>, procstat -b <pid>, last, cat /var/log/auth.log"
}

sec_verify() {
    step "VERIFICATION (by scoring category)"
    T="$LOG_DIR/.verify.$$"; : > "$T"
    chk() { # chk category label command
        if eval "$3" >/dev/null 2>&1; then printf '  %sOK%s   [%s] %s\n' "$GREEN" "$NC" "$1" "$2"; echo "$1|ok" >> "$T"
        else printf '  %sFAIL%s [%s] %s\n' "$RED" "$NC" "$1" "$2"; echo "$1|fail" >> "$T"; fi
    }
    chk "Account Policies"          "pam_passwdqc enforces 14+ chars"      "grep -qE '^password.*pam_passwdqc.*14' /etc/pam.d/passwd"
    chk "Account Policies"          "Passwords expire (login.conf 90d)"    "grep -q 'passwordtime=90d' /etc/login.conf"
    chk "Account Policies"          "SHA-512 password hashes"              "grep -q 'passwd_format=sha512' /etc/login.conf"
    chk "User Auditing"             "Only root/toor have UID 0"            "[ -z \"\$(awk -F: '\$3==0 && \$1!=\"root\" && \$1!=\"toor\"' /etc/passwd)\" ]"
    chk "User Auditing"             "toor has no usable password"          "! id toor >/dev/null 2>&1 || awk -F: '\$1==\"toor\" {exit (\$2==\"*\" || \$2 ~ /LOCKED/) ? 0 : 1}' /etc/master.passwd"
    chk "User Auditing"             "No blank passwords"                   "[ -z \"\$(awk -F: '\$2==\"\"' /etc/master.passwd)\" ]"
    for u in $AUTH_ADMINS; do chk "User Auditing" "$u is in wheel" "id -Gn $u | tr ' ' '\n' | grep -qx wheel"; done
    for u in $AUTH_USERS;  do chk "User Auditing" "$u is NOT in wheel" "! id -Gn $u | tr ' ' '\n' | grep -qx wheel"; done
    chk "Local Policies"            "No NOPASSWD in sudoers"               "! grep -rqE '^[^#]*NOPASSWD' /usr/local/etc/sudoers /usr/local/etc/sudoers.d 2>/dev/null"
    chk "Local Policies"            "su limited to wheel"                  "grep -qE '^auth[[:space:]]+requisite[[:space:]]+pam_group.so.*wheel' /etc/pam.d/su"
    chk "Defensive Countermeasures" "Firewall enabled ($FW)"               "pfctl -si 2>/dev/null | grep -q 'Status: Enabled' || [ \"\$(sysrc -n firewall_enable 2>/dev/null)\" = YES ]"
    chk "Defensive Countermeasures" "auditd running"                       "service auditd status"
    chk "Application Security"      "SSH root login disabled"              "[ \"$KEEP_SSH\" = no ] || sshd -T 2>/dev/null | grep -qi '^permitrootlogin no'"
    chk "Application Security"      "SSH empty passwords disabled"         "[ \"$KEEP_SSH\" = no ] || sshd -T 2>/dev/null | grep -qi '^permitemptypasswords no'"
    chk "Application Security"      "SSH strong ciphers only"              "[ \"$KEEP_SSH\" = no ] || sshd -T 2>/dev/null | grep -i '^ciphers' | grep -qvE 'cbc|3des|arcfour'"
    chk "Application Security"      "Firefox policy present (if installed)" "[ ! -d /usr/local/lib/firefox ] || [ -s /usr/local/lib/firefox/distribution/policies.json ]"
    chk "Account Policies"          "No nullok in PAM (blank logins)"      "! grep -qs nullok /etc/pam.d/system /etc/pam.d/sshd /etc/pam.d/other /etc/pam.d/login"
    chk "User Auditing"             "No system accounts with login shells" "[ -z \"\$(awk -F: '\$3>0 && \$3<1000 && \$7!~/(nologin|false|uucico)/ && \$1!=\"toor\"' /etc/passwd)\" ]"
    chk "Uncategorized OS Settings" "No LightDM guest/automatic login"     "[ ! -d /usr/local/etc/lightdm ] || ! grep -rqsE '^[[:space:]]*(allow-guest[[:space:]]*=[[:space:]]*true|autologin-user[[:space:]]*=[[:space:]]*[^[:space:]])' /usr/local/etc/lightdm"
    chk "Service Auditing"          "Time sync (ntpd) running"             "service ntpd status"
    chk "OS Updates"                "pkg signature checking on"            "! grep -qsiE 'signature_type[[:space:]]*:[[:space:]]*\"?none' /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf"
    chk "Service Auditing"          "SSH running (if required)"            "[ \"$KEEP_SSH\" = no ] || service sshd status"
    chk "Service Auditing"          "sendmail off (if no mail)"            "[ \"$KEEP_MAIL\" = yes ] || [ \"\$(sysrc -n sendmail_enable)\" = NONE ]"
    chk "Service Auditing"          "No telnet in inetd"                   "! grep -qE '^[[:space:]]*telnet' /etc/inetd.conf"
    chk "OS Updates"                "Daily freebsd-update check in crontab" "grep -q 'freebsd-update cron' /etc/crontab"
    chk "OS Updates"                "No known-vulnerable packages"         "pkg audit -q"
    chk "Uncategorized OS Settings" "ASLR enabled"                         "[ \"\$(sysctl -n kern.elf64.aslr.enable 2>/dev/null)\" = 1 ]"
    chk "Uncategorized OS Settings" "IP forwarding off"                    "[ \"\$(sysctl -n net.inet.ip.forwarding)\" = 0 ]"
    chk "Uncategorized OS Settings" "SYN cookies on"                       "[ \"\$(sysctl -n net.inet.tcp.syncookies)\" = 1 ]"
    chk "Uncategorized OS Settings" "Other users' processes hidden"        "[ \"\$(sysctl -n security.bsd.see_other_uids)\" = 0 ]"
    chk "Uncategorized OS Settings" "/etc/master.passwd is 600"            "[ \"\$(stat -f %Lp /etc/master.passwd)\" = 600 ]"
    chk "Malware"                   "No nc/socat listener"                 "! sockstat -46l | awk '{print \$2}' | grep -qxE 'nc|ncat|netcat|socat'"
    chk "Malware"                   "No backdoor cron lines"               "! grep -hvE '^[[:space:]]*#' /var/cron/tabs/* /etc/crontab 2>/dev/null | grep -qE '(^|[[:space:]/])(nc|ncat|socat)[[:space:]]'"
    chk "Prohibited Files"          "No media files in homes"              "[ -z \"\$(find /usr/home -type f \\( -iname '*.mp3' -o -iname '*.ogg' -o -iname '*.mp4' \\) 2>/dev/null)\" ]"
    chk "Uncategorized OS Settings" "XDMCP disabled"                       "! fbsd_xdmcp_on"
    chk "Uncategorized OS Settings" "No immutable flags blocking edits"    "check_locks"
    chk "Service Auditing"          "Bluetooth services off"               "[ \"\$(sysrc -n hcsecd_enable 2>/dev/null)\" != YES ] && [ \"\$(sysrc -n bthidd_enable 2>/dev/null)\" != YES ]"
    chk "OS Updates"                "Running kernel is the installed one (else reboot)" "[ \"\$(freebsd-version -k)\" = \"\$(freebsd-version -r)\" ]"
    chk "User Auditing"             "No hidden admins (primary group wheel)" "[ -z \"\$(awk -F: '\$4==0 && \$1!=\"root\" && \$1!=\"toor\"' /etc/passwd)\" ]"
    chk "Account Policies"          "No 'auth sufficient pam_permit'"      "! grep -qsE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit' /etc/pam.d/*"
    chk "Application Security"      "Postfix TLS-only logins (if installed)" "! command -v postconf || [ \"\$(postconf -h smtpd_tls_auth_only)\" = yes ]"
    chk "Unwanted Software"         "No games packages (games/*)"          "[ -z \"\$(pkg query '%o' | grep '^games/')\" ]"
    chk "Unwanted Software"         "No nmap/john/hydra/wireshark"         "! pkg info -e nmap && ! pkg info -e john && ! pkg info -e hydra && ! pkg info -e wireshark"
    echo; printf '%s--- Results by scoring category ---%s\n' "$BLUE" "$NC"
    awk -F'|' '{t[$1]++; if($2=="fail") f[$1]++} END {for (c in t) printf "  %-28s %s\n", c, (f[c] ? f[c] " of " t[c] " FAIL" : "all " t[c] " OK")}' "$T" | sort
    rm -f "$T"
    echo "  Forensic Questions           answer them yourself (menu 17 helps)"
}

# ---------------------------------------------------------------- 12/12/2026 state round lessons (menu 19)
# What the state round taught on the Linux images, carried over to FreeBSD. Every change asks first.
# Locks (FreeBSD's version of the locked Windows images): immutable flags (chflags schg/uchg/sappnd) make root's
# own edits fail with "Operation not permitted", and kern.securelevel >= 1 stops even root from clearing schg.
LOCK_FILES="/etc/rc.conf /etc/rc.conf.local /etc/master.passwd /etc/passwd /etc/group /etc/login.conf /etc/crontab /etc/pf.conf
/etc/sysctl.conf /boot/loader.conf /etc/ssh/sshd_config /etc/pam.d /etc/hosts /etc/resolv.conf /etc/inetd.conf /usr/local/etc/sudoers
/usr/local/etc/sudoers.d /usr/local/etc/doas.conf /etc/periodic.conf /var/cron/tabs /root/.ssh /usr/local/etc/postfix/main.cf"
check_locks() {   # check_locks [fix] -> prints every lock; with "fix" offers to clear them. Returns 1 if something is locked.
    _locked=""
    for _f in $LOCK_FILES; do
        [ -e "$_f" ] || continue
        for _g in $(find "$_f" -maxdepth 1 2>/dev/null); do
            _fl=$(ls -ldo "$_g" 2>/dev/null | awk '{print $5}')
            case "$_fl" in *schg*|*uchg*|*sappnd*|*uappnd*|*sunlnk*|*uunlnk*) _locked="$_locked $_g"; echo "  LOCKED ($_fl): $_g" ;; esac
        done
    done
    _sl=$(sysctl -n kern.securelevel 2>/dev/null)
    [ -n "$_sl" ] && [ "$_sl" -ge 1 ] && echo "  kern.securelevel is $_sl: root cannot clear system flags (schg) or change some settings until it is lowered (/etc/rc.conf kern_securelevel_enable=NO, then reboot)."
    [ -n "$_sl" ] && [ "$_sl" -ge 2 ] && echo "  securelevel 2+ also blocks changing the time and writing to mounted disks directly."
    _pfi=$(sysctl -n security.mac.portacl.enabled 2>/dev/null); [ "$_pfi" = 1 ] && echo "  mac_portacl is loaded (port rules) - check /boot/loader.conf and sysctl security.mac.portacl.rules."
    for _m in $(kldstat 2>/dev/null | awk 'NR>1 {print $5}' | grep -E '^mac_'); do echo "  MAC policy module loaded: $_m (can block root; review /boot/loader.conf)"; done
    [ -z "$_locked" ] && { [ -z "$_sl" ] || [ "$_sl" -lt 1 ]; } && return 0
    [ "$1" = fix ] || return 1
    if [ -n "$_locked" ] && yesno "Clear the immutable/append-only flags on those files so the script can change them?"; then
        for _g in $_locked; do
            chflags noschg,nouchg,nosappnd,nouappnd,nosunlnk,nouunlnk "$_g" 2>/dev/null && ok "Flags cleared: $_g" || err "Cannot clear flags on $_g (securelevel? lower it and reboot)."
        done
    fi
    if [ -n "$_sl" ] && [ "$_sl" -ge 1 ] && yesno "Turn the raised securelevel off at next boot (kern_securelevel_enable=NO; reboot needed)?"; then
        backup_file /etc/rc.conf; sysrc -q kern_securelevel_enable=NO >/dev/null 2>&1; ok "kern_securelevel_enable=NO - REBOOT, then run the script again."
    fi
    return 1
}
sec_lockdown() {
    step "LOCKDOWN CHECK: is anything stopping this script from changing the system?"
    if check_locks >/dev/null 2>&1; then ok "Nothing is locked (no immutable flags on files the script edits, securelevel <= 0)."; return 0; fi
    printf '%s=================  CHANGE THESE FIRST  =================%s\n' "$RED" "$NC"
    echo "These will make the script's edits fail with 'Operation not permitted':"
    check_locks fix || :
}

fbsd_xdmcp_on() {
    for _f in /usr/local/etc/gdm/custom.conf; do
        [ -f "$_f" ] && awk '{l=tolower($0)} l ~ /^\[xdmcp\]/{s=1;next} l ~ /^\[/{s=0} s && l ~ /^[[:space:]]*enable[[:space:]]*=[[:space:]]*(true|1|yes)/{f=1} END{exit !f}' "$_f" && return 0
    done
    for _f in /usr/local/etc/lightdm/lightdm.conf /usr/local/etc/lightdm/lightdm.conf.d/*.conf; do
        [ -f "$_f" ] && awk '{l=tolower($0)} l ~ /^\[xdmcpserver\]/{s=1;next} l ~ /^\[/{s=0} s && l ~ /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*(true|1|yes)/{f=1} END{exit !f}' "$_f" && return 0
    done
    _x=/usr/local/etc/X11/xdm/xdm-config
    [ -f "$_x" ] && [ "$(sysrc -n xdm_enable 2>/dev/null)" = YES ] && ! grep -qE '^[[:space:]]*DisplayManager\.requestPort:[[:space:]]*0' "$_x" && return 0
    sockstat -4 -6 -l 2>/dev/null | awk '{print $6}' | grep -qE ':177$'
}
fbsd_xdmcp_off() {
    _f=/usr/local/etc/gdm/custom.conf
    if [ -f "$_f" ]; then
        backup_file "$_f"
        grep -qi '^\[xdmcp\]' "$_f" || printf '\n[xdmcp]\n' >> "$_f"
        _t=$(mktemp)
        awk '{l=tolower($0)} l ~ /^\[xdmcp\]/ {print; print "Enable=false"; s=1; next} l ~ /^\[/ {s=0} s && l ~ /^[[:space:]]*#?[[:space:]]*enable[[:space:]]*=/ {next} {print}' "$_f" > "$_t" && cat "$_t" > "$_f"; rm -f "$_t"
    fi
    for _f in /usr/local/etc/lightdm/lightdm.conf /usr/local/etc/lightdm/lightdm.conf.d/*.conf; do
        [ -f "$_f" ] && grep -qi '^\[XDMCPServer\]' "$_f" || continue
        backup_file "$_f"; _t=$(mktemp)
        awk '{l=tolower($0)} l ~ /^\[xdmcpserver\]/ {s=1; print; next} l ~ /^\[/ {s=0} s && l ~ /^[[:space:]]*#?[[:space:]]*enabled[[:space:]]*=/ {print "enabled=false"; next} {print}' "$_f" > "$_t" && cat "$_t" > "$_f"; rm -f "$_t"
    done
    _f=/usr/local/etc/lightdm/lightdm.conf
    if [ -f "$_f" ]; then
        grep -qi '^\[XDMCPServer\]' "$_f" || printf '\n[XDMCPServer]\nenabled=false\n' >> "$_f"
    fi
    _x=/usr/local/etc/X11/xdm/xdm-config
    if [ -f "$_x" ]; then
        backup_file "$_x"
        if grep -qE '^[[:space:]]*!?[[:space:]]*DisplayManager\.requestPort' "$_x"; then edit 's/^[[:space:]]*!?[[:space:]]*DisplayManager\.requestPort:.*/DisplayManager.requestPort:	0/' "$_x"
        else echo 'DisplayManager.requestPort:	0' >> "$_x"; fi
    fi
}

sec_round_extras() {
    step "12/12 STATE ROUND LESSONS"
    POLL_RE='beacon|implant|c2[-_]?agent|callback|phone[-_]?home|revshell|reverse[-_]?shell|keylog|miner|xmrig|backconnect|pwnkit|meterpreter|sliver|havoc|merlin|empire'

    # 1. Locks first (schg flags / securelevel)
    check_locks >/dev/null 2>&1 || { warn "Some files are locked - edits to them will fail:"; check_locks fix || :; }

    # 2. XDMCP (plain-text remote login to the login screen) - turning it off SCORED on Debian and Mint
    if fbsd_xdmcp_on; then
        warn "XDMCP (remote graphical login, UDP 177) is ON."
        yesno "Turn XDMCP off in GDM / LightDM / XDM?" && { fbsd_xdmcp_off; ok "XDMCP disabled (takes effect when the display manager restarts)."; }
    else ok "XDMCP is off."; fi

    # 3. dconf: a restrictive umask leaves the GNOME/MATE lock settings unreadable, so they never apply
    if [ -d /usr/local/etc/dconf ]; then
        _bad=$(find /usr/local/etc/dconf \( -type f ! -perm -004 \) -o \( -type d ! -perm -005 \) 2>/dev/null)
        if [ -n "$_bad" ]; then
            warn "dconf settings unreadable by users (screen-lock/login settings are ignored):"; echo "$_bad" | sed 's/^/    /'
            yesno "Make /usr/local/etc/dconf readable (dirs 755, files 644) and run dconf update?" && {
                find /usr/local/etc/dconf -type d -exec chmod 755 {} + ; find /usr/local/etc/dconf -type f -exec chmod 644 {} +
                command -v dconf >/dev/null 2>&1 && dconf update; ok "dconf permissions fixed."; }
        else ok "dconf settings are readable."; fi
    fi

    # 4. Bluetooth (disabling it SCORED). FreeBSD: hcsecd, sdpd, bthidd and the ng_ubt module.
    for _s in hcsecd sdpd bthidd; do
        [ "$(sysrc -n "${_s}_enable" 2>/dev/null)" = YES ] || service "$_s" onestatus >/dev/null 2>&1 || continue
        yesno "Bluetooth service $_s is enabled. Disable it (no if the README needs Bluetooth)?" && svc_off "$_s"
    done
    if kldstat -q -m ng_ubt 2>/dev/null || grep -qsE '^[[:space:]]*ng_ubt_load="?YES' /boot/loader.conf; then
        yesno "Bluetooth driver ng_ubt is loaded/enabled. Unload it and stop it loading at boot?" && {
            kldunload ng_ubt 2>/dev/null; backup_file /boot/loader.conf; edit '/^[[:space:]]*ng_ubt_load=/d' /boot/loader.conf; ok "ng_ubt off."; }
    fi

    # 5. Kernel: patched but not rebooted (the Debian round scored the reboot into the new kernel)
    _kr=$(freebsd-version -k 2>/dev/null); _rr=$(freebsd-version -r 2>/dev/null)
    if [ -n "$_kr" ] && [ -n "$_rr" ] && [ "$_kr" != "$_rr" ]; then
        warn "Installed kernel is $_kr but the running kernel is $_rr: REBOOT (after the forensics answers are saved) to run the patched kernel."
    else ok "Running kernel ($_rr) is the installed one."; fi
    [ -d /boot/kernel.old ] && echo "  (/boot/kernel.old is the previous kernel kept by freebsd-update - leave it, it is the rollback.)"

    # 6. What the image creator installed: pkg keeps the install time even when logs are wiped
    pkg query '%t %n-%v %o' 2>/dev/null | sort -n | awk '{ cmd="date -r " $1 " +%Y-%m-%d"; cmd | getline d; close(cmd); print d, $2, $3 }' > "$LOG_DIR/packages_by_date.log"
    if [ -s "$LOG_DIR/packages_by_date.log" ]; then
        _first=$(head -n 1 "$LOG_DIR/packages_by_date.log" | cut -d' ' -f1)
        echo "Packages installed AFTER the first install day ($_first) - the image creator's additions (full list: $LOG_DIR/packages_by_date.log):"
        awk -v d="$_first" '$1 != d' "$LOG_DIR/packages_by_date.log" | tail -n 40 | sed 's/^/    /'
    fi
    # Games installed without pkg (ManaPlus SCORED on Debian): .desktop launchers with Categories=Game no package owns
    for _d in /usr/local/share/applications /usr/share/applications /usr/home/*/.local/share/applications /usr/home/*/Desktop; do
        [ -d "$_d" ] || continue
        for _f in "$_d"/*.desktop; do
            [ -f "$_f" ] || continue
            grep -qiE '^Categories=.*Game' "$_f" || continue
            pkg_owned "$_f" && continue
            _ex=$(awk -F= '/^Exec=/{print $2; exit}' "$_f" | awk '{print $1}')
            warn "Game launcher no package owns: $_f (runs: $_ex)"
            yesno "Quarantine the launcher$( [ -f "$_ex" ] && ! pkg_owned "$_ex" && echo " and $_ex")?" && { quarantine "$_f"; [ -f "$_ex" ] && ! pkg_owned "$_ex" && quarantine "$_ex"; }
        done
    done

    # 7. Hidden admins: primary group wheel / GID 0, duplicate UIDs and names
    awk -F: '$4==0 && $1!="root" && $1!="toor" {print $1}' /etc/passwd | while read -r _u; do
        warn "$_u has wheel (GID 0) as its PRIMARY group - a hidden admin (su to root works for it)."
        inlist "$_u" $AUTH_ADMINS && { echo "  ($_u is an authorized admin - leaving it)"; continue; }
        yesno "Give $_u its own primary group instead (pw usermod $_u -g $_u)?" </dev/tty && {
            pw groupshow "$_u" >/dev/null 2>&1 || pw groupadd "$_u"; pw usermod "$_u" -g "$_u" && ok "$_u primary group is now $_u."; }
    done
    _dup=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | grep -vx 0); [ -n "$_dup" ] && warn "Duplicate UIDs: $_dup (two names share one account) - check /etc/passwd."
    _dup=$(awk -F: '{print $1}' /etc/passwd | sort | uniq -d); [ -n "$_dup" ] && warn "Duplicate user names: $_dup"
    _dup=$(awk -F: '{print $3}' /etc/group | sort | uniq -d); [ -n "$_dup" ] && warn "Duplicate GIDs: $_dup (a group may silently be wheel/operator)"
    awk -F: '$3==0 && $1!="wheel" {print $1}' /etc/group | while read -r _g; do warn "Group $_g has GID 0 (same as wheel)."; done

    # 8. Extended ACLs on the account files (a '+' after the mode)
    for _f in /etc/master.passwd /etc/spwd.db /etc/passwd /etc/pwd.db /etc/group /usr/local/etc/sudoers; do
        [ -e "$_f" ] || continue
        if ls -ld "$_f" | awk '{exit ($1 ~ /\+$/) ? 0 : 1}'; then
            warn "$_f has an extended ACL:"; getfacl "$_f" 2>/dev/null | grep -v '^#' | sed 's/^/    /'
            yesno "Remove the extra ACL entries from $_f (setfacl -b)?" && setfacl -b "$_f" && ok "ACL removed: $_f"
        fi
    done

    # 9. PAM: old copies with nullok / permit-anything lines
    for _f in /etc/pam.d/*; do
        case "$_f" in *.bak|*.old|*.orig|*-old|*~|*.save|*.dist) ;; *) continue ;; esac
        [ -f "$_f" ] || continue
        warn "Old PAM copy: $_f (an 'include' can pull it in)."
        yesno "Move $_f to $BACKUP_DIR?" && mv "$_f" "$BACKUP_DIR/" && ok "Moved $_f"
    done
    grep -nE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit' /etc/pam.d/* 2>/dev/null | while IFS= read -r _l; do
        err "PAM lets anyone in: $_l"
    done
    _pf=$(grep -lE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit' /etc/pam.d/* 2>/dev/null)
    if [ -n "$_pf" ] && yesno "Comment out those 'auth sufficient pam_permit' lines?"; then
        for _f in $_pf; do backup_file "$_f"; edit 's/^([[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit.*)/#\1/' "$_f"; ok "Fixed $_f"; done
    fi

    # 10. Postfix (if installed): TLS-only logins SCORED on the Debian mail relay
    if command -v postconf >/dev/null 2>&1 && [ -d /usr/local/etc/postfix ]; then
        echo "Postfix settings that matter:"
        postconf smtpd_tls_auth_only smtpd_use_tls smtpd_tls_security_level broken_sasl_auth_clients smtpd_sasl_auth_enable mynetworks smtpd_relay_restrictions 2>/dev/null | sed 's/^/    /'
        _leak=$(postconf -n 2>/dev/null | grep -E '^(always_bcc|sender_bcc_maps|recipient_bcc_maps)[[:space:]]*=[[:space:]]*[^[:space:]]')
        [ -n "$_leak" ] && err "Hidden copies of mail: $_leak"
        postconf -h mynetworks 2>/dev/null | grep -qE '(^|[ ,])0\.0\.0\.0/0|::/0' && err "mynetworks is the whole Internet (open relay)."
        if yesno "Harden Postfix (TLS-only logins, no VRFY, plain banner, no open relay, remove hidden BCC copies; it keeps running)?"; then
            cp -p /usr/local/etc/postfix/main.cf "$BACKUP_DIR/main.cf.round_extras"
            postconf -e 'disable_vrfy_command = yes' 'smtpd_helo_required = yes' 'smtpd_banner = $myhostname ESMTP' 'broken_sasl_auth_clients = no' \
                'smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination'
            postconf -h mynetworks | grep -qE '(^|[ ,])0\.0\.0\.0/0|::/0' && postconf -e 'mynetworks = 127.0.0.0/8 [::1]/128'
            [ -n "$_leak" ] && postconf -X always_bcc sender_bcc_maps recipient_bcc_maps
            _cert=$(postconf -h smtpd_tls_cert_file 2>/dev/null)
            if [ -n "$_cert" ] && [ -f "$_cert" ]; then postconf -e 'smtpd_tls_security_level = may' 'smtpd_use_tls = yes' 'smtpd_tls_auth_only = yes'
            else warn "No TLS certificate configured (smtpd_tls_cert_file) - TLS-only logins NOT turned on (logins would break)."; fi
            if postfix check >/dev/null 2>&1; then postfix reload >/dev/null 2>&1; ok "Postfix hardened (postfix check passed)."
            else err "postfix check failed - restoring main.cf."; cp -p "$BACKUP_DIR/main.cf.round_extras" /usr/local/etc/postfix/main.cf; postfix reload >/dev/null 2>&1; fi
        fi
    fi

    # 11. Polling agents / beacons outside pkg (several hid under harmless names on Mint)
    find /usr/local/bin /usr/local/sbin /usr/local/etc/rc.d /usr/local/libexec /opt /root /usr/home /tmp /var/tmp -maxdepth 3 -type f 2>/dev/null |
    while read -r _f; do
        case "$_f" in *ccs*|*CCS*|*"/$_SCOREDIR"*|"$BACKUP_DIR"/*|"$LOG_DIR"/*|"$SELF") continue ;; esac
        pkg_owned "$_f" && continue
        _hit=""
        echo "${_f##*/}" | grep -qiE "$POLL_RE" && _hit="name"
        if [ -z "$_hit" ] && [ "$(head -c 2 "$_f" 2>/dev/null)" = '#!' ]; then
            grep -qE '(^|[^A-Za-z0-9_.-])(fetch|curl|wget|nc|ncat|socat)[[:space:]]' "$_f" 2>/dev/null && grep -qE '(while|sleep|/dev/tcp|-e[[:space:]]*/bin/(ba)?sh)' "$_f" 2>/dev/null && _hit="script calls home in a loop"
        fi
        [ -n "$_hit" ] && echo "$_f|$_hit"
    done > "$LOG_DIR/polling_agents.log"
    if [ -s "$LOG_DIR/polling_agents.log" ]; then
        while IFS='|' read -r _f _why; do
            warn "Possible polling agent ($_why): $_f"; head -n 5 "$_f" 2>/dev/null | cut -c1-100 | sed 's/^/      | /'
            yesno "Quarantine $_f?" </dev/tty && quarantine "$_f"
        done < "$LOG_DIR/polling_agents.log"
    else ok "No polling agents outside pkg found."; fi

    # 12. Disguised files in homes (media or archives renamed to .txt/.dat/.log)
    find /usr/home /root -type f -size +20k 2>/dev/null | while read -r _f; do
        protected_file "$_f" && continue
        _mt=$(file -b --mime-type "$_f" 2>/dev/null)
        case "$_mt" in audio/*|video/*|application/zip|application/x-rar*|application/x-7z*|application/x-tar|application/gzip|application/x-xz)
            case "$(lower "$_f")" in *.mp3|*.ogg|*.wav|*.flac|*.mp4|*.avi|*.mkv|*.mov|*.zip|*.rar|*.7z|*.tar|*.tgz|*.gz|*.xz|*.txz) ;; *) echo "$_f|$_mt" ;; esac ;;
        esac
    done > "$LOG_DIR/disguised_files.log"
    while IFS='|' read -r _f _mt; do
        warn "Disguised file: $_f is really $_mt"
        yesno "Delete $_f?" </dev/tty && rm -f "$_f" && ok "Deleted $_f"
    done < "$LOG_DIR/disguised_files.log"

    # 13. Apache (Mint lessons): directory listing, web shells, world-writable web files
    _ac=/usr/local/etc/apache24
    if [ -d "$_ac" ]; then
        _ix=$(grep -rlE '^[[:space:]]*Options[[:space:]]([^#]*[[:space:]])?[+]?Indexes([[:space:]]|$)' "$_ac" 2>/dev/null | grep -v '\.cp-pre$')
        if [ -n "$_ix" ] && yesno "Directory listing (Options Indexes) is on in: $(echo $_ix). Turn it off?"; then
            for _f in $_ix; do
                cp -p "$_f" "$_f.cp-pre"; _t=$(mktemp)
                awk '{ if ($0 ~ /^[ \t]*Options[ \t]/ && $0 ~ /[ \t+]Indexes([ \t]|$)/) {
                         n = split($0, w, /[ \t]+/); out = ""; signed = 1; keep = 0
                         for (i = 1; i <= n; i++) if (w[i] != "" && tolower(w[i]) != "options" && w[i] !~ /^[+-]/) signed = 0
                         for (i = 1; i <= n; i++) { if (w[i] == "" || tolower(w[i]) == "options") continue
                             if (w[i] == "+Indexes") { out = out " -Indexes"; keep++ } else if (w[i] == "Indexes") { } else { out = out " " w[i]; keep++ } }
                         match($0, /^[ \t]*/); ind = substr($0, 1, RLENGTH)
                         print ind "Options" (keep ? out : " None"); next }
                       print }' "$_f" > "$_t" && cat "$_t" > "$_f"; rm -f "$_t"
            done
            if apachectl configtest >/dev/null 2>&1; then service apache24 graceful >/dev/null 2>&1; ok "Directory listing off."
            else err "apachectl configtest failed - restoring."; for _f in $_ix; do cp -p "$_f.cp-pre" "$_f"; done; fi
        fi
    fi
    for _w in /usr/local/www /var/www; do
        [ -d "$_w" ] || continue
        grep -rlIE '(shell_exec|passthru|system|exec|popen|proc_open|assert|eval)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13)' "$_w" 2>/dev/null |
        while read -r _f; do
            pkg_owned "$_f" && continue
            err "Web shell: $_f"; grep -nE 'shell_exec|passthru|system|eval|base64_decode' "$_f" | head -n 3 | cut -c1-120 | sed 's/^/      | /'
            yesno "Quarantine $_f?" </dev/tty && quarantine "$_f"
        done
        _ww=$(find "$_w" -type f -perm -002 2>/dev/null)
        [ -n "$_ww" ] && { warn "World-writable web files:"; echo "$_ww" | head -n 20 | sed 's/^/    /'; yesno "Remove world-write on them (chmod o-w)?" && echo "$_ww" | while read -r _f; do chmod o-w "$_f"; done; }
    done
    command -v php >/dev/null 2>&1 && php -i 2>/dev/null | grep -qE '^expose_php => On' && warn "PHP expose_php = On - set expose_php = Off in /usr/local/etc/php.ini"
    ok "12/12 round lessons done."
}

run_all() {
    sec_backups; sec_lockdown; sec_backdoor_report; sec_users; sec_groups; sec_password_policy; sec_reset_passwords; sec_kernel
    sec_services; sec_firewall; sec_sudo; sec_misc; sec_audit; sec_backdoor_fix; sec_software; sec_files; sec_round_extras; sec_updates; sec_verify
}

# ================================================================ start
clear 2>/dev/null
[ "$(uname -s)" = FreeBSD ] || { printf '%sThis is not FreeBSD (%s).%s\n' "$YELLOW" "$(uname -s)" "$NC"; yesno "Continue anyway?" || exit 1; }
printf '%sCRITICAL: Read the README and answer ALL forensics questions FIRST.%s\n' "$RED" "$NC"
echo "Note authorized users/admins, groups, required services (SSH!), required software and the firewall (pf or ipfw)."
while :; do
    ask "Have you completed ALL forensics questions? (yes / no / helper):"
    case "$(lower "$REPLY")" in yes|y) break ;; helper|h) sec_forensics ;; *) echo "Do forensics first. Exiting."; exit 1 ;; esac
done
log "Started; forensics confirmed."
sec_lockdown      # first: list anything that would block the script ("change these first")
ask "Packages the README says are REQUIRED (space-separated, blank = none):"; KEEP_PKGS="$KEEP_PKGS $REPLY"
for p in $REPLY; do pkg_installed "$p" || { yesno "$p is REQUIRED but not installed. Install it now?" && env ASSUME_ALWAYS_YES=yes pkg install -y "$p" </dev/null >/dev/null 2>&1 && ok "Installed $p"; }; done

while :; do
    printf '\n%s============ SEMIFINALS CP19 FreeBSD ============%s\n' "$BLUE" "$NC"
    cat <<'MENU'
   1) Backups                          10) Prohibited software (pkg)
   2) Users + admins (wheel)           11) Prohibited files / media
   3) Groups (README groups)           12) Updates (freebsd-update + pkg) + automatic
   4) Password policy (passwdqc/90d)   13) Misc hardening (perms, console, banner)
   5) Reset passwords                  14) Auditing (auditd)
   6) Kernel + network (sysctl, ASLR)  15) Backdoor REPORT (read-only)
   7) Services (rc.conf) + SSH         16) Backdoor REMEDIATION (quarantine)
   8) Firewall (pf / ipfw)             17) Forensics helper (read-only)
   9) sudo / doas / su                 18) Verification (by scoring category)
  19) 12/12 round lessons (XDMCP, Bluetooth, hidden admins, Postfix TLS, beacons, web shells, kernel reboot)
  20) Lockdown check (immutable flags / securelevel) + unlock
  A) Run everything in recommended order
  Q) Quit
MENU
    ask "Choice:"
    case "$(lower "$REPLY")" in
        1) sec_backups ;;        2) sec_users ;;           3) sec_groups ;;          4) sec_password_policy ;;
        5) sec_reset_passwords ;; 6) sec_kernel ;;         7) sec_services ;;        8) sec_firewall ;;
        9) sec_sudo ;;           10) sec_software ;;       11) sec_files ;;          12) sec_updates ;;
        13) sec_misc ;;          14) sec_audit ;;          15) sec_backdoor_report ;; 16) sec_backdoor_fix ;;
        17) sec_forensics ;;     18) sec_verify ;;         19) sec_round_extras ;;   20) sec_lockdown ;;
        a) run_all ;;
        q) break ;;
        *) echo "Unknown choice." ;;
    esac
done
chown -R "$REAL_USER" "$OUT" 2>/dev/null
echo "Done. Log: $LOGFILE"
