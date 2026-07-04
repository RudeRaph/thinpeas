#!/bin/bash
# thinpeas v2 - focused privilege escalation enumeration
# Fast, clean, only actionable findings

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

banner() { echo -e "\n${GREEN}═══════════════════════════════${NC}"; echo -e "${GREEN} $1${NC}"; echo -e "${GREEN}═══════════════════════════════${NC}"; }
hit() { echo -e "${RED}[HIT] $1${NC}"; }
info() { echo -e "${YELLOW}[*] $1${NC}"; }
note() { echo -e "${CYAN}[+] $1${NC}"; }

banner "CURRENT USER"
id
echo "Groups: $(groups)"

banner "OS & KERNEL"
uname -a
cat /etc/os-release 2>/dev/null | grep -E "NAME|VERSION"

banner "KERNEL EXPLOIT SUGGESTIONS"
kernel=$(uname -r)
note "Kernel: $kernel"
[ -f /usr/bin/pkexec ] && hit "pkexec found - check CVE-2021-4034 (PwnKit) - works on most Linux distros"
echo $kernel | grep -qE "^5\.(8|10|15|16|17)" && hit "Kernel may be vulnerable to CVE-2022-0847 (DirtyPipe)"
sudo --version 2>/dev/null | grep -qE "1\.(8\.[2-9]|9)" && hit "Sudo version may be vulnerable to CVE-2021-3156 (Baron Samedit)"

banner "SUID BINARIES (non-standard)"
find / -perm -4000 2>/dev/null | grep -v snap | grep -v "/usr/lib" | grep -v "/usr/bin/sudo" | grep -v "/usr/bin/su$" | grep -v "/usr/bin/mount" | grep -v "/usr/bin/umount" | grep -v "/usr/bin/passwd" | grep -v "/usr/bin/chfn" | grep -v "/usr/bin/chsh" | grep -v "/usr/bin/newgrp" | grep -v "/usr/bin/gpasswd" | grep -v "/usr/bin/fusermount" | while read f; do
    hit "$f"
done

banner "SUDO"
sudo -ln 2>/dev/null || echo "No NOPASSWD sudo rules"

banner "WRITABLE FILES OWNED BY ROOT (non-standard)"
find / -writable -user root -not -path "/proc/*" -not -path "/sys/*" -not -path "/dev/*" -not -path "/run/*" -not -path "/tmp*" -not -path "/var/tmp*" 2>/dev/null | grep -v snap | grep -v "home/$USER" | while read f; do
    hit "$f"
done

banner "WRITABLE SYSTEMD SERVICES"
find /etc/systemd /lib/systemd /usr/lib/systemd -writable 2>/dev/null | while read f; do
    hit "Writable service file: $f"
done

banner "WORLD-WRITABLE DIRECTORIES (non-standard)"
find / -writable -type d -not -path "/proc/*" -not -path "/sys/*" -not -path "/dev/*" -not -path "/run/*" -not -path "/tmp*" -not -path "/var/tmp*" 2>/dev/null | grep -v "home/$USER" | grep -v snap | while read d; do
    hit "$d"
done

banner "CRON JOBS"
cat /etc/crontab 2>/dev/null
for f in /etc/cron.d/*; do echo "==$f=="; cat $f 2>/dev/null; done
for user in $(cut -f1 -d: /etc/passwd); do
    out=$(crontab -l -u $user 2>/dev/null | grep -v "^#" | grep -v "^$")
    [ -n "$out" ] && echo "$out (user: $user)"
done

banner "WRITABLE CRON SCRIPTS"
find /etc/cron* /var/spool/cron* -writable 2>/dev/null | while read f; do hit "$f"; done

banner "INTERESTING CAPABILITIES"
getcap -r / 2>/dev/null | grep -v "^$" | while read f; do hit "$f"; done

banner "POLKIT / PKEXEC"
ls -la /usr/bin/pkexec 2>/dev/null && hit "pkexec present - try CVE-2021-4034 PwnKit"
pkexec --version 2>/dev/null

banner "WRITABLE PYTHON PATHS"
python3 -c "import sys; print('\n'.join(sys.path))" 2>/dev/null | while read p; do
    [ -n "$p" ] && [ -w "$p" ] && hit "Writable python3 path: $p"
done

banner "PROCESSES RUNNING AS ROOT (interesting)"
ps aux | grep -E "^root" | grep -v "\[" | grep -v "grep" | awk '{print $11}' | sort -u | grep -v "^/lib/systemd" | grep -v "^/sbin" | grep -v "^/usr/lib/systemd" | grep -v "^/usr/sbin" | grep -v "^vmware"

banner "NETWORK SERVICES LISTENING LOCALLY"
ss -tlnp 2>/dev/null | grep -E "127\.|::1"

banner "INTERESTING READABLE FILES"
[ -r /etc/shadow ] && hit "/etc/shadow is readable!"
[ -r /root/.ssh/id_rsa ] && hit "/root/.ssh/id_rsa is readable!"
[ -r /root/.bash_history ] && hit "/root/.bash_history is readable!" && cat /root/.bash_history
find /home -name "id_rsa" -o -name "id_ed25519" 2>/dev/null | while read f; do
    [ -r "$f" ] && hit "SSH key readable: $f"
done

banner "INTERESTING FILES IN HOME DIRECTORIES"
find /home /root -maxdepth 4 \( -name "*.txt" -o -name "*.bak" -o -name "*.zip" -o -name "*.json" -o -name "*.log" \) 2>/dev/null | grep -v ".cache" | while read f; do
    [ -r "$f" ] && note "$f"
done

banner "UNUSUAL DIRECTORIES IN ROOT /"
for dir in /*; do
    base=$(basename $dir)
    case $base in
        bin|boot|dev|etc|home|lib|lib32|lib64|libx32|lost+found|media|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var) ;;
        *) hit "Unusual directory: $dir" ;;
    esac
done

banner "CONFIG FILES WITH PASSWORDS"
grep -rh "password\|passwd\|DB_PASS" /var/www /etc/apache2 2>/dev/null | grep -v "^Binary" | grep -v ".pyc" | grep -v "^#" | grep -v "^//" | grep -iv "example\|sample\|placeholder\|function\|comment" | head -20

banner "MYSQL CREDENTIALS"
find / -name "wp-config.php" -o -name "config.php" 2>/dev/null | while read f; do
    [ -r "$f" ] && note "$f" && grep -i "pass\|user\|db_name" "$f" 2>/dev/null | grep -v "^#" | grep -v "^//"
done
[ -r /etc/mysql/debian.cnf ] && hit "/etc/mysql/debian.cnf readable!" && cat /etc/mysql/debian.cnf

banner "SAMBA"
[ -r /var/lib/samba/private/secrets.tdb ] && hit "/var/lib/samba/private/secrets.tdb readable - try: tdbdump /var/lib/samba/private/secrets.tdb"

banner "NFS EXPORTS"
cat /etc/exports 2>/dev/null && note "Check for no_root_squash"

banner "DOCKER/LXD"
groups | grep -q "docker" && hit "User is in docker group!"
groups | grep -q "lxd" && hit "User is in lxd group!"

banner "WRITABLE /etc/passwd or /etc/shadow"
[ -w /etc/passwd ] && hit "/etc/passwd is writable!"
[ -w /etc/shadow ] && hit "/etc/shadow is writable!"

banner "INSTALLED USEFUL TOOLS"
for t in gcc g++ python3 python2 perl ruby php wget curl nc netcat socat gdb vim base64; do
    p=$(which $t 2>/dev/null)
    [ -n "$p" ] && note "$t: $p"
done

banner "DONE - Check RED items first!"
