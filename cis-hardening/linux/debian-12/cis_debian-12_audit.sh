#!/usr/bin/env bash
# CIS Debian Linux 12 Benchmark - AUDIT (read-only)
# Generated from CIS_Multi_OS_Security_Benchmark workbook v6.0.0 (2026-10-14). STATIC REVIEW ONLY: not executed on any system by the author. Test in a lab first.
# Mode: audit only; no changes are made
set -u
if [ "$(id -u)" -ne 0 ]; then echo "Run as root (sudo)." >&2; exit 2; fi
ONLY=""; APPLY=0; INCLUDE_MODERATE=0; SHOW_ROLLBACK=0
usage() { echo "Usage: $0 [--apply] [--id CONTROL_ID] [--include-moderate] [--rollback]"; echo "  default: dry run (prints what would be run)"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --id) ONLY="${2:-}"; shift ;;
    --include-moderate) INCLUDE_MODERATE=1 ;;
    --rollback) SHOW_ROLLBACK=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
  shift
done
LOGDIR=/var/log/cis-hardening; BKDIR=/var/backups/cis-hardening
mkdir -p "$LOGDIR" "$BKDIR"
TS=$(date +%Y%m%d_%H%M%S)
LOG="$LOGDIR/run_$TS.log"
log() { printf '%s\n' "$*" | tee -a "$LOG"; }

chk_LNX_DEB_FSK_001() {
modprobe -n -v cramfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: cramfs cannot be loaded" || echo "FAIL: cramfs can be loaded"; lsmod | grep -w cramfs && echo "NOTE: cramfs currently loaded"
}

chk_LNX_DEB_FSK_002() {
modprobe -n -v dccp 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: dccp cannot be loaded" || echo "FAIL: dccp can be loaded"; lsmod | grep -w dccp && echo "NOTE: dccp currently loaded"
}

chk_LNX_DEB_FSK_003() {
modprobe -n -v freevxfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: freevxfs cannot be loaded" || echo "FAIL: freevxfs can be loaded"; lsmod | grep -w freevxfs && echo "NOTE: freevxfs currently loaded"
}

chk_LNX_DEB_FSK_004() {
modprobe -n -v hfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: hfs cannot be loaded" || echo "FAIL: hfs can be loaded"; lsmod | grep -w hfs && echo "NOTE: hfs currently loaded"
}

chk_LNX_DEB_FSK_005() {
modprobe -n -v hfsplus 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: hfsplus cannot be loaded" || echo "FAIL: hfsplus can be loaded"; lsmod | grep -w hfsplus && echo "NOTE: hfsplus currently loaded"
}

chk_LNX_DEB_FSK_006() {
modprobe -n -v jffs2 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: jffs2 cannot be loaded" || echo "FAIL: jffs2 can be loaded"; lsmod | grep -w jffs2 && echo "NOTE: jffs2 currently loaded"
}

chk_LNX_DEB_FSK_007() {
modprobe -n -v rds 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: rds cannot be loaded" || echo "FAIL: rds can be loaded"; lsmod | grep -w rds && echo "NOTE: rds currently loaded"
}

chk_LNX_DEB_FSK_008() {
modprobe -n -v sctp 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: sctp cannot be loaded" || echo "FAIL: sctp can be loaded"; lsmod | grep -w sctp && echo "NOTE: sctp currently loaded"
}

chk_LNX_DEB_FSK_009() {
modprobe -n -v tipc 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: tipc cannot be loaded" || echo "FAIL: tipc can be loaded"; lsmod | grep -w tipc && echo "NOTE: tipc currently loaded"
}

chk_LNX_DEB_FSK_010() {
modprobe -n -v udf 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: udf cannot be loaded" || echo "FAIL: udf can be loaded"; lsmod | grep -w udf && echo "NOTE: udf currently loaded"
}

chk_LNX_DEB_FSK_011() {
modprobe -n -v usb-storage 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: usb-storage cannot be loaded" || echo "FAIL: usb-storage can be loaded"; lsmod | grep -w usb-storage && echo "NOTE: usb-storage currently loaded"
}

chk_LNX_DEB_FSK_012() {
findmnt -kn -o OPTIONS /tmp | grep -Eqw 'nodev' && echo 'PASS: /tmp mounted nodev' || echo 'FAIL: /tmp not mounted nodev (or /tmp not a separate mount)'
}

chk_LNX_DEB_FSK_013() {
findmnt -kn -o OPTIONS /tmp | grep -Eqw 'noexec' && echo 'PASS: /tmp mounted noexec' || echo 'FAIL: /tmp not mounted noexec (or /tmp not a separate mount)'
}

chk_LNX_DEB_FSK_014() {
findmnt -kn -o OPTIONS /tmp | grep -Eqw 'nosuid' && echo 'PASS: /tmp mounted nosuid' || echo 'FAIL: /tmp not mounted nosuid (or /tmp not a separate mount)'
}

chk_LNX_DEB_PRC_001() {
v=$(sysctl -n kernel.randomize_va_space 2>/dev/null); [ "$v" = "2" ] && echo "PASS kernel.randomize_va_space=$v" || echo "FAIL kernel.randomize_va_space=$v (expected 2)"
}

chk_LNX_DEB_PRC_002() {
v=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null); [ "$v" = "1" ] && echo "PASS kernel.yama.ptrace_scope=$v" || echo "FAIL kernel.yama.ptrace_scope=$v (expected 1)"
}

chk_LNX_DEB_PRC_003() {
v=$(sysctl -n fs.suid_dumpable 2>/dev/null); [ "$v" = "0" ] && echo "PASS fs.suid_dumpable=$v" || echo "FAIL fs.suid_dumpable=$v (expected 0)"
}

chk_LNX_DEB_NET_001() {
v=$(sysctl -n net.ipv4.icmp_echo_ignore_broadcasts 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.icmp_echo_ignore_broadcasts=$v" || echo "FAIL net.ipv4.icmp_echo_ignore_broadcasts=$v (expected 1)"
}

chk_LNX_DEB_NET_002() {
v=$(sysctl -n net.ipv4.icmp_ignore_bogus_error_responses 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.icmp_ignore_bogus_error_responses=$v" || echo "FAIL net.ipv4.icmp_ignore_bogus_error_responses=$v (expected 1)"
}

chk_LNX_DEB_NET_003() {
v=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.accept_redirects=$v" || echo "FAIL net.ipv4.conf.all.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.accept_redirects=$v" || echo "FAIL net.ipv4.conf.default.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_redirects=$v" || echo "FAIL net.ipv6.conf.all.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_redirects=$v" || echo "FAIL net.ipv6.conf.default.accept_redirects=$v (expected 0)"
}

chk_LNX_DEB_NET_004() {
v=$(sysctl -n net.ipv4.ip_forward 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.ip_forward=$v" || echo "FAIL net.ipv4.ip_forward=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.forwarding=$v" || echo "FAIL net.ipv6.conf.all.forwarding=$v (expected 0)"
}

chk_LNX_DEB_NET_005() {
v=$(sysctl -n net.ipv4.conf.all.log_martians 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.all.log_martians=$v" || echo "FAIL net.ipv4.conf.all.log_martians=$v (expected 1)"; v=$(sysctl -n net.ipv4.conf.default.log_martians 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.default.log_martians=$v" || echo "FAIL net.ipv4.conf.default.log_martians=$v (expected 1)"
}

chk_LNX_DEB_NET_006() {
v=$(sysctl -n net.ipv6.conf.all.accept_ra 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_ra=$v" || echo "FAIL net.ipv6.conf.all.accept_ra=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_ra 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_ra=$v" || echo "FAIL net.ipv6.conf.default.accept_ra=$v (expected 0)"
}

chk_LNX_DEB_NET_007() {
v=$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.all.rp_filter=$v" || echo "FAIL net.ipv4.conf.all.rp_filter=$v (expected 1)"; v=$(sysctl -n net.ipv4.conf.default.rp_filter 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.default.rp_filter=$v" || echo "FAIL net.ipv4.conf.default.rp_filter=$v (expected 1)"
}

chk_LNX_DEB_NET_008() {
v=$(sysctl -n net.ipv4.conf.all.secure_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.secure_redirects=$v" || echo "FAIL net.ipv4.conf.all.secure_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.secure_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.secure_redirects=$v" || echo "FAIL net.ipv4.conf.default.secure_redirects=$v (expected 0)"
}

chk_LNX_DEB_NET_009() {
v=$(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.send_redirects=$v" || echo "FAIL net.ipv4.conf.all.send_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.send_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.send_redirects=$v" || echo "FAIL net.ipv4.conf.default.send_redirects=$v (expected 0)"
}

chk_LNX_DEB_NET_010() {
v=$(sysctl -n net.ipv4.conf.all.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.accept_source_route=$v" || echo "FAIL net.ipv4.conf.all.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.accept_source_route=$v" || echo "FAIL net.ipv4.conf.default.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_source_route=$v" || echo "FAIL net.ipv6.conf.all.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_source_route=$v" || echo "FAIL net.ipv6.conf.default.accept_source_route=$v (expected 0)"
}

chk_LNX_DEB_NET_011() {
v=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.tcp_syncookies=$v" || echo "FAIL net.ipv4.tcp_syncookies=$v (expected 1)"
}

chk_LNX_DEB_SVC_001() {
ss -lntp 2>/dev/null | grep -E ':(25|465|587)\s' ; postconf -h inet_interfaces 2>/dev/null
}

chk_LNX_DEB_SVC_002() {
for s in autofs.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_003() {
for s in avahi-daemon.service avahi-daemon.socket; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_004() {
for s in cups.service cups.socket cups.path; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_005() {
for s in isc-dhcp-server.service isc-dhcp-server6.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_006() {
for s in bind9.service named.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_007() {
for s in vsftpd.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_008() {
for s in apache2.service nginx.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_009() {
for s in nfs-server.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_010() {
for s in rpcbind.service rpcbind.socket; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_011() {
for s in rsync.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_012() {
for s in smbd.service nmbd.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SVC_013() {
for s in snmpd.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done
}

chk_LNX_DEB_SSH_001() {
sshd -T 2>/dev/null | grep -i '^banner ' || echo 'FAIL: Banner not reported by sshd -T'
}

chk_LNX_DEB_SSH_002() {
sshd -T 2>/dev/null | grep -i '^ciphers ' || echo 'FAIL: Ciphers not reported by sshd -T'
}

chk_LNX_DEB_SSH_003() {
sshd -T 2>/dev/null | grep -i '^clientaliveinterval ' || echo 'FAIL: ClientAliveInterval not reported by sshd -T'; sshd -T 2>/dev/null | grep -i '^clientalivecountmax ' || echo 'FAIL: ClientAliveCountMax not reported by sshd -T'
}

chk_LNX_DEB_SSH_004() {
sshd -T 2>/dev/null | grep -i '^permitemptypasswords ' || echo 'FAIL: PermitEmptyPasswords not reported by sshd -T'
}

chk_LNX_DEB_SSH_005() {
sshd -T 2>/dev/null | grep -i '^gssapiauthentication ' || echo 'FAIL: GSSAPIAuthentication not reported by sshd -T'
}

chk_LNX_DEB_SSH_006() {
sshd -T 2>/dev/null | grep -i '^hostbasedauthentication ' || echo 'FAIL: HostbasedAuthentication not reported by sshd -T'
}

chk_LNX_DEB_SSH_007() {
sshd -T 2>/dev/null | grep -i '^ignorerhosts ' || echo 'FAIL: IgnoreRhosts not reported by sshd -T'
}

chk_LNX_DEB_SSH_008() {
sshd -T 2>/dev/null | grep -i '^kexalgorithms ' || echo 'FAIL: KexAlgorithms not reported by sshd -T'
}

chk_LNX_DEB_SSH_009() {
sshd -T 2>/dev/null | grep -i '^logingracetime ' || echo 'FAIL: LoginGraceTime not reported by sshd -T'
}

chk_LNX_DEB_SSH_010() {
sshd -T 2>/dev/null | grep -i '^loglevel ' || echo 'FAIL: LogLevel not reported by sshd -T'
}

chk_LNX_DEB_SSH_011() {
sshd -T 2>/dev/null | grep -i '^macs ' || echo 'FAIL: MACs not reported by sshd -T'
}

chk_LNX_DEB_SSH_012() {
sshd -T 2>/dev/null | grep -i '^maxauthtries ' || echo 'FAIL: MaxAuthTries not reported by sshd -T'
}

chk_LNX_DEB_SSH_013() {
sshd -T 2>/dev/null | grep -i '^maxsessions ' || echo 'FAIL: MaxSessions not reported by sshd -T'
}

chk_LNX_DEB_SSH_014() {
sshd -T 2>/dev/null | grep -i '^maxstartups ' || echo 'FAIL: MaxStartups not reported by sshd -T'
}

chk_LNX_DEB_SSH_015() {
sshd -T 2>/dev/null | grep -i '^permitrootlogin ' || echo 'FAIL: PermitRootLogin not reported by sshd -T'
}

chk_LNX_DEB_SSH_016() {
sshd -T 2>/dev/null | grep -i '^usepam ' || echo 'FAIL: UsePAM not reported by sshd -T'
}

chk_LNX_DEB_SSH_017() {
sshd -T 2>/dev/null | grep -i '^permituserenvironment ' || echo 'FAIL: PermitUserEnvironment not reported by sshd -T'
}

chk_LNX_DEB_SSH_018() {
sshd -T 2>/dev/null | grep -i '^disableforwarding ' || echo 'FAIL: DisableForwarding not reported by sshd -T'
}

chk_LNX_DEB_PRM_001() {
stat -c '%a %U:%G %n' /etc/crontab
}

chk_LNX_DEB_PRM_002() {
stat -c '%a %U:%G %n' /etc/group
}

chk_LNX_DEB_PRM_003() {
stat -c '%a %U:%G %n' /etc/gshadow
}

chk_LNX_DEB_PRM_004() {
stat -c '%a %U:%G %n' /etc/issue
}

chk_LNX_DEB_PRM_005() {
stat -c '%a %U:%G %n' /etc/issue.net
}

chk_LNX_DEB_PRM_006() {
stat -c '%a %U:%G %n' /etc/passwd
}

chk_LNX_DEB_PRM_007() {
stat -c '%a %U:%G %n' /etc/shadow
}

chk_LNX_DEB_PRM_008() {
stat -c '%a %U:%G %n' /etc/ssh/sshd_config
}

chk_LNX_DEB_PRM_009() {
df --local -P | awk 'NR!=1 {print $6}' | xargs -I '{}' find '{}' -xdev \( -nouser -o -nogroup \) 2>/dev/null
}

chk_LNX_DEB_PRM_010() {
df --local -P | awk 'NR!=1 {print $6}' | xargs -I '{}' find '{}' -xdev -type f -perm -0002 2>/dev/null
}

chk_LNX_DEB_BAN_001() {
grep -Eiq '(\\v|\\r|\\m|\\s)' /etc/issue && echo 'FAIL: /etc/issue leaks OS info' || echo 'PASS'; cat /etc/issue
}

chk_LNX_DEB_BAN_002() {
grep -Eiq '(\\v|\\r|\\m|\\s)' /etc/issue.net && echo 'FAIL: /etc/issue.net leaks OS info' || echo 'PASS'; cat /etc/issue.net
}

chk_LNX_DEB_TIM_001() {
systemctl is-active chronyd chrony systemd-timesyncd 2>/dev/null; timedatectl show -p NTPSynchronized --value
}

chk_LNX_DEB_FWL_001() {
ufw status verbose | grep -i '^Default:'
}

chk_LNX_DEB_FWL_002() {
dpkg-query -W -f='${Status}\n' ufw 2>&1; ufw status verbose 2>&1 | head -5
}

chk_LNX_DEB_MAC_001() {
aa-status | head -20; aa-status --complaining
}

chk_LNX_DEB_MAC_002() {
dpkg -s apparmor apparmor-utils 2>&1 | grep -E '^(Package|Status)'; grep -E 'apparmor=1' /proc/cmdline && echo 'PASS' || echo 'FAIL: apparmor not enabled on kernel cmdline'
}

chk_LNX_DEB_BOO_001() {
stat -c '%a %U:%G %n' /boot/grub/grub.cfg
}

chk_LNX_DEB_BOO_002() {
grep -E '^(set superusers|password_pbkdf2)' /boot/grub/grub.cfg /etc/grub.d/* 2>/dev/null
}

chk_LNX_DEB_LOG_001() {
systemctl is-active systemd-journald; grep -Rhi '^Storage=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/ 2>/dev/null
}

chk_LNX_DEB_LOG_002() {
systemctl is-enabled rsyslog; systemctl is-active rsyslog
}

chk_LNX_DEB_LOG_003() {
grep -RhE '^\$FileCreateMode' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
}

chk_LNX_DEB_AUD_001() {
grep -Eo 'audit_backlog_limit=[0-9]+' /proc/cmdline || echo 'FAIL: audit_backlog_limit not set'
}

chk_LNX_DEB_AUD_002() {
grep -E '(^| )audit=1( |$)' /proc/cmdline && echo PASS || echo 'FAIL: audit=1 missing from kernel cmdline'
}

chk_LNX_DEB_AUD_003() {
auditctl -l | grep -c -- '-k identity' ; ls /etc/audit/rules.d/50-cis-identity.rules 2>&1
}

chk_LNX_DEB_AUD_004() {
auditctl -s | grep -E 'enabled'
}

chk_LNX_DEB_AUD_005() {
auditctl -l | grep -c -- '-k logins' ; ls /etc/audit/rules.d/50-cis-logins.rules 2>&1
}

chk_LNX_DEB_AUD_006() {
auditctl -l | grep -c -- '-k scope' ; ls /etc/audit/rules.d/50-cis-scope.rules 2>&1
}

chk_LNX_DEB_AUD_007() {
auditctl -l | grep -c -- '-k time-change' ; ls /etc/audit/rules.d/50-cis-time-change.rules 2>&1
}

chk_LNX_DEB_AUD_008() {
systemctl is-enabled auditd; systemctl is-active auditd
}

chk_LNX_DEB_AUD_009() {
dpkg-query -W -f='${Status}' auditd 2>/dev/null | grep -q 'install ok installed' && echo 'PASS: installed' || echo 'FAIL: not installed'
}

chk_LNX_DEB_INT_001() {
dpkg-query -W -f='${Status}' aide 2>/dev/null | grep -q 'install ok installed' && echo 'PASS: installed' || echo 'FAIL: not installed'
}

chk_LNX_DEB_INT_002() {
grep -Rl 'aide' /etc/cron.d /etc/cron.daily /etc/crontab 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -i aide
}

chk_LNX_DEB_JOB_001() {
ls -l /etc/cron.allow /etc/cron.deny 2>&1
}

chk_LNX_DEB_JOB_002() {
systemctl is-enabled cron; systemctl is-active cron
}

chk_LNX_DEB_PRV_001() {
grep -Ei '^\s*auth\s+(required|requisite)\s+pam_wheel\.so\s+.*use_uid.*group=' /etc/pam.d/su || echo 'FAIL: su not restricted'
}

chk_LNX_DEB_PRV_002() {
grep -rEi '^\s*Defaults\s+([^#]+,\s*)?logfile=' /etc/sudoers /etc/sudoers.d/ || echo 'FAIL: logfile not set'
}

chk_LNX_DEB_PRV_003() {
grep -rEi '^\s*Defaults\s+([^#]+,\s*)?use_pty' /etc/sudoers /etc/sudoers.d/ || echo 'FAIL: use_pty not set'
}

chk_LNX_DEB_PWD_001() {
awk -F: '($2 == "") {print $1}' /etc/shadow
}

chk_LNX_DEB_PWD_002() {
grep -E '^\s*(deny|unlock_time)' /etc/security/faillock.conf 2>/dev/null; grep -R 'pam_faillock' /etc/pam.d/ 2>/dev/null
}

chk_LNX_DEB_PWD_003() {
useradd -D | grep INACTIVE; awk -F: '($2 ~ /^\$/ && ($7 > 45 || $7 == "")) {print $1": "$7}' /etc/shadow
}

chk_LNX_DEB_PWD_004() {
grep -E '^\s*PASS_MAX_DAYS' /etc/login.defs; awk -F: '($2 ~ /^\$/ && ($5 > 365 || $5 == "")) {print $1": "$5}' /etc/shadow
}

chk_LNX_DEB_PWD_005() {
grep -E '^\s*PASS_MIN_DAYS' /etc/login.defs; awk -F: '($2 ~ /^\$/ && $4 < 1) {print $1": "$4}' /etc/shadow
}

chk_LNX_DEB_PWD_006() {
grep -RhE '^\s*minlen\s*=' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/ 2>/dev/null
}

chk_LNX_DEB_PWD_007() {
grep -E '^\s*PASS_WARN_AGE' /etc/login.defs; awk -F: '($2 ~ /^\$/ && $6 < 7) {print $1": "$6}' /etc/shadow
}

chk_LNX_DEB_PWD_008() {
grep -RhE '^\s*(readonly\s+)?TMOUT=' /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/bashrc 2>/dev/null
}

chk_LNX_DEB_PWD_009() {
awk -F: '($3 == 0) {print $1}' /etc/passwd
}

chk_LNX_DEB_PWD_010() {
grep -E '^\s*UMASK' /etc/login.defs; grep -Rh 'umask' /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/bashrc 2>/dev/null
}

chk_LNX_DEB_PKG_001() {
grep -rE 'trusted=yes|allow-insecure|Acquire::AllowInsecureRepositories' /etc/apt/ 2>/dev/null || echo 'PASS: no unsigned-repository overrides'; apt-key list 2>&1 | head -3; ls /etc/apt/trusted.gpg.d /etc/apt/keyrings 2>/dev/null
}

chk_LNX_DEB_PKG_002() {
apt-get update -qq && apt list --upgradable 2>/dev/null
}

run_check() { local id="$1" name="$2" fn="$3"; log ""; log "=== $id  $name"; "$fn" 2>&1 | tee -a "$LOG"; }
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-001' ] && run_check 'LNX-DEB-FSK-001' 'Disable kernel module: cramfs' chk_LNX_DEB_FSK_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-002' ] && run_check 'LNX-DEB-FSK-002' 'Disable kernel module: dccp' chk_LNX_DEB_FSK_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-003' ] && run_check 'LNX-DEB-FSK-003' 'Disable kernel module: freevxfs' chk_LNX_DEB_FSK_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-004' ] && run_check 'LNX-DEB-FSK-004' 'Disable kernel module: hfs' chk_LNX_DEB_FSK_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-005' ] && run_check 'LNX-DEB-FSK-005' 'Disable kernel module: hfsplus' chk_LNX_DEB_FSK_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-006' ] && run_check 'LNX-DEB-FSK-006' 'Disable kernel module: jffs2' chk_LNX_DEB_FSK_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-007' ] && run_check 'LNX-DEB-FSK-007' 'Disable kernel module: rds' chk_LNX_DEB_FSK_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-008' ] && run_check 'LNX-DEB-FSK-008' 'Disable kernel module: sctp' chk_LNX_DEB_FSK_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-009' ] && run_check 'LNX-DEB-FSK-009' 'Disable kernel module: tipc' chk_LNX_DEB_FSK_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-010' ] && run_check 'LNX-DEB-FSK-010' 'Disable kernel module: udf' chk_LNX_DEB_FSK_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-011' ] && run_check 'LNX-DEB-FSK-011' 'Disable kernel module: usb-storage' chk_LNX_DEB_FSK_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-012' ] && run_check 'LNX-DEB-FSK-012' '/tmp mounted with nodev' chk_LNX_DEB_FSK_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-013' ] && run_check 'LNX-DEB-FSK-013' '/tmp mounted with noexec' chk_LNX_DEB_FSK_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FSK-014' ] && run_check 'LNX-DEB-FSK-014' '/tmp mounted with nosuid' chk_LNX_DEB_FSK_014
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRC-001' ] && run_check 'LNX-DEB-PRC-001' 'Address space layout randomization is enabled' chk_LNX_DEB_PRC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRC-002' ] && run_check 'LNX-DEB-PRC-002' 'ptrace_scope is restricted' chk_LNX_DEB_PRC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRC-003' ] && run_check 'LNX-DEB-PRC-003' 'Core dumps of setuid programs are disabled (fs.suid_dumpable)' chk_LNX_DEB_PRC_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-001' ] && run_check 'LNX-DEB-NET-001' 'Broadcast ICMP requests are ignored' chk_LNX_DEB_NET_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-002' ] && run_check 'LNX-DEB-NET-002' 'Bogus ICMP responses are ignored' chk_LNX_DEB_NET_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-003' ] && run_check 'LNX-DEB-NET-003' 'ICMP redirects are not accepted' chk_LNX_DEB_NET_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-004' ] && run_check 'LNX-DEB-NET-004' 'IP forwarding is disabled' chk_LNX_DEB_NET_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-005' ] && run_check 'LNX-DEB-NET-005' 'Suspicious packets are logged' chk_LNX_DEB_NET_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-006' ] && run_check 'LNX-DEB-NET-006' 'IPv6 router advertisements are not accepted' chk_LNX_DEB_NET_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-007' ] && run_check 'LNX-DEB-NET-007' 'Reverse path filtering is enabled' chk_LNX_DEB_NET_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-008' ] && run_check 'LNX-DEB-NET-008' 'Secure ICMP redirects are not accepted' chk_LNX_DEB_NET_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-009' ] && run_check 'LNX-DEB-NET-009' 'Packet redirect sending is disabled' chk_LNX_DEB_NET_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-010' ] && run_check 'LNX-DEB-NET-010' 'Source routed packets are not accepted' chk_LNX_DEB_NET_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-NET-011' ] && run_check 'LNX-DEB-NET-011' 'TCP SYN cookies are enabled' chk_LNX_DEB_NET_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-001' ] && run_check 'LNX-DEB-SVC-001' 'Mail transfer agent is configured for local-only mode' chk_LNX_DEB_SVC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-002' ] && run_check 'LNX-DEB-SVC-002' 'Disable autofs when not required' chk_LNX_DEB_SVC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-003' ] && run_check 'LNX-DEB-SVC-003' 'Disable avahi-daemon (mDNS/zeroconf) when not required' chk_LNX_DEB_SVC_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-004' ] && run_check 'LNX-DEB-SVC-004' 'Disable CUPS print server when not required' chk_LNX_DEB_SVC_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-005' ] && run_check 'LNX-DEB-SVC-005' 'Disable DHCP server when not required' chk_LNX_DEB_SVC_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-006' ] && run_check 'LNX-DEB-SVC-006' 'Disable DNS server (BIND) when not required' chk_LNX_DEB_SVC_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-007' ] && run_check 'LNX-DEB-SVC-007' 'Disable FTP server (vsftpd) when not required' chk_LNX_DEB_SVC_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-008' ] && run_check 'LNX-DEB-SVC-008' 'Disable Web server (Apache/nginx) when not required' chk_LNX_DEB_SVC_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-009' ] && run_check 'LNX-DEB-SVC-009' 'Disable NFS server (nfs-server) when not required' chk_LNX_DEB_SVC_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-010' ] && run_check 'LNX-DEB-SVC-010' 'Disable rpcbind when not required' chk_LNX_DEB_SVC_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-011' ] && run_check 'LNX-DEB-SVC-011' 'Disable rsync daemon when not required' chk_LNX_DEB_SVC_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-012' ] && run_check 'LNX-DEB-SVC-012' 'Disable Samba file server when not required' chk_LNX_DEB_SVC_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SVC-013' ] && run_check 'LNX-DEB-SVC-013' 'Disable SNMP daemon when not required' chk_LNX_DEB_SVC_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-001' ] && run_check 'LNX-DEB-SSH-001' 'sshd Banner is configured' chk_LNX_DEB_SSH_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-002' ] && run_check 'LNX-DEB-SSH-002' 'sshd Ciphers is configured' chk_LNX_DEB_SSH_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-003' ] && run_check 'LNX-DEB-SSH-003' 'sshd ClientAliveInterval and ClientAliveCountMax are configured' chk_LNX_DEB_SSH_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-004' ] && run_check 'LNX-DEB-SSH-004' 'sshd PermitEmptyPasswords is configured' chk_LNX_DEB_SSH_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-005' ] && run_check 'LNX-DEB-SSH-005' 'sshd GSSAPIAuthentication is configured' chk_LNX_DEB_SSH_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-006' ] && run_check 'LNX-DEB-SSH-006' 'sshd HostbasedAuthentication is configured' chk_LNX_DEB_SSH_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-007' ] && run_check 'LNX-DEB-SSH-007' 'sshd IgnoreRhosts is configured' chk_LNX_DEB_SSH_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-008' ] && run_check 'LNX-DEB-SSH-008' 'sshd KexAlgorithms is configured' chk_LNX_DEB_SSH_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-009' ] && run_check 'LNX-DEB-SSH-009' 'sshd LoginGraceTime is configured' chk_LNX_DEB_SSH_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-010' ] && run_check 'LNX-DEB-SSH-010' 'sshd LogLevel is configured' chk_LNX_DEB_SSH_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-011' ] && run_check 'LNX-DEB-SSH-011' 'sshd MACs is configured' chk_LNX_DEB_SSH_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-012' ] && run_check 'LNX-DEB-SSH-012' 'sshd MaxAuthTries is configured' chk_LNX_DEB_SSH_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-013' ] && run_check 'LNX-DEB-SSH-013' 'sshd MaxSessions is configured' chk_LNX_DEB_SSH_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-014' ] && run_check 'LNX-DEB-SSH-014' 'sshd MaxStartups is configured' chk_LNX_DEB_SSH_014
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-015' ] && run_check 'LNX-DEB-SSH-015' 'sshd PermitRootLogin is configured' chk_LNX_DEB_SSH_015
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-016' ] && run_check 'LNX-DEB-SSH-016' 'sshd UsePAM is configured' chk_LNX_DEB_SSH_016
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-017' ] && run_check 'LNX-DEB-SSH-017' 'sshd PermitUserEnvironment is configured' chk_LNX_DEB_SSH_017
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-SSH-018' ] && run_check 'LNX-DEB-SSH-018' 'sshd DisableForwarding is configured' chk_LNX_DEB_SSH_018
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-001' ] && run_check 'LNX-DEB-PRM-001' 'Permissions on /etc/crontab are configured' chk_LNX_DEB_PRM_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-002' ] && run_check 'LNX-DEB-PRM-002' 'Permissions on /etc/group are configured' chk_LNX_DEB_PRM_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-003' ] && run_check 'LNX-DEB-PRM-003' 'Permissions on /etc/gshadow are configured' chk_LNX_DEB_PRM_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-004' ] && run_check 'LNX-DEB-PRM-004' 'Permissions on /etc/issue are configured' chk_LNX_DEB_PRM_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-005' ] && run_check 'LNX-DEB-PRM-005' 'Permissions on /etc/issue.net are configured' chk_LNX_DEB_PRM_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-006' ] && run_check 'LNX-DEB-PRM-006' 'Permissions on /etc/passwd are configured' chk_LNX_DEB_PRM_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-007' ] && run_check 'LNX-DEB-PRM-007' 'Permissions on /etc/shadow are configured' chk_LNX_DEB_PRM_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-008' ] && run_check 'LNX-DEB-PRM-008' 'Permissions on /etc/ssh/sshd_config are configured' chk_LNX_DEB_PRM_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-009' ] && run_check 'LNX-DEB-PRM-009' 'No files or directories without an owner or group exist' chk_LNX_DEB_PRM_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRM-010' ] && run_check 'LNX-DEB-PRM-010' 'No unauthorized world-writable files exist' chk_LNX_DEB_PRM_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-BAN-001' ] && run_check 'LNX-DEB-BAN-001' 'Local login warning banner is configured' chk_LNX_DEB_BAN_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-BAN-002' ] && run_check 'LNX-DEB-BAN-002' 'Remote login warning banner is configured' chk_LNX_DEB_BAN_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-TIM-001' ] && run_check 'LNX-DEB-TIM-001' 'Time synchronization is in use' chk_LNX_DEB_TIM_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FWL-001' ] && run_check 'LNX-DEB-FWL-001' 'Default deny inbound firewall policy' chk_LNX_DEB_FWL_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-FWL-002' ] && run_check 'LNX-DEB-FWL-002' 'A host firewall utility is installed and enabled' chk_LNX_DEB_FWL_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-MAC-001' ] && run_check 'LNX-DEB-MAC-001' 'Mandatory access control is in enforcing mode' chk_LNX_DEB_MAC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-MAC-002' ] && run_check 'LNX-DEB-MAC-002' 'Mandatory access control framework is installed and enabled' chk_LNX_DEB_MAC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-BOO-001' ] && run_check 'LNX-DEB-BOO-001' 'Bootloader configuration permissions are configured' chk_LNX_DEB_BOO_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-BOO-002' ] && run_check 'LNX-DEB-BOO-002' 'Bootloader password is set' chk_LNX_DEB_BOO_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-LOG-001' ] && run_check 'LNX-DEB-LOG-001' 'systemd-journald is enabled and persistent' chk_LNX_DEB_LOG_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-LOG-002' ] && run_check 'LNX-DEB-LOG-002' 'rsyslog is installed and enabled' chk_LNX_DEB_LOG_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-LOG-003' ] && run_check 'LNX-DEB-LOG-003' 'rsyslog default file permissions are configured' chk_LNX_DEB_LOG_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-001' ] && run_check 'LNX-DEB-AUD-001' 'audit_backlog_limit is sufficient' chk_LNX_DEB_AUD_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-002' ] && run_check 'LNX-DEB-AUD-002' 'Auditing for processes that start prior to auditd is enabled' chk_LNX_DEB_AUD_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-003' ] && run_check 'LNX-DEB-AUD-003' 'Events that modify user/group information are collected' chk_LNX_DEB_AUD_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-004' ] && run_check 'LNX-DEB-AUD-004' 'The audit configuration is immutable' chk_LNX_DEB_AUD_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-005' ] && run_check 'LNX-DEB-AUD-005' 'Login and logout events are collected' chk_LNX_DEB_AUD_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-006' ] && run_check 'LNX-DEB-AUD-006' 'Changes to sudo configuration are collected' chk_LNX_DEB_AUD_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-007' ] && run_check 'LNX-DEB-AUD-007' 'Events that modify date and time are collected' chk_LNX_DEB_AUD_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-008' ] && run_check 'LNX-DEB-AUD-008' 'auditd service is enabled and active' chk_LNX_DEB_AUD_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-AUD-009' ] && run_check 'LNX-DEB-AUD-009' 'auditd is installed and enabled' chk_LNX_DEB_AUD_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-INT-001' ] && run_check 'LNX-DEB-INT-001' 'AIDE is installed' chk_LNX_DEB_INT_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-INT-002' ] && run_check 'LNX-DEB-INT-002' 'Filesystem integrity is regularly checked' chk_LNX_DEB_INT_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-JOB-001' ] && run_check 'LNX-DEB-JOB-001' 'Access to cron is restricted to authorized users' chk_LNX_DEB_JOB_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-JOB-002' ] && run_check 'LNX-DEB-JOB-002' 'cron daemon is enabled and active' chk_LNX_DEB_JOB_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRV-001' ] && run_check 'LNX-DEB-PRV-001' 'Access to the su command is restricted' chk_LNX_DEB_PRV_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRV-002' ] && run_check 'LNX-DEB-PRV-002' 'sudo log file exists' chk_LNX_DEB_PRV_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PRV-003' ] && run_check 'LNX-DEB-PRV-003' 'sudo commands use a pseudo terminal (use_pty)' chk_LNX_DEB_PRV_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-001' ] && run_check 'LNX-DEB-PWD-001' 'No accounts have empty password fields' chk_LNX_DEB_PWD_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-002' ] && run_check 'LNX-DEB-PWD-002' 'Account lockout after failed attempts (faillock)' chk_LNX_DEB_PWD_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-003' ] && run_check 'LNX-DEB-PWD-003' 'Inactive password lock is 45 days or less' chk_LNX_DEB_PWD_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-004' ] && run_check 'LNX-DEB-PWD-004' 'Password expiration is 365 days or less' chk_LNX_DEB_PWD_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-005' ] && run_check 'LNX-DEB-PWD-005' 'Minimum days between password changes is configured' chk_LNX_DEB_PWD_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-006' ] && run_check 'LNX-DEB-PWD-006' 'Password length and complexity are enforced (pwquality)' chk_LNX_DEB_PWD_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-007' ] && run_check 'LNX-DEB-PWD-007' 'Password expiration warning days is 7 or more' chk_LNX_DEB_PWD_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-008' ] && run_check 'LNX-DEB-PWD-008' 'Default user shell timeout is 900 seconds or less' chk_LNX_DEB_PWD_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-009' ] && run_check 'LNX-DEB-PWD-009' 'Only root has UID 0' chk_LNX_DEB_PWD_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PWD-010' ] && run_check 'LNX-DEB-PWD-010' 'Default user umask is 027 or more restrictive' chk_LNX_DEB_PWD_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PKG-001' ] && run_check 'LNX-DEB-PKG-001' 'Package signature checking (gpgcheck) is enabled' chk_LNX_DEB_PKG_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-DEB-PKG-002' ] && run_check 'LNX-DEB-PKG-002' 'Updates and security patches are installed' chk_LNX_DEB_PKG_002
log ""; log "Audit complete. Log: $LOG"
