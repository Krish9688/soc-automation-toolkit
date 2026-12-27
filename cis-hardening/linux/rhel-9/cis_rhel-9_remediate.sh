#!/usr/bin/env bash
# CIS Red Hat Enterprise Linux 9 Benchmark - REMEDIATION
# Generated from CIS_Multi_OS_Security_Benchmark workbook v6.0.0 (2026-10-14). STATIC REVIEW ONLY: not executed on any system by the author. Test in a lab first.
# Mode: dry run by default; --apply to change. Low/Safe risk only unless --include-moderate or --id is used. High-risk and approval-required controls run only with --id.
set -u
if [ "$(id -u)" -ne 0 ]; then echo "Run as root (sudo)." >&2; exit 2; fi
APPLY=0; ONLY=""; INCLUDE_MODERATE=0; SHOW_ROLLBACK=0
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

snapshot() {
  [ "$APPLY" -eq 1 ] || return 0
  [ -f "$BKDIR/.snap_$TS" ] && return 0
  tar -czf "$BKDIR/etc_$TS.tar.gz" /etc 2>/dev/null && touch "$BKDIR/.snap_$TS" && log "Configuration snapshot: $BKDIR/etc_$TS.tar.gz"
}
run_fix() {
  local id="$1" name="$2" risk="$3" appr="$4" fixfn="$5" verfn="$6" rbfn="$7"
  log ""; log "=== $id  [$risk]  $name"
  if [ "$SHOW_ROLLBACK" -eq 1 ]; then "$rbfn"; return 0; fi
  if [ -z "$ONLY" ]; then
    case "$risk" in
      Safe*|Low*) [ "$appr" = "yes" ] && { log "skipped (needs approval: run with --id $id)"; return 0; } ;;
      Moderate*) [ "$INCLUDE_MODERATE" -eq 1 ] || { log "skipped (moderate risk: use --include-moderate or --id $id)"; return 0; }
                 [ "$appr" = "yes" ] && { log "skipped (needs approval: run with --id $id)"; return 0; } ;;
      *) log "skipped (run explicitly with --id $id after review)"; return 0 ;;
    esac
  fi
  if [ "$APPLY" -ne 1 ]; then log "DRY RUN - would execute:"; declare -f "$fixfn" | tail -n +2 | tee -a "$LOG"; return 0; fi
  snapshot
  "$fixfn" 2>&1 | tee -a "$LOG"
  log "--- verification:"; "$verfn" 2>&1 | tee -a "$LOG"
}

fix_LNX_RHL_FSK_001() {
printf 'install cramfs /bin/false\nblacklist cramfs\n' > /etc/modprobe.d/cis-cramfs.conf; lsmod | grep -qw cramfs && modprobe -r cramfs 2>/dev/null; true
}

ver_LNX_RHL_FSK_001() {
( modprobe -n -v cramfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: cramfs cannot be loaded" || echo "FAIL: cramfs can be loaded"; lsmod | grep -w cramfs && echo "NOTE: cramfs currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-cramfs.conf
CISRB
}

fix_LNX_RHL_FSK_002() {
printf 'install dccp /bin/false\nblacklist dccp\n' > /etc/modprobe.d/cis-dccp.conf; lsmod | grep -qw dccp && modprobe -r dccp 2>/dev/null; true
}

ver_LNX_RHL_FSK_002() {
( modprobe -n -v dccp 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: dccp cannot be loaded" || echo "FAIL: dccp can be loaded"; lsmod | grep -w dccp && echo "NOTE: dccp currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-dccp.conf
CISRB
}

fix_LNX_RHL_FSK_003() {
printf 'install freevxfs /bin/false\nblacklist freevxfs\n' > /etc/modprobe.d/cis-freevxfs.conf; lsmod | grep -qw freevxfs && modprobe -r freevxfs 2>/dev/null; true
}

ver_LNX_RHL_FSK_003() {
( modprobe -n -v freevxfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: freevxfs cannot be loaded" || echo "FAIL: freevxfs can be loaded"; lsmod | grep -w freevxfs && echo "NOTE: freevxfs currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-freevxfs.conf
CISRB
}

fix_LNX_RHL_FSK_004() {
printf 'install hfs /bin/false\nblacklist hfs\n' > /etc/modprobe.d/cis-hfs.conf; lsmod | grep -qw hfs && modprobe -r hfs 2>/dev/null; true
}

ver_LNX_RHL_FSK_004() {
( modprobe -n -v hfs 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: hfs cannot be loaded" || echo "FAIL: hfs can be loaded"; lsmod | grep -w hfs && echo "NOTE: hfs currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-hfs.conf
CISRB
}

fix_LNX_RHL_FSK_005() {
printf 'install hfsplus /bin/false\nblacklist hfsplus\n' > /etc/modprobe.d/cis-hfsplus.conf; lsmod | grep -qw hfsplus && modprobe -r hfsplus 2>/dev/null; true
}

ver_LNX_RHL_FSK_005() {
( modprobe -n -v hfsplus 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: hfsplus cannot be loaded" || echo "FAIL: hfsplus can be loaded"; lsmod | grep -w hfsplus && echo "NOTE: hfsplus currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-hfsplus.conf
CISRB
}

fix_LNX_RHL_FSK_006() {
printf 'install jffs2 /bin/false\nblacklist jffs2\n' > /etc/modprobe.d/cis-jffs2.conf; lsmod | grep -qw jffs2 && modprobe -r jffs2 2>/dev/null; true
}

ver_LNX_RHL_FSK_006() {
( modprobe -n -v jffs2 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: jffs2 cannot be loaded" || echo "FAIL: jffs2 can be loaded"; lsmod | grep -w jffs2 && echo "NOTE: jffs2 currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-jffs2.conf
CISRB
}

fix_LNX_RHL_FSK_007() {
printf 'install rds /bin/false\nblacklist rds\n' > /etc/modprobe.d/cis-rds.conf; lsmod | grep -qw rds && modprobe -r rds 2>/dev/null; true
}

ver_LNX_RHL_FSK_007() {
( modprobe -n -v rds 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: rds cannot be loaded" || echo "FAIL: rds can be loaded"; lsmod | grep -w rds && echo "NOTE: rds currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-rds.conf
CISRB
}

fix_LNX_RHL_FSK_008() {
printf 'install sctp /bin/false\nblacklist sctp\n' > /etc/modprobe.d/cis-sctp.conf; lsmod | grep -qw sctp && modprobe -r sctp 2>/dev/null; true
}

ver_LNX_RHL_FSK_008() {
( modprobe -n -v sctp 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: sctp cannot be loaded" || echo "FAIL: sctp can be loaded"; lsmod | grep -w sctp && echo "NOTE: sctp currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-sctp.conf
CISRB
}

fix_LNX_RHL_FSK_009() {
printf 'install tipc /bin/false\nblacklist tipc\n' > /etc/modprobe.d/cis-tipc.conf; lsmod | grep -qw tipc && modprobe -r tipc 2>/dev/null; true
}

ver_LNX_RHL_FSK_009() {
( modprobe -n -v tipc 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: tipc cannot be loaded" || echo "FAIL: tipc can be loaded"; lsmod | grep -w tipc && echo "NOTE: tipc currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_009() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-tipc.conf
CISRB
}

fix_LNX_RHL_FSK_010() {
printf 'install udf /bin/false\nblacklist udf\n' > /etc/modprobe.d/cis-udf.conf; lsmod | grep -qw udf && modprobe -r udf 2>/dev/null; true
}

ver_LNX_RHL_FSK_010() {
( modprobe -n -v udf 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: udf cannot be loaded" || echo "FAIL: udf can be loaded"; lsmod | grep -w udf && echo "NOTE: udf currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_010() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-udf.conf
CISRB
}

fix_LNX_RHL_FSK_011() {
printf 'install usb-storage /bin/false\nblacklist usb-storage\n' > /etc/modprobe.d/cis-usb-storage.conf; lsmod | grep -qw usb-storage && modprobe -r usb-storage 2>/dev/null; true
}

ver_LNX_RHL_FSK_011() {
( modprobe -n -v usb-storage 2>&1 | grep -E 'install /bin/(true|false)' && echo "PASS: usb-storage cannot be loaded" || echo "FAIL: usb-storage can be loaded"; lsmod | grep -w usb-storage && echo "NOTE: usb-storage currently loaded" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_011() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/modprobe.d/cis-usb-storage.conf
CISRB
}

fix_LNX_RHL_FSK_012() {
cp -a /etc/fstab /etc/fstab.cis.bak; if awk '$2=="/tmp"' /etc/fstab | grep -q .; then awk 'BEGIN{OFS="\t"} $2=="/tmp" && $4 !~ /(^|,)nodev(,|$)/ {$4=$4",nodev"} {print}' /etc/fstab.cis.bak > /etc/fstab; else echo 'tmpfs /tmp tmpfs defaults,rw,nodev,relatime,size=2G 0 0' >> /etc/fstab; fi; systemctl daemon-reload; mount -o remount /tmp || mount /tmp
}

ver_LNX_RHL_FSK_012() {
( findmnt -kn -o OPTIONS /tmp | grep -Eqw 'nodev' && echo 'PASS: /tmp mounted nodev' || echo 'FAIL: /tmp not mounted nodev (or /tmp not a separate mount)' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_012() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/fstab.cis.bak /etc/fstab && systemctl daemon-reload && mount -o remount /tmp
CISRB
}

fix_LNX_RHL_FSK_013() {
cp -a /etc/fstab /etc/fstab.cis.bak; if awk '$2=="/tmp"' /etc/fstab | grep -q .; then awk 'BEGIN{OFS="\t"} $2=="/tmp" && $4 !~ /(^|,)noexec(,|$)/ {$4=$4",noexec"} {print}' /etc/fstab.cis.bak > /etc/fstab; else echo 'tmpfs /tmp tmpfs defaults,rw,noexec,relatime,size=2G 0 0' >> /etc/fstab; fi; systemctl daemon-reload; mount -o remount /tmp || mount /tmp
}

ver_LNX_RHL_FSK_013() {
( findmnt -kn -o OPTIONS /tmp | grep -Eqw 'noexec' && echo 'PASS: /tmp mounted noexec' || echo 'FAIL: /tmp not mounted noexec (or /tmp not a separate mount)' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_013() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/fstab.cis.bak /etc/fstab && systemctl daemon-reload && mount -o remount /tmp
CISRB
}

fix_LNX_RHL_FSK_014() {
cp -a /etc/fstab /etc/fstab.cis.bak; if awk '$2=="/tmp"' /etc/fstab | grep -q .; then awk 'BEGIN{OFS="\t"} $2=="/tmp" && $4 !~ /(^|,)nosuid(,|$)/ {$4=$4",nosuid"} {print}' /etc/fstab.cis.bak > /etc/fstab; else echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,relatime,size=2G 0 0' >> /etc/fstab; fi; systemctl daemon-reload; mount -o remount /tmp || mount /tmp
}

ver_LNX_RHL_FSK_014() {
( findmnt -kn -o OPTIONS /tmp | grep -Eqw 'nosuid' && echo 'PASS: /tmp mounted nosuid' || echo 'FAIL: /tmp not mounted nosuid (or /tmp not a separate mount)' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_FSK_014() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/fstab.cis.bak /etc/fstab && systemctl daemon-reload && mount -o remount /tmp
CISRB
}

fix_LNX_RHL_PRC_001() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-aslr.conf <<'CISEOF'
kernel.randomize_va_space = 2
CISEOF
sysctl -w kernel.randomize_va_space=2
}

ver_LNX_RHL_PRC_001() {
( v=$(sysctl -n kernel.randomize_va_space 2>/dev/null); [ "$v" = "2" ] && echo "PASS kernel.randomize_va_space=$v" || echo "FAIL kernel.randomize_va_space=$v (expected 2)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRC_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-aslr.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_PRC_002() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-ptrace.conf <<'CISEOF'
kernel.yama.ptrace_scope = 1
CISEOF
sysctl -w kernel.yama.ptrace_scope=1
}

ver_LNX_RHL_PRC_002() {
( v=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null); [ "$v" = "1" ] && echo "PASS kernel.yama.ptrace_scope=$v" || echo "FAIL kernel.yama.ptrace_scope=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRC_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-ptrace.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_PRC_003() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-suid_dump.conf <<'CISEOF'
fs.suid_dumpable = 0
CISEOF
sysctl -w fs.suid_dumpable=0
}

ver_LNX_RHL_PRC_003() {
( v=$(sysctl -n fs.suid_dumpable 2>/dev/null); [ "$v" = "0" ] && echo "PASS fs.suid_dumpable=$v" || echo "FAIL fs.suid_dumpable=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRC_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-suid_dump.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_001() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-bcastecho.conf <<'CISEOF'
net.ipv4.icmp_echo_ignore_broadcasts = 1
CISEOF
sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1
}

ver_LNX_RHL_NET_001() {
( v=$(sysctl -n net.ipv4.icmp_echo_ignore_broadcasts 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.icmp_echo_ignore_broadcasts=$v" || echo "FAIL net.ipv4.icmp_echo_ignore_broadcasts=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-bcastecho.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_002() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-bogus.conf <<'CISEOF'
net.ipv4.icmp_ignore_bogus_error_responses = 1
CISEOF
sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1
}

ver_LNX_RHL_NET_002() {
( v=$(sysctl -n net.ipv4.icmp_ignore_bogus_error_responses 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.icmp_ignore_bogus_error_responses=$v" || echo "FAIL net.ipv4.icmp_ignore_bogus_error_responses=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-bogus.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_003() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-icmpred.conf <<'CISEOF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
CISEOF
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.default.accept_redirects=0
sysctl -w net.ipv6.conf.all.accept_redirects=0
sysctl -w net.ipv6.conf.default.accept_redirects=0
}

ver_LNX_RHL_NET_003() {
( v=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.accept_redirects=$v" || echo "FAIL net.ipv4.conf.all.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.accept_redirects=$v" || echo "FAIL net.ipv4.conf.default.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_redirects=$v" || echo "FAIL net.ipv6.conf.all.accept_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_redirects=$v" || echo "FAIL net.ipv6.conf.default.accept_redirects=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-icmpred.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_004() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-ipfwd.conf <<'CISEOF'
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
CISEOF
sysctl -w net.ipv4.ip_forward=0
sysctl -w net.ipv6.conf.all.forwarding=0
}

ver_LNX_RHL_NET_004() {
( v=$(sysctl -n net.ipv4.ip_forward 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.ip_forward=$v" || echo "FAIL net.ipv4.ip_forward=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.forwarding=$v" || echo "FAIL net.ipv6.conf.all.forwarding=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-ipfwd.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_005() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-martians.conf <<'CISEOF'
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
CISEOF
sysctl -w net.ipv4.conf.all.log_martians=1
sysctl -w net.ipv4.conf.default.log_martians=1
}

ver_LNX_RHL_NET_005() {
( v=$(sysctl -n net.ipv4.conf.all.log_martians 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.all.log_martians=$v" || echo "FAIL net.ipv4.conf.all.log_martians=$v (expected 1)"; v=$(sysctl -n net.ipv4.conf.default.log_martians 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.default.log_martians=$v" || echo "FAIL net.ipv4.conf.default.log_martians=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-martians.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_006() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-ra.conf <<'CISEOF'
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
CISEOF
sysctl -w net.ipv6.conf.all.accept_ra=0
sysctl -w net.ipv6.conf.default.accept_ra=0
}

ver_LNX_RHL_NET_006() {
( v=$(sysctl -n net.ipv6.conf.all.accept_ra 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_ra=$v" || echo "FAIL net.ipv6.conf.all.accept_ra=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_ra 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_ra=$v" || echo "FAIL net.ipv6.conf.default.accept_ra=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-ra.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_007() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-rpfilter.conf <<'CISEOF'
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
CISEOF
sysctl -w net.ipv4.conf.all.rp_filter=1
sysctl -w net.ipv4.conf.default.rp_filter=1
}

ver_LNX_RHL_NET_007() {
( v=$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.all.rp_filter=$v" || echo "FAIL net.ipv4.conf.all.rp_filter=$v (expected 1)"; v=$(sysctl -n net.ipv4.conf.default.rp_filter 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.conf.default.rp_filter=$v" || echo "FAIL net.ipv4.conf.default.rp_filter=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-rpfilter.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_008() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-secred.conf <<'CISEOF'
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
CISEOF
sysctl -w net.ipv4.conf.all.secure_redirects=0
sysctl -w net.ipv4.conf.default.secure_redirects=0
}

ver_LNX_RHL_NET_008() {
( v=$(sysctl -n net.ipv4.conf.all.secure_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.secure_redirects=$v" || echo "FAIL net.ipv4.conf.all.secure_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.secure_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.secure_redirects=$v" || echo "FAIL net.ipv4.conf.default.secure_redirects=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-secred.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_009() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-sendred.conf <<'CISEOF'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
CISEOF
sysctl -w net.ipv4.conf.all.send_redirects=0
sysctl -w net.ipv4.conf.default.send_redirects=0
}

ver_LNX_RHL_NET_009() {
( v=$(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.send_redirects=$v" || echo "FAIL net.ipv4.conf.all.send_redirects=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.send_redirects 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.send_redirects=$v" || echo "FAIL net.ipv4.conf.default.send_redirects=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_009() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-sendred.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_010() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-srcroute.conf <<'CISEOF'
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
CISEOF
sysctl -w net.ipv4.conf.all.accept_source_route=0
sysctl -w net.ipv4.conf.default.accept_source_route=0
sysctl -w net.ipv6.conf.all.accept_source_route=0
sysctl -w net.ipv6.conf.default.accept_source_route=0
}

ver_LNX_RHL_NET_010() {
( v=$(sysctl -n net.ipv4.conf.all.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.all.accept_source_route=$v" || echo "FAIL net.ipv4.conf.all.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv4.conf.default.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv4.conf.default.accept_source_route=$v" || echo "FAIL net.ipv4.conf.default.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.all.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.all.accept_source_route=$v" || echo "FAIL net.ipv6.conf.all.accept_source_route=$v (expected 0)"; v=$(sysctl -n net.ipv6.conf.default.accept_source_route 2>/dev/null); [ "$v" = "0" ] && echo "PASS net.ipv6.conf.default.accept_source_route=$v" || echo "FAIL net.ipv6.conf.default.accept_source_route=$v (expected 0)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_010() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-srcroute.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_NET_011() {
install -d -m 0755 /etc/sysctl.d && cat > /etc/sysctl.d/60-cis-syncookies.conf <<'CISEOF'
net.ipv4.tcp_syncookies = 1
CISEOF
sysctl -w net.ipv4.tcp_syncookies=1
}

ver_LNX_RHL_NET_011() {
( v=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null); [ "$v" = "1" ] && echo "PASS net.ipv4.tcp_syncookies=$v" || echo "FAIL net.ipv4.tcp_syncookies=$v (expected 1)" ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_NET_011() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sysctl.d/60-cis-syncookies.conf && sysctl --system   # then restore any previous runtime value saved from the audit output (sysctl -w key=oldvalue)
CISRB
}

fix_LNX_RHL_SVC_001() {
postconf -e 'inet_interfaces = loopback-only' && systemctl restart postfix
}

ver_LNX_RHL_SVC_001() {
ss -lntp 2>/dev/null | grep -E ':(25|465|587)\s' ; postconf -h inet_interfaces 2>/dev/null
}

rb_LNX_RHL_SVC_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
postconf -e 'inet_interfaces = all' && systemctl restart postfix
CISRB
}

fix_LNX_RHL_SVC_002() {
for s in autofs.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_002() {
( for s in autofs.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in autofs.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_003() {
for s in avahi-daemon.service avahi-daemon.socket; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_003() {
( for s in avahi-daemon.service avahi-daemon.socket; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in avahi-daemon.service avahi-daemon.socket; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_004() {
for s in cups.service cups.socket cups.path; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_004() {
( for s in cups.service cups.socket cups.path; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in cups.service cups.socket cups.path; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_005() {
for s in dhcpd.service dhcpd6.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_005() {
( for s in dhcpd.service dhcpd6.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in dhcpd.service dhcpd6.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_006() {
for s in named.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_006() {
( for s in named.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in named.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_007() {
for s in vsftpd.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_007() {
( for s in vsftpd.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in vsftpd.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_008() {
for s in httpd.service nginx.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_008() {
( for s in httpd.service nginx.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in httpd.service nginx.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_009() {
for s in nfs-server.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_009() {
( for s in nfs-server.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_009() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in nfs-server.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_010() {
for s in rpcbind.service rpcbind.socket; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_010() {
( for s in rpcbind.service rpcbind.socket; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_010() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in rpcbind.service rpcbind.socket; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_011() {
for s in rsyncd.service rsyncd.socket; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_011() {
( for s in rsyncd.service rsyncd.socket; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_011() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in rsyncd.service rsyncd.socket; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_012() {
for s in smb.service nmb.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_012() {
( for s in smb.service nmb.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_012() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in smb.service nmb.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SVC_013() {
for s in snmpd.service; do systemctl stop "$s" 2>/dev/null; systemctl mask "$s" 2>/dev/null; done
}

ver_LNX_RHL_SVC_013() {
( for s in snmpd.service; do en=$(systemctl is-enabled "$s" 2>/dev/null); ac=$(systemctl is-active "$s" 2>/dev/null); case "$en" in masked|disabled|'') [ "$ac" = active ] && echo "FAIL $s active" || echo "PASS $s" ;; *) echo "FAIL $s is $en" ;; esac; done ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_SVC_013() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
for s in snmpd.service; do systemctl unmask "$s"; done   # then enable/start only if the service is required: systemctl enable --now <unit>
CISRB
}

fix_LNX_RHL_SSH_001() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'Banner /etc/issue.net' > /etc/ssh/sshd_config.d/00-cis-banner.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-banner.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_001() {
sshd -T | grep -Eiq '^banner /etc/issue\.net$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-banner.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_002() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'Ciphers -3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc' > /etc/ssh/sshd_config.d/00-cis-ciphers.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-ciphers.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_002() {
sshd -T | grep -i '^ciphers ' | grep -Eiq 'cbc|3des' && echo 'VERIFY FAILED: weak algorithm still enabled' || echo 'VERIFIED'
}

rb_LNX_RHL_SSH_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-ciphers.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_003() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'ClientAliveInterval 15' > /etc/ssh/sshd_config.d/00-cis-clientaliveinterval.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-clientaliveinterval.conf && sshd -t && systemctl reload sshd && grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'ClientAliveCountMax 3' > /etc/ssh/sshd_config.d/00-cis-clientalivecountmax.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-clientalivecountmax.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_003() {
sshd -T | grep -Eiq '^clientaliveinterval 15$' && sshd -T | grep -Eiq '^clientalivecountmax 3$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-clientaliveinterval.conf && sshd -t && systemctl reload sshd && rm -f /etc/ssh/sshd_config.d/00-cis-clientalivecountmax.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_004() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'PermitEmptyPasswords no' > /etc/ssh/sshd_config.d/00-cis-permitemptypasswords.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-permitemptypasswords.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_004() {
sshd -T | grep -Eiq '^permitemptypasswords no$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-permitemptypasswords.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_005() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'GSSAPIAuthentication no' > /etc/ssh/sshd_config.d/00-cis-gssapiauthentication.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-gssapiauthentication.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_005() {
sshd -T | grep -Eiq '^gssapiauthentication no$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-gssapiauthentication.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_006() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'HostbasedAuthentication no' > /etc/ssh/sshd_config.d/00-cis-hostbasedauthentication.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-hostbasedauthentication.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_006() {
sshd -T | grep -Eiq '^hostbasedauthentication no$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-hostbasedauthentication.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_007() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'IgnoreRhosts yes' > /etc/ssh/sshd_config.d/00-cis-ignorerhosts.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-ignorerhosts.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_007() {
sshd -T | grep -Eiq '^ignorerhosts yes$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-ignorerhosts.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_008() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1' > /etc/ssh/sshd_config.d/00-cis-kexalgorithms.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-kexalgorithms.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_008() {
sshd -T | grep -i '^kexalgorithms ' | grep -Eiq 'sha1' && echo 'VERIFY FAILED: weak algorithm still enabled' || echo 'VERIFIED'
}

rb_LNX_RHL_SSH_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-kexalgorithms.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_009() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'LoginGraceTime 60' > /etc/ssh/sshd_config.d/00-cis-logingracetime.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-logingracetime.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_009() {
sshd -T | grep -Eiq '^logingracetime 60$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_009() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-logingracetime.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_010() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'LogLevel VERBOSE' > /etc/ssh/sshd_config.d/00-cis-loglevel.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-loglevel.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_010() {
sshd -T | grep -Eiq '^loglevel verbose$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_010() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-loglevel.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_011() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'MACs -hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac-64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-ripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64-etm@openssh.com' > /etc/ssh/sshd_config.d/00-cis-macs.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-macs.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_011() {
sshd -T | grep -i '^macs ' | grep -Eiq 'md5|ripemd|sha1-96|umac-64' && echo 'VERIFY FAILED: weak algorithm still enabled' || echo 'VERIFIED'
}

rb_LNX_RHL_SSH_011() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-macs.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_012() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'MaxAuthTries 4' > /etc/ssh/sshd_config.d/00-cis-maxauthtries.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-maxauthtries.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_012() {
sshd -T | grep -Eiq '^maxauthtries 4$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_012() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-maxauthtries.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_013() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'MaxSessions 10' > /etc/ssh/sshd_config.d/00-cis-maxsessions.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-maxsessions.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_013() {
sshd -T | grep -Eiq '^maxsessions 10$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_013() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-maxsessions.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_014() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'MaxStartups 10:30:60' > /etc/ssh/sshd_config.d/00-cis-maxstartups.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-maxstartups.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_014() {
sshd -T | grep -Eiq '^maxstartups 10:30:60$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_014() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-maxstartups.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_015() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'PermitRootLogin no' > /etc/ssh/sshd_config.d/00-cis-permitrootlogin.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-permitrootlogin.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_015() {
sshd -T | grep -Eiq '^permitrootlogin no$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_015() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-permitrootlogin.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_016() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'UsePAM yes' > /etc/ssh/sshd_config.d/00-cis-usepam.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-usepam.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_016() {
sshd -T | grep -Eiq '^usepam yes$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_016() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-usepam.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_017() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'PermitUserEnvironment no' > /etc/ssh/sshd_config.d/00-cis-permituserenvironment.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-permituserenvironment.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_017() {
sshd -T | grep -Eiq '^permituserenvironment no$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_017() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-permituserenvironment.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_SSH_018() {
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config && install -d -m 0755 /etc/ssh/sshd_config.d && printf '%s\n' 'DisableForwarding yes' > /etc/ssh/sshd_config.d/00-cis-disableforwarding.conf && chmod 0600 /etc/ssh/sshd_config.d/00-cis-disableforwarding.conf && sshd -t && systemctl reload sshd
}

ver_LNX_RHL_SSH_018() {
sshd -T | grep -Eiq '^disableforwarding yes$' && echo 'VERIFIED' || echo 'VERIFY FAILED'
}

rb_LNX_RHL_SSH_018() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/ssh/sshd_config.d/00-cis-disableforwarding.conf && sshd -t && systemctl reload sshd
CISRB
}

fix_LNX_RHL_PRM_001() {
chown root:root /etc/crontab && chmod 0600 /etc/crontab
}

ver_LNX_RHL_PRM_001() {
stat -c '%a %U:%G %n' /etc/crontab
}

rb_LNX_RHL_PRM_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/crontab; chown <previous-owner> /etc/crontab   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_002() {
chown root:root /etc/group && chmod 0644 /etc/group
}

ver_LNX_RHL_PRM_002() {
stat -c '%a %U:%G %n' /etc/group
}

rb_LNX_RHL_PRM_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/group; chown <previous-owner> /etc/group   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_003() {
chown root:root /etc/gshadow && chmod 0000 /etc/gshadow
}

ver_LNX_RHL_PRM_003() {
stat -c '%a %U:%G %n' /etc/gshadow
}

rb_LNX_RHL_PRM_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/gshadow; chown <previous-owner> /etc/gshadow   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_004() {
chown root:root /etc/issue && chmod 0644 /etc/issue
}

ver_LNX_RHL_PRM_004() {
stat -c '%a %U:%G %n' /etc/issue
}

rb_LNX_RHL_PRM_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/issue; chown <previous-owner> /etc/issue   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_005() {
chown root:root /etc/issue.net && chmod 0644 /etc/issue.net
}

ver_LNX_RHL_PRM_005() {
stat -c '%a %U:%G %n' /etc/issue.net
}

rb_LNX_RHL_PRM_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/issue.net; chown <previous-owner> /etc/issue.net   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_006() {
chown root:root /etc/passwd && chmod 0644 /etc/passwd
}

ver_LNX_RHL_PRM_006() {
stat -c '%a %U:%G %n' /etc/passwd
}

rb_LNX_RHL_PRM_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/passwd; chown <previous-owner> /etc/passwd   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_007() {
chown root:root /etc/shadow && chmod 0000 /etc/shadow
}

ver_LNX_RHL_PRM_007() {
stat -c '%a %U:%G %n' /etc/shadow
}

rb_LNX_RHL_PRM_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/shadow; chown <previous-owner> /etc/shadow   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_PRM_008() {
chown root:root /etc/ssh/sshd_config && chmod 0600 /etc/ssh/sshd_config
}

ver_LNX_RHL_PRM_008() {
stat -c '%a %U:%G %n' /etc/ssh/sshd_config
}

rb_LNX_RHL_PRM_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /etc/ssh/sshd_config; chown <previous-owner> /etc/ssh/sshd_config   # values recorded by the audit command before remediation
CISRB
}

fix_LNX_RHL_BAN_001() {
cp -a /etc/issue /etc/issue.cis.bak; printf '%s\n' 'Authorized use only. All activity may be monitored and reported.' > /etc/issue
}

ver_LNX_RHL_BAN_001() {
( grep -Eiq '(\\v|\\r|\\m|\\s)' /etc/issue && echo 'FAIL: /etc/issue leaks OS info' || echo 'PASS'; cat /etc/issue ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_BAN_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/issue.cis.bak /etc/issue
CISRB
}

fix_LNX_RHL_BAN_002() {
cp -a /etc/issue.net /etc/issue.net.cis.bak; printf '%s\n' 'Authorized use only. All activity may be monitored and reported.' > /etc/issue.net
}

ver_LNX_RHL_BAN_002() {
( grep -Eiq '(\\v|\\r|\\m|\\s)' /etc/issue.net && echo 'FAIL: /etc/issue.net leaks OS info' || echo 'PASS'; cat /etc/issue.net ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_BAN_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/issue.net.cis.bak /etc/issue.net
CISRB
}

fix_LNX_RHL_TIM_001() {
dnf install -y chrony && systemctl enable --now chronyd
}

ver_LNX_RHL_TIM_001() {
systemctl is-active chronyd chrony systemd-timesyncd 2>/dev/null; timedatectl show -p NTPSynchronized --value
}

rb_LNX_RHL_TIM_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
systemctl disable --now chronyd
CISRB
}

fix_LNX_RHL_FWL_002() {
dnf install -y firewalld && systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload
}

ver_LNX_RHL_FWL_002() {
rpm -q firewalld nftables 2>&1; systemctl is-enabled firewalld nftables 2>&1; firewall-cmd --state 2>&1
}

rb_LNX_RHL_FWL_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
systemctl disable --now firewalld
CISRB
}

fix_LNX_RHL_MAC_001() {
setenforce 1 && sed -ri 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
}

ver_LNX_RHL_MAC_001() {
getenforce; sestatus | head -5
}

rb_LNX_RHL_MAC_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
setenforce 0; sed -ri 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
CISRB
}

fix_LNX_RHL_MAC_002() {
dnf install -y libselinux selinux-policy-targeted && sed -ri 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config && touch /.autorelabel
}

ver_LNX_RHL_MAC_002() {
( rpm -q libselinux selinux-policy-targeted; grep -E 'selinux=0|enforcing=0' /proc/cmdline && echo 'FAIL: SELinux disabled on cmdline'; grep -E '^SELINUX=' /etc/selinux/config ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_MAC_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
# restore /etc/selinux/config from backup; remove /.autorelabel before reboot if relabel is not wanted
CISRB
}

fix_LNX_RHL_BOO_001() {
chown root:root /boot/grub2/grub.cfg && chmod 0600 /boot/grub2/grub.cfg
}

ver_LNX_RHL_BOO_001() {
stat -c '%a %U:%G %n' /boot/grub2/grub.cfg
}

rb_LNX_RHL_BOO_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
chmod <previous-mode> /boot/grub2/grub.cfg   # value recorded by the audit command
CISRB
}

fix_LNX_RHL_LOG_001() {
install -d /etc/systemd/journald.conf.d && printf '[Journal]\nStorage=persistent\nCompress=yes\n' > /etc/systemd/journald.conf.d/60-cis-journald.conf && systemctl restart systemd-journald
}

ver_LNX_RHL_LOG_001() {
systemctl is-active systemd-journald; grep -Rhi '^Storage=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/ 2>/dev/null
}

rb_LNX_RHL_LOG_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/systemd/journald.conf.d/60-cis-journald.conf && systemctl restart systemd-journald
CISRB
}

fix_LNX_RHL_LOG_002() {
dnf install -y rsyslog && systemctl enable --now rsyslog
}

ver_LNX_RHL_LOG_002() {
systemctl is-enabled rsyslog; systemctl is-active rsyslog
}

rb_LNX_RHL_LOG_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
systemctl disable --now rsyslog
CISRB
}

fix_LNX_RHL_LOG_003() {
install -d /etc/rsyslog.d && printf '$FileCreateMode 0640\n' > /etc/rsyslog.d/00-cis-filemode.conf && systemctl restart rsyslog
}

ver_LNX_RHL_LOG_003() {
grep -RhE '^\$FileCreateMode' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
}

rb_LNX_RHL_LOG_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/rsyslog.d/00-cis-filemode.conf && systemctl restart rsyslog
CISRB
}

fix_LNX_RHL_AUD_001() {
grubby --update-kernel ALL --args 'audit_backlog_limit=8192'
}

ver_LNX_RHL_AUD_001() {
( grep -Eo 'audit_backlog_limit=[0-9]+' /proc/cmdline || echo 'FAIL: audit_backlog_limit not set' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_AUD_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
grubby --update-kernel ALL --remove-args 'audit_backlog_limit'
CISRB
}

fix_LNX_RHL_AUD_002() {
grubby --update-kernel ALL --args 'audit=1'
}

ver_LNX_RHL_AUD_002() {
( grep -E '(^| )audit=1( |$)' /proc/cmdline && echo PASS || echo 'FAIL: audit=1 missing from kernel cmdline' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_AUD_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
grubby --update-kernel ALL --remove-args 'audit'
CISRB
}

fix_LNX_RHL_AUD_003() {
cat > /etc/audit/rules.d/50-cis-identity.rules <<'CISEOF'
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
CISEOF
augenrules --load
}

ver_LNX_RHL_AUD_003() {
auditctl -l | grep -q -- '-k identity' && echo VERIFIED || echo 'VERIFY FAILED'
}

rb_LNX_RHL_AUD_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/audit/rules.d/50-cis-identity.rules && augenrules --load
CISRB
}

fix_LNX_RHL_AUD_004() {
printf '%s\n' '-e 2' > /etc/audit/rules.d/99-cis-finalize.rules && augenrules --load
}

ver_LNX_RHL_AUD_004() {
auditctl -s | grep -E 'enabled'
}

rb_LNX_RHL_AUD_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/audit/rules.d/99-cis-finalize.rules   # takes effect after reboot
CISRB
}

fix_LNX_RHL_AUD_005() {
cat > /etc/audit/rules.d/50-cis-logins.rules <<'CISEOF'
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
CISEOF
augenrules --load
}

ver_LNX_RHL_AUD_005() {
auditctl -l | grep -q -- '-k logins' && echo VERIFIED || echo 'VERIFY FAILED'
}

rb_LNX_RHL_AUD_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/audit/rules.d/50-cis-logins.rules && augenrules --load
CISRB
}

fix_LNX_RHL_AUD_006() {
cat > /etc/audit/rules.d/50-cis-scope.rules <<'CISEOF'
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
CISEOF
augenrules --load
}

ver_LNX_RHL_AUD_006() {
auditctl -l | grep -q -- '-k scope' && echo VERIFIED || echo 'VERIFY FAILED'
}

rb_LNX_RHL_AUD_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/audit/rules.d/50-cis-scope.rules && augenrules --load
CISRB
}

fix_LNX_RHL_AUD_007() {
cat > /etc/audit/rules.d/50-cis-time-change.rules <<'CISEOF'
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -k time-change
-w /etc/localtime -p wa -k time-change
CISEOF
augenrules --load
}

ver_LNX_RHL_AUD_007() {
auditctl -l | grep -q -- '-k time-change' && echo VERIFIED || echo 'VERIFY FAILED'
}

rb_LNX_RHL_AUD_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/audit/rules.d/50-cis-time-change.rules && augenrules --load
CISRB
}

fix_LNX_RHL_AUD_008() {
systemctl enable --now auditd
}

ver_LNX_RHL_AUD_008() {
systemctl is-enabled auditd; systemctl is-active auditd
}

rb_LNX_RHL_AUD_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
service auditd stop 2>/dev/null; systemctl disable auditd
CISRB
}

fix_LNX_RHL_AUD_009() {
dnf install -y audit
}

ver_LNX_RHL_AUD_009() {
( rpm -q audit >/dev/null 2>&1 && echo 'PASS: installed' || echo 'FAIL: not installed' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_AUD_009() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
dnf remove -y audit
CISRB
}

fix_LNX_RHL_INT_001() {
dnf install -y aide && aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
}

ver_LNX_RHL_INT_001() {
( rpm -q aide >/dev/null 2>&1 && echo 'PASS: installed' || echo 'FAIL: not installed' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_INT_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
# Remove the package and database: dnf remove -y aide
CISRB
}

fix_LNX_RHL_INT_002() {
printf '0 5 * * * root /usr/bin/aide --check\n' > /etc/cron.d/cis-aide && chmod 0644 /etc/cron.d/cis-aide
}

ver_LNX_RHL_INT_002() {
grep -Rl 'aide' /etc/cron.d /etc/cron.daily /etc/crontab 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -i aide
}

rb_LNX_RHL_INT_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/cron.d/cis-aide
CISRB
}

fix_LNX_RHL_JOB_001() {
touch /etc/cron.allow && chown root:root /etc/cron.allow && chmod 0640 /etc/cron.allow && rm -f /etc/cron.deny
}

ver_LNX_RHL_JOB_001() {
ls -l /etc/cron.allow /etc/cron.deny 2>&1
}

rb_LNX_RHL_JOB_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/cron.allow
CISRB
}

fix_LNX_RHL_JOB_002() {
systemctl enable --now crond
}

ver_LNX_RHL_JOB_002() {
systemctl is-enabled crond; systemctl is-active crond
}

rb_LNX_RHL_JOB_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
systemctl disable --now crond
CISRB
}

fix_LNX_RHL_PRV_001() {
groupadd -f sugroup && cp -a /etc/pam.d/su /etc/pam.d/su.cis.bak && printf 'auth required pam_wheel.so use_uid group=sugroup\n' >> /etc/pam.d/su
}

ver_LNX_RHL_PRV_001() {
( grep -Ei '^\s*auth\s+(required|requisite)\s+pam_wheel\.so\s+.*use_uid.*group=' /etc/pam.d/su || echo 'FAIL: su not restricted' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRV_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
cp -a /etc/pam.d/su.cis.bak /etc/pam.d/su
CISRB
}

fix_LNX_RHL_PRV_002() {
printf 'Defaults logfile="/var/log/sudo.log"\n' > /etc/sudoers.d/61-cis-logfile && chmod 0440 /etc/sudoers.d/61-cis-logfile && visudo -cf /etc/sudoers.d/61-cis-logfile
}

ver_LNX_RHL_PRV_002() {
( grep -rEi '^\s*Defaults\s+([^#]+,\s*)?logfile=' /etc/sudoers /etc/sudoers.d/ || echo 'FAIL: logfile not set' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRV_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sudoers.d/61-cis-logfile
CISRB
}

fix_LNX_RHL_PRV_003() {
printf 'Defaults use_pty\n' > /etc/sudoers.d/60-cis-use-pty && chmod 0440 /etc/sudoers.d/60-cis-use-pty && visudo -cf /etc/sudoers.d/60-cis-use-pty
}

ver_LNX_RHL_PRV_003() {
( grep -rEi '^\s*Defaults\s+([^#]+,\s*)?use_pty' /etc/sudoers /etc/sudoers.d/ || echo 'FAIL: use_pty not set' ) 2>&1 | grep -Eq '^(FAIL|VERIFY FAILED)' && echo 'VERIFY FAILED' || echo 'VERIFIED (confirm output matches the expected state)'
}

rb_LNX_RHL_PRV_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/sudoers.d/60-cis-use-pty
CISRB
}

fix_LNX_RHL_PWD_001() {
awk -F: '($2 == "") {print $1}' /etc/shadow | while read -r u; do passwd -l "$u"; done
}

ver_LNX_RHL_PWD_001() {
awk -F: '($2 == "") {print $1}' /etc/shadow
}

rb_LNX_RHL_PWD_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
# Do NOT unlock accounts that had empty passwords; set a strong password first: passwd <user> then passwd -u <user>
CISRB
}

fix_LNX_RHL_PWD_002() {
authselect current >/dev/null 2>&1 && authselect enable-feature with-faillock && sed -ri 's/^#?\s*deny\s*=.*/deny = 5/; s/^#?\s*unlock_time\s*=.*/unlock_time = 900/' /etc/security/faillock.conf
}

ver_LNX_RHL_PWD_002() {
authselect current 2>&1; grep -E '^\s*(deny|unlock_time)' /etc/security/faillock.conf
}

rb_LNX_RHL_PWD_002() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
authselect disable-feature with-faillock
CISRB
}

fix_LNX_RHL_PWD_003() {
useradd -D -f 45 && awk -F: '$2 ~ /^\$/ && $1 != "root" {print $1}' /etc/shadow | while read -r u; do chage --inactive 45 "$u"; done
}

ver_LNX_RHL_PWD_003() {
useradd -D | grep INACTIVE; awk -F: '($2 ~ /^\$/ && ($7 > 45 || $7 == "")) {print $1": "$7}' /etc/shadow
}

rb_LNX_RHL_PWD_003() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
useradd -D -f -1   # and: chage --inactive -1 <user> using the audit output
CISRB
}

fix_LNX_RHL_PWD_004() {
sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS 365/' /etc/login.defs && awk -F: '$2 ~ /^\$/ && $1 != "root" {print $1}' /etc/shadow | while read -r u; do chage --maxdays 365 "$u"; done
}

ver_LNX_RHL_PWD_004() {
grep -E '^\s*PASS_MAX_DAYS' /etc/login.defs; awk -F: '($2 ~ /^\$/ && ($5 > 365 || $5 == "")) {print $1": "$5}' /etc/shadow
}

rb_LNX_RHL_PWD_004() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS 99999/' /etc/login.defs   # restore per-user values from the audit output with chage
CISRB
}

fix_LNX_RHL_PWD_005() {
sed -ri 's/^\s*PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS 1/' /etc/login.defs && awk -F: '$2 ~ /^\$/ && $1 != "root" {print $1}' /etc/shadow | while read -r u; do chage --mindays 1 "$u"; done
}

ver_LNX_RHL_PWD_005() {
grep -E '^\s*PASS_MIN_DAYS' /etc/login.defs; awk -F: '($2 ~ /^\$/ && $4 < 1) {print $1": "$4}' /etc/shadow
}

rb_LNX_RHL_PWD_005() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
sed -ri 's/^\s*PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS 99999/' /etc/login.defs   # restore per-user values from the audit output with chage
CISRB
}

fix_LNX_RHL_PWD_006() {
install -d /etc/security/pwquality.conf.d && printf 'minlen = 14\n' > /etc/security/pwquality.conf.d/50-cis-pwquality.conf
}

ver_LNX_RHL_PWD_006() {
grep -RhE '^\s*minlen\s*=' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/ 2>/dev/null
}

rb_LNX_RHL_PWD_006() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/security/pwquality.conf.d/50-cis-pwquality.conf
CISRB
}

fix_LNX_RHL_PWD_007() {
sed -ri 's/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE 7/' /etc/login.defs && awk -F: '$2 ~ /^\$/ && $1 != "root" {print $1}' /etc/shadow | while read -r u; do chage --warndays 7 "$u"; done
}

ver_LNX_RHL_PWD_007() {
grep -E '^\s*PASS_WARN_AGE' /etc/login.defs; awk -F: '($2 ~ /^\$/ && $6 < 7) {print $1": "$6}' /etc/shadow
}

rb_LNX_RHL_PWD_007() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
sed -ri 's/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE 7/' /etc/login.defs   # restore per-user values from the audit output with chage
CISRB
}

fix_LNX_RHL_PWD_008() {
printf 'readonly TMOUT=900\nexport TMOUT\n' > /etc/profile.d/60-cis-tmout.sh
}

ver_LNX_RHL_PWD_008() {
grep -RhE '^\s*(readonly\s+)?TMOUT=' /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/bashrc 2>/dev/null
}

rb_LNX_RHL_PWD_008() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
rm -f /etc/profile.d/60-cis-tmout.sh
CISRB
}

fix_LNX_RHL_PWD_010() {
sed -ri 's/^\s*UMASK\s+.*/UMASK 027/' /etc/login.defs && printf 'umask 027\n' > /etc/profile.d/60-cis-umask.sh
}

ver_LNX_RHL_PWD_010() {
grep -E '^\s*UMASK' /etc/login.defs; grep -Rh 'umask' /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/bashrc 2>/dev/null
}

rb_LNX_RHL_PWD_010() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
sed -ri 's/^\s*UMASK\s+.*/UMASK 022/' /etc/login.defs; rm -f /etc/profile.d/60-cis-umask.sh
CISRB
}

fix_LNX_RHL_PKG_001() {
sed -ri 's/^\s*gpgcheck\s*=.*/gpgcheck=1/' /etc/dnf/dnf.conf /etc/yum.repos.d/*.repo
}

ver_LNX_RHL_PKG_001() {
grep -E '^\s*gpgcheck' /etc/dnf/dnf.conf; grep -r '^gpgcheck\s*=\s*0' /etc/yum.repos.d/ || echo 'PASS: no repo disables gpgcheck'
}

rb_LNX_RHL_PKG_001() {
echo 'Rollback (review, then run manually):'
cat <<'CISRB'
# restore the .repo files from backup (cp -a /etc/yum.repos.d /root/yum.repos.d.bak before changing)
CISRB
}

[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-001' ] && run_fix 'LNX-RHL-FSK-001' 'Disable kernel module: cramfs' 'Low operational risk' no fix_LNX_RHL_FSK_001 ver_LNX_RHL_FSK_001 rb_LNX_RHL_FSK_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-002' ] && run_fix 'LNX-RHL-FSK-002' 'Disable kernel module: dccp' 'Low operational risk' no fix_LNX_RHL_FSK_002 ver_LNX_RHL_FSK_002 rb_LNX_RHL_FSK_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-003' ] && run_fix 'LNX-RHL-FSK-003' 'Disable kernel module: freevxfs' 'Low operational risk' no fix_LNX_RHL_FSK_003 ver_LNX_RHL_FSK_003 rb_LNX_RHL_FSK_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-004' ] && run_fix 'LNX-RHL-FSK-004' 'Disable kernel module: hfs' 'Low operational risk' no fix_LNX_RHL_FSK_004 ver_LNX_RHL_FSK_004 rb_LNX_RHL_FSK_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-005' ] && run_fix 'LNX-RHL-FSK-005' 'Disable kernel module: hfsplus' 'Low operational risk' no fix_LNX_RHL_FSK_005 ver_LNX_RHL_FSK_005 rb_LNX_RHL_FSK_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-006' ] && run_fix 'LNX-RHL-FSK-006' 'Disable kernel module: jffs2' 'Low operational risk' no fix_LNX_RHL_FSK_006 ver_LNX_RHL_FSK_006 rb_LNX_RHL_FSK_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-007' ] && run_fix 'LNX-RHL-FSK-007' 'Disable kernel module: rds' 'Low operational risk' no fix_LNX_RHL_FSK_007 ver_LNX_RHL_FSK_007 rb_LNX_RHL_FSK_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-008' ] && run_fix 'LNX-RHL-FSK-008' 'Disable kernel module: sctp' 'Low operational risk' no fix_LNX_RHL_FSK_008 ver_LNX_RHL_FSK_008 rb_LNX_RHL_FSK_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-009' ] && run_fix 'LNX-RHL-FSK-009' 'Disable kernel module: tipc' 'Low operational risk' no fix_LNX_RHL_FSK_009 ver_LNX_RHL_FSK_009 rb_LNX_RHL_FSK_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-010' ] && run_fix 'LNX-RHL-FSK-010' 'Disable kernel module: udf' 'Moderate operational risk' no fix_LNX_RHL_FSK_010 ver_LNX_RHL_FSK_010 rb_LNX_RHL_FSK_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-011' ] && run_fix 'LNX-RHL-FSK-011' 'Disable kernel module: usb-storage' 'Moderate operational risk' no fix_LNX_RHL_FSK_011 ver_LNX_RHL_FSK_011 rb_LNX_RHL_FSK_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-012' ] && run_fix 'LNX-RHL-FSK-012' '/tmp mounted with nodev' 'Moderate operational risk' no fix_LNX_RHL_FSK_012 ver_LNX_RHL_FSK_012 rb_LNX_RHL_FSK_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-013' ] && run_fix 'LNX-RHL-FSK-013' '/tmp mounted with noexec' 'High operational risk' yes fix_LNX_RHL_FSK_013 ver_LNX_RHL_FSK_013 rb_LNX_RHL_FSK_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FSK-014' ] && run_fix 'LNX-RHL-FSK-014' '/tmp mounted with nosuid' 'Moderate operational risk' no fix_LNX_RHL_FSK_014 ver_LNX_RHL_FSK_014 rb_LNX_RHL_FSK_014
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRC-001' ] && run_fix 'LNX-RHL-PRC-001' 'Address space layout randomization is enabled' 'Low operational risk' no fix_LNX_RHL_PRC_001 ver_LNX_RHL_PRC_001 rb_LNX_RHL_PRC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRC-002' ] && run_fix 'LNX-RHL-PRC-002' 'ptrace_scope is restricted' 'Moderate operational risk' no fix_LNX_RHL_PRC_002 ver_LNX_RHL_PRC_002 rb_LNX_RHL_PRC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRC-003' ] && run_fix 'LNX-RHL-PRC-003' 'Core dumps of setuid programs are disabled (fs.suid_dumpable)' 'Low operational risk' no fix_LNX_RHL_PRC_003 ver_LNX_RHL_PRC_003 rb_LNX_RHL_PRC_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-001' ] && run_fix 'LNX-RHL-NET-001' 'Broadcast ICMP requests are ignored' 'Safe under stated prerequisites' no fix_LNX_RHL_NET_001 ver_LNX_RHL_NET_001 rb_LNX_RHL_NET_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-002' ] && run_fix 'LNX-RHL-NET-002' 'Bogus ICMP responses are ignored' 'Safe under stated prerequisites' no fix_LNX_RHL_NET_002 ver_LNX_RHL_NET_002 rb_LNX_RHL_NET_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-003' ] && run_fix 'LNX-RHL-NET-003' 'ICMP redirects are not accepted' 'Low operational risk' no fix_LNX_RHL_NET_003 ver_LNX_RHL_NET_003 rb_LNX_RHL_NET_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-004' ] && run_fix 'LNX-RHL-NET-004' 'IP forwarding is disabled' 'High operational risk' yes fix_LNX_RHL_NET_004 ver_LNX_RHL_NET_004 rb_LNX_RHL_NET_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-005' ] && run_fix 'LNX-RHL-NET-005' 'Suspicious packets are logged' 'Safe under stated prerequisites' no fix_LNX_RHL_NET_005 ver_LNX_RHL_NET_005 rb_LNX_RHL_NET_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-006' ] && run_fix 'LNX-RHL-NET-006' 'IPv6 router advertisements are not accepted' 'Moderate operational risk' no fix_LNX_RHL_NET_006 ver_LNX_RHL_NET_006 rb_LNX_RHL_NET_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-007' ] && run_fix 'LNX-RHL-NET-007' 'Reverse path filtering is enabled' 'Moderate operational risk' no fix_LNX_RHL_NET_007 ver_LNX_RHL_NET_007 rb_LNX_RHL_NET_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-008' ] && run_fix 'LNX-RHL-NET-008' 'Secure ICMP redirects are not accepted' 'Low operational risk' no fix_LNX_RHL_NET_008 ver_LNX_RHL_NET_008 rb_LNX_RHL_NET_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-009' ] && run_fix 'LNX-RHL-NET-009' 'Packet redirect sending is disabled' 'Low operational risk' no fix_LNX_RHL_NET_009 ver_LNX_RHL_NET_009 rb_LNX_RHL_NET_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-010' ] && run_fix 'LNX-RHL-NET-010' 'Source routed packets are not accepted' 'Low operational risk' no fix_LNX_RHL_NET_010 ver_LNX_RHL_NET_010 rb_LNX_RHL_NET_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-NET-011' ] && run_fix 'LNX-RHL-NET-011' 'TCP SYN cookies are enabled' 'Safe under stated prerequisites' no fix_LNX_RHL_NET_011 ver_LNX_RHL_NET_011 rb_LNX_RHL_NET_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-001' ] && run_fix 'LNX-RHL-SVC-001' 'Mail transfer agent is configured for local-only mode' 'Low operational risk' no fix_LNX_RHL_SVC_001 ver_LNX_RHL_SVC_001 rb_LNX_RHL_SVC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-002' ] && run_fix 'LNX-RHL-SVC-002' 'Disable autofs when not required' 'Low operational risk' no fix_LNX_RHL_SVC_002 ver_LNX_RHL_SVC_002 rb_LNX_RHL_SVC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-003' ] && run_fix 'LNX-RHL-SVC-003' 'Disable avahi-daemon (mDNS/zeroconf) when not required' 'Low operational risk' no fix_LNX_RHL_SVC_003 ver_LNX_RHL_SVC_003 rb_LNX_RHL_SVC_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-004' ] && run_fix 'LNX-RHL-SVC-004' 'Disable CUPS print server when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_004 ver_LNX_RHL_SVC_004 rb_LNX_RHL_SVC_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-005' ] && run_fix 'LNX-RHL-SVC-005' 'Disable DHCP server when not required' 'Low operational risk' no fix_LNX_RHL_SVC_005 ver_LNX_RHL_SVC_005 rb_LNX_RHL_SVC_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-006' ] && run_fix 'LNX-RHL-SVC-006' 'Disable DNS server (BIND) when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_006 ver_LNX_RHL_SVC_006 rb_LNX_RHL_SVC_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-007' ] && run_fix 'LNX-RHL-SVC-007' 'Disable FTP server (vsftpd) when not required' 'Low operational risk' no fix_LNX_RHL_SVC_007 ver_LNX_RHL_SVC_007 rb_LNX_RHL_SVC_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-008' ] && run_fix 'LNX-RHL-SVC-008' 'Disable Web server (Apache/nginx) when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_008 ver_LNX_RHL_SVC_008 rb_LNX_RHL_SVC_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-009' ] && run_fix 'LNX-RHL-SVC-009' 'Disable NFS server (nfs-server) when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_009 ver_LNX_RHL_SVC_009 rb_LNX_RHL_SVC_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-010' ] && run_fix 'LNX-RHL-SVC-010' 'Disable rpcbind when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_010 ver_LNX_RHL_SVC_010 rb_LNX_RHL_SVC_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-011' ] && run_fix 'LNX-RHL-SVC-011' 'Disable rsync daemon when not required' 'Low operational risk' no fix_LNX_RHL_SVC_011 ver_LNX_RHL_SVC_011 rb_LNX_RHL_SVC_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-012' ] && run_fix 'LNX-RHL-SVC-012' 'Disable Samba file server when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_012 ver_LNX_RHL_SVC_012 rb_LNX_RHL_SVC_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SVC-013' ] && run_fix 'LNX-RHL-SVC-013' 'Disable SNMP daemon when not required' 'Moderate operational risk' no fix_LNX_RHL_SVC_013 ver_LNX_RHL_SVC_013 rb_LNX_RHL_SVC_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-001' ] && run_fix 'LNX-RHL-SSH-001' 'sshd Banner is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_SSH_001 ver_LNX_RHL_SSH_001 rb_LNX_RHL_SSH_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-002' ] && run_fix 'LNX-RHL-SSH-002' 'sshd Ciphers is configured' 'Moderate operational risk' no fix_LNX_RHL_SSH_002 ver_LNX_RHL_SSH_002 rb_LNX_RHL_SSH_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-003' ] && run_fix 'LNX-RHL-SSH-003' 'sshd ClientAliveInterval and ClientAliveCountMax are configured' 'Low operational risk' no fix_LNX_RHL_SSH_003 ver_LNX_RHL_SSH_003 rb_LNX_RHL_SSH_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-004' ] && run_fix 'LNX-RHL-SSH-004' 'sshd PermitEmptyPasswords is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_SSH_004 ver_LNX_RHL_SSH_004 rb_LNX_RHL_SSH_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-005' ] && run_fix 'LNX-RHL-SSH-005' 'sshd GSSAPIAuthentication is configured' 'Moderate operational risk' no fix_LNX_RHL_SSH_005 ver_LNX_RHL_SSH_005 rb_LNX_RHL_SSH_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-006' ] && run_fix 'LNX-RHL-SSH-006' 'sshd HostbasedAuthentication is configured' 'Low operational risk' no fix_LNX_RHL_SSH_006 ver_LNX_RHL_SSH_006 rb_LNX_RHL_SSH_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-007' ] && run_fix 'LNX-RHL-SSH-007' 'sshd IgnoreRhosts is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_SSH_007 ver_LNX_RHL_SSH_007 rb_LNX_RHL_SSH_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-008' ] && run_fix 'LNX-RHL-SSH-008' 'sshd KexAlgorithms is configured' 'Moderate operational risk' no fix_LNX_RHL_SSH_008 ver_LNX_RHL_SSH_008 rb_LNX_RHL_SSH_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-009' ] && run_fix 'LNX-RHL-SSH-009' 'sshd LoginGraceTime is configured' 'Low operational risk' no fix_LNX_RHL_SSH_009 ver_LNX_RHL_SSH_009 rb_LNX_RHL_SSH_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-010' ] && run_fix 'LNX-RHL-SSH-010' 'sshd LogLevel is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_SSH_010 ver_LNX_RHL_SSH_010 rb_LNX_RHL_SSH_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-011' ] && run_fix 'LNX-RHL-SSH-011' 'sshd MACs is configured' 'Moderate operational risk' no fix_LNX_RHL_SSH_011 ver_LNX_RHL_SSH_011 rb_LNX_RHL_SSH_011
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-012' ] && run_fix 'LNX-RHL-SSH-012' 'sshd MaxAuthTries is configured' 'Low operational risk' no fix_LNX_RHL_SSH_012 ver_LNX_RHL_SSH_012 rb_LNX_RHL_SSH_012
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-013' ] && run_fix 'LNX-RHL-SSH-013' 'sshd MaxSessions is configured' 'Low operational risk' no fix_LNX_RHL_SSH_013 ver_LNX_RHL_SSH_013 rb_LNX_RHL_SSH_013
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-014' ] && run_fix 'LNX-RHL-SSH-014' 'sshd MaxStartups is configured' 'Low operational risk' no fix_LNX_RHL_SSH_014 ver_LNX_RHL_SSH_014 rb_LNX_RHL_SSH_014
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-015' ] && run_fix 'LNX-RHL-SSH-015' 'sshd PermitRootLogin is configured' 'Moderate operational risk' yes fix_LNX_RHL_SSH_015 ver_LNX_RHL_SSH_015 rb_LNX_RHL_SSH_015
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-016' ] && run_fix 'LNX-RHL-SSH-016' 'sshd UsePAM is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_SSH_016 ver_LNX_RHL_SSH_016 rb_LNX_RHL_SSH_016
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-017' ] && run_fix 'LNX-RHL-SSH-017' 'sshd PermitUserEnvironment is configured' 'Low operational risk' no fix_LNX_RHL_SSH_017 ver_LNX_RHL_SSH_017 rb_LNX_RHL_SSH_017
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-SSH-018' ] && run_fix 'LNX-RHL-SSH-018' 'sshd DisableForwarding is configured' 'Moderate operational risk' no fix_LNX_RHL_SSH_018 ver_LNX_RHL_SSH_018 rb_LNX_RHL_SSH_018
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-001' ] && run_fix 'LNX-RHL-PRM-001' 'Permissions on /etc/crontab are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_001 ver_LNX_RHL_PRM_001 rb_LNX_RHL_PRM_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-002' ] && run_fix 'LNX-RHL-PRM-002' 'Permissions on /etc/group are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_002 ver_LNX_RHL_PRM_002 rb_LNX_RHL_PRM_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-003' ] && run_fix 'LNX-RHL-PRM-003' 'Permissions on /etc/gshadow are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_003 ver_LNX_RHL_PRM_003 rb_LNX_RHL_PRM_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-004' ] && run_fix 'LNX-RHL-PRM-004' 'Permissions on /etc/issue are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_004 ver_LNX_RHL_PRM_004 rb_LNX_RHL_PRM_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-005' ] && run_fix 'LNX-RHL-PRM-005' 'Permissions on /etc/issue.net are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_005 ver_LNX_RHL_PRM_005 rb_LNX_RHL_PRM_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-006' ] && run_fix 'LNX-RHL-PRM-006' 'Permissions on /etc/passwd are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_006 ver_LNX_RHL_PRM_006 rb_LNX_RHL_PRM_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-007' ] && run_fix 'LNX-RHL-PRM-007' 'Permissions on /etc/shadow are configured' 'Safe under stated prerequisites' no fix_LNX_RHL_PRM_007 ver_LNX_RHL_PRM_007 rb_LNX_RHL_PRM_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRM-008' ] && run_fix 'LNX-RHL-PRM-008' 'Permissions on /etc/ssh/sshd_config are configured' 'Low operational risk' no fix_LNX_RHL_PRM_008 ver_LNX_RHL_PRM_008 rb_LNX_RHL_PRM_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-BAN-001' ] && run_fix 'LNX-RHL-BAN-001' 'Local login warning banner is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_BAN_001 ver_LNX_RHL_BAN_001 rb_LNX_RHL_BAN_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-BAN-002' ] && run_fix 'LNX-RHL-BAN-002' 'Remote login warning banner is configured' 'Safe under stated prerequisites' no fix_LNX_RHL_BAN_002 ver_LNX_RHL_BAN_002 rb_LNX_RHL_BAN_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-TIM-001' ] && run_fix 'LNX-RHL-TIM-001' 'Time synchronization is in use' 'Low operational risk' no fix_LNX_RHL_TIM_001 ver_LNX_RHL_TIM_001 rb_LNX_RHL_TIM_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-FWL-002' ] && run_fix 'LNX-RHL-FWL-002' 'A host firewall utility is installed and enabled' 'High operational risk' yes fix_LNX_RHL_FWL_002 ver_LNX_RHL_FWL_002 rb_LNX_RHL_FWL_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-MAC-001' ] && run_fix 'LNX-RHL-MAC-001' 'Mandatory access control is in enforcing mode' 'High operational risk' yes fix_LNX_RHL_MAC_001 ver_LNX_RHL_MAC_001 rb_LNX_RHL_MAC_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-MAC-002' ] && run_fix 'LNX-RHL-MAC-002' 'Mandatory access control framework is installed and enabled' 'Moderate operational risk' no fix_LNX_RHL_MAC_002 ver_LNX_RHL_MAC_002 rb_LNX_RHL_MAC_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-BOO-001' ] && run_fix 'LNX-RHL-BOO-001' 'Bootloader configuration permissions are configured' 'Low operational risk' no fix_LNX_RHL_BOO_001 ver_LNX_RHL_BOO_001 rb_LNX_RHL_BOO_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-LOG-001' ] && run_fix 'LNX-RHL-LOG-001' 'systemd-journald is enabled and persistent' 'Low operational risk' no fix_LNX_RHL_LOG_001 ver_LNX_RHL_LOG_001 rb_LNX_RHL_LOG_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-LOG-002' ] && run_fix 'LNX-RHL-LOG-002' 'rsyslog is installed and enabled' 'Low operational risk' no fix_LNX_RHL_LOG_002 ver_LNX_RHL_LOG_002 rb_LNX_RHL_LOG_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-LOG-003' ] && run_fix 'LNX-RHL-LOG-003' 'rsyslog default file permissions are configured' 'Low operational risk' no fix_LNX_RHL_LOG_003 ver_LNX_RHL_LOG_003 rb_LNX_RHL_LOG_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-001' ] && run_fix 'LNX-RHL-AUD-001' 'audit_backlog_limit is sufficient' 'Moderate operational risk' no fix_LNX_RHL_AUD_001 ver_LNX_RHL_AUD_001 rb_LNX_RHL_AUD_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-002' ] && run_fix 'LNX-RHL-AUD-002' 'Auditing for processes that start prior to auditd is enabled' 'Moderate operational risk' no fix_LNX_RHL_AUD_002 ver_LNX_RHL_AUD_002 rb_LNX_RHL_AUD_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-003' ] && run_fix 'LNX-RHL-AUD-003' 'Events that modify user/group information are collected' 'Low operational risk' no fix_LNX_RHL_AUD_003 ver_LNX_RHL_AUD_003 rb_LNX_RHL_AUD_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-004' ] && run_fix 'LNX-RHL-AUD-004' 'The audit configuration is immutable' 'Moderate operational risk' no fix_LNX_RHL_AUD_004 ver_LNX_RHL_AUD_004 rb_LNX_RHL_AUD_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-005' ] && run_fix 'LNX-RHL-AUD-005' 'Login and logout events are collected' 'Low operational risk' no fix_LNX_RHL_AUD_005 ver_LNX_RHL_AUD_005 rb_LNX_RHL_AUD_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-006' ] && run_fix 'LNX-RHL-AUD-006' 'Changes to sudo configuration are collected' 'Low operational risk' no fix_LNX_RHL_AUD_006 ver_LNX_RHL_AUD_006 rb_LNX_RHL_AUD_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-007' ] && run_fix 'LNX-RHL-AUD-007' 'Events that modify date and time are collected' 'Low operational risk' no fix_LNX_RHL_AUD_007 ver_LNX_RHL_AUD_007 rb_LNX_RHL_AUD_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-008' ] && run_fix 'LNX-RHL-AUD-008' 'auditd service is enabled and active' 'Low operational risk' no fix_LNX_RHL_AUD_008 ver_LNX_RHL_AUD_008 rb_LNX_RHL_AUD_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-AUD-009' ] && run_fix 'LNX-RHL-AUD-009' 'auditd is installed and enabled' 'Low operational risk' no fix_LNX_RHL_AUD_009 ver_LNX_RHL_AUD_009 rb_LNX_RHL_AUD_009
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-INT-001' ] && run_fix 'LNX-RHL-INT-001' 'AIDE is installed' 'Low operational risk' no fix_LNX_RHL_INT_001 ver_LNX_RHL_INT_001 rb_LNX_RHL_INT_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-INT-002' ] && run_fix 'LNX-RHL-INT-002' 'Filesystem integrity is regularly checked' 'Low operational risk' no fix_LNX_RHL_INT_002 ver_LNX_RHL_INT_002 rb_LNX_RHL_INT_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-JOB-001' ] && run_fix 'LNX-RHL-JOB-001' 'Access to cron is restricted to authorized users' 'Moderate operational risk' no fix_LNX_RHL_JOB_001 ver_LNX_RHL_JOB_001 rb_LNX_RHL_JOB_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-JOB-002' ] && run_fix 'LNX-RHL-JOB-002' 'cron daemon is enabled and active' 'Safe under stated prerequisites' no fix_LNX_RHL_JOB_002 ver_LNX_RHL_JOB_002 rb_LNX_RHL_JOB_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRV-001' ] && run_fix 'LNX-RHL-PRV-001' 'Access to the su command is restricted' 'Moderate operational risk' no fix_LNX_RHL_PRV_001 ver_LNX_RHL_PRV_001 rb_LNX_RHL_PRV_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRV-002' ] && run_fix 'LNX-RHL-PRV-002' 'sudo log file exists' 'Safe under stated prerequisites' no fix_LNX_RHL_PRV_002 ver_LNX_RHL_PRV_002 rb_LNX_RHL_PRV_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PRV-003' ] && run_fix 'LNX-RHL-PRV-003' 'sudo commands use a pseudo terminal (use_pty)' 'Low operational risk' no fix_LNX_RHL_PRV_003 ver_LNX_RHL_PRV_003 rb_LNX_RHL_PRV_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-001' ] && run_fix 'LNX-RHL-PWD-001' 'No accounts have empty password fields' 'Safe under stated prerequisites' no fix_LNX_RHL_PWD_001 ver_LNX_RHL_PWD_001 rb_LNX_RHL_PWD_001
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-002' ] && run_fix 'LNX-RHL-PWD-002' 'Account lockout after failed attempts (faillock)' 'High operational risk' yes fix_LNX_RHL_PWD_002 ver_LNX_RHL_PWD_002 rb_LNX_RHL_PWD_002
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-003' ] && run_fix 'LNX-RHL-PWD-003' 'Inactive password lock is 45 days or less' 'Moderate operational risk' no fix_LNX_RHL_PWD_003 ver_LNX_RHL_PWD_003 rb_LNX_RHL_PWD_003
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-004' ] && run_fix 'LNX-RHL-PWD-004' 'Password expiration is 365 days or less' 'Moderate operational risk' no fix_LNX_RHL_PWD_004 ver_LNX_RHL_PWD_004 rb_LNX_RHL_PWD_004
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-005' ] && run_fix 'LNX-RHL-PWD-005' 'Minimum days between password changes is configured' 'Low operational risk' no fix_LNX_RHL_PWD_005 ver_LNX_RHL_PWD_005 rb_LNX_RHL_PWD_005
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-006' ] && run_fix 'LNX-RHL-PWD-006' 'Password length and complexity are enforced (pwquality)' 'Moderate operational risk' no fix_LNX_RHL_PWD_006 ver_LNX_RHL_PWD_006 rb_LNX_RHL_PWD_006
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-007' ] && run_fix 'LNX-RHL-PWD-007' 'Password expiration warning days is 7 or more' 'Safe under stated prerequisites' no fix_LNX_RHL_PWD_007 ver_LNX_RHL_PWD_007 rb_LNX_RHL_PWD_007
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-008' ] && run_fix 'LNX-RHL-PWD-008' 'Default user shell timeout is 900 seconds or less' 'Low operational risk' no fix_LNX_RHL_PWD_008 ver_LNX_RHL_PWD_008 rb_LNX_RHL_PWD_008
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PWD-010' ] && run_fix 'LNX-RHL-PWD-010' 'Default user umask is 027 or more restrictive' 'Low operational risk' no fix_LNX_RHL_PWD_010 ver_LNX_RHL_PWD_010 rb_LNX_RHL_PWD_010
[ -z "$ONLY" ] || [ "$ONLY" = 'LNX-RHL-PKG-001' ] && run_fix 'LNX-RHL-PKG-001' 'Package signature checking (gpgcheck) is enabled' 'Low operational risk' no fix_LNX_RHL_PKG_001 ver_LNX_RHL_PKG_001 rb_LNX_RHL_PKG_001
log ""; log "Finished (APPLY=$APPLY). Log: $LOG"
