#!/bin/zsh
# CIS-aligned macOS (14/15/26) - REMEDIATION (shell-fixable rules only)
# Generated from CIS_Multi_OS_Security_Benchmark workbook v6.0.0 (2026-10-14). STATIC REVIEW ONLY: not executed on any system by the author. Test in a lab first.
# Commands are copied from the NIST macOS Security Compliance Project (mSCP) rules. Dry run by default. MDM-only (configuration profile) rules and SIP are NOT handled here. Low/Safe risk only unless --include-moderate or --id.
if [[ $EUID -ne 0 ]]; then echo "Run as root (sudo)." >&2; exit 2; fi
APPLY=0; ONLY=""; INCLUDE_MODERATE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --id) ONLY="${2:-}"; shift ;;
    --include-moderate) INCLUDE_MODERATE=1 ;;
    *) echo "Usage: $0 [--apply] [--id CONTROL_ID] [--include-moderate]"; exit 2 ;;
  esac
  shift
done
OSMAJOR=$(/usr/bin/sw_vers -productVersion | /usr/bin/cut -d. -f1)
case "$OSMAJOR" in 14|15|26) ;; *) echo "Unsupported macOS $OSMAJOR (supported: 14, 15, 26)"; exit 2 ;; esac
LOGDIR=/var/log/cis-hardening; /bin/mkdir -p "$LOGDIR"
LOG="$LOGDIR/run_$(/bin/date +%Y%m%d_%H%M%S).log"
log() { print -r -- "$*" | /usr/bin/tee -a "$LOG"; }
applies() { [[ " $1 " == *" $OSMAJOR "* ]]; }

run_fix() {
  local id="$1" rid="$2" risk="$3" appr="$4" fixfn="$5" verfn="$6"
  log ""; log "=== $id  [$risk]  $rid"
  if [[ -z "$ONLY" ]]; then
    case "$risk" in
      Safe*|Low*) [[ "$appr" == yes ]] && { log "skipped (needs approval: run with --id $id)"; return; } ;;
      Moderate*) (( INCLUDE_MODERATE )) || { log "skipped (moderate risk: --include-moderate or --id $id)"; return; }
                 [[ "$appr" == yes ]] && { log "skipped (needs approval: run with --id $id)"; return; } ;;
      *) log "skipped (run explicitly with --id $id after review)"; return ;;
    esac
  fi
  if (( ! APPLY )); then log "DRY RUN - would execute:"; whence -f "$fixfn" | /usr/bin/tee -a "$LOG"; return; fi
  "$fixfn" 2>&1 | /usr/bin/tee -a "$LOG"
  log "--- verification:"; "$verfn" 2>&1 | /usr/bin/tee -a "$LOG"
}

fix_MAC_UPD_001() {
/usr/sbin/softwareupdate -i -a
}

ver_MAC_UPD_001() {
result=$(
softwareupdate_date_epoch=$(/bin/date -j -f "%Y-%m-%d" "$(/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate.plist LastFullSuccessfulDate | /usr/bin/awk '{print $1}')" "+%s")
thirty_days_epoch=$(/bin/date -v -30d "+%s")
if [[ $softwareupdate_date_epoch -lt $thirty_days_epoch ]]; then
  /bin/echo "0"
else
  /bin/echo "1"
fi
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_002() {
/usr/bin/defaults write /Library/Preferences/com.apple.alf globalstate -int 1
}

ver_MAC_SYS_002() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
.objectForKey('EnableFirewall').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

fix_MAC_SYS_003() {
/usr/bin/defaults write /Library/Preferences/com.apple.alf stealthenabled -int 1
}

ver_MAC_SYS_003() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
.objectForKey('EnableStealthMode').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

fix_MAC_SYS_008() {
/bin/launchctl load -w /System/Library/LaunchDaemons/com.apple.timed.plist
}

ver_MAC_SYS_008() {
result=$(
/bin/launchctl list | /usr/bin/grep -c com.apple.timed
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_009() {
/bin/launchctl load -w /System/Library/LaunchDaemons/com.apple.timed.plist
}

ver_MAC_SYS_009() {
result=$(
/bin/launchctl print system | /usr/bin/grep -c -E '\tcom.apple.timed'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_010() {
/bin/launchctl disable system/com.apple.screensharing
}

ver_MAC_SYS_010() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.screensharing" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_011() {
/bin/launchctl bootout system/com.apple.screensharing
/bin/launchctl disable system/com.apple.screensharing
}

ver_MAC_SYS_011() {
result=$(
result="FAIL"
enabled=$(/bin/launchctl print-disabled system | /usr/bin/grep '"com.apple.screensharing" => enabled')
running=$(/bin/launchctl print system/com.apple.screensharing 2>/dev/null)

if [[ -z "$running" ]] && [[ -z "$enabled" ]]; then
  result="PASS"
elif [[ -n "$running" ]]; then
  result="${result}  RUNNING"
elif [[ -n "$enabled" ]]; then
  result="${result}  ENABLED"
fi
echo $result
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

fix_MAC_SYS_012() {
/bin/launchctl disable system/com.apple.smbd
}

ver_MAC_SYS_012() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.smbd" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_013() {
/usr/sbin/cupsctl --no-share-printers
/usr/bin/lpstat -p | awk '{print $2}'| /usr/bin/xargs -I{} lpadmin -p {} -o printer-is-shared=false
}

ver_MAC_SYS_013() {
result=$(
/usr/sbin/cupsctl | /usr/bin/grep -c "_share_printers=0"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_014() {
/usr/sbin/systemsetup -f -setremotelogin off >/dev/null
/bin/launchctl disable system/com.openssh.sshd
}

ver_MAC_SYS_014() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.openssh.sshd" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_015() {
/usr/sbin/systemsetup -f -setremotelogin off >/dev/null
/bin/launchctl disable system/com.openssh.sshd
}

ver_MAC_SYS_015() {
result=$(
result="FAIL"
enabled=$(/bin/launchctl print-disabled system | /usr/bin/grep '"com.openssh.sshd" => enabled')
running=$(/bin/launchctl print system/com.openssh.sshd 2>/dev/null)

if [[ -z "$running" ]] && [[ -z "$enabled" ]]; then
  result="PASS"
elif [[ -n "$running" ]]; then
  result="${result}  RUNNING"
elif [[ -n "$enabled" ]]; then
  result="${result}  ENABLED"
fi
echo $result
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

fix_MAC_SYS_016() {
/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -deactivate -stop
}

ver_MAC_SYS_016() {
result=$(
/usr/libexec/mdmclient QuerySecurityInfo 2>/dev/null | /usr/bin/grep -c "RemoteDesktopEnabled = 0"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_017() {
/usr/sbin/systemsetup -setremoteappleevents off
/bin/launchctl disable system/com.apple.AEServer
}

ver_MAC_SYS_017() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.AEServer" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_021() {
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults -currentHost write com.apple.Bluetooth PrefKeyServicesEnabled -bool false
}

ver_MAC_SYS_021() {
result=$(
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_035() {
/usr/bin/defaults write /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled -bool true;
pid=$(/bin/launchctl list | /usr/bin/awk '/com.apple.locationd/ { print $1 }')
kill -9 $pid
}

ver_MAC_SYS_035() {
result=$(
/usr/bin/sudo -u _locationd /usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationd')\
.objectForKey('LocationServicesEnabled').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

fix_MAC_SYS_036() {
/usr/bin/defaults write /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled -bool true;
pid=$(/bin/launchctl print system | /usr/bin/awk '/\tcom.apple.locationd/ {print $1}')
kill -9 $pid
}

ver_MAC_SYS_036() {
result=$(
/usr/bin/sudo -u _locationd /usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationd')\
.objectForKey('LocationServicesEnabled').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

fix_MAC_SYS_037() {
/usr/bin/defaults write /Library/Preferences/com.apple.locationmenu.plist ShowSystemServices -bool true
}

ver_MAC_SYS_037() {
result=$(
/usr/bin/defaults read /Library/Preferences/com.apple.locationmenu.plist ShowSystemServices
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_044() {
authDBs=("system.preferences" "system.preferences.energysaver" "system.preferences.network" "system.preferences.printing" "system.preferences.sharing" "system.preferences.softwareupdate" "system.preferences.startupdisk" "system.preferences.timemachine")

for section in ${authDBs[@]}; do
  /usr/bin/security -q authorizationdb read "$section" > "/tmp/$section.plist"

  class_key_value=$(/usr/libexec/PlistBuddy -c "Print :class" "/tmp/$section.plist" 2>&1)
  if [[ "$class_key_value" == *"Does Not Exist"* ]]; then
    /usr/libexec/PlistBuddy -c "Add :class string user" "/tmp/$section.plist"
  else
    /usr/libexec/PlistBuddy -c "Set :class user" "/tmp/$section.plist"
  fi

  key_value=$(/usr/libexec/PlistBuddy -c "Print :shared" "/tmp/$section.plist" 2>&1)
  if [[ "$key_value" == *"Does Not Exist"* ]]; then
    /usr/libexec/PlistBuddy -c "Add :shared bool false" "/tmp/$section.plist"
  else
    /usr/libexec/PlistBuddy -c "Set :shared false" "/tmp/$section.plist"
  fi

  auth_user_key=$(/usr/libexec/PlistBuddy -c "Print :authenticate-user" "/tmp/$section.plist" 2>&1)
  if [[ "$auth_user_key" == *"Does Not Exist"* ]]; then
    /usr/libexec/PlistBuddy -c "Add :authenticate-user bool true" "/tmp/$section.plist"
  else
    /usr/libexec/PlistBuddy -c "Set :authenticate-user true" "/tmp/$section.plist"
  fi

  session_owner_key=$(/usr/libexec/PlistBuddy -c "Print :session-owner" "/tmp/$section.plist" 2>&1)
  if [[ "$session_owner_key" == *"Does Not Exist"* ]]; then
    /usr/libexec/PlistBuddy -c "Add :session-owner bool false" "/tmp/$section.plist"
  else
    /usr/libexec/PlistBuddy -c "Set :session-owner false" "/tmp/$section.plist"
  fi

  group_key=$(/usr/libexec/PlistBuddy -c "Print :group" "/tmp/$section.plist" 2>&1)
  if [[ "$group_key" == *"Does Not Exist"* ]]; then
    /usr/libexec/PlistBuddy -c "Add :group string admin" "/tmp/$section.plist"
  else
    /usr/libexec/PlistBuddy -c "Set :group admin" "/tmp/$section.plist"
  fi

  /usr/bin/security -q authorizationdb write "$section" < "/tmp/$section.plist"
done
}

ver_MAC_SYS_044() {
result=$(
authDBs=("system.preferences" "system.preferences.energysaver" "system.preferences.network" "system.preferences.printing" "system.preferences.sharing" "system.preferences.softwareupdate" "system.preferences.startupdisk" "system.preferences.timemachine")
result="1"
for section in ${authDBs[@]}; do
  if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath 'name(//*[contains(text(), "shared")]/following-sibling::*[1])' -) != "false" ]]; then
    result="0"
  fi
  if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath '//*[contains(text(), "group")]/following-sibling::*[1]/text()' - ) != "admin" ]]; then
    result="0"
  fi
  if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath 'name(//*[contains(text(), "authenticate-user")]/following-sibling::*[1])' -) != "true" ]]; then
    result="0"
  fi
  if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath 'name(//*[contains(text(), "session-owner")]/following-sibling::*[1])' -) != "false" ]]; then
    result="0"
  fi
done
echo $result
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_SYS_045() {
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults delete /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-bl-corner 2>/dev/null
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults delete /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-tl-corner 2>/dev/null
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults delete /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-tr-corner 2>/dev/null
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults delete /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-br-corner 2>/dev/null
}

ver_MAC_SYS_045() {
result=$(
bl_corner="$(/usr/bin/defaults read /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-bl-corner 2>/dev/null)"
tl_corner="$(/usr/bin/defaults read /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-tl-corner 2>/dev/null)"
tr_corner="$(/usr/bin/defaults read /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-tr-corner 2>/dev/null)"
br_corner="$(/usr/bin/defaults read /Users/"$CURRENT_USER"/Library/Preferences/com.apple.dock wvous-br-corner 2>/dev/null)"

if [[ "$bl_corner" != "6" ]] && [[ "$tl_corner" != "6" ]] && [[ "$tr_corner" != "6" ]] && [[ "$br_corner" != "6" ]]; then
  echo "0"
fi
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_047() {
/usr/bin/pmset -a sleep 15
/usr/bin/pmset -a displaysleep 10
}

ver_MAC_SYS_047() {
result=$(
error_count=0
if /usr/sbin/system_profiler SPHardwareDataType | /usr/bin/grep -q "MacBook"; then
  cpuType=$(/usr/sbin/sysctl -n machdep.cpu.brand_string)
  if echo "$cpuType" | grep -q "Apple"; then
    sleepMode=$(/usr/bin/pmset -b -g | /usr/bin/grep '^\s*sleep' 2>&1 | /usr/bin/awk '{print $2}')
    displaysleepMode=$(/usr/bin/pmset -b -g | /usr/bin/grep displaysleep 2>&1 | /usr/bin/awk '{print $2}')
    if [[ "$sleepMode" == "" ]] || [[ "$sleepMode" -gt 15 ]]; then
      ((error_count++))
    fi
    if [[ "$displaysleepMode" == "" ]] || [[ "$displaysleepMode" -gt 10 ]] || [[ "$displaysleepMode" -gt "$sleepMode" ]]; then
      ((error_count++))
    fi
  fi
fi
echo "$error_count"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_048() {
/usr/bin/pmset -a sleep 15
/usr/bin/pmset -a displaysleep 10
}

ver_MAC_SYS_048() {
result=$(
error_count=0
if /usr/sbin/system_profiler SPHardwareDataType 2>/dev/null  | /usr/bin/grep -Ei "MacBook|Mac[0-9]" > /dev/null ; then
  cpuType=$(/usr/sbin/sysctl -n machdep.cpu.brand_string)
  if echo "$cpuType" | grep -q "Apple"; then
    sleepMode=$(/usr/bin/pmset -b -g | /usr/bin/grep '^\s*sleep' 2>&1 | /usr/bin/awk '{print $2}')
    displaysleepMode=$(/usr/bin/pmset -b -g | /usr/bin/grep displaysleep 2>&1 | /usr/bin/awk '{print $2}')
    if [[ "$sleepMode" == "" ]] || [[ "$sleepMode" -gt 15 ]]; then
      ((error_count++))
    fi
    if [[ "$displaysleepMode" == "" ]] || [[ "$displaysleepMode" -gt 10 ]] || [[ "$displaysleepMode" -gt "$sleepMode" ]]; then
      ((error_count++))
    fi
  fi
fi
echo "$error_count"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_049() {
/usr/bin/pmset -a powernap 0
}

ver_MAC_SYS_049() {
result=$(
/usr/bin/pmset -g custom | /usr/bin/awk '/powernap/ { sum+=$2 } END {print sum}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_050() {
/usr/bin/pmset -a womp 0
}

ver_MAC_SYS_050() {
result=$(
/usr/bin/pmset -g custom | /usr/bin/awk '/womp/ { sum+=$2 } END {print sum}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_057() {
for u in $(/usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '$2 > 500 {print $1}'); do
  /usr/bin/dscl . -delete /Users/$u hint
done
}

ver_MAC_SYS_057() {
result=$(
HINT=$(/usr/bin/dscl . -list /Users hint | /usr/bin/awk '{ print $2 }')

if [ -z "$HINT" ]; then
  echo "PASS"
else
  echo "FAIL"
fi
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

fix_MAC_SYS_059() {
/usr/sbin/sysadminctl -smbGuestAccess off
}

ver_MAC_SYS_059() {
result=$(
/usr/bin/defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_SYS_060() {
/usr/sbin/sysadminctl -smbGuestAccess off
}

ver_MAC_SYS_060() {
result=$(
/usr/sbin/sysadminctl -smbGuestAccess status 2>&1 | /usr/bin/grep -c "SMB guest access disabled"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_001() {
if [[ ! -e /etc/security/audit_control ]] && [[ -e /etc/security/audit_control.example ]];then
  /bin/cp /etc/security/audit_control.example /etc/security/audit_control
fi

/bin/launchctl enable system/com.apple.auditd
/bin/launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.auditd.plist
/usr/sbin/audit -i
}

ver_MAC_AUD_001() {
result=$(
LAUNCHD_RUNNING=$(/bin/launchctl list | /usr/bin/grep -c com.apple.auditd)
AUDITD_RUNNING=$(/usr/sbin/audit -c | /usr/bin/grep -c "AUC_AUDITING")
if [[ $LAUNCHD_RUNNING == 1 ]] && [[ -e /etc/security/audit_control ]] && [[ $AUDITD_RUNNING == 1 ]]; then
  echo "pass"
else
  echo "fail"
fi
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

fix_MAC_AUD_002() {
if [[ ! -e /etc/security/audit_control ]] && [[ -e /etc/security/audit_control.example ]];then
  /bin/cp /etc/security/audit_control.example /etc/security/audit_control
fi

/bin/launchctl enable system/com.apple.auditd
/bin/launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.auditd.plist
/usr/sbin/audit -i
}

ver_MAC_AUD_002() {
result=$(
LAUNCHD_RUNNING=$(/bin/launchctl print system | /usr/bin/grep -c -E '\tcom.apple.auditd')
AUDITD_RUNNING=$(/usr/sbin/audit -c | /usr/bin/grep -c "AUC_AUDITING")
if [[ $LAUNCHD_RUNNING == 1 ]] && [[ -e /etc/security/audit_control ]] && [[ $AUDITD_RUNNING == 1 ]]; then
  echo "pass"
else
  echo "fail"
fi
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

fix_MAC_AUD_003() {
/usr/bin/grep -qE "^flags.*[^-]aa" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,aa/' /etc/security/audit_control; /usr/sbin/audit -s
}

ver_MAC_AUD_003() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec 'aa'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_004() {
/usr/bin/grep -qE "^flags.*[^-]ad" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,ad/' /etc/security/audit_control; /usr/sbin/audit -s
}

ver_MAC_AUD_004() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec 'ad'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_005() {
/usr/bin/grep -qE "^flags.*-ex" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,-ex/' /etc/security/audit_control; /usr/sbin/audit -s
}

ver_MAC_AUD_005() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-ex'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_006() {
/usr/bin/grep -qE "^flags.*-fm" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,-fm/' /etc/security/audit_control;/usr/sbin/audit -s
}

ver_MAC_AUD_006() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fm'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_007() {
/usr/bin/grep -qE "^flags.*,\s*-fm" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,-fm/' /etc/security/audit_control;/usr/sbin/audit -s
}

ver_MAC_AUD_007() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fm'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_008() {
/usr/bin/grep -qE "^flags.*-fr" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,-fr/' /etc/security/audit_control;/usr/sbin/audit -s
}

ver_MAC_AUD_008() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fr'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_009() {
/usr/bin/grep -qE "^flags.*-fw" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,-fw/' /etc/security/audit_control;/usr/sbin/audit -s
}

ver_MAC_AUD_009() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fw'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_010() {
/usr/bin/grep -qE "^flags.*[^-]lo" /etc/security/audit_control || /usr/bin/sed -i.bak '/^flags/ s/$/,lo/' /etc/security/audit_control; /usr/sbin/audit -s
}

ver_MAC_AUD_010() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '^lo'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_AUD_011() {
/usr/bin/sed -i '' "s/\* file \/var\/log\/install.log.*/\* file \/var\/log\/install.log format='\$\(\(Time\)\(JZ\)\) \$Host \$\(Sender\)\[\$\(PID\\)\]: \$Message' rotate=utc compress file_max=50M size_only ttl=$ODV/g" /etc/asl/com.apple.install
}

ver_MAC_AUD_011() {
result=$(
/usr/sbin/aslmanager -dd 2>&1 | /usr/bin/awk '/\/var\/log\/install.log$/ {count++} /Processing module com.apple.install/,/Finished/ { for (i=1;i<=NR;i++) { if ($i == "TTL" && $(i+2) >= $ODV) { ttl="True" }; if ($i == "MAX") {max="True"}}} END{if (count > 1) { print "Multiple config files for /var/log/install, manually remove the extra files"} else if (max == "True") { print "all_max setting is configured, must be removed" } if (ttl != "True") { print "TTL not configured" } else { print "Yes" }}'
)
[ "$result" = "Yes" ] && echo "PASS" || echo "FAIL (got: $result, expected: Yes)"
}

fix_MAC_AUD_012() {
/usr/bin/sed -i.bak 's/^expire-after.*/expire-after:$ODV/' /etc/security/audit_control; /usr/sbin/audit -s
}

ver_MAC_AUD_012() {
result=$(
/usr/bin/awk -F: '/expire-after/{print $2}' /etc/security/audit_control
)
[ "$result" = "$ODV" ] && echo "PASS" || echo "FAIL (got: $result, expected: $ODV)"
}

fix_MAC_AUD_013() {
/bin/chmod -RN /var/audit
}

ver_MAC_AUD_013() {
result=$(
/bin/ls -le $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_014() {
/bin/chmod -N /var/audit
}

ver_MAC_AUD_014() {
result=$(
/bin/ls -lde /var/audit | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_015() {
/bin/chmod -N /etc/security/audit_control
}

ver_MAC_AUD_015() {
result=$(
/bin/ls -le /etc/security/audit_control | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_016() {
/usr/bin/chgrp wheel /etc/security/audit_control
}

ver_MAC_AUD_016() {
result=$(
/bin/ls -dn /etc/security/audit_control | /usr/bin/awk '{print $4}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_017() {
/bin/chmod 440 /etc/security/audit_control
}

ver_MAC_AUD_017() {
result=$(
/bin/ls -l /etc/security/audit_control | /usr/bin/awk '!/-r--[r-]-----|current|total/{print $1}' | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_018() {
/usr/sbin/chown root /etc/security/audit_control
}

ver_MAC_AUD_018() {
result=$(
/bin/ls -dn /etc/security/audit_control | /usr/bin/awk '{print $3}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_019() {
/usr/bin/chgrp -R wheel /var/audit/*
}

ver_MAC_AUD_019() {
result=$(
/bin/ls -n $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{s+=$4} END {print s}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_020() {
/bin/chmod 440 /var/audit/*
}

ver_MAC_AUD_020() {
result=$(
/bin/ls -l $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '!/-r--r-----|current|total/{print $1}' | /usr/bin/wc -l | /usr/bin/tr -d ' '
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_021() {
/usr/sbin/chown -R root /var/audit/*
}

ver_MAC_AUD_021() {
result=$(
/bin/ls -n $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{s+=$3} END {print s}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_022() {
/usr/bin/chgrp wheel /var/audit
}

ver_MAC_AUD_022() {
result=$(
/bin/ls -dn $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $4}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_023() {
/usr/sbin/chown root /var/audit
}

ver_MAC_AUD_023() {
result=$(
/bin/ls -dn $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $3}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_AUD_024() {
/bin/chmod 700 /var/audit
}

ver_MAC_AUD_024() {
result=$(
/usr/bin/stat -f %A $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}')
)
[ "$result" = "700" ] && echo "PASS" || echo "FAIL (got: $result, expected: 700)"
}

fix_MAC_NET_002() {
/usr/sbin/apachectl stop 2>/dev/null
/bin/launchctl disable system/org.apache.httpd
}

ver_MAC_NET_002() {
result=$(
result="FAIL"
enabled=$(/bin/launchctl print-disabled system | /usr/bin/grep '"org.apache.httpd" => enabled')
running=$(/bin/launchctl print system/org.apache.httpd 2>/dev/null)

if [[ -z "$running" ]] && [[ -z "$enabled" ]]; then
  result="PASS"
elif [[ -n "$running" ]]; then
  result="${result}  RUNNING"
elif [[ -n "$enabled" ]]; then
  result="${result}  ENABLED"
fi
echo $result
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

fix_MAC_NET_003() {
/bin/launchctl disable system/com.apple.nfsd
/bin/rm -rf /etc/exports
}

ver_MAC_NET_003() {
result=$(
isDisabled=$(/sbin/nfsd status | /usr/bin/awk '/nfsd service/ {print $NF}')
if [[ "$isDisabled" == "disabled" ]] && [[ -z $(/usr/bin/pgrep nfsd) ]]; then
  echo "pass"
else
  echo "fail"
fi
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

fix_MAC_ACC_001() {
IFS=$'\n'
for userDirs in $( /usr/bin/find /System/Volumes/Data/Users -mindepth 1 -maxdepth 1 -type d ! \( -perm 700 -o -perm 711 \) | /usr/bin/grep -v "Shared" | /usr/bin/grep -v "Guest" ); do
  /bin/chmod og-rwx "$userDirs"
done
unset IFS
}

ver_MAC_ACC_001() {
result=$(
/usr/bin/find /System/Volumes/Data/Users -mindepth 1 -maxdepth 1 -type d ! \( -perm 700 -o -perm 711 \) | /usr/bin/grep -v "Shared" | /usr/bin/grep -v "Guest" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_003() {
/usr/sbin/nvram boot-args=""
}

ver_MAC_ACC_003() {
result=$(
/usr/sbin/nvram -p | /usr/bin/grep -c "amfi_get_out_of_my_way=1"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_004() {
/usr/bin/csrutil authenticated-root enable
}

ver_MAC_ACC_004() {
result=$(
/usr/libexec/mdmclient QuerySecurityInfo 2>/dev/null | /usr/bin/grep -c "AuthenticatedRootVolumeEnabled = 1;"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_ACC_005() {
/usr/bin/csrutil authenticated-root enable
}

ver_MAC_ACC_005() {
result=$(
/sbin/mount | /usr/bin/grep ' / ' | /usr/bin/grep -o 'sealed'
)
[ "$result" = "sealed" ] && echo "PASS" || echo "FAIL (got: $result, expected: sealed)"
}

fix_MAC_ACC_006() {
IFS=$'\n'
for apps in $( /usr/bin/find /Applications -iname "*\.app" -type d -perm -2 ); do
  /bin/chmod -R o-w "$apps"
done
}

ver_MAC_ACC_006() {
result=$(
/usr/bin/find /Applications -iname "*\.app" -type d -perm -2 -ls | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_007() {
IFS=$'\n'
for sysPermissions in $( /usr/bin/find /System/Volumes/Data/System -type d -perm -2 | /usr/bin/grep -vE "downloadDir|locks" ); do
  /bin/chmod -R o-w "$sysPermissions"
done
}

ver_MAC_ACC_007() {
result=$(
/usr/bin/find /System/Volumes/Data/System -type d -perm -2 -ls | /usr/bin/grep -vE "downloadDir|locks" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_008() {
IFS=$'\n'
for libPermissions in $(/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null); do
  /bin/chmod -R o-w "$libPermissions"
done
}

ver_MAC_ACC_008() {
result=$(
/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_009() {
IFS=$'\n'
for libPermissions in $(/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null); do
  /bin/chmod -R o-w "$libPermissions"
done
}

ver_MAC_ACC_009() {
result=$(
/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null | /usr/bin/grep -vE "/Library/AppStore" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_020() {
/usr/bin/find /etc/sudoers* -type f -exec sed -i '' '/timestamp_timeout/d' '{}' \;
/bin/echo "Defaults timestamp_timeout=$ODV" >> /etc/sudoers.d/mscp
}

ver_MAC_ACC_020() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Authentication timestamp timeout: $ODV.0 minutes"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_ACC_021() {
/usr/bin/find /etc/sudoers* -type f -exec sed -i '' '/timestamp_timeout/d' '{}' \;
/bin/echo "Defaults timestamp_timeout=$ODV" >> /etc/sudoers.d/mscp
/bin/chmod 440 /etc/sudoers.d/mscp
}

ver_MAC_ACC_021() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Authentication timestamp timeout: $ODV.0 minutes"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_ACC_022() {
/usr/bin/find /etc/sudoers* -type f -exec sed -i '' '/timestamp_type/d; /!tty_tickets/d' '{}' \;
}

ver_MAC_ACC_022() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/awk -F": " '/Type of authentication timestamp record/{print $2}'
)
[ "$result" = "tty" ] && echo "PASS" || echo "FAIL (got: $result, expected: tty)"
}

fix_MAC_ACC_023() {
/usr/bin/fdesetup remove -user root
/usr/bin/dscl '/Local/Default' delete '/Users/root' AuthenticationAuthority
}

ver_MAC_ACC_023() {
result=$(
/usr/bin/dscl '/Local/Default' read '/Users/root' AuthenticationAuthority 2>/dev/null | /usr/bin/grep -c 'AuthenticationAuthority'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_024() {
SS_RULE=$(/usr/bin/security -q authorizationdb read system.login.screensaver 2>&1 | /usr/bin/xmllint --xpath "//dict/key[.='rule']/following-sibling::array[1]/string/text()" -)

if [[ "$SS_RULE" == *psso* ]]; then
    /usr/bin/security -q authorizationdb read psso-screensaver > "/tmp/psso-screensaver-mscp.plist"
    /usr/bin/sed -i.bak 's/<string>authenticate-session-owner-or-admin<\/string>/<string>$ODV<\/string>/' /tmp/psso-screensaver-mscp.plist
    /usr/bin/security -q authorizationdb write psso-screensaver-mscp < /tmp/psso-screensaver-mscp.plist
    /usr/bin/security -q authorizationdb write system.login.screensaver psso-screensaver-mscp 2>&1
else
    /usr/bin/security -q authorizationdb write system.login.screensaver "$ODV" 2>&1
fi
}

ver_MAC_ACC_024() {
result=$(
RESULT="FAIL"
SS_RULE=$(/usr/bin/security -q authorizationdb read system.login.screensaver  2>&1 | /usr/bin/xmllint --xpath "//dict/key[.='rule']/following-sibling::array[1]/string/text()" -)

if [[ "${SS_RULE}" == "$ODV" ]]; then
    RESULT="PASS"
else
    PSSO_CHECK=$(/usr/bin/security -q authorizationdb read "$SS_RULE"  2>&1 | /usr/bin/xmllint --xpath '//key[.="rule"]/following-sibling::array[1]/string/text()' -)
    if /usr/bin/grep -Fxq "$ODV" <<<"$PSSO_CHECK"; then
        RESULT="PASS"
    fi
fi

echo $RESULT
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

fix_MAC_ACC_025() {
bannerText="$ODV"
/bin/mkdir /Library/Security/PolicyBanner.rtfd
/usr/bin/textutil -convert rtf -output /Library/Security/PolicyBanner.rtfd/TXT.rtf -stdin <<EOF
$bannerText
EOF
}

ver_MAC_ACC_025() {
result=$(
/bin/ls -ld /Library/Security/PolicyBanner.rtf* | /usr/bin/wc -l | /usr/bin/tr -d ' '
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_ACC_026() {
/bin/rm -Rf /Users/Guest
}

ver_MAC_ACC_026() {
result=$(
/bin/ls /Users/ | /usr/bin/grep -c "Guest"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

fix_MAC_ACC_027() {
/bin/launchctl load -w /Library/Apple/System/Library/LaunchDaemons/com.apple.XProtect.daemon.scan.plist
/bin/launchctl load -w /Library/Apple/System/Library/LaunchDaemons/com.apple.XprotectFramework.PluginService.plist
}

ver_MAC_ACC_027() {
result=$(
/usr/bin/xprotect status | /usr/bin/grep -cE "(launch scans: enabled|background scans: enabled)"
)
[ "$result" = "2" ] && echo "PASS" || echo "FAIL (got: $result, expected: 2)"
}

fix_MAC_ACC_028() {
/usr/bin/find /etc/sudoers* -type f -exec sed -i '' '/^Defaults[[:blank:]]*\!log_allowed/s/^/# /' '{}' \;
/bin/echo "Defaults log_allowed" >> /etc/sudoers.d/mscp
}

ver_MAC_ACC_028() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Log when a command is allowed by sudoers"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

fix_MAC_APP_001() {
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults write /Users/"$CURRENT_USER"/Library/Preferences/.GlobalPreferences AppleShowAllExtensions -bool true
}

ver_MAC_APP_001() {
result=$(
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults read .GlobalPreferences AppleShowAllExtensions 2>/dev/null
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-001' ]] && applies '14 15' && run_fix 'MAC-UPD-001' 'system_settings_softwareupdate_current' 'Moderate operational risk' no fix_MAC_UPD_001 ver_MAC_UPD_001
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-002' ]] && applies '14 15 26' && run_fix 'MAC-SYS-002' 'system_settings_firewall_enable' 'Low operational risk' no fix_MAC_SYS_002 ver_MAC_SYS_002
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-003' ]] && applies '14 15 26' && run_fix 'MAC-SYS-003' 'system_settings_firewall_stealth_mode_enable' 'Low operational risk' no fix_MAC_SYS_003 ver_MAC_SYS_003
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-008' ]] && applies '14 15' && run_fix 'MAC-SYS-008' 'os_time_server_enabled' 'Low operational risk' no fix_MAC_SYS_008 ver_MAC_SYS_008
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-009' ]] && applies '26' && run_fix 'MAC-SYS-009' 'os_time_server_enabled' 'Low operational risk' no fix_MAC_SYS_009 ver_MAC_SYS_009
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-010' ]] && applies '14 15' && run_fix 'MAC-SYS-010' 'system_settings_screen_sharing_disable' 'Moderate operational risk' no fix_MAC_SYS_010 ver_MAC_SYS_010
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-011' ]] && applies '26' && run_fix 'MAC-SYS-011' 'system_settings_screen_sharing_disable' 'Moderate operational risk' no fix_MAC_SYS_011 ver_MAC_SYS_011
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-012' ]] && applies '14 15 26' && run_fix 'MAC-SYS-012' 'system_settings_smbd_disable' 'Low operational risk' no fix_MAC_SYS_012 ver_MAC_SYS_012
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-013' ]] && applies '14 15 26' && run_fix 'MAC-SYS-013' 'system_settings_printer_sharing_disable' 'Moderate operational risk' no fix_MAC_SYS_013 ver_MAC_SYS_013
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-014' ]] && applies '14 15' && run_fix 'MAC-SYS-014' 'system_settings_ssh_disable' 'Moderate operational risk' no fix_MAC_SYS_014 ver_MAC_SYS_014
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-015' ]] && applies '26' && run_fix 'MAC-SYS-015' 'system_settings_ssh_disable' 'Moderate operational risk' no fix_MAC_SYS_015 ver_MAC_SYS_015
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-016' ]] && applies '14 15 26' && run_fix 'MAC-SYS-016' 'system_settings_remote_management_disable' 'Moderate operational risk' no fix_MAC_SYS_016 ver_MAC_SYS_016
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-017' ]] && applies '14 15 26' && run_fix 'MAC-SYS-017' 'system_settings_rae_disable' 'Low operational risk' no fix_MAC_SYS_017 ver_MAC_SYS_017
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-021' ]] && applies '14 15 26' && run_fix 'MAC-SYS-021' 'system_settings_bluetooth_sharing_disable' 'Moderate operational risk' no fix_MAC_SYS_021 ver_MAC_SYS_021
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-035' ]] && applies '14 15' && run_fix 'MAC-SYS-035' 'system_settings_location_services_enable' 'Moderate operational risk' no fix_MAC_SYS_035 ver_MAC_SYS_035
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-036' ]] && applies '26' && run_fix 'MAC-SYS-036' 'system_settings_location_services_enable' 'Moderate operational risk' no fix_MAC_SYS_036 ver_MAC_SYS_036
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-037' ]] && applies '14 15 26' && run_fix 'MAC-SYS-037' 'system_settings_location_services_menu_enforce' 'Moderate operational risk' no fix_MAC_SYS_037 ver_MAC_SYS_037
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-044' ]] && applies '14 15 26' && run_fix 'MAC-SYS-044' 'system_settings_system_wide_preferences_configure' 'Moderate operational risk' yes fix_MAC_SYS_044 ver_MAC_SYS_044
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-045' ]] && applies '14 15 26' && run_fix 'MAC-SYS-045' 'system_settings_hot_corners_secure' 'Low operational risk' no fix_MAC_SYS_045 ver_MAC_SYS_045
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-047' ]] && applies '14 15' && run_fix 'MAC-SYS-047' 'os_sleep_and_display_sleep_apple_silicon_enable' 'Low operational risk' no fix_MAC_SYS_047 ver_MAC_SYS_047
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-048' ]] && applies '26' && run_fix 'MAC-SYS-048' 'os_sleep_and_display_sleep_apple_silicon_enable' 'Low operational risk' no fix_MAC_SYS_048 ver_MAC_SYS_048
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-049' ]] && applies '14 15 26' && run_fix 'MAC-SYS-049' 'os_power_nap_disable' 'Low operational risk' no fix_MAC_SYS_049 ver_MAC_SYS_049
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-050' ]] && applies '14 15 26' && run_fix 'MAC-SYS-050' 'system_settings_wake_network_access_disable' 'Low operational risk' no fix_MAC_SYS_050 ver_MAC_SYS_050
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-057' ]] && applies '14 15 26' && run_fix 'MAC-SYS-057' 'os_password_hint_remove' 'Moderate operational risk' yes fix_MAC_SYS_057 ver_MAC_SYS_057
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-059' ]] && applies '14 15' && run_fix 'MAC-SYS-059' 'system_settings_guest_access_smb_disable' 'Low operational risk' no fix_MAC_SYS_059 ver_MAC_SYS_059
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-060' ]] && applies '26' && run_fix 'MAC-SYS-060' 'system_settings_guest_access_smb_disable' 'Low operational risk' no fix_MAC_SYS_060 ver_MAC_SYS_060
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-001' ]] && applies '14 15' && run_fix 'MAC-AUD-001' 'audit_auditd_enabled' 'Low operational risk' no fix_MAC_AUD_001 ver_MAC_AUD_001
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-002' ]] && applies '26' && run_fix 'MAC-AUD-002' 'audit_auditd_enabled' 'Low operational risk' no fix_MAC_AUD_002 ver_MAC_AUD_002
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-003' ]] && applies '14 15 26' && run_fix 'MAC-AUD-003' 'audit_flags_aa_configure' 'Low operational risk' no fix_MAC_AUD_003 ver_MAC_AUD_003
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-004' ]] && applies '14 15 26' && run_fix 'MAC-AUD-004' 'audit_flags_ad_configure' 'Low operational risk' no fix_MAC_AUD_004 ver_MAC_AUD_004
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-005' ]] && applies '14 15 26' && run_fix 'MAC-AUD-005' 'audit_flags_ex_configure' 'Low operational risk' no fix_MAC_AUD_005 ver_MAC_AUD_005
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-006' ]] && applies '14 15' && run_fix 'MAC-AUD-006' 'audit_flags_fm_failed_configure' 'Low operational risk' no fix_MAC_AUD_006 ver_MAC_AUD_006
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-007' ]] && applies '26' && run_fix 'MAC-AUD-007' 'audit_flags_fm_failed_configure' 'Low operational risk' no fix_MAC_AUD_007 ver_MAC_AUD_007
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-008' ]] && applies '14 15 26' && run_fix 'MAC-AUD-008' 'audit_flags_fr_configure' 'Low operational risk' no fix_MAC_AUD_008 ver_MAC_AUD_008
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-009' ]] && applies '14 15 26' && run_fix 'MAC-AUD-009' 'audit_flags_fw_configure' 'Low operational risk' no fix_MAC_AUD_009 ver_MAC_AUD_009
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-010' ]] && applies '14 15 26' && run_fix 'MAC-AUD-010' 'audit_flags_lo_configure' 'Low operational risk' no fix_MAC_AUD_010 ver_MAC_AUD_010
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-011' ]] && applies '14 15 26' && run_fix 'MAC-AUD-011' 'os_install_log_retention_configure' 'Low operational risk' no fix_MAC_AUD_011 ver_MAC_AUD_011
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-012' ]] && applies '14 15 26' && run_fix 'MAC-AUD-012' 'audit_retention_configure' 'Low operational risk' no fix_MAC_AUD_012 ver_MAC_AUD_012
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-013' ]] && applies '14 15 26' && run_fix 'MAC-AUD-013' 'audit_acls_files_configure' 'Low operational risk' no fix_MAC_AUD_013 ver_MAC_AUD_013
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-014' ]] && applies '14 15 26' && run_fix 'MAC-AUD-014' 'audit_acls_folders_configure' 'Low operational risk' no fix_MAC_AUD_014 ver_MAC_AUD_014
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-015' ]] && applies '14 15 26' && run_fix 'MAC-AUD-015' 'audit_control_acls_configure' 'Low operational risk' no fix_MAC_AUD_015 ver_MAC_AUD_015
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-016' ]] && applies '14 15 26' && run_fix 'MAC-AUD-016' 'audit_control_group_configure' 'Low operational risk' no fix_MAC_AUD_016 ver_MAC_AUD_016
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-017' ]] && applies '14 15 26' && run_fix 'MAC-AUD-017' 'audit_control_mode_configure' 'Low operational risk' no fix_MAC_AUD_017 ver_MAC_AUD_017
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-018' ]] && applies '14 15 26' && run_fix 'MAC-AUD-018' 'audit_control_owner_configure' 'Low operational risk' no fix_MAC_AUD_018 ver_MAC_AUD_018
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-019' ]] && applies '14 15 26' && run_fix 'MAC-AUD-019' 'audit_files_group_configure' 'Low operational risk' no fix_MAC_AUD_019 ver_MAC_AUD_019
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-020' ]] && applies '14 15 26' && run_fix 'MAC-AUD-020' 'audit_files_mode_configure' 'Low operational risk' no fix_MAC_AUD_020 ver_MAC_AUD_020
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-021' ]] && applies '14 15 26' && run_fix 'MAC-AUD-021' 'audit_files_owner_configure' 'Low operational risk' no fix_MAC_AUD_021 ver_MAC_AUD_021
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-022' ]] && applies '14 15 26' && run_fix 'MAC-AUD-022' 'audit_folder_group_configure' 'Low operational risk' no fix_MAC_AUD_022 ver_MAC_AUD_022
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-023' ]] && applies '14 15 26' && run_fix 'MAC-AUD-023' 'audit_folder_owner_configure' 'Low operational risk' no fix_MAC_AUD_023 ver_MAC_AUD_023
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-024' ]] && applies '14 15 26' && run_fix 'MAC-AUD-024' 'audit_folders_mode_configure' 'Low operational risk' no fix_MAC_AUD_024 ver_MAC_AUD_024
[[ -z "$ONLY" || "$ONLY" == 'MAC-NET-002' ]] && applies '14 15 26' && run_fix 'MAC-NET-002' 'os_httpd_disable' 'Moderate operational risk' no fix_MAC_NET_002 ver_MAC_NET_002
[[ -z "$ONLY" || "$ONLY" == 'MAC-NET-003' ]] && applies '14 15 26' && run_fix 'MAC-NET-003' 'os_nfsd_disable' 'Moderate operational risk' no fix_MAC_NET_003 ver_MAC_NET_003
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-001' ]] && applies '14 15 26' && run_fix 'MAC-ACC-001' 'os_home_folders_secure' 'Low operational risk' no fix_MAC_ACC_001 ver_MAC_ACC_001
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-003' ]] && applies '14 15 26' && run_fix 'MAC-ACC-003' 'os_mobile_file_integrity_enable' 'Low operational risk' no fix_MAC_ACC_003 ver_MAC_ACC_003
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-004' ]] && applies '14 15' && run_fix 'MAC-ACC-004' 'os_authenticated_root_enable' 'Low operational risk' no fix_MAC_ACC_004 ver_MAC_ACC_004
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-005' ]] && applies '26' && run_fix 'MAC-ACC-005' 'os_authenticated_root_enable' 'Low operational risk' no fix_MAC_ACC_005 ver_MAC_ACC_005
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-006' ]] && applies '14 15 26' && run_fix 'MAC-ACC-006' 'os_system_wide_applications_configure' 'Low operational risk' no fix_MAC_ACC_006 ver_MAC_ACC_006
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-007' ]] && applies '14 15 26' && run_fix 'MAC-ACC-007' 'os_world_writable_system_folder_configure' 'Low operational risk' no fix_MAC_ACC_007 ver_MAC_ACC_007
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-008' ]] && applies '14 15' && run_fix 'MAC-ACC-008' 'os_world_writable_library_folder_configure' 'Low operational risk' no fix_MAC_ACC_008 ver_MAC_ACC_008
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-009' ]] && applies '26' && run_fix 'MAC-ACC-009' 'os_world_writable_library_folder_configure' 'Low operational risk' no fix_MAC_ACC_009 ver_MAC_ACC_009
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-020' ]] && applies '14 15' && run_fix 'MAC-ACC-020' 'os_sudo_timeout_configure' 'Low operational risk' no fix_MAC_ACC_020 ver_MAC_ACC_020
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-021' ]] && applies '26' && run_fix 'MAC-ACC-021' 'os_sudo_timeout_configure' 'Low operational risk' no fix_MAC_ACC_021 ver_MAC_ACC_021
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-022' ]] && applies '14 15 26' && run_fix 'MAC-ACC-022' 'os_sudoers_timestamp_type_configure' 'Low operational risk' no fix_MAC_ACC_022 ver_MAC_ACC_022
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-023' ]] && applies '14 15 26' && run_fix 'MAC-ACC-023' 'os_root_disable' 'Low operational risk' no fix_MAC_ACC_023 ver_MAC_ACC_023
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-024' ]] && applies '14 15 26' && run_fix 'MAC-ACC-024' 'os_unlock_active_user_session_disable' 'Low operational risk' no fix_MAC_ACC_024 ver_MAC_ACC_024
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-025' ]] && applies '14 15 26' && run_fix 'MAC-ACC-025' 'os_policy_banner_loginwindow_enforce' 'Low operational risk' no fix_MAC_ACC_025 ver_MAC_ACC_025
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-026' ]] && applies '14 15 26' && run_fix 'MAC-ACC-026' 'os_guest_folder_removed' 'Low operational risk' no fix_MAC_ACC_026 ver_MAC_ACC_026
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-027' ]] && applies '14 15 26' && run_fix 'MAC-ACC-027' 'os_anti_virus_installed' 'Low operational risk' no fix_MAC_ACC_027 ver_MAC_ACC_027
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-028' ]] && applies '15 26' && run_fix 'MAC-ACC-028' 'os_sudo_log_enforce' 'Low operational risk' no fix_MAC_ACC_028 ver_MAC_ACC_028
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-001' ]] && applies '14 15' && run_fix 'MAC-APP-001' 'os_show_filename_extensions_enable' 'Low operational risk' no fix_MAC_APP_001 ver_MAC_APP_001
log "Finished (APPLY=$APPLY). Log: $LOG"
