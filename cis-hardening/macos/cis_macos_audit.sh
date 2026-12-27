#!/bin/zsh
# CIS-aligned macOS (14/15/26) - AUDIT (read-only)
# Generated from CIS_Multi_OS_Security_Benchmark workbook v6.0.0 (2026-10-14). STATIC REVIEW ONLY: not executed on any system by the author. Test in a lab first.
# Commands are copied from the NIST macOS Security Compliance Project (mSCP) rules. Audit only.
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

chk_MAC_UPD_001() {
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

chk_MAC_UPD_002() {
result=$(
softwareupdate_date_epoch=$(/bin/date -j -f "%Y-%m-%d" "$(/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate.plist LastFullSuccessfulDate | /usr/bin/awk '{print $1}')" "+%s")
thirty_days_epoch=$(/bin/date -v -$ODV "+%s")
if [[ $softwareupdate_date_epoch -lt $thirty_days_epoch ]]; then
  /bin/echo "0"
else
  /bin/echo "1"
fi
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_UPD_003() {
result=$(
configprofile=$(/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticDownload').js
EOS
)
ddm=$(/usr/bin/plutil -convert json /var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist -o - | /usr/bin/jq --raw-output .'SUCorePersistedStatePolicyFields.SUCoreDDMDeclarationGlobalSettings.automaticallyDownload')
if [[ "$configprofile" == "true" ]] || [[ "$ddm" == "1" ]]; then
  echo "true"
else
  echo "false"
fi
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_004() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticCheckEnabled').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_005() {
result=$(
configprofile=$(/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticallyInstallMacOSUpdates').js
EOS
)

ddm=$(/usr/bin/plutil -convert json /var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist -o - | /usr/bin/jq --raw-output .'SUCorePersistedStatePolicyFields.SUCoreDDMDeclarationGlobalSettings.automaticallyInstallOSUpdates')

if [[ "$configprofile" == "true" ]] || [[ "$ddm" == "1" ]]; then
  echo "true"
else
  echo "false"
fi
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_006() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticDownload').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_007() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticallyInstallMacOSUpdates').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_008() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('AutomaticallyInstallAppUpdates').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_009() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('ConfigDataInstall').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_010() {
result=$(
configprofile=$(/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('CriticalUpdateInstall').js
EOS
)
ddm=$(/usr/bin/plutil -convert json /var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist -o - | /usr/bin/jq --raw-output .'SUCorePersistedStatePolicyFields.SUCoreDDMDeclarationGlobalSettings.automaticallyInstallSystemAndSecurityUpdates')
if [[ "$configprofile" == "true" ]] || [[ "$ddm" == "1" ]]; then
  echo "true"
else
  echo "false"
fi
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_011() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let timeout = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess')\
.objectForKey('enforcedSoftwareUpdateDelay')) || 0
  if ( timeout <= $ODV ) {
    return("true")
  } else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_012() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate')\
.objectForKey('CriticalUpdateInstall').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_UPD_013() {
result=$(
/usr/bin/profiles status -type enrollment | /usr/bin/awk -F: '/MDM enrollment/ {print $2}' | /usr/bin/grep -c "Yes (User Approved)"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_001() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowCloudDesktopAndDocuments")) == false && s.objectIsForcedForKey("allowCloudDesktopAndDocuments")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_002() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
.objectForKey('EnableFirewall').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_003() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
.objectForKey('EnableStealthMode').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_004() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowAirDrop")) == false && s.objectIsForcedForKey("allowAirDrop")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_005() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowAirPlayIncomingRequests")) == false && s.objectIsForcedForKey("allowAirPlayIncomingRequests")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_006() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX')\
.objectForKey('timeServer').js
EOS
)
[ "$result" = "$ODV" ] && echo "PASS" || echo "FAIL (got: $result, expected: $ODV)"
}

chk_MAC_SYS_007() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.timed"); (ObjC.unwrap(s.objectForKey("TMAutomaticTimeOnlyEnabled")) == true && s.objectIsForcedForKey("TMAutomaticTimeOnlyEnabled")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_008() {
result=$(
/bin/launchctl list | /usr/bin/grep -c com.apple.timed
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_009() {
result=$(
/bin/launchctl print system | /usr/bin/grep -c -E '\tcom.apple.timed'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_010() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.screensharing" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_011() {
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

chk_MAC_SYS_012() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.smbd" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_013() {
result=$(
/usr/sbin/cupsctl | /usr/bin/grep -c "_share_printers=0"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_014() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.openssh.sshd" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_015() {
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

chk_MAC_SYS_016() {
result=$(
/usr/libexec/mdmclient QuerySecurityInfo 2>/dev/null | /usr/bin/grep -c "RemoteDesktopEnabled = 0"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_017() {
result=$(
/bin/launchctl print-disabled system | /usr/bin/grep -c '"com.apple.AEServer" => disabled'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_018() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.MCX"); (ObjC.unwrap(s.objectForKey("forceInternetSharingOff")) == true && s.objectIsForcedForKey("forceInternetSharingOff")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_019() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowContentCaching")) == false && s.objectIsForcedForKey("allowContentCaching")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_020() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowMediaSharingModification")) == false && s.objectIsForcedForKey("allowMediaSharingModification")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_021() {
result=$(
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_022() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.TimeMachine')\
  .objectForKey('AutoBackup'))
  if ( pref1  == null ) {
    return("true")
  }  else if ( pref1 == 1 ) {
    return("true")
  }  else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_023() {
result=$(
/usr/bin/defaults read /Library/Preferences/com.apple.TimeMachine.plist | /usr/bin/grep -c NotEncrypted
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_024() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowUIConfigurationProfileInstallation")) == false && s.objectIsForcedForKey("allowUIConfigurationProfileInstallation")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_025() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.controlcenter')\
.objectForKey('WiFi').js
EOS
)
[ "$result" = "18" ] && echo "PASS" || echo "FAIL (got: $result, expected: 18)"
}

chk_MAC_SYS_026() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.controlcenter')\
.objectForKey('Bluetooth').js
EOS
)
[ "$result" = "18" ] && echo "PASS" || echo "FAIL (got: $result, expected: 18)"
}

chk_MAC_SYS_027() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowExternalIntelligenceIntegrations")) == false && s.objectIsForcedForKey("allowExternalIntelligenceIntegrations")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_028() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowExternalIntelligenceIntegrationsSignIn")) == false && s.objectIsForcedForKey("allowExternalIntelligenceIntegrationsSignIn")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_029() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowWritingTools")) == false && s.objectIsForcedForKey("allowWritingTools")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_030() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowMailSummary")) == false && s.objectIsForcedForKey("allowMailSummary")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_031() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowNotesTranscription")) == false && s.objectIsForcedForKey("allowNotesTranscription")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_032() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowNotesTranscriptionSummary")) == false && s.objectIsForcedForKey("allowNotesTranscriptionSummary")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_033() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowAssistant")) == false && s.objectIsForcedForKey("allowAssistant")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_034() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.ironwood.support"); (ObjC.unwrap(s.objectForKey("Assistant Allowed")) == false && s.objectIsForcedForKey("Assistant Allowed")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_035() {
result=$(
/usr/bin/sudo -u _locationd /usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationd')\
.objectForKey('LocationServicesEnabled').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_036() {
result=$(
/usr/bin/sudo -u _locationd /usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationd')\
.objectForKey('LocationServicesEnabled').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_037() {
result=$(
/usr/bin/defaults read /Library/Preferences/com.apple.locationmenu.plist ShowSystemServices
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_038() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s1 = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.SubmitDiagInfo"); var s2 = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); var v1 = ObjC.unwrap(s1.objectForKey("AutoSubmit")); var v2 = ObjC.unwrap(s2.objectForKey("allowDiagnosticSubmission")); var f1 = s1.objectIsForcedForKey("AutoSubmit"); var f2 = s2.objectIsForcedForKey("allowDiagnosticSubmission"); (v1 == false && v2 == false && f1 && f2) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_039() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.assistant.support')\
.objectForKey('Siri Data Sharing Opt-In Status').js
EOS
)
[ "$result" = "2" ] && echo "PASS" || echo "FAIL (got: $result, expected: 2)"
}

chk_MAC_SYS_040() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.Accessibility"); (ObjC.unwrap(s.objectForKey("AXSAudioDonationSiriImprovementEnabled")) == false && s.objectIsForcedForKey("AXSAudioDonationSiriImprovementEnabled")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_041() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("allowApplePersonalizedAdvertising")) == false && s.objectIsForcedForKey("allowApplePersonalizedAdvertising")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_042() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.systempolicy.control"); (ObjC.unwrap(s.objectForKey("EnableAssessment")) == true && s.objectIsForcedForKey("EnableAssessment")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_043() {
result=$(
dontAllowDisable=$(/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX')\
.objectForKey('dontAllowFDEDisable').js
EOS
)
fileVault=$(/usr/bin/fdesetup status | /usr/bin/grep -c "FileVault is On.")
if [[ "$dontAllowDisable" == "true" ]] && [[ "$fileVault" == 1 ]]; then
  echo "1"
else
  echo "0"
fi
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_044() {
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

chk_MAC_SYS_045() {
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

chk_MAC_SYS_046() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.assistant.support"); var v = ObjC.unwrap(s.objectForKey("Search Queries Data Sharing Status")); (v == 2 && s.objectIsForcedForKey("Search Queries Data Sharing Status")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_SYS_047() {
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

chk_MAC_SYS_048() {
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

chk_MAC_SYS_049() {
result=$(
/usr/bin/pmset -g custom | /usr/bin/awk '/powernap/ { sum+=$2 } END {print sum}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_050() {
result=$(
/usr/bin/pmset -g custom | /usr/bin/awk '/womp/ { sum+=$2 } END {print sum}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_051() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let timeout = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver')\
.objectForKey('idleTime'))
  if ( timeout <= $ODV ) {
    return("true")
  } else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_052() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let delay = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver')\
.objectForKey('askForPasswordDelay'))
  if ( delay <= $ODV ) {
    return("true")
  } else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_053() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver')\
.objectForKey('askForPassword').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_055() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow')\
.objectForKey('SHOWFULLNAME').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_056() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow')\
.objectForKey('RetriesUntilHint').js
EOS
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_057() {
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

chk_MAC_SYS_058() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX')\
.objectForKey('DisableGuestAccount'))
  let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX')\
.objectForKey('EnableGuestAccount'))
  if ( pref1 == true && pref2 == false ) {
    return("true")
  } else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_059() {
result=$(
/usr/bin/defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_SYS_060() {
result=$(
/usr/sbin/sysadminctl -smbGuestAccess status 2>&1 | /usr/bin/grep -c "SMB guest access disabled"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_SYS_061() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow')\
.objectForKey('com.apple.login.mcx.DisableAutoLoginClient').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_SYS_062() {
result=$(
/usr/bin/osascript -l JavaScript -e 'var s = $.NSUserDefaults.alloc.initWithSuiteName("com.apple.applicationaccess"); (ObjC.unwrap(s.objectForKey("forceOnDeviceOnlyDictation")) == true && s.objectIsForcedForKey("forceOnDeviceOnlyDictation")) ? "PASS" : "FAIL"'
)
[ "$result" = "PASS" ] && echo "PASS" || echo "FAIL (got: $result, expected: PASS)"
}

chk_MAC_AUD_001() {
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

chk_MAC_AUD_002() {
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

chk_MAC_AUD_003() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec 'aa'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_004() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec 'ad'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_005() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-ex'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_006() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fm'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_007() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fm'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_008() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fr'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_009() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '\-fw'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_010() {
result=$(
/usr/bin/awk -F':' '/^flags/ { print $NF }' /etc/security/audit_control | /usr/bin/tr ',' '\n' | /usr/bin/grep -Ec '^lo'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_AUD_011() {
result=$(
/usr/sbin/aslmanager -dd 2>&1 | /usr/bin/awk '/\/var\/log\/install.log$/ {count++} /Processing module com.apple.install/,/Finished/ { for (i=1;i<=NR;i++) { if ($i == "TTL" && $(i+2) >= $ODV) { ttl="True" }; if ($i == "MAX") {max="True"}}} END{if (count > 1) { print "Multiple config files for /var/log/install, manually remove the extra files"} else if (max == "True") { print "all_max setting is configured, must be removed" } if (ttl != "True") { print "TTL not configured" } else { print "Yes" }}'
)
[ "$result" = "Yes" ] && echo "PASS" || echo "FAIL (got: $result, expected: Yes)"
}

chk_MAC_AUD_012() {
result=$(
/usr/bin/awk -F: '/expire-after/{print $2}' /etc/security/audit_control
)
[ "$result" = "$ODV" ] && echo "PASS" || echo "FAIL (got: $result, expected: $ODV)"
}

chk_MAC_AUD_013() {
result=$(
/bin/ls -le $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_014() {
result=$(
/bin/ls -lde /var/audit | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_015() {
result=$(
/bin/ls -le /etc/security/audit_control | /usr/bin/awk '{print $1}' | /usr/bin/grep -c ":"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_016() {
result=$(
/bin/ls -dn /etc/security/audit_control | /usr/bin/awk '{print $4}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_017() {
result=$(
/bin/ls -l /etc/security/audit_control | /usr/bin/awk '!/-r--[r-]-----|current|total/{print $1}' | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_018() {
result=$(
/bin/ls -dn /etc/security/audit_control | /usr/bin/awk '{print $3}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_019() {
result=$(
/bin/ls -n $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{s+=$4} END {print s}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_020() {
result=$(
/bin/ls -l $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '!/-r--r-----|current|total/{print $1}' | /usr/bin/wc -l | /usr/bin/tr -d ' '
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_021() {
result=$(
/bin/ls -n $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{s+=$3} END {print s}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_022() {
result=$(
/bin/ls -dn $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $4}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_023() {
result=$(
/bin/ls -dn $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}') | /usr/bin/awk '{print $3}'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_AUD_024() {
result=$(
/usr/bin/stat -f %A $(/usr/bin/grep '^dir' /etc/security/audit_control | /usr/bin/awk -F: '{print $2}')
)
[ "$result" = "700" ] && echo "PASS" || echo "FAIL (got: $result, expected: 700)"
}

chk_MAC_AUD_025() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
function run() {
  let pref1 = $.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
  .objectForKey('EnableLogging').js
  let pref2 = $.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall')\
  .objectForKey('LoggingOption').js
  if ( pref1 == true && pref2 == "detail" ){
    return("true")
  } else {
    return("false")
  }
}
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_NET_001() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.mDNSResponder')\
.objectForKey('NoMulticastAdvertisements').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_NET_002() {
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

chk_MAC_NET_003() {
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

chk_MAC_ACC_001() {
result=$(
/usr/bin/find /System/Volumes/Data/Users -mindepth 1 -maxdepth 1 -type d ! \( -perm 700 -o -perm 711 \) | /usr/bin/grep -v "Shared" | /usr/bin/grep -v "Guest" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_002() {
result=$(
/usr/bin/csrutil status | /usr/bin/grep -c 'System Integrity Protection status: enabled.'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_003() {
result=$(
/usr/sbin/nvram -p | /usr/bin/grep -c "amfi_get_out_of_my_way=1"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_004() {
result=$(
/usr/libexec/mdmclient QuerySecurityInfo 2>/dev/null | /usr/bin/grep -c "AuthenticatedRootVolumeEnabled = 1;"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_005() {
result=$(
/sbin/mount | /usr/bin/grep ' / ' | /usr/bin/grep -o 'sealed'
)
[ "$result" = "sealed" ] && echo "PASS" || echo "FAIL (got: $result, expected: sealed)"
}

chk_MAC_ACC_006() {
result=$(
/usr/bin/find /Applications -iname "*\.app" -type d -perm -2 -ls | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_007() {
result=$(
/usr/bin/find /System/Volumes/Data/System -type d -perm -2 -ls | /usr/bin/grep -vE "downloadDir|locks" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_008() {
result=$(
/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_009() {
result=$(
/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null | /usr/bin/grep -vE "/Library/AppStore" | /usr/bin/wc -l | /usr/bin/xargs
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_010() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath '//dict/key[text()="policyAttributeMaximumFailedAuthentications"]/following-sibling::integer[1]/text()' - | /usr/bin/awk '{ if ($1 <= $ODV) {print "pass"} else {print "fail"}}' | /usr/bin/uniq
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_011() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath '//dict/key[text()="autoEnableInSeconds"]/following-sibling::integer[1]/text()' - | /usr/bin/awk '{ if ($1/60 >= $ODV ) {print "pass"} else {print "fail"}}' | /usr/bin/uniq
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_012() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null | tail +2 | grep -oE "policyAttributePassword matches '.\{[0-9]+," | awk -F'[{,]' -v ODV=$ODV '{if ($2 > max) max=$2} END {print (max >= ODV) ? "pass" : "fail"}'
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_013() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath '//dict/key[text()="policyIdentifier"]/following-sibling::*[1]/text()' - | /usr/bin/grep "requireAlphanumeric" -c
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_014() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null | /usr/bin/tail -n +2 | /usr/bin/xmllint --xpath "//string[contains(text(), \"policyAttributePassword matches '(.*[^a-zA-Z0-9].*){\")]" - 2>/dev/null | /usr/bin/awk -F"{|}" '{if ($2 >= $ODV) {print "pass"} else {print "fail"}}'
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_015() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath 'boolean(//*[contains(text(),"policyAttributePassword matches '\''$ODV'\''")])' -
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

chk_MAC_ACC_016() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath '//dict/key[text()="policyAttributeExpiresEveryNDays"]/following-sibling::*[1]/text()' - | /usr/bin/awk '{ if ($1 <= $ODV ) {print "pass"} else {print "fail"}}' | /usr/bin/uniq
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_017() {
result=$(
/usr/bin/pwpolicy -getaccountpolicies 2> /dev/null | /usr/bin/tail +2 | /usr/bin/xmllint --xpath '//dict/key[text()="policyAttributePasswordHistoryDepth"]/following-sibling::*[1]/text()' - | /usr/bin/awk '{ if ($1 >= $ODV ) {print "pass"} else {print "fail"}}' | /usr/bin/uniq
)
[ "$result" = "pass" ] && echo "PASS" || echo "FAIL (got: $result, expected: pass)"
}

chk_MAC_ACC_018() {
result=$(
fail=$(/usr/sbin/diskutil list internal | /usr/bin/grep "APFS Volume" | /usr/bin/awk '{print $NF}' | /usr/bin/xargs -n1 /usr/sbin/diskutil info 2>/dev/null | /usr/bin/awk '
  /Volume Name:/{name=$0; sub(/^[ \t]*Volume Name:[ \t]*/,"",name)}
  /FileVault:/{
    if ($2=="No" && name !~ /^(Preboot|Recovery|VM)$/) {
      if (list=="") list=name; else list=list ", " name
    }
  }
  END{print list}')
if [ -z "$fail" ]; then
  /bin/echo "Yes"
else
  /bin/echo "Unencrypted internal user APFS volumes: $fail"
fi
)
[ "$result" = "Yes" ] && echo "PASS" || echo "FAIL (got: $result, expected: Yes)"
}

chk_MAC_ACC_019() {
result=$(
fail=$(/usr/sbin/diskutil list external | /usr/bin/grep -E "APFS Volume|Apple_HFS|Logical Volume" | /usr/bin/awk '{print $NF}' | /usr/bin/xargs -n1 /usr/sbin/diskutil info 2>/dev/null | /usr/bin/awk '
  /Volume Name:/{name=$0; sub(/^[ \t]*Volume Name:[ \t]*/,"",name)}
  /FileVault:/{
    if ($2=="No") {
      if (list=="") list=name; else list=list ", " name
    }
  }
  END{print list}')
if [ -z "$fail" ]; then
  /bin/echo "Yes"
else
  /bin/echo "Unencrypted external volumes: $fail"
fi
)
[ "$result" = "Yes" ] && echo "PASS" || echo "FAIL (got: $result, expected: Yes)"
}

chk_MAC_ACC_020() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Authentication timestamp timeout: $ODV.0 minutes"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_021() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Authentication timestamp timeout: $ODV.0 minutes"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_022() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/awk -F": " '/Type of authentication timestamp record/{print $2}'
)
[ "$result" = "tty" ] && echo "PASS" || echo "FAIL (got: $result, expected: tty)"
}

chk_MAC_ACC_023() {
result=$(
/usr/bin/dscl '/Local/Default' read '/Users/root' AuthenticationAuthority 2>/dev/null | /usr/bin/grep -c 'AuthenticationAuthority'
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_024() {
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

chk_MAC_ACC_025() {
result=$(
/bin/ls -ld /Library/Security/PolicyBanner.rtf* | /usr/bin/wc -l | /usr/bin/tr -d ' '
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_ACC_026() {
result=$(
/bin/ls /Users/ | /usr/bin/grep -c "Guest"
)
[ "$result" = "0" ] && echo "PASS" || echo "FAIL (got: $result, expected: 0)"
}

chk_MAC_ACC_027() {
result=$(
/usr/bin/xprotect status | /usr/bin/grep -cE "(launch scans: enabled|background scans: enabled)"
)
[ "$result" = "2" ] && echo "PASS" || echo "FAIL (got: $result, expected: 2)"
}

chk_MAC_ACC_028() {
result=$(
/usr/bin/sudo /usr/bin/sudo -V | /usr/bin/grep -c "Log when a command is allowed by sudoers"
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_001() {
result=$(
/usr/bin/sudo -u "$CURRENT_USER" /usr/bin/defaults read .GlobalPreferences AppleShowAllExtensions 2>/dev/null
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_002() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -c 'AutoOpenSafeDownloads = 0' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_003() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -c 'WarnAboutFraudulentWebsites = 1' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_004() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -cE '"WebKitPreferences.storageBlockingPolicy" = 1|"WebKitStorageBlockingPolicy" = 1|"BlockStoragePolicy" =2' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_005() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -c '"WebKitPreferences.privateClickMeasurementEnabled" = 1' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_006() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -c 'ShowFullURLInSmartSearchField = 1' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_007() {
result=$(
/usr/bin/profiles -P -o stdout | /usr/bin/grep -c 'ShowOverlayStatusBar = 1' | /usr/bin/awk '{ if ($1 >= 1) {print "1"} else {print "0"}}'
)
[ "$result" = "1" ] && echo "PASS" || echo "FAIL (got: $result, expected: 1)"
}

chk_MAC_APP_008() {
result=$(
/usr/bin/osascript -l JavaScript << EOS
$.NSUserDefaults.alloc.initWithSuiteName('com.apple.Terminal')\
.objectForKey('SecureKeyboardEntry').js
EOS
)
[ "$result" = "true" ] && echo "PASS" || echo "FAIL (got: $result, expected: true)"
}

[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-001' ]] && applies '14 15' && { log "=== MAC-UPD-001 system_settings_softwareupdate_current"; chk_MAC_UPD_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-002' ]] && applies '26' && { log "=== MAC-UPD-002 system_settings_softwareupdate_current"; chk_MAC_UPD_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-003' ]] && applies '26' && { log "=== MAC-UPD-003 system_settings_software_update_download_enforce"; chk_MAC_UPD_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-004' ]] && applies '14 15' && { log "=== MAC-UPD-004 system_settings_software_update_enforce"; chk_MAC_UPD_004 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-005' ]] && applies '26' && { log "=== MAC-UPD-005 system_settings_install_macos_updates_enforce"; chk_MAC_UPD_005 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-006' ]] && applies '14 15' && { log "=== MAC-UPD-006 system_settings_software_update_download_enforce"; chk_MAC_UPD_006 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-007' ]] && applies '14 15' && { log "=== MAC-UPD-007 system_settings_install_macos_updates_enforce"; chk_MAC_UPD_007 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-008' ]] && applies '14 15 26' && { log "=== MAC-UPD-008 system_settings_software_update_app_update_enforce"; chk_MAC_UPD_008 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-009' ]] && applies '14 15 26' && { log "=== MAC-UPD-009 os_config_data_install_enforce"; chk_MAC_UPD_009 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-010' ]] && applies '26' && { log "=== MAC-UPD-010 system_settings_critical_update_install_enforce"; chk_MAC_UPD_010 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-011' ]] && applies '14 15 26' && { log "=== MAC-UPD-011 os_software_update_deferral"; chk_MAC_UPD_011 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-012' ]] && applies '14 15' && { log "=== MAC-UPD-012 system_settings_critical_update_install_enforce"; chk_MAC_UPD_012 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-UPD-013' ]] && applies '14 15' && { log "=== MAC-UPD-013 os_mdm_require"; chk_MAC_UPD_013 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-001' ]] && applies '14 15 26' && { log "=== MAC-SYS-001 icloud_sync_disable"; chk_MAC_SYS_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-002' ]] && applies '14 15 26' && { log "=== MAC-SYS-002 system_settings_firewall_enable"; chk_MAC_SYS_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-003' ]] && applies '14 15 26' && { log "=== MAC-SYS-003 system_settings_firewall_stealth_mode_enable"; chk_MAC_SYS_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-004' ]] && applies '14 15 26' && { log "=== MAC-SYS-004 os_airdrop_disable"; chk_MAC_SYS_004 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-005' ]] && applies '14 15 26' && { log "=== MAC-SYS-005 system_settings_airplay_receiver_disable"; chk_MAC_SYS_005 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-006' ]] && applies '14 15 26' && { log "=== MAC-SYS-006 system_settings_time_server_configure"; chk_MAC_SYS_006 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-007' ]] && applies '14 15 26' && { log "=== MAC-SYS-007 system_settings_time_server_enforce"; chk_MAC_SYS_007 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-008' ]] && applies '14 15' && { log "=== MAC-SYS-008 os_time_server_enabled"; chk_MAC_SYS_008 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-009' ]] && applies '26' && { log "=== MAC-SYS-009 os_time_server_enabled"; chk_MAC_SYS_009 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-010' ]] && applies '14 15' && { log "=== MAC-SYS-010 system_settings_screen_sharing_disable"; chk_MAC_SYS_010 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-011' ]] && applies '26' && { log "=== MAC-SYS-011 system_settings_screen_sharing_disable"; chk_MAC_SYS_011 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-012' ]] && applies '14 15 26' && { log "=== MAC-SYS-012 system_settings_smbd_disable"; chk_MAC_SYS_012 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-013' ]] && applies '14 15 26' && { log "=== MAC-SYS-013 system_settings_printer_sharing_disable"; chk_MAC_SYS_013 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-014' ]] && applies '14 15' && { log "=== MAC-SYS-014 system_settings_ssh_disable"; chk_MAC_SYS_014 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-015' ]] && applies '26' && { log "=== MAC-SYS-015 system_settings_ssh_disable"; chk_MAC_SYS_015 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-016' ]] && applies '14 15 26' && { log "=== MAC-SYS-016 system_settings_remote_management_disable"; chk_MAC_SYS_016 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-017' ]] && applies '14 15 26' && { log "=== MAC-SYS-017 system_settings_rae_disable"; chk_MAC_SYS_017 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-018' ]] && applies '14 15 26' && { log "=== MAC-SYS-018 system_settings_internet_sharing_disable"; chk_MAC_SYS_018 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-019' ]] && applies '14 15 26' && { log "=== MAC-SYS-019 system_settings_content_caching_disable"; chk_MAC_SYS_019 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-020' ]] && applies '14 15 26' && { log "=== MAC-SYS-020 system_settings_media_sharing_disabled"; chk_MAC_SYS_020 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-021' ]] && applies '14 15 26' && { log "=== MAC-SYS-021 system_settings_bluetooth_sharing_disable"; chk_MAC_SYS_021 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-022' ]] && applies '14 15 26' && { log "=== MAC-SYS-022 system_settings_time_machine_auto_backup_enable"; chk_MAC_SYS_022 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-023' ]] && applies '14 15 26' && { log "=== MAC-SYS-023 system_settings_time_machine_encrypted_configure"; chk_MAC_SYS_023 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-024' ]] && applies '26' && { log "=== MAC-SYS-024 os_install_configuration_profile_disable"; chk_MAC_SYS_024 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-025' ]] && applies '14 15' && { log "=== MAC-SYS-025 system_settings_wifi_menu_enable"; chk_MAC_SYS_025 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-026' ]] && applies '14 15' && { log "=== MAC-SYS-026 system_settings_bluetooth_menu_enable"; chk_MAC_SYS_026 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-027' ]] && applies '15 26' && { log "=== MAC-SYS-027 system_settings_external_intelligence_disable"; chk_MAC_SYS_027 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-028' ]] && applies '15 26' && { log "=== MAC-SYS-028 system_settings_external_intelligence_sign_in_disable"; chk_MAC_SYS_028 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-029' ]] && applies '15 26' && { log "=== MAC-SYS-029 os_writing_tools_disable"; chk_MAC_SYS_029 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-030' ]] && applies '15 26' && { log "=== MAC-SYS-030 os_mail_summary_disable"; chk_MAC_SYS_030 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-031' ]] && applies '15 26' && { log "=== MAC-SYS-031 os_notes_transcription_disable"; chk_MAC_SYS_031 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-032' ]] && applies '15 26' && { log "=== MAC-SYS-032 os_notes_transcription_summary_disable"; chk_MAC_SYS_032 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-033' ]] && applies '14 15' && { log "=== MAC-SYS-033 system_settings_siri_disable"; chk_MAC_SYS_033 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-034' ]] && applies '26' && { log "=== MAC-SYS-034 system_settings_siri_disable"; chk_MAC_SYS_034 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-035' ]] && applies '14 15' && { log "=== MAC-SYS-035 system_settings_location_services_enable"; chk_MAC_SYS_035 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-036' ]] && applies '26' && { log "=== MAC-SYS-036 system_settings_location_services_enable"; chk_MAC_SYS_036 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-037' ]] && applies '14 15 26' && { log "=== MAC-SYS-037 system_settings_location_services_menu_enforce"; chk_MAC_SYS_037 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-038' ]] && applies '14 15 26' && { log "=== MAC-SYS-038 system_settings_diagnostics_reports_disable"; chk_MAC_SYS_038 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-039' ]] && applies '14 15 26' && { log "=== MAC-SYS-039 system_settings_improve_siri_dictation_disable"; chk_MAC_SYS_039 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-040' ]] && applies '15 26' && { log "=== MAC-SYS-040 system_settings_improve_assistive_voice_disable"; chk_MAC_SYS_040 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-041' ]] && applies '14 15 26' && { log "=== MAC-SYS-041 system_settings_personalized_advertising_disable"; chk_MAC_SYS_041 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-042' ]] && applies '14 15 26' && { log "=== MAC-SYS-042 os_gatekeeper_enable"; chk_MAC_SYS_042 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-043' ]] && applies '14 15 26' && { log "=== MAC-SYS-043 system_settings_filevault_enforce"; chk_MAC_SYS_043 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-044' ]] && applies '14 15 26' && { log "=== MAC-SYS-044 system_settings_system_wide_preferences_configure"; chk_MAC_SYS_044 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-045' ]] && applies '14 15 26' && { log "=== MAC-SYS-045 system_settings_hot_corners_secure"; chk_MAC_SYS_045 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-046' ]] && applies '15 26' && { log "=== MAC-SYS-046 system_settings_improve_search_disable"; chk_MAC_SYS_046 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-047' ]] && applies '14 15' && { log "=== MAC-SYS-047 os_sleep_and_display_sleep_apple_silicon_enable"; chk_MAC_SYS_047 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-048' ]] && applies '26' && { log "=== MAC-SYS-048 os_sleep_and_display_sleep_apple_silicon_enable"; chk_MAC_SYS_048 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-049' ]] && applies '14 15 26' && { log "=== MAC-SYS-049 os_power_nap_disable"; chk_MAC_SYS_049 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-050' ]] && applies '14 15 26' && { log "=== MAC-SYS-050 system_settings_wake_network_access_disable"; chk_MAC_SYS_050 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-051' ]] && applies '14 15 26' && { log "=== MAC-SYS-051 system_settings_screensaver_timeout_enforce"; chk_MAC_SYS_051 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-052' ]] && applies '14 15 26' && { log "=== MAC-SYS-052 system_settings_screensaver_ask_for_password_delay_enforce"; chk_MAC_SYS_052 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-053' ]] && applies '26' && { log "=== MAC-SYS-053 system_settings_screensaver_password_enforce"; chk_MAC_SYS_053 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-055' ]] && applies '14 15 26' && { log "=== MAC-SYS-055 system_settings_loginwindow_prompt_username_password_enforce"; chk_MAC_SYS_055 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-056' ]] && applies '14 15 26' && { log "=== MAC-SYS-056 system_settings_password_hints_disable"; chk_MAC_SYS_056 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-057' ]] && applies '14 15 26' && { log "=== MAC-SYS-057 os_password_hint_remove"; chk_MAC_SYS_057 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-058' ]] && applies '14 15 26' && { log "=== MAC-SYS-058 system_settings_guest_account_disable"; chk_MAC_SYS_058 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-059' ]] && applies '14 15' && { log "=== MAC-SYS-059 system_settings_guest_access_smb_disable"; chk_MAC_SYS_059 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-060' ]] && applies '26' && { log "=== MAC-SYS-060 system_settings_guest_access_smb_disable"; chk_MAC_SYS_060 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-061' ]] && applies '14 15 26' && { log "=== MAC-SYS-061 system_settings_automatic_login_disable"; chk_MAC_SYS_061 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-SYS-062' ]] && applies '14 15 26' && { log "=== MAC-SYS-062 os_on_device_dictation_enforce"; chk_MAC_SYS_062 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-001' ]] && applies '14 15' && { log "=== MAC-AUD-001 audit_auditd_enabled"; chk_MAC_AUD_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-002' ]] && applies '26' && { log "=== MAC-AUD-002 audit_auditd_enabled"; chk_MAC_AUD_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-003' ]] && applies '14 15 26' && { log "=== MAC-AUD-003 audit_flags_aa_configure"; chk_MAC_AUD_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-004' ]] && applies '14 15 26' && { log "=== MAC-AUD-004 audit_flags_ad_configure"; chk_MAC_AUD_004 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-005' ]] && applies '14 15 26' && { log "=== MAC-AUD-005 audit_flags_ex_configure"; chk_MAC_AUD_005 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-006' ]] && applies '14 15' && { log "=== MAC-AUD-006 audit_flags_fm_failed_configure"; chk_MAC_AUD_006 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-007' ]] && applies '26' && { log "=== MAC-AUD-007 audit_flags_fm_failed_configure"; chk_MAC_AUD_007 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-008' ]] && applies '14 15 26' && { log "=== MAC-AUD-008 audit_flags_fr_configure"; chk_MAC_AUD_008 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-009' ]] && applies '14 15 26' && { log "=== MAC-AUD-009 audit_flags_fw_configure"; chk_MAC_AUD_009 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-010' ]] && applies '14 15 26' && { log "=== MAC-AUD-010 audit_flags_lo_configure"; chk_MAC_AUD_010 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-011' ]] && applies '14 15 26' && { log "=== MAC-AUD-011 os_install_log_retention_configure"; chk_MAC_AUD_011 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-012' ]] && applies '14 15 26' && { log "=== MAC-AUD-012 audit_retention_configure"; chk_MAC_AUD_012 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-013' ]] && applies '14 15 26' && { log "=== MAC-AUD-013 audit_acls_files_configure"; chk_MAC_AUD_013 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-014' ]] && applies '14 15 26' && { log "=== MAC-AUD-014 audit_acls_folders_configure"; chk_MAC_AUD_014 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-015' ]] && applies '14 15 26' && { log "=== MAC-AUD-015 audit_control_acls_configure"; chk_MAC_AUD_015 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-016' ]] && applies '14 15 26' && { log "=== MAC-AUD-016 audit_control_group_configure"; chk_MAC_AUD_016 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-017' ]] && applies '14 15 26' && { log "=== MAC-AUD-017 audit_control_mode_configure"; chk_MAC_AUD_017 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-018' ]] && applies '14 15 26' && { log "=== MAC-AUD-018 audit_control_owner_configure"; chk_MAC_AUD_018 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-019' ]] && applies '14 15 26' && { log "=== MAC-AUD-019 audit_files_group_configure"; chk_MAC_AUD_019 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-020' ]] && applies '14 15 26' && { log "=== MAC-AUD-020 audit_files_mode_configure"; chk_MAC_AUD_020 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-021' ]] && applies '14 15 26' && { log "=== MAC-AUD-021 audit_files_owner_configure"; chk_MAC_AUD_021 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-022' ]] && applies '14 15 26' && { log "=== MAC-AUD-022 audit_folder_group_configure"; chk_MAC_AUD_022 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-023' ]] && applies '14 15 26' && { log "=== MAC-AUD-023 audit_folder_owner_configure"; chk_MAC_AUD_023 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-024' ]] && applies '14 15 26' && { log "=== MAC-AUD-024 audit_folders_mode_configure"; chk_MAC_AUD_024 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-AUD-025' ]] && applies '14' && { log "=== MAC-AUD-025 os_firewall_log_enable"; chk_MAC_AUD_025 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-NET-001' ]] && applies '14 15 26' && { log "=== MAC-NET-001 os_bonjour_disable"; chk_MAC_NET_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-NET-002' ]] && applies '14 15 26' && { log "=== MAC-NET-002 os_httpd_disable"; chk_MAC_NET_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-NET-003' ]] && applies '14 15 26' && { log "=== MAC-NET-003 os_nfsd_disable"; chk_MAC_NET_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-001' ]] && applies '14 15 26' && { log "=== MAC-ACC-001 os_home_folders_secure"; chk_MAC_ACC_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-002' ]] && applies '14 15 26' && { log "=== MAC-ACC-002 os_sip_enable"; chk_MAC_ACC_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-003' ]] && applies '14 15 26' && { log "=== MAC-ACC-003 os_mobile_file_integrity_enable"; chk_MAC_ACC_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-004' ]] && applies '14 15' && { log "=== MAC-ACC-004 os_authenticated_root_enable"; chk_MAC_ACC_004 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-005' ]] && applies '26' && { log "=== MAC-ACC-005 os_authenticated_root_enable"; chk_MAC_ACC_005 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-006' ]] && applies '14 15 26' && { log "=== MAC-ACC-006 os_system_wide_applications_configure"; chk_MAC_ACC_006 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-007' ]] && applies '14 15 26' && { log "=== MAC-ACC-007 os_world_writable_system_folder_configure"; chk_MAC_ACC_007 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-008' ]] && applies '14 15' && { log "=== MAC-ACC-008 os_world_writable_library_folder_configure"; chk_MAC_ACC_008 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-009' ]] && applies '26' && { log "=== MAC-ACC-009 os_world_writable_library_folder_configure"; chk_MAC_ACC_009 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-010' ]] && applies '14 15 26' && { log "=== MAC-ACC-010 pwpolicy_account_lockout_enforce"; chk_MAC_ACC_010 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-011' ]] && applies '14 15 26' && { log "=== MAC-ACC-011 pwpolicy_account_lockout_timeout_enforce"; chk_MAC_ACC_011 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-012' ]] && applies '14 15 26' && { log "=== MAC-ACC-012 pwpolicy_minimum_length_enforce"; chk_MAC_ACC_012 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-013' ]] && applies '14 15 26' && { log "=== MAC-ACC-013 pwpolicy_alpha_numeric_enforce"; chk_MAC_ACC_013 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-014' ]] && applies '14 15 26' && { log "=== MAC-ACC-014 pwpolicy_special_character_enforce"; chk_MAC_ACC_014 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-015' ]] && applies '14 15 26' && { log "=== MAC-ACC-015 pwpolicy_custom_regex_enforce"; chk_MAC_ACC_015 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-016' ]] && applies '14 15 26' && { log "=== MAC-ACC-016 pwpolicy_max_lifetime_enforce"; chk_MAC_ACC_016 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-017' ]] && applies '14 15 26' && { log "=== MAC-ACC-017 pwpolicy_history_enforce"; chk_MAC_ACC_017 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-018' ]] && applies '26' && { log "=== MAC-ACC-018 os_internal_apfs_volumes_encrypted"; chk_MAC_ACC_018 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-019' ]] && applies '26' && { log "=== MAC-ACC-019 os_external_apfs_hfs_volumes_encrypted"; chk_MAC_ACC_019 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-020' ]] && applies '14 15' && { log "=== MAC-ACC-020 os_sudo_timeout_configure"; chk_MAC_ACC_020 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-021' ]] && applies '26' && { log "=== MAC-ACC-021 os_sudo_timeout_configure"; chk_MAC_ACC_021 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-022' ]] && applies '14 15 26' && { log "=== MAC-ACC-022 os_sudoers_timestamp_type_configure"; chk_MAC_ACC_022 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-023' ]] && applies '14 15 26' && { log "=== MAC-ACC-023 os_root_disable"; chk_MAC_ACC_023 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-024' ]] && applies '14 15 26' && { log "=== MAC-ACC-024 os_unlock_active_user_session_disable"; chk_MAC_ACC_024 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-025' ]] && applies '14 15 26' && { log "=== MAC-ACC-025 os_policy_banner_loginwindow_enforce"; chk_MAC_ACC_025 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-026' ]] && applies '14 15 26' && { log "=== MAC-ACC-026 os_guest_folder_removed"; chk_MAC_ACC_026 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-027' ]] && applies '14 15 26' && { log "=== MAC-ACC-027 os_anti_virus_installed"; chk_MAC_ACC_027 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-ACC-028' ]] && applies '15 26' && { log "=== MAC-ACC-028 os_sudo_log_enforce"; chk_MAC_ACC_028 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-001' ]] && applies '14 15' && { log "=== MAC-APP-001 os_show_filename_extensions_enable"; chk_MAC_APP_001 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-002' ]] && applies '14 15 26' && { log "=== MAC-APP-002 os_safari_open_safe_downloads_disable"; chk_MAC_APP_002 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-003' ]] && applies '14 15 26' && { log "=== MAC-APP-003 os_safari_warn_fraudulent_website_enable"; chk_MAC_APP_003 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-004' ]] && applies '14 15 26' && { log "=== MAC-APP-004 os_safari_prevent_cross-site_tracking_enable"; chk_MAC_APP_004 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-005' ]] && applies '14 15 26' && { log "=== MAC-APP-005 os_safari_advertising_privacy_protection_enable"; chk_MAC_APP_005 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-006' ]] && applies '14 15 26' && { log "=== MAC-APP-006 os_safari_show_full_website_address_enable"; chk_MAC_APP_006 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-007' ]] && applies '14 15 26' && { log "=== MAC-APP-007 os_safari_show_status_bar_enabled"; chk_MAC_APP_007 2>&1 | /usr/bin/tee -a "$LOG"; }
[[ -z "$ONLY" || "$ONLY" == 'MAC-APP-008' ]] && applies '14 15 26' && { log "=== MAC-APP-008 os_terminal_secure_keyboard_enable"; chk_MAC_APP_008 2>&1 | /usr/bin/tee -a "$LOG"; }
log "Audit complete. Log: $LOG"
