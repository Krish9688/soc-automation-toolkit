#!/bin/bash
# Reverts macos-browser-policies.sh on macOS.
# Run as root. Compatible with macOS /bin/bash 3.2.
# Default mode is a read-only preview. Pass --apply to restore.
#
# For each file the deploy script changed, it restores the copy saved before the
# FIRST deployment, or removes the file if it did not exist then.
# If a file changed after the last deployment (another tool or admin edited it),
# it is skipped unless --force is given. Skipped files stay in the record, so the
# revert can be re-run later; reverted files are removed from it.

set -Eeuo pipefail

# Test-harness root; honoured only with the sentinel file (see deploy script).
ROOT=''
if [[ -n "${POLICY_TEST_ROOT:-}" && -f "$POLICY_TEST_ROOT/.policy-test-root" && ! -L "$POLICY_TEST_ROOT/.policy-test-root" ]]; then
    ROOT="$POLICY_TEST_ROOT"
fi
STATE_DIR="$ROOT/Library/Application Support/SecurityTeam/BrowserPolicy"
BASELINE_DIR="$STATE_DIR/baseline"
MANIFEST="$BASELINE_DIR/manifest"
LOG_FILE="$ROOT/Library/Logs/SecurityTeam/browser-policy.log"
MODE=preview
FORCE=0
SKIPPED=0
REMAINING=''    # manifest lines still to revert after this run

# The only files the deploy script ever writes.
ALLOWED_PATHS='/Library/Managed Preferences/com.google.Chrome
/Library/Managed Preferences/com.microsoft.Edge
/Library/Managed Preferences/com.brave.Browser
/Library/Managed Preferences/com.vivaldi.Vivaldi
/Library/Managed Preferences/company.thebrowser.dia
/Library/Preferences/org.mozilla.firefox'

log() {
    local line
    line="$(printf '[%s] %s' "$1" "${*:2}" | tr -d '\000-\037')"
    echo "$line"
    if [[ "$MODE" == apply && -d "${LOG_FILE%/*}" && ! -L "$LOG_FILE" ]]; then
        printf '%s REVERT %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$line" >>"$LOG_FILE"
    fi
}
die() { log ERROR "$1" >&2; exit "${2:-1}"; }
trap 'log ERROR "Unexpected failure at line $LINENO: $BASH_COMMAND" >&2' ERR

usage() {
    cat <<'EOF'
Usage: macos-browser-policies-revert.sh [--apply] [--force]

  (no option)  Preview what would be restored or removed. Changes nothing.
  --apply      Restore the pre-deployment files (root required).
  --force      Also restore files that changed after the last deployment.
  -h, --help   Show this help.
EOF
}

# Same naming and canonical hash as the deploy script.
state_name() { echo "$1" | sed 's#^/##; s#[/ ]#_#g'; }
plist_hash() {
    if [[ -f "$1.plist" ]]; then
        plutil -convert xml1 -o - "$1.plist" | shasum -a 256 | cut -d ' ' -f 1
    else
        echo absent
    fi
}

# Rejects anything the deploy script could not have written.
validate_line() {
    local state="$1" name="$2" rel="$3"
    case "$state" in present | absent) ;; *) die "Corrupt manifest line: $state|$name|$rel" ;; esac
    case $'\n'"$ALLOWED_PATHS"$'\n' in *$'\n'"$rel"$'\n'*) ;; *) die "Manifest names an unexpected path: $rel" ;; esac
    [[ "$name" == "$(state_name "$rel")" ]] || die "Manifest name does not match its path: $name"
    [[ "$state" == absent || -f "$BASELINE_DIR/$name.plist" ]] || die "Backup missing: ${BASELINE_DIR#"$ROOT"}/$name.plist"
    [[ ! -L "$ROOT$rel.plist" ]] || die "Refusing symlinked policy file: $rel.plist"
}

revert_one() {
    local state="$1" name="$2" rel="$3" domain current applied
    domain="$ROOT$rel"
    current="$(plist_hash "$domain")"
    applied="$(cat "$STATE_DIR/applied/$name.sha" 2>/dev/null || echo unknown)"
    # A deploy that stopped before writing this file: nothing to undo.
    if [[ "$state" == absent && "$current" == absent && "$applied" == unknown ]]; then
        log OK "$rel.plist was never written; nothing to undo."
        return 0
    fi
    if [[ "$current" != "$applied" ]]; then
        if [[ "$FORCE" -eq 0 ]]; then
            SKIPPED=$((SKIPPED + 1))
            REMAINING="$REMAINING$state|$name|$rel"$'\n'
            log SKIP "$rel.plist changed after deployment (or deploy did not finish). Use --force to restore anyway."
            return 0
        fi
        log WARN "$rel.plist changed after deployment; restoring because of --force."
    fi
    if [[ "$MODE" == preview ]]; then
        if [[ "$state" == present ]]; then
            log PREVIEW "Would restore $rel.plist from the pre-deployment copy."
        else
            log PREVIEW "Would remove $rel.plist (it did not exist before deployment)."
        fi
        return 0
    fi
    if [[ "$state" == present ]]; then
        # Direct file copy: `defaults` writes into /Library/Managed Preferences are discarded.
        cp "$BASELINE_DIR/$name.plist" "$domain.plist"
        plutil -lint "$domain.plist" >/dev/null
        chown root:wheel "$domain.plist"
        chmod 0644 "$domain.plist"
        cp "$BASELINE_DIR/$name.plist" "$STATE_DIR/.check.plist"
        [[ "$(plist_hash "$domain")" == "$(plist_hash "$STATE_DIR/.check")" ]] ||
            die "Restored $rel.plist does not match the backup. Check it by hand."
        rm -f "$STATE_DIR/.check.plist"
        log OK "Restored $rel.plist"
    else
        rm -f "$domain.plist"
        log OK "Removed $rel.plist"
    fi
    rm -f "$STATE_DIR/applied/$name.sha"
}

main() {
    local arg
    for arg in "$@"; do
        case "$arg" in
            --apply) MODE=apply ;;
            --force) FORCE=1 ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; exit 64 ;;
        esac
    done
    [[ "$(uname -s)" == Darwin ]] || die 'This script is for macOS only.' 2
    # The record is root-only (0700), so even the preview needs root.
    [[ "$(id -u)" -eq 0 ]] || die 'Run as root / SYSTEM-equivalent through your RMM tool.' 1
    [[ ! -L "$STATE_DIR" && ! -L "$BASELINE_DIR" && ! -L "$MANIFEST" ]] || die 'Refusing symlinked revert state.'
    [[ -s "$MANIFEST" ]] || { log INFO 'Nothing to revert: no deployment record found.'; exit 0; }

    local state name rel
    # Check every line and backup before changing anything.
    while IFS='|' read -r state name rel; do
        if [[ -n "$state" ]]; then validate_line "$state" "$name" "$rel"; fi
    done <"$MANIFEST"
    while IFS='|' read -r state name rel; do
        if [[ -n "$state" ]]; then revert_one "$state" "$name" "$rel"; fi
    done <"$MANIFEST"

    if [[ "$MODE" == preview ]]; then
        log INFO "Preview only; nothing was changed. Re-run with --apply. Skipped: $SKIPPED"
        return 0
    fi
    # Drop cached preferences so browsers stop seeing the removed policies.
    killall cfprefsd 2>/dev/null || true
    log OK 'Preference cache cleared (cfprefsd restarted).'
    # Browsers keep policy in memory until fully quit (Cmd+Q), as seen on the pilot.
    local app
    for app in 'Google Chrome' 'Microsoft Edge' 'Brave Browser' 'Vivaldi' 'Dia' 'firefox'; do
        if pgrep -xq "$app" 2>/dev/null; then
            log WARN "$app is still running; quit it with Cmd+Q and reopen it to drop the old policy."
        fi
    done
    if [[ "$SKIPPED" -eq 0 ]]; then
        # Archive the record so a later deployment takes a fresh baseline.
        mv "$BASELINE_DIR" "$STATE_DIR/reverted-$(date +%Y%m%d%H%M%S)"
        log SUCCESS 'All browser policy changes reverted. Fully quit and reopen browsers.'
    else
        printf '%s' "$REMAINING" >"$MANIFEST"
        log WARN "Reverted with $SKIPPED file(s) skipped and kept in the record. Check them, then re-run with --force."
        exit 3
    fi
}

main "$@"
