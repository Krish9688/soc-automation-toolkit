#!/bin/bash
# Browser policy deployment for macOS (v2).
# Run as root (for example, through an RMM tool). Compatible with macOS /bin/bash 3.2.
# Default mode is a read-only audit. Pass --apply to write policies.
# Undo with macos-browser-policies-revert.sh.
#
# Policies are plain preference plists, so the same script serves Apple Silicon
# and Intel Macs; the CPU type only matters for reporting.
# A configuration profile/MDM is preferred when one is available.

set -Eeuo pipefail

# Set both values to your own Google Workspace domain before --apply.
ALLOWED_DOMAIN='example.com'
# Perl-style regex; one backslash escapes the literal dot.
ALLOWED_PATTERN='^[^@]+@example\.com$'
EDGE_MIN_NONMS_SIGNIN=150

# Test-harness root. Honoured only when the fake root carries the sentinel file,
# so an inherited variable cannot redirect root writes on a real Mac.
ROOT=''
if [[ -n "${POLICY_TEST_ROOT:-}" && -f "$POLICY_TEST_ROOT/.policy-test-root" && ! -L "$POLICY_TEST_ROOT/.policy-test-root" ]]; then
    ROOT="$POLICY_TEST_ROOT"
fi
MANAGED_DIR="$ROOT/Library/Managed Preferences"
FIREFOX_DOMAIN="$ROOT/Library/Preferences/org.mozilla.firefox"
STATE_DIR="$ROOT/Library/Application Support/SecurityTeam/BrowserPolicy"
BASELINE_DIR="$STATE_DIR/baseline"
LOG_FILE="$ROOT/Library/Logs/SecurityTeam/browser-policy.log"
MODE=audit
ALLOW_MDM=0
TOUCHED=''      # newline-separated preference domains changed this run
DRIFTED=''      # domains changed by someone else since our last deployment
WARNINGS=0

# id|label|app bundle|policy domain|policy set
# chromium-signin: Workspace domain + profile sign-in pattern + optional sign-in + no guest.
# chromium-workspace: Workspace domain only (browser has no Google profile sign-in).
# none: no local managed policy exists for this control; detect and warn only.
# Chromium and Firefox policies are written even when the browser is not installed
# (as the original script did), so a later install is covered at first launch.
BROWSERS='chrome|Google Chrome|Google Chrome.app|com.google.Chrome|chromium-signin
edge|Microsoft Edge|Microsoft Edge.app|com.microsoft.Edge|chromium-signin
brave|Brave|Brave Browser.app|com.brave.Browser|chromium-workspace
vivaldi|Vivaldi|Vivaldi.app|com.vivaldi.Vivaldi|chromium-workspace
dia|Dia|Dia.app|company.thebrowser.dia|chromium-workspace
firefox|Firefox|Firefox.app|org.mozilla.firefox|firefox
safari|Safari|Safari.app|com.apple.Safari|none
opera|Opera|Opera.app|com.operasoftware.Opera|none
arc|Arc|Arc.app|company.thebrowser.Browser|none'

# ---------- logging ----------

log() {
    local line
    # Strip control characters so values read from app bundles cannot forge log lines.
    line="$(printf '[%s] %s' "$1" "${*:2}" | tr -d '\000-\037')"
    echo "$line"
    if [[ "$MODE" == apply && -d "${LOG_FILE%/*}" && ! -L "$LOG_FILE" ]]; then
        printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$line" >>"$LOG_FILE"
    fi
}
warn() { WARNINGS=$((WARNINGS + 1)); log WARN "$@"; }
# Errors go to stderr so they are never captured by $(...).
die() { log ERROR "$1" >&2; exit "${2:-1}"; }
trap 'log ERROR "Unexpected failure at line $LINENO: $BASH_COMMAND" >&2' ERR

usage() {
    cat <<'EOF'
Usage: macos-browser-policies.sh [--apply [--allow-mdm]]

  (no option)  Read-only audit: detect browsers and show current vs target policy.
  --apply      Write policies (root required). Original files are kept once in
               /Library/Application Support/SecurityTeam/BrowserPolicy/baseline
               for the revert script.
  --allow-mdm  Apply even if this Mac is MDM-enrolled (not recommended).
  -h, --help   Show this help.
EOF
}

# ---------- environment checks ----------

preflight() {
    [[ "$(uname -s)" == Darwin ]] || die 'This script is for macOS only.' 2
    if [[ "$MODE" == apply && "$(id -u)" -ne 0 ]]; then
        die 'Run --apply as root / SYSTEM-equivalent through your RMM tool.' 1
    fi
    local tool
    for tool in defaults plutil shasum file; do
        command -v "$tool" >/dev/null 2>&1 || die "Required macOS tool missing: $tool" 1
    done
}

host_arch() {
    local arch
    arch="$(uname -m)"
    # A script started under Rosetta reports x86_64 on an Apple Silicon Mac.
    if [[ "$arch" == x86_64 && "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" == 1 ]]; then
        arch='arm64 (this shell runs under Rosetta)'
    fi
    echo "$arch"
}

report_host() {
    local os
    os="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
    log INFO "Mode: $MODE | macOS $os | CPU $(host_arch)"
    if command -v profiles >/dev/null 2>&1 && [[ "$(id -u)" -eq 0 ]]; then
        if profiles status -type enrollment 2>/dev/null | grep -i 'MDM enrollment: Yes' >/dev/null; then
            if [[ "$MODE" == apply && "$ALLOW_MDM" -eq 0 ]]; then
                die 'This Mac is MDM-enrolled. An MDM profile would replace these local files. Deploy through the MDM, or re-run with --allow-mdm.' 1
            fi
            warn 'This Mac is MDM-enrolled. A configuration profile for the same browser can replace these local files; deploy through the MDM instead.'
        fi
    fi
}

# ---------- browser detection ----------

# Prints the first installed path of an app bundle, or nothing.
find_app() {
    local app="$1" bundle_id="$2" candidate
    for candidate in "$ROOT/Applications/$app" "$ROOT"/Users/*/Applications/"$app"; do
        [[ -d "$candidate" ]] && { echo "$candidate"; return 0; }
    done
    if [[ -z "$ROOT" ]] && command -v mdfind >/dev/null 2>&1; then
        mdfind "kMDItemCFBundleIdentifier == '$bundle_id'" 2>/dev/null | head -n 1 || true
    fi
    return 0
}

app_version() {
    defaults read "$1/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown
}

# Reports the CPU slices of the app binary: universal, arm64, x86_64 or unknown.
app_archs() {
    local exe desc
    exe="$(defaults read "$1/Contents/Info" CFBundleExecutable 2>/dev/null || true)"
    # Bundles can be user-owned: refuse names that would leave Contents/MacOS.
    case "$exe" in '' | */* | ..) echo unknown; return 0 ;; esac
    [[ -f "$1/Contents/MacOS/$exe" ]] || { echo unknown; return 0; }
    desc="$(file -b "$1/Contents/MacOS/$exe" 2>/dev/null || true)"
    case "$desc" in
        *arm64*x86_64* | *x86_64*arm64*) echo universal ;;
        *arm64*) echo arm64 ;;
        *x86_64*) echo x86_64 ;;
        *) echo unknown ;;
    esac
}

# ---------- state for revert ----------

# Stable file name for a preference domain path.
state_name() { echo "${1#"$ROOT"}" | sed 's#^/##; s#[/ ]#_#g'; }

# Canonical hash of a plist, independent of binary/XML format.
plist_hash() {
    if [[ -f "$1.plist" ]]; then
        plutil -convert xml1 -o - "$1.plist" | shasum -a 256 | cut -d ' ' -f 1
    else
        echo absent
    fi
}

# Keeps the pre-deployment file once. Later --apply runs never overwrite it.
snapshot() {
    local domain="$1" name sha_file
    case $'\n'"$TOUCHED" in *$'\n'"$domain"$'\n'*) return 0 ;; esac
    [[ ! -L "$domain.plist" ]] || die "Refusing symlinked policy file: ${domain#"$ROOT"}.plist"
    TOUCHED="$TOUCHED$domain"$'\n'
    name="$(state_name "$domain")"
    sha_file="$STATE_DIR/applied/$name.sha"
    if grep -q "|$name|" "$BASELINE_DIR/manifest" 2>/dev/null; then
        # Someone else changed the file since our last deployment. Keep the old
        # hash so revert notices and does not silently discard their change.
        if [[ -f "$sha_file" && "$(cat "$sha_file")" != "$(plist_hash "$domain")" ]]; then
            DRIFTED="$DRIFTED$domain"$'\n'
            warn "${domain#"$ROOT"}.plist changed since the last deployment; revert will ask for --force on it."
        fi
        return 0
    fi
    if [[ -f "$domain.plist" ]]; then
        cp -p "$domain.plist" "$BASELINE_DIR/$name.plist"
        echo "present|$name|${domain#"$ROOT"}" >>"$BASELINE_DIR/manifest"
        log BACKUP "${domain#"$ROOT"}.plist -> ${BASELINE_DIR#"$ROOT"}/$name.plist"
    else
        echo "absent|$name|${domain#"$ROOT"}" >>"$BASELINE_DIR/manifest"
        log BACKUP "${domain#"$ROOT"}.plist did not exist; revert will remove it."
    fi
}

# ---------- policy writer (shared by all modules) ----------

# Reads one key straight from the file. `plutil -extract ... raw` prints bools as true/false.
read_key() {
    local value
    # trap - ERR: a missing key is expected here; set -E would otherwise log it as a failure.
    if value="$(trap - ERR; plutil -extract "$2" raw -o - "$1.plist" 2>/dev/null)"; then
        echo "$value"
    else
        echo '<unset>'  # missing file or key; any error text is discarded
    fi
}

# set_policy <domain path without .plist> <key> <string|integer|bool> <value>
# Edits the file with plutil, not `defaults`: on macOS 15 `defaults write` into
# /Library/Managed Preferences was silently discarded by cfprefsd (pilot, 2026-12-01).
set_policy() {
    local domain="$1" key="$2" type="$3" value="$4" current
    current="$(read_key "$domain" "$key")"
    if [[ "$MODE" == audit ]]; then
        if [[ "$current" == "$value" ]]; then
            log AUDIT "${domain#"$ROOT"} :: $key = $current (compliant)"
        else
            log AUDIT "${domain#"$ROOT"} :: $key = $current (target $value)"
        fi
        return 0
    fi
    snapshot "$domain"
    if [[ ! -f "$domain.plist" ]]; then
        printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
            '<plist version="1.0">' '<dict/>' '</plist>' >"$domain.plist"
    fi
    # The value is a separate argument, so the regex backslash is kept as is.
    plutil -replace "$key" "-$type" "$value" "$domain.plist"
    current="$(read_key "$domain" "$key")"
    [[ "$current" == "$value" ]] || die "Read-back mismatch for $key in ${domain#"$ROOT"}: got '$current', want '$value'."
    log OK "${domain#"$ROOT"} :: $key = $current"
}

# ---------- browser modules (common interface: <id> <label> <app path> <domain>) ----------

module_chromium_workspace() {
    set_policy "$MANAGED_DIR/$4" AllowedDomainsForApps string "$ALLOWED_DOMAIN"
}

module_chromium_signin() {
    local domain="$MANAGED_DIR/$4" version major
    set_policy "$domain" AllowedDomainsForApps string "$ALLOWED_DOMAIN"
    set_policy "$domain" RestrictSigninToPattern string "$ALLOWED_PATTERN"
    set_policy "$domain" BrowserSignin integer 1
    set_policy "$domain" BrowserGuestModeEnabled bool false
    [[ "$1" == edge ]] || return 0
    # Edge-only policy; Microsoft lists it for Edge 150 and later.
    # Gate only on the system-wide copy: user-owned bundles could fake the version.
    if [[ "$3" != "$ROOT/Applications/Microsoft Edge.app" ]]; then
        log NOTICE "No Edge in /Applications; NonMicrosoftAccountSignInEnabled skipped (needs Edge $EDGE_MIN_NONMS_SIGNIN+)."
        return 0
    fi
    version="$(app_version "$3")"
    major="${version%%.*}"
    if [[ "$major" =~ ^[0-9]+$ ]] && ((major >= EDGE_MIN_NONMS_SIGNIN)); then
        set_policy "$domain" NonMicrosoftAccountSignInEnabled bool false
    else
        log NOTICE "Skipped NonMicrosoftAccountSignInEnabled; detected Edge '$version'. It requires Edge $EDGE_MIN_NONMS_SIGNIN or later."
    fi
}

module_firefox() {
    # Mozilla's documented location for Macs without device management.
    set_policy "$FIREFOX_DOMAIN" EnterprisePoliciesEnabled bool true
    set_policy "$FIREFOX_DOMAIN" AllowedDomainsForApps string "$ALLOWED_DOMAIN"
    if [[ -n "$3" && -f "$3/Contents/Resources/distribution/policies.json" ]]; then
        warn "Firefox has $3/Contents/Resources/distribution/policies.json. Check it does not conflict with AllowedDomainsForApps."
    fi
}

module_none() {
    [[ -n "$3" ]] || return 0
    warn "$2 is installed but has no local managed policy for Google Workspace domain restriction. Not enforced on this Mac. Use a proxy that adds X-GoogApps-Allowed-Domains: $ALLOWED_DOMAIN, or remove the browser."
}

# ---------- main ----------

prepare_dirs() {
    local dir
    install -d -o root -g wheel -m 0755 "$MANAGED_DIR" "${LOG_FILE%/*}"
    install -d -o root -g wheel -m 0700 "$STATE_DIR" "$BASELINE_DIR" "$STATE_DIR/applied"
    for dir in "$STATE_DIR" "$BASELINE_DIR" "$STATE_DIR/applied"; do
        [[ ! -L "$dir" ]] || die "Refusing symlinked state directory: ${dir#"$ROOT"}"
        # install -d may leave an existing directory's owner and mode unchanged.
        chown root:wheel "$dir"
        chmod 0700 "$dir"
    done
}

finalize_files() {
    local domain
    while IFS= read -r domain; do
        [[ -n "$domain" ]] || continue
        plutil -lint "$domain.plist" >/dev/null || die "Invalid plist after write: ${domain#"$ROOT"}.plist"
        # Only the files this script wrote; never other plists in the folder.
        chown root:wheel "$domain.plist"
        chmod 0644 "$domain.plist"
        case $'\n'"$DRIFTED" in *$'\n'"$domain"$'\n'*) continue ;; esac
        plist_hash "$domain" >"$STATE_DIR/applied/$(state_name "$domain").sha"
    done <<EOF
$TOUCHED
EOF
}

main() {
    local arg
    for arg in "$@"; do
        case "$arg" in
            --apply) MODE=apply ;;
            --allow-mdm) ALLOW_MDM=1 ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; exit 64 ;;
        esac
    done
    preflight
    if [[ "$MODE" == apply && "$ALLOWED_DOMAIN" == example.com && -z "$ROOT" ]]; then
        die 'Set ALLOWED_DOMAIN and ALLOWED_PATTERN to your own domain first.' 1
    fi
    [[ "$MODE" == audit ]] || prepare_dirs
    report_host

    local id label app domain kind path
    while IFS='|' read -r id label app domain kind; do
        path="$(find_app "$app" "$domain")"
        if [[ -n "$path" ]]; then
            log DETECT "$label $(app_version "$path") at ${path#"$ROOT"} (binary: $(app_archs "$path"))"
        else
            log DETECT "$label not installed"
        fi
        case "$kind" in
            chromium-signin) module_chromium_signin "$id" "$label" "$path" "$domain" ;;
            chromium-workspace) module_chromium_workspace "$id" "$label" "$path" "$domain" ;;
            firefox) module_firefox "$id" "$label" "$path" "$domain" ;;
            none) module_none "$id" "$label" "$path" "$domain" ;;
        esac
    done <<EOF
$BROWSERS
EOF

    if [[ "$MODE" == audit ]]; then
        log INFO "Audit only; nothing was changed. Re-run with --apply to enforce. Warnings: $WARNINGS"
        return 0
    fi
    finalize_files
    # Drop cached preferences so browsers read the new files (launchd restarts cfprefsd).
    killall cfprefsd 2>/dev/null || true
    log INFO 'Fully quit and reopen each installed browser.'
    log INFO 'Verify: chrome://policy, edge://policy, brave://policy, vivaldi://policy, about:policies.'
    log INFO 'Test an example.com account and a personal Google account in Google Workspace.'
    log SUCCESS "Policies written and read back. Warnings: $WARNINGS. Log: ${LOG_FILE#"$ROOT"}"
}

main "$@"
