#!/bin/bash

###############################################################################
# Script Name: installed_apps.sh
#
# Description:
#   Collects installed macOS applications and reports:
#   - Application name
#   - Version
#   - Bundle identifier
#   - Application path
#
#   The report is displayed in Terminal and exported to CSV.
#
# Usage:
#   ./installed_apps.sh
#   ./installed_apps.sh /path/to/output.csv
#
# Exit Codes:
#   0 = Inventory completed successfully
#   1 = Inventory completed with unreadable applications
#   2 = Unable to create the CSV report
###############################################################################

set -u

readonly DEFAULT_OUTPUT="/tmp/installed_apps.csv"
readonly MDLS="/usr/bin/mdls"
readonly PLISTBUDDY="/usr/libexec/PlistBuddy"
readonly FIND="/usr/bin/find"
readonly SORT="/usr/bin/sort"
readonly DATE="/bin/date"

output_file="${1:-$DEFAULT_OUTPUT}"
unreadable_apps=0
application_count=0

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$("$DATE" '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message"
}

csv_escape() {
    local value="$1"

    value="${value//\"/\"\"}"
    printf '"%s"' "$value"
}

get_plist_value() {
    local plist_file="$1"
    local plist_key="$2"
    local value=""

    if [[ -f "$plist_file" && -x "$PLISTBUDDY" ]]; then
        value="$("$PLISTBUDDY" -c "Print :$plist_key" "$plist_file" 2>/dev/null || true)"
    fi

    printf '%s\n' "$value"
}

get_metadata_value() {
    local app_path="$1"
    local metadata_key="$2"
    local value=""

    if [[ -x "$MDLS" ]]; then
        value="$("$MDLS" -raw -name "$metadata_key" "$app_path" 2>/dev/null || true)"

        if [[ "$value" == "(null)" ]]; then
            value=""
        fi
    fi

    printf '%s\n' "$value"
}

echo "===================================================="
echo "          macOS Installed Applications"
echo "===================================================="

output_directory="$(dirname "$output_file")"

if [[ ! -d "$output_directory" ]]; then
    if ! mkdir -p "$output_directory" 2>/dev/null; then
        log "ERROR" "Unable to create output directory: $output_directory"
        exit 2
    fi
fi

if ! printf '"Application","Version","Bundle ID","Path"\n' > "$output_file"; then
    log "ERROR" "Unable to create CSV report: $output_file"
    exit 2
fi

temporary_file="$(mktemp /tmp/installed_apps.XXXXXX)"

cleanup() {
    rm -f "$temporary_file"
}

trap cleanup EXIT

for search_path in "/Applications" "/System/Applications"; do
    if [[ -d "$search_path" ]]; then
        "$FIND" "$search_path" \
            -type d \
            -name "*.app" \
            -prune \
            -print 2>/dev/null >> "$temporary_file"
    fi
done

"$SORT" -u "$temporary_file" -o "$temporary_file"

printf '\n%-35s %-18s %-40s\n' \
    "APPLICATION" \
    "VERSION" \
    "BUNDLE ID"

printf '%-35s %-18s %-40s\n' \
    "-----------------------------------" \
    "------------------" \
    "----------------------------------------"

while IFS= read -r app_path; do
    [[ -z "$app_path" ]] && continue

    app_name="$(basename "$app_path" .app)"
    info_plist="$app_path/Contents/Info.plist"

    version="$(get_plist_value "$info_plist" "CFBundleShortVersionString")"

    if [[ -z "$version" ]]; then
        version="$(get_plist_value "$info_plist" "CFBundleVersion")"
    fi

    if [[ -z "$version" ]]; then
        version="$(get_metadata_value "$app_path" "kMDItemVersion")"
    fi

    bundle_id="$(get_plist_value "$info_plist" "CFBundleIdentifier")"

    if [[ -z "$bundle_id" ]]; then
        bundle_id="$(get_metadata_value "$app_path" "kMDItemCFBundleIdentifier")"
    fi

    if [[ -z "$version" ]]; then
        version="Unknown"
        unreadable_apps=$((unreadable_apps + 1))
    fi

    if [[ -z "$bundle_id" ]]; then
        bundle_id="Unknown"
    fi

    printf '%-35.35s %-18.18s %-40.40s\n' \
        "$app_name" \
        "$version" \
        "$bundle_id"

    {
        csv_escape "$app_name"
        printf ','
        csv_escape "$version"
        printf ','
        csv_escape "$bundle_id"
        printf ','
        csv_escape "$app_path"
        printf '\n'
    } >> "$output_file"

    application_count=$((application_count + 1))
done < "$temporary_file"

echo
echo "Inventory Summary"
echo "-----------------"
echo "Applications Found : $application_count"
echo "Unknown Versions   : $unreadable_apps"
echo "CSV Report         : $output_file"
echo

if (( application_count == 0 )); then
    log "WARNING" "No applications were discovered."
    exit 1
elif (( unreadable_apps > 0 )); then
    log "WARNING" \
        "Inventory completed, but $unreadable_apps application version(s) could not be determined."
    exit 1
else
    log "PASS" "Application inventory completed successfully."
    exit 0
fi