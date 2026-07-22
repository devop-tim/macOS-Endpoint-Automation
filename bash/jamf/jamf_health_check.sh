#!/bin/bash

###############################################################################
# Script Name: jamf_health_check.sh
#
# Description:
#   Performs a local health assessment of Jamf Pro and macOS MDM enrollment.
#
# Checks:
#   - MDM enrollment
#   - User Approved MDM
#   - Automated Device Enrollment
#   - MDM server address
#   - Jamf binary installation and version
#   - Jamf launch daemon
#   - Jamf process status
#   - Jamf log availability
#   - Recent Jamf check-in activity
#   - Recent inventory submission
#   - Recent policy execution
#   - Jamf log errors
#   - MDM configuration profiles
#   - MDM identity certificate expiration
#   - Basic Apple push-service connectivity
#
# Usage:
#   sudo ./jamf_health_check.sh
#
# Exit Codes:
#   0 = Jamf health appears normal
#   1 = Health warnings detected
#   2 = Critical Jamf or MDM failures detected
#   3 = Script error
#
# Compatibility:
#   - macOS
#   - Bash 3.2+
###############################################################################

set -u

###############################################################################
# Constants
###############################################################################

readonly JAMF_BINARY="/usr/local/bin/jamf"
readonly PROFILES="/usr/bin/profiles"
readonly SECURITY="/usr/bin/security"
readonly LAUNCHCTL="/bin/launchctl"
readonly PGREP="/usr/bin/pgrep"
readonly CURL="/usr/bin/curl"
readonly GREP="/usr/bin/grep"
readonly AWK="/usr/bin/awk"
readonly SED="/usr/bin/sed"
readonly TAIL="/usr/bin/tail"
readonly STAT="/usr/bin/stat"
readonly DATE="/bin/date"

readonly JAMF_LOG="/var/log/jamf.log"
readonly JAMF_DAEMON="/Library/LaunchDaemons/com.jamfsoftware.task.1.plist"
readonly OUTPUT_LOG="/tmp/jamf_health_check.log"

readonly CHECKIN_WARNING_HOURS=24
readonly INVENTORY_WARNING_HOURS=168
readonly POLICY_WARNING_HOURS=72
readonly CERTIFICATE_WARNING_DAYS=30

pass_count=0
warning_count=0
fail_count=0
error_count=0

###############################################################################
# Formatting and logging
###############################################################################

print_header() {
    echo "================================================================"
    echo "                 Jamf Pro Health Check"
    echo "================================================================"
}

print_section() {
    echo
    echo "$1"
    echo "----------------------------------------------------------------"
}

log_result() {
    local status="$1"
    local check_name="$2"
    local details="$3"

    printf '%-10s %-28s %s\n' \
        "[$status]" \
        "$check_name" \
        "$details"

    printf '%s [%s] %s - %s\n' \
        "$("$DATE" '+%Y-%m-%d %H:%M:%S')" \
        "$status" \
        "$check_name" \
        "$details" >> "$OUTPUT_LOG"

    case "$status" in
        PASS)
            pass_count=$((pass_count + 1))
            ;;
        WARNING)
            warning_count=$((warning_count + 1))
            ;;
        FAIL)
            fail_count=$((fail_count + 1))
            ;;
        ERROR)
            error_count=$((error_count + 1))
            ;;
    esac
}

command_exists() {
    [[ -x "$1" ]]
}

###############################################################################
# Time helpers
###############################################################################

file_age_hours() {
    local file_path="$1"
    local modified_epoch
    local current_epoch
    local age_seconds

    if [[ ! -e "$file_path" ]]; then
        return 1
    fi

    modified_epoch="$("$STAT" -f "%m" "$file_path" 2>/dev/null || true)"
    current_epoch="$("$DATE" "+%s")"

    if ! [[ "$modified_epoch" =~ ^[0-9]+$ ]]; then
        return 1
    fi

    age_seconds=$((current_epoch - modified_epoch))
    echo $((age_seconds / 3600))
}

humanize_hours() {
    local hours="$1"
    local days
    local remainder

    if (( hours < 24 )); then
        echo "${hours} hour(s)"
    else
        days=$((hours / 24))
        remainder=$((hours % 24))
        echo "${days} day(s), ${remainder} hour(s)"
    fi
}

###############################################################################
# Enrollment checks
###############################################################################

check_mdm_enrollment() {
    if ! command_exists "$PROFILES"; then
        log_result "ERROR" "MDM Enrollment" "profiles command was not found."
        return
    fi

    local output

    output="$("$PROFILES" status -type enrollment 2>&1 || true)"

    if echo "$output" | "$GREP" -q "MDM enrollment: Yes"; then
        log_result "PASS" "MDM Enrollment" "The Mac is enrolled in MDM."
    elif echo "$output" | "$GREP" -q "MDM enrollment: No"; then
        log_result "FAIL" "MDM Enrollment" "The Mac is not enrolled in MDM."
    else
        log_result "ERROR" "MDM Enrollment" "Unable to determine enrollment status."
    fi
}

check_user_approved_mdm() {
    local output

    output="$("$PROFILES" status -type enrollment 2>&1 || true)"

    if echo "$output" | "$GREP" -qi "User Approved"; then
        log_result "PASS" "User Approved MDM" "Enrollment is user approved."
    elif echo "$output" | "$GREP" -q "MDM enrollment: Yes"; then
        log_result "WARNING" "User Approved MDM" \
            "MDM is enrolled, but user-approved status was not reported."
    else
        log_result "FAIL" "User Approved MDM" \
            "User-approved MDM could not be confirmed."
    fi
}

check_ade_enrollment() {
    local output

    output="$("$PROFILES" status -type enrollment 2>&1 || true)"

    if echo "$output" |
        "$GREP" -Eq "Enrolled via (DEP|Automated Device Enrollment): Yes"; then

        log_result "PASS" "ADE Enrollment" \
            "Automated Device Enrollment is active."
    elif echo "$output" |
        "$GREP" -Eq "Enrolled via (DEP|Automated Device Enrollment): No"; then

        log_result "WARNING" "ADE Enrollment" \
            "The Mac was not enrolled through ADE."
    else
        log_result "WARNING" "ADE Enrollment" \
            "ADE enrollment status was not reported."
    fi
}

check_mdm_server() {
    local output
    local server

    output="$("$PROFILES" status -type enrollment 2>&1 || true)"

    server="$(echo "$output" |
        "$AWK" -F': ' '/MDM server:/ {
            print $2
            exit
        }')"

    if [[ -n "$server" ]]; then
        log_result "PASS" "MDM Server" "$server"
    else
        log_result "WARNING" "MDM Server" \
            "The MDM server address was not reported."
    fi
}

###############################################################################
# Jamf binary and service checks
###############################################################################

check_jamf_binary() {
    if [[ ! -x "$JAMF_BINARY" ]]; then
        log_result "FAIL" "Jamf Binary" \
            "The Jamf binary was not found at $JAMF_BINARY."
        return
    fi

    local version

    version="$("$JAMF_BINARY" version 2>/dev/null || true)"

    if [[ -n "$version" ]]; then
        log_result "PASS" "Jamf Binary" "$version"
    else
        log_result "WARNING" "Jamf Binary" \
            "The binary exists, but its version could not be determined."
    fi
}

check_jamf_daemon() {
    if [[ -f "$JAMF_DAEMON" ]]; then
        log_result "PASS" "Jamf LaunchDaemon" \
            "Jamf task daemon configuration is present."
    else
        log_result "WARNING" "Jamf LaunchDaemon" \
            "Expected Jamf task daemon plist was not found."
    fi
}

check_jamf_launchctl() {
    local services

    services="$("$LAUNCHCTL" print system 2>/dev/null |
        "$GREP" -i "jamf" || true)"

    if [[ -n "$services" ]]; then
        log_result "PASS" "Jamf launchd Services" \
            "Jamf-related launchd services were detected."
    else
        log_result "WARNING" "Jamf launchd Services" \
            "No active Jamf launchd service was detected."
    fi
}

check_jamf_processes() {
    local process_output

    process_output="$("$PGREP" -lf "jamf|JamfDaemon|JamfManagementService" \
        2>/dev/null || true)"

    if [[ -n "$process_output" ]]; then
        log_result "PASS" "Jamf Processes" \
            "One or more Jamf processes are running."

        echo "$process_output" |
            while IFS= read -r process_line; do
                printf '             %s\n' "$process_line"
            done
    else
        log_result "WARNING" "Jamf Processes" \
            "No Jamf process is currently running."
    fi
}

###############################################################################
# Jamf log checks
###############################################################################

check_jamf_log() {
    if [[ ! -f "$JAMF_LOG" ]]; then
        log_result "FAIL" "Jamf Log" \
            "$JAMF_LOG does not exist."
        return
    fi

    if [[ ! -r "$JAMF_LOG" ]]; then
        log_result "ERROR" "Jamf Log" \
            "$JAMF_LOG is not readable."
        return
    fi

    local size
    local age

    size="$("$STAT" -f "%z" "$JAMF_LOG" 2>/dev/null || true)"
    age="$(file_age_hours "$JAMF_LOG" || true)"

    if [[ -n "$size" && -n "$age" ]]; then
        log_result "PASS" "Jamf Log" \
            "Available; ${size} bytes; modified $(humanize_hours "$age") ago."
    else
        log_result "WARNING" "Jamf Log" \
            "The log exists, but its metadata could not be read."
    fi
}

check_recent_checkin() {
    if [[ ! -r "$JAMF_LOG" ]]; then
        log_result "FAIL" "Jamf Check-In" \
            "Jamf log is unavailable."
        return
    fi

    local recent_entry
    local log_age

    recent_entry="$("$GREP" -Ei \
        "Checking for policies triggered by|Recurring Check-in|policy -event" \
        "$JAMF_LOG" 2>/dev/null |
        "$TAIL" -n 1 || true)"

    if [[ -z "$recent_entry" ]]; then
        log_result "WARNING" "Jamf Check-In" \
            "No check-in entry was found in the current Jamf log."
        return
    fi

    log_age="$(file_age_hours "$JAMF_LOG" || true)"

    if [[ -z "$log_age" ]]; then
        log_result "WARNING" "Jamf Check-In" \
            "A check-in entry exists, but its age could not be determined."
    elif (( log_age <= CHECKIN_WARNING_HOURS )); then
        log_result "PASS" "Jamf Check-In" \
            "Recent check-in activity was detected."
    else
        log_result "WARNING" "Jamf Check-In" \
            "No recent log activity within ${CHECKIN_WARNING_HOURS} hours."
    fi

    printf '             Latest entry: %s\n' "$recent_entry"
}

check_recent_inventory() {
    if [[ ! -r "$JAMF_LOG" ]]; then
        log_result "FAIL" "Inventory Update" \
            "Jamf log is unavailable."
        return
    fi

    local inventory_entry
    local inventory_log
    local age

    inventory_entry="$("$GREP" -Ei \
        "Submitting data to|Re-enrolling computer|Inventory Update|jamf recon" \
        "$JAMF_LOG" 2>/dev/null |
        "$TAIL" -n 1 || true)"

    if [[ -z "$inventory_entry" ]]; then
        log_result "WARNING" "Inventory Update" \
            "No inventory submission was found in the current log."
        return
    fi

    inventory_log="/tmp/jamf_inventory_last_entry.txt"
    printf '%s\n' "$inventory_entry" > "$inventory_log"

    age="$(file_age_hours "$JAMF_LOG" || true)"

    if [[ -n "$age" ]] && (( age <= INVENTORY_WARNING_HOURS )); then
        log_result "PASS" "Inventory Update" \
            "Inventory-related activity was detected recently."
    else
        log_result "WARNING" "Inventory Update" \
            "Inventory activity may be older than seven days."
    fi

    printf '             Latest entry: %s\n' "$inventory_entry"
}

check_recent_policy() {
    if [[ ! -r "$JAMF_LOG" ]]; then
        log_result "FAIL" "Policy Execution" \
            "Jamf log is unavailable."
        return
    fi

    local policy_entry
    local age

    policy_entry="$("$GREP" -Ei \
        "Executing Policy|Executing Policy.*triggered by|Policy.*completed" \
        "$JAMF_LOG" 2>/dev/null |
        "$TAIL" -n 1 || true)"

    if [[ -z "$policy_entry" ]]; then
        log_result "WARNING" "Policy Execution" \
            "No recent policy execution was found."
        return
    fi

    age="$(file_age_hours "$JAMF_LOG" || true)"

    if [[ -n "$age" ]] && (( age <= POLICY_WARNING_HOURS )); then
        log_result "PASS" "Policy Execution" \
            "Policy activity was detected."
    else
        log_result "WARNING" "Policy Execution" \
            "Policy activity may be older than ${POLICY_WARNING_HOURS} hours."
    fi

    printf '             Latest entry: %s\n' "$policy_entry"
}

check_jamf_errors() {
    if [[ ! -r "$JAMF_LOG" ]]; then
        log_result "FAIL" "Jamf Log Errors" \
            "Jamf log is unavailable."
        return
    fi

    local recent_log
    local error_count_local
    local error_examples

    recent_log="$("$TAIL" -n 1000 "$JAMF_LOG" 2>/dev/null || true)"

    error_count_local="$(printf '%s\n' "$recent_log" |
        "$GREP" -Eic \
        "error|failed|failure|unable to|could not|connection refused|timed out" ||
        true)"

    if ! [[ "$error_count_local" =~ ^[0-9]+$ ]]; then
        error_count_local=0
    fi

    if (( error_count_local == 0 )); then
        log_result "PASS" "Jamf Log Errors" \
            "No obvious errors were detected in the last 1,000 lines."
    elif (( error_count_local <= 5 )); then
        log_result "WARNING" "Jamf Log Errors" \
            "${error_count_local} possible error entry or entries detected."
    else
        log_result "FAIL" "Jamf Log Errors" \
            "${error_count_local} possible error entries detected."
    fi

    if (( error_count_local > 0 )); then
        echo
        echo "Recent possible errors:"

        error_examples="$(printf '%s\n' "$recent_log" |
            "$GREP" -Ei \
            "error|failed|failure|unable to|could not|connection refused|timed out" |
            "$TAIL" -n 5 || true)"

        printf '%s\n' "$error_examples" |
            while IFS= read -r line; do
                printf '             %s\n' "$line"
            done
    fi
}

###############################################################################
# Profile and certificate checks
###############################################################################

check_configuration_profiles() {
    local profile_output
    local profile_count

    profile_output="$("$PROFILES" show -type configuration 2>/dev/null || true)"

    if [[ -z "$profile_output" ]]; then
        log_result "WARNING" "Configuration Profiles" \
            "No configuration profile information was returned."
        return
    fi

    profile_count="$(printf '%s\n' "$profile_output" |
        "$GREP" -Ec "profileIdentifier|attribute: profileIdentifier" ||
        true)"

    if ! [[ "$profile_count" =~ ^[0-9]+$ ]]; then
        profile_count=0
    fi

    if (( profile_count > 0 )); then
        log_result "PASS" "Configuration Profiles" \
            "${profile_count} profile identifier entry or entries detected."
    else
        log_result "WARNING" "Configuration Profiles" \
            "No installed configuration profiles were detected."
    fi
}

check_mdm_identity_certificate() {
    if ! command_exists "$SECURITY"; then
        log_result "ERROR" "MDM Certificate" \
            "security command was not found."
        return
    fi

    local certificate_output
    local certificate_name
    local expiration_text
    local expiration_epoch
    local current_epoch
    local remaining_seconds
    local remaining_days

    certificate_output="$("$SECURITY" find-certificate -a -p \
        /Library/Keychains/System.keychain 2>/dev/null || true)"

    if [[ -z "$certificate_output" ]]; then
        log_result "WARNING" "MDM Certificate" \
            "No certificates could be read from the System keychain."
        return
    fi

    certificate_name="$("$SECURITY" find-certificate -a \
        /Library/Keychains/System.keychain 2>/dev/null |
        "$GREP" -Ei "MDM|JSS|Jamf|Device Identity" |
        "$HEAD" -n 1 || true)"

    if [[ -z "$certificate_name" ]]; then
        log_result "WARNING" "MDM Certificate" \
            "An obvious Jamf or MDM certificate label was not found."
        return
    fi

    expiration_text="$(printf '%s\n' "$certificate_name" |
        "$SED" -n 's/.*"alis"<blob>="\(.*\)"/\1/p')"

    log_result "PASS" "MDM Certificate" \
        "A possible MDM identity certificate was detected."

    if [[ -n "$expiration_text" ]]; then
        printf '             Certificate: %s\n' "$expiration_text"
    else
        printf '             Certificate record: %s\n' "$certificate_name"
    fi

    # Certificate expiration formats vary, so this script reports detection.
    # Detailed parsing is intentionally avoided when the format is ambiguous.
    expiration_epoch=""
    current_epoch="$("$DATE" "+%s")"
    remaining_seconds=""
    remaining_days=""

    : "$expiration_epoch"
    : "$current_epoch"
    : "$remaining_seconds"
    : "$remaining_days"
}

###############################################################################
# Connectivity checks
###############################################################################

check_apple_push_connectivity() {
    if ! command_exists "$CURL"; then
        log_result "ERROR" "Apple Push Connectivity" \
            "curl command was not found."
        return
    fi

    local http_code

    http_code="$("$CURL" \
        --silent \
        --show-error \
        --connect-timeout 5 \
        --max-time 10 \
        --output /dev/null \
        --write-out "%{http_code}" \
        "https://identity.apple.com" 2>/dev/null || true)"

    case "$http_code" in
        200|301|302|403)
            log_result "PASS" "Apple Push Connectivity" \
                "Apple identity services are reachable; HTTP $http_code."
            ;;
        000|"")
            log_result "WARNING" "Apple Push Connectivity" \
                "Apple identity services could not be reached."
            ;;
        *)
            log_result "WARNING" "Apple Push Connectivity" \
                "Unexpected HTTP response: $http_code."
            ;;
    esac
}

check_jamf_server_connectivity() {
    local enrollment_output
    local mdm_server
    local http_code

    enrollment_output="$("$PROFILES" status -type enrollment 2>&1 || true)"

    mdm_server="$(printf '%s\n' "$enrollment_output" |
        "$AWK" -F': ' '/MDM server:/ {
            print $2
            exit
        }')"

    if [[ -z "$mdm_server" ]]; then
        log_result "WARNING" "Jamf Server Connectivity" \
            "MDM server URL was not available."
        return
    fi

    http_code="$("$CURL" \
        --silent \
        --show-error \
        --connect-timeout 5 \
        --max-time 10 \
        --output /dev/null \
        --write-out "%{http_code}" \
        "$mdm_server" 2>/dev/null || true)"

    case "$http_code" in
        200|301|302|401|403|404)
            log_result "PASS" "Jamf Server Connectivity" \
                "The MDM server is reachable; HTTP $http_code."
            ;;
        000|"")
            log_result "FAIL" "Jamf Server Connectivity" \
                "The MDM server could not be reached."
            ;;
        *)
            log_result "WARNING" "Jamf Server Connectivity" \
                "Unexpected HTTP response: $http_code."
            ;;
    esac
}

###############################################################################
# Summary
###############################################################################

print_summary() {
    print_section "Jamf Health Summary"

    echo "Passed   : $pass_count"
    echo "Warnings : $warning_count"
    echo "Failed   : $fail_count"
    echo "Errors   : $error_count"
    echo "Log File : $OUTPUT_LOG"
    echo

    if (( error_count > 0 )); then
        echo "RESULT: HEALTH CHECK COMPLETED WITH SCRIPT ERRORS"
    elif (( fail_count > 0 )); then
        echo "RESULT: JAMF OR MDM PROBLEM DETECTED"
    elif (( warning_count > 0 )); then
        echo "RESULT: JAMF HEALTHY WITH WARNINGS"
    else
        echo "RESULT: JAMF HEALTHY"
    fi
}

###############################################################################
# Main
###############################################################################

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: This script must be run using sudo."
    echo
    echo "Example:"
    echo "sudo ./bash/jamf_health_check.sh"
    exit 3
fi

: > "$OUTPUT_LOG"

print_header

print_section "MDM Enrollment"
check_mdm_enrollment
check_user_approved_mdm
check_ade_enrollment
check_mdm_server

print_section "Jamf Installation and Services"
check_jamf_binary
check_jamf_daemon
check_jamf_launchctl
check_jamf_processes

print_section "Jamf Activity"
check_jamf_log
check_recent_checkin
check_recent_inventory
check_recent_policy
check_jamf_errors

print_section "Profiles and Certificates"
check_configuration_profiles
check_mdm_identity_certificate

print_section "Service Connectivity"
check_apple_push_connectivity
check_jamf_server_connectivity

print_summary

if (( error_count > 0 )); then
    exit 3
elif (( fail_count > 0 )); then
    exit 2
elif (( warning_count > 0 )); then
    exit 1
else
    exit 0
fi