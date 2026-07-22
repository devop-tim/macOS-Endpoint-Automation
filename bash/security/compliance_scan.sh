#!/bin/bash

###############################################################################
# Script Name: compliance_scan.sh
#
# Description:
#   Performs a macOS endpoint compliance assessment.
#
# Checks:
#   - FileVault
#   - Application Firewall
#   - System Integrity Protection
#   - Gatekeeper
#   - MDM enrollment
#   - Automated Device Enrollment
#   - Jamf binary
#   - Disk space
#   - macOS version
#   - Screen-lock configuration
#   - Automatic login
#   - Guest account
#   - CrowdStrike installation
#   - Microsoft Defender installation
#
# Usage:
#   sudo ./compliance_scan.sh
#
# Exit Codes:
#   0 = All required checks passed
#   1 = One or more warnings were detected
#   2 = One or more required checks failed
#   3 = Script error
###############################################################################

set -u

readonly FDESETUP="/usr/bin/fdesetup"
readonly FIREWALL="/usr/libexec/ApplicationFirewall/socketfilterfw"
readonly CSRUTIL="/usr/bin/csrutil"
readonly SPCTL="/usr/sbin/spctl"
readonly PROFILES="/usr/bin/profiles"
readonly JAMF="/usr/local/bin/jamf"
readonly SW_VERS="/usr/bin/sw_vers"
readonly DEFAULTS="/usr/bin/defaults"
readonly DSCL="/usr/bin/dscl"
readonly DISK="/"
readonly MINIMUM_FREE_PERCENT=15
readonly LOG_FILE="/tmp/compliance_scan.log"

pass_count=0
warning_count=0
fail_count=0
error_count=0

print_header() {
    echo "=============================================================="
    echo "              macOS Endpoint Compliance Scan"
    echo "=============================================================="
}

print_section() {
    echo
    echo "$1"
    echo "--------------------------------------------------------------"
}

log_result() {
    local status="$1"
    local check_name="$2"
    local details="$3"

    printf '%-9s %-28s %s\n' \
        "[$status]" \
        "$check_name" \
        "$details"

    printf '%s [%s] %s - %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$status" \
        "$check_name" \
        "$details" >> "$LOG_FILE"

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

check_filevault() {
    if ! command_exists "$FDESETUP"; then
        log_result "ERROR" "FileVault" "fdesetup was not found."
        return
    fi

    local output
    output="$("$FDESETUP" status 2>&1)"

    case "$output" in
        *"FileVault is On"*)
            log_result "PASS" "FileVault" "Encryption is enabled."
            ;;
        *"Encryption in progress"*)
            log_result "WARNING" "FileVault" "Encryption is currently in progress."
            ;;
        *"FileVault is Off"*)
            log_result "FAIL" "FileVault" "Encryption is disabled."
            ;;
        *)
            log_result "ERROR" "FileVault" "Unable to determine status: $output"
            ;;
    esac
}

check_firewall() {
    if ! command_exists "$FIREWALL"; then
        log_result "ERROR" "Application Firewall" "Firewall utility was not found."
        return
    fi

    local output
    output="$("$FIREWALL" --getglobalstate 2>&1)"

    if echo "$output" | grep -qi "enabled"; then
        log_result "PASS" "Application Firewall" "Firewall is enabled."
    elif echo "$output" | grep -qi "disabled"; then
        log_result "FAIL" "Application Firewall" "Firewall is disabled."
    else
        log_result "ERROR" "Application Firewall" "Unable to determine status."
    fi
}

check_sip() {
    if ! command_exists "$CSRUTIL"; then
        log_result "ERROR" "SIP" "csrutil was not found."
        return
    fi

    local output
    output="$("$CSRUTIL" status 2>&1)"

    if echo "$output" | grep -qi "enabled"; then
        log_result "PASS" "SIP" "System Integrity Protection is enabled."
    elif echo "$output" | grep -qi "disabled"; then
        log_result "FAIL" "SIP" "System Integrity Protection is disabled."
    else
        log_result "ERROR" "SIP" "Unable to determine status."
    fi
}

check_gatekeeper() {
    if ! command_exists "$SPCTL"; then
        log_result "ERROR" "Gatekeeper" "spctl was not found."
        return
    fi

    local output
    output="$("$SPCTL" --status 2>&1)"

    if echo "$output" | grep -qi "assessments enabled"; then
        log_result "PASS" "Gatekeeper" "Application assessments are enabled."
    elif echo "$output" | grep -qi "assessments disabled"; then
        log_result "FAIL" "Gatekeeper" "Application assessments are disabled."
    else
        log_result "ERROR" "Gatekeeper" "Unable to determine status."
    fi
}

check_mdm() {
    if ! command_exists "$PROFILES"; then
        log_result "ERROR" "MDM Enrollment" "profiles command was not found."
        return
    fi

    local output
    output="$("$PROFILES" status -type enrollment 2>&1)"

    if echo "$output" | grep -q "MDM enrollment: Yes"; then
        log_result "PASS" "MDM Enrollment" "The Mac is enrolled in MDM."
    else
        log_result "FAIL" "MDM Enrollment" "The Mac is not enrolled in MDM."
    fi

    if echo "$output" | grep -Eq "Enrolled via (DEP|Automated Device Enrollment): Yes"; then
        log_result "PASS" "ADE Enrollment" "Automated Device Enrollment is active."
    elif echo "$output" | grep -Eq "Enrolled via (DEP|Automated Device Enrollment): No"; then
        log_result "WARNING" "ADE Enrollment" "The Mac was not enrolled through ADE."
    else
        log_result "WARNING" "ADE Enrollment" "ADE status was not reported."
    fi
}

check_jamf() {
    if [[ -x "$JAMF" ]]; then
        local version
        version="$("$JAMF" version 2>/dev/null || true)"

        if [[ -n "$version" ]]; then
            log_result "PASS" "Jamf Binary" "Installed: $version"
        else
            log_result "WARNING" "Jamf Binary" "Installed, but version could not be read."
        fi
    else
        log_result "WARNING" "Jamf Binary" "Jamf binary is not installed."
    fi
}

check_disk_space() {
    local capacity
    local capacity_percent
    local free_percent

    capacity="$(df -k "$DISK" 2>/dev/null | awk 'NR==2 {print $5}')"

    if [[ -z "$capacity" ]]; then
        log_result "ERROR" "Disk Space" "Unable to read disk usage."
        return
    fi

    capacity_percent="${capacity%\%}"

    if ! [[ "$capacity_percent" =~ ^[0-9]+$ ]]; then
        log_result "ERROR" "Disk Space" "Unable to parse disk usage."
        return
    fi

    free_percent=$((100 - capacity_percent))

    if (( free_percent >= MINIMUM_FREE_PERCENT )); then
        log_result "PASS" "Disk Space" "${free_percent}% free."
    elif (( free_percent >= 10 )); then
        log_result "WARNING" "Disk Space" "Only ${free_percent}% free."
    else
        log_result "FAIL" "Disk Space" "Critically low: ${free_percent}% free."
    fi
}

check_macos_version() {
    if ! command_exists "$SW_VERS"; then
        log_result "ERROR" "macOS Version" "sw_vers was not found."
        return
    fi

    local version
    local build

    version="$("$SW_VERS" -productVersion 2>/dev/null || true)"
    build="$("$SW_VERS" -buildVersion 2>/dev/null || true)"

    if [[ -n "$version" ]]; then
        log_result "PASS" "macOS Version" "$version, build $build"
    else
        log_result "ERROR" "macOS Version" "Unable to determine version."
    fi
}

check_screen_lock() {
    local ask_for_password
    local delay

    ask_for_password="$("$DEFAULTS" read com.apple.screensaver askForPassword 2>/dev/null || true)"
    delay="$("$DEFAULTS" read com.apple.screensaver askForPasswordDelay 2>/dev/null || true)"

    if [[ "$ask_for_password" == "1" ]]; then
        if [[ -z "$delay" ]]; then
            log_result "PASS" "Screen Lock" "Password is required after screen saver."
        elif [[ "$delay" =~ ^[0-9]+$ ]] && (( delay <= 300 )); then
            log_result "PASS" "Screen Lock" "Password delay is ${delay} second(s)."
        else
            log_result "WARNING" "Screen Lock" "Password delay exceeds five minutes."
        fi
    else
        log_result "WARNING" "Screen Lock" "Password requirement was not detected."
    fi
}

check_automatic_login() {
    local automatic_login

    automatic_login="$("$DEFAULTS" read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || true)"

    if [[ -z "$automatic_login" ]]; then
        log_result "PASS" "Automatic Login" "Automatic login is disabled."
    else
        log_result "FAIL" "Automatic Login" "Enabled for user: $automatic_login"
    fi
}

check_guest_account() {
    local guest_enabled

    guest_enabled="$("$DEFAULTS" read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || true)"

    if [[ "$guest_enabled" == "1" ]]; then
        log_result "WARNING" "Guest Account" "Guest login appears to be enabled."
    else
        log_result "PASS" "Guest Account" "Guest login is disabled or unavailable."
    fi
}

check_crowdstrike() {
    if [[ -d "/Applications/Falcon.app" ]] ||
       [[ -d "/Library/CS/falcond" ]] ||
       [[ -f "/Library/LaunchDaemons/com.crowdstrike.falcond.plist" ]]; then
        log_result "PASS" "CrowdStrike" "CrowdStrike components were detected."
    else
        log_result "WARNING" "CrowdStrike" "CrowdStrike was not detected."
    fi
}

check_defender() {
    if [[ -d "/Applications/Microsoft Defender.app" ]] ||
       [[ -x "/usr/local/bin/mdatp" ]] ||
       [[ -f "/Library/LaunchDaemons/com.microsoft.fresno.plist" ]]; then
        log_result "PASS" "Microsoft Defender" "Defender components were detected."
    else
        log_result "WARNING" "Microsoft Defender" "Defender was not detected."
    fi
}

print_summary() {
    print_section "Compliance Summary"

    echo "Passed   : $pass_count"
    echo "Warnings : $warning_count"
    echo "Failed   : $fail_count"
    echo "Errors   : $error_count"
    echo "Log File : $LOG_FILE"
    echo

    if (( error_count > 0 )); then
        echo "RESULT: Scan completed with script or command errors."
    elif (( fail_count > 0 )); then
        echo "RESULT: NON-COMPLIANT"
    elif (( warning_count > 0 )); then
        echo "RESULT: COMPLIANT WITH WARNINGS"
    else
        echo "RESULT: COMPLIANT"
    fi
}

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run this script using sudo."
    echo
    echo "Example:"
    echo "sudo ./bash/compliance_scan.sh"
    exit 3
fi

: > "$LOG_FILE"

print_header

print_section "Security Controls"
check_filevault
check_firewall
check_sip
check_gatekeeper

print_section "Device Management"
check_mdm
check_jamf

print_section "System Health"
check_disk_space
check_macos_version

print_section "Account and Login Security"
check_screen_lock
check_automatic_login
check_guest_account

print_section "Endpoint Security Tools"
check_crowdstrike
check_defender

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