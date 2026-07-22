#!/bin/bash

###############################################################################
# Script Name: collect_system_info.sh
#
# Description:
#   Collects macOS hardware, operating system, security, management, and
#   networking information for troubleshooting and inventory purposes.
#
# Exit Codes:
#   0 = Information collected successfully
#   1 = Information collected with one or more unavailable values
###############################################################################

set -u

readonly SYSTEM_PROFILER="/usr/sbin/system_profiler"
readonly SYSCTL="/usr/sbin/sysctl"
readonly SW_VERS="/usr/bin/sw_vers"
readonly FDESETUP="/usr/bin/fdesetup"
readonly CSRUTIL="/usr/bin/csrutil"
readonly PROFILES="/usr/bin/profiles"
readonly NETWORKSETUP="/usr/sbin/networksetup"
readonly IPCONFIG="/usr/sbin/ipconfig"
readonly ROUTE="/sbin/route"
readonly PMSET="/usr/bin/pmset"
readonly JAMF="/usr/local/bin/jamf"
readonly FIREWALL="/usr/libexec/ApplicationFirewall/socketfilterfw"
readonly LOG_FILE="/tmp/collect_system_info.log"

missing_values=0

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

section() {
    echo
    echo "===================================================="
    echo "$1"
    echo "===================================================="
}

get_value_or_unknown() {
    local value="$1"

    if [[ -n "$value" ]]; then
        printf '%s\n' "$value"
    else
        printf '%s\n' "Unknown"
        missing_values=$((missing_values + 1))
    fi
}

bytes_to_gb() {
    local bytes="$1"

    awk -v value="$bytes" '
        BEGIN {
            printf "%.2f GB\n", value / 1073741824
        }
    '
}

get_active_interface() {
    "$ROUTE" get default 2>/dev/null |
        awk '/interface:/{print $2; exit}'
}

get_wifi_device() {
    "$NETWORKSETUP" -listallhardwareports 2>/dev/null |
        awk '
            /Hardware Port: (Wi-Fi|AirPort)/ {
                getline
                if ($1 == "Device:") {
                    print $2
                    exit
                }
            }
        '
}

echo "===================================================="
echo "       macOS System Information Collection"
echo "===================================================="

section "User and Host Information"

logged_in_user="$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)"
computer_name="$("$SCUTIL" --get ComputerName 2>/dev/null || true)"
host_name="$("$SCUTIL" --get HostName 2>/dev/null || true)"
local_host_name="$("$SCUTIL" --get LocalHostName 2>/dev/null || true)"

echo "Logged-in User  : $(get_value_or_unknown "$logged_in_user")"
echo "Computer Name   : $(get_value_or_unknown "$computer_name")"
echo "Host Name       : $(get_value_or_unknown "$host_name")"
echo "Local Host Name : $(get_value_or_unknown "$local_host_name")"

section "Operating System"

product_name="$("$SW_VERS" -productName 2>/dev/null || true)"
product_version="$("$SW_VERS" -productVersion 2>/dev/null || true)"
build_version="$("$SW_VERS" -buildVersion 2>/dev/null || true)"
uptime_value="$(/usr/bin/uptime 2>/dev/null || true)"

echo "Product Name    : $(get_value_or_unknown "$product_name")"
echo "Product Version : $(get_value_or_unknown "$product_version")"
echo "Build Version   : $(get_value_or_unknown "$build_version")"
echo "Uptime          : $(get_value_or_unknown "$uptime_value")"

section "Hardware"

model_name="$("$SYSTEM_PROFILER" SPHardwareDataType 2>/dev/null |
    awk -F': ' '/Model Name/{print $2; exit}')"

model_identifier="$("$SYSTEM_PROFILER" SPHardwareDataType 2>/dev/null |
    awk -F': ' '/Model Identifier/{print $2; exit}')"

serial_number="$("$SYSTEM_PROFILER" SPHardwareDataType 2>/dev/null |
    awk -F': ' '/Serial Number/{print $2; exit}')"

chip_name="$("$SYSTEM_PROFILER" SPHardwareDataType 2>/dev/null |
    awk -F': ' '/Chip/{print $2; exit}')"

processor_name="$("$SYSCTL" -n machdep.cpu.brand_string 2>/dev/null || true)"

architecture="$(/usr/bin/uname -m 2>/dev/null || true)"

memory_bytes="$("$SYSCTL" -n hw.memsize 2>/dev/null || true)"

if [[ "$memory_bytes" =~ ^[0-9]+$ ]]; then
    memory_human="$(bytes_to_gb "$memory_bytes")"
else
    memory_human="Unknown"
    missing_values=$((missing_values + 1))
fi

echo "Model Name       : $(get_value_or_unknown "$model_name")"
echo "Model Identifier : $(get_value_or_unknown "$model_identifier")"
echo "Serial Number    : $(get_value_or_unknown "$serial_number")"
echo "Architecture     : $(get_value_or_unknown "$architecture")"
echo "Chip             : $(get_value_or_unknown "${chip_name:-$processor_name}")"
echo "Physical Memory  : $memory_human"

section "Storage"

disk_output="$(df -h / 2>/dev/null | awk 'NR==2 {print $2, $3, $4, $5}')"

if [[ -n "$disk_output" ]]; then
    read -r total_space used_space available_space capacity <<< "$disk_output"

    echo "Startup Volume   : /"
    echo "Total Space      : $total_space"
    echo "Used Space       : $used_space"
    echo "Available Space  : $available_space"
    echo "Used Percentage  : $capacity"
else
    echo "Storage information unavailable."
    missing_values=$((missing_values + 1))
fi

section "Security Status"

filevault_status="$("$FDESETUP" status 2>/dev/null || true)"
sip_status="$("$CSRUTIL" status 2>/dev/null || true)"
firewall_status="$("$FIREWALL" --getglobalstate 2>/dev/null || true)"

echo "FileVault : $(get_value_or_unknown "$filevault_status")"
echo "SIP       : $(get_value_or_unknown "$sip_status")"
echo "Firewall  : $(get_value_or_unknown "$firewall_status")"

section "MDM and Jamf Management"

enrollment_status="$("$PROFILES" status -type enrollment 2>/dev/null || true)"

if [[ -n "$enrollment_status" ]]; then
    echo "$enrollment_status"
else
    echo "MDM enrollment status unavailable."
    missing_values=$((missing_values + 1))
fi

echo

if [[ -x "$JAMF" ]]; then
    jamf_version="$("$JAMF" version 2>/dev/null || true)"
    echo "Jamf Binary  : Installed"
    echo "Jamf Version : $(get_value_or_unknown "$jamf_version")"
else
    echo "Jamf Binary  : Not installed"
fi

section "Network Information"

active_interface="$(get_active_interface)"
wifi_device="$(get_wifi_device)"

if [[ -n "$active_interface" ]]; then
    ip_address="$("$IPCONFIG" getifaddr "$active_interface" 2>/dev/null || true)"
    default_gateway="$("$ROUTE" get default 2>/dev/null |
        awk '/gateway:/{print $2; exit}')"

    echo "Active Interface : $active_interface"
    echo "IP Address       : $(get_value_or_unknown "$ip_address")"
    echo "Default Gateway  : $(get_value_or_unknown "$default_gateway")"
else
    echo "Active network interface unavailable."
    missing_values=$((missing_values + 1))
fi

if [[ -n "$wifi_device" ]]; then
    wifi_status="$("$NETWORKSETUP" -getairportnetwork "$wifi_device" 2>/dev/null || true)"
    echo "Wi-Fi Device     : $wifi_device"
    echo "Wi-Fi Network    : $(get_value_or_unknown "$wifi_status")"
else
    echo "Wi-Fi Device     : Not detected"
fi

section "Battery Information"

battery_status="$("$PMSET" -g batt 2>/dev/null || true)"

if [[ -n "$battery_status" ]]; then
    echo "$battery_status"
else
    echo "Battery information unavailable or device is a desktop Mac."
fi

section "Collection Summary"

echo "Log File         : $LOG_FILE"
echo "Unavailable Data : $missing_values item(s)"

if (( missing_values > 0 )); then
    log "WARNING" \
        "System information collection completed with $missing_values unavailable value(s)."
    exit 1
else
    log "PASS" "System information collection completed successfully."
    exit 0
fi