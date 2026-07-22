#!/bin/bash

###############################################################################
# Script Name: disk_space_monitor.sh
#
# Description:
#   Checks available disk space on the macOS startup volume.
#
# Thresholds:
#   Healthy  = More than 20% free
#   Warning  = 10% to 20% free
#   Critical = Less than 10% free
#
# Exit Codes:
#   0 = Healthy
#   1 = Warning
#   2 = Critical
#   3 = Unable to determine disk usage
###############################################################################

set -u

readonly DISK="/"
readonly WARNING_THRESHOLD=20
readonly CRITICAL_THRESHOLD=10
readonly LOG_FILE="/tmp/disk_space_monitor.log"

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

human_readable_kb() {
    local kilobytes="$1"

    awk -v kb="$kilobytes" '
        BEGIN {
            if (kb >= 1073741824) {
                printf "%.2f PB\n", kb / 1073741824
            } else if (kb >= 1048576) {
                printf "%.2f TB\n", kb / 1048576
            } else if (kb >= 1024) {
                printf "%.2f GB\n", kb / 1024
            } else {
                printf "%.2f MB\n", kb / 1024
            }
        }
    '
}

echo "===================================================="
echo "          macOS Disk Space Monitor"
echo "===================================================="

disk_data="$(df -k "$DISK" 2>/dev/null | awk 'NR==2 {print $2, $3, $4, $5}')"

if [[ -z "$disk_data" ]]; then
    log "ERROR" "Unable to retrieve disk usage information."
    exit 3
fi

read -r total_kb used_kb available_kb capacity <<< "$disk_data"

if [[ -z "${total_kb:-}" || -z "${used_kb:-}" || -z "${available_kb:-}" || -z "${capacity:-}" ]]; then
    log "ERROR" "Disk usage output was incomplete."
    exit 3
fi

capacity_percent="${capacity%\%}"

if ! [[ "$capacity_percent" =~ ^[0-9]+$ ]]; then
    log "ERROR" "Unable to parse disk capacity percentage."
    exit 3
fi

free_percent=$((100 - capacity_percent))

total_human="$(human_readable_kb "$total_kb")"
used_human="$(human_readable_kb "$used_kb")"
available_human="$(human_readable_kb "$available_kb")"

echo
echo "Disk Summary"
echo "------------"
echo "Volume          : $DISK"
echo "Total Space     : $total_human"
echo "Used Space      : $used_human"
echo "Available Space : $available_human"
echo "Used Percentage : ${capacity_percent}%"
echo "Free Percentage : ${free_percent}%"
echo

if (( free_percent < CRITICAL_THRESHOLD )); then
    log "CRITICAL" \
        "Disk space is critically low. Only ${free_percent}% remains available."
    exit 2

elif (( free_percent <= WARNING_THRESHOLD )); then
    log "WARNING" \
        "Disk space is running low. ${free_percent}% remains available."
    exit 1

else
    log "PASS" \
        "Disk space is healthy. ${free_percent}% remains available."
    exit 0
fi