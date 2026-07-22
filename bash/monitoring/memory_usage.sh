#!/bin/bash

###############################################################################
# Script Name: memory_usage.sh
#
# Description:
#   Reports macOS physical memory usage using vm_stat and sysctl.
#
# Status Thresholds:
#   Healthy  = Less than 75% used
#   Warning  = 75% to 89% used
#   Critical = 90% or more used
#
# Exit Codes:
#   0 = Healthy
#   1 = Warning
#   2 = Critical
#   3 = Unable to determine memory usage
###############################################################################

set -u

readonly WARNING_THRESHOLD=75
readonly CRITICAL_THRESHOLD=90
readonly LOG_FILE="/tmp/memory_usage.log"
readonly VM_STAT="/usr/bin/vm_stat"
readonly SYSCTL="/usr/sbin/sysctl"

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

bytes_to_gb() {
    local bytes="$1"

    awk -v value="$bytes" '
        BEGIN {
            printf "%.2f GB\n", value / 1073741824
        }
    '
}

echo "===================================================="
echo "          macOS Memory Usage Report"
echo "===================================================="

if [[ ! -x "$VM_STAT" ]]; then
    log "ERROR" "vm_stat was not found."
    exit 3
fi

if [[ ! -x "$SYSCTL" ]]; then
    log "ERROR" "sysctl was not found."
    exit 3
fi

total_memory_bytes="$("$SYSCTL" -n hw.memsize 2>/dev/null)"

if ! [[ "$total_memory_bytes" =~ ^[0-9]+$ ]]; then
    log "ERROR" "Unable to determine total physical memory."
    exit 3
fi

vm_output="$("$VM_STAT" 2>/dev/null)"

if [[ -z "$vm_output" ]]; then
    log "ERROR" "Unable to retrieve virtual memory statistics."
    exit 3
fi

page_size="$(printf '%s\n' "$vm_output" |
    awk '/page size of/ {
        gsub("[^0-9]", "", $8)
        print $8
        exit
    }')"

if ! [[ "$page_size" =~ ^[0-9]+$ ]]; then
    log "ERROR" "Unable to determine memory page size."
    exit 3
fi

get_page_count() {
    local label="$1"

    printf '%s\n' "$vm_output" |
        awk -v target="$label" '
            index($0, target) == 1 {
                gsub("[^0-9]", "", $0)
                print $0
                exit
            }
        '
}

pages_free="$(get_page_count "Pages free")"
pages_inactive="$(get_page_count "Pages inactive")"
pages_speculative="$(get_page_count "Pages speculative")"
pages_purgeable="$(get_page_count "Pages purgeable")"
pages_wired="$(get_page_count "Pages wired down")"
pages_compressed="$(get_page_count "Pages occupied by compressor")"
pages_active="$(get_page_count "Pages active")"

pages_free="${pages_free:-0}"
pages_inactive="${pages_inactive:-0}"
pages_speculative="${pages_speculative:-0}"
pages_purgeable="${pages_purgeable:-0}"
pages_wired="${pages_wired:-0}"
pages_compressed="${pages_compressed:-0}"
pages_active="${pages_active:-0}"

available_pages=$(
    (
        pages_free +
        pages_inactive +
        pages_speculative +
        pages_purgeable
    )
)

available_memory_bytes=$((available_pages * page_size))

if (( available_memory_bytes > total_memory_bytes )); then
    available_memory_bytes="$total_memory_bytes"
fi

used_memory_bytes=$((total_memory_bytes - available_memory_bytes))

used_percent=$(
    awk -v used="$used_memory_bytes" -v total="$total_memory_bytes" '
        BEGIN {
            if (total == 0) {
                print 0
            } else {
                printf "%.0f\n", (used / total) * 100
            }
        }
    '
)

free_percent=$((100 - used_percent))

total_memory_human="$(bytes_to_gb "$total_memory_bytes")"
used_memory_human="$(bytes_to_gb "$used_memory_bytes")"
available_memory_human="$(bytes_to_gb "$available_memory_bytes")"
wired_memory_human="$(bytes_to_gb $((pages_wired * page_size)))"
compressed_memory_human="$(bytes_to_gb $((pages_compressed * page_size)))"
active_memory_human="$(bytes_to_gb $((pages_active * page_size)))"

echo
echo "Memory Summary"
echo "--------------"
echo "Total Memory      : $total_memory_human"
echo "Used Memory       : $used_memory_human"
echo "Available Memory  : $available_memory_human"
echo "Active Memory     : $active_memory_human"
echo "Wired Memory      : $wired_memory_human"
echo "Compressed Memory : $compressed_memory_human"
echo "Used Percentage   : ${used_percent}%"
echo "Free Percentage   : ${free_percent}%"
echo

echo "Memory Pressure"
echo "---------------"

if /usr/bin/memory_pressure >/dev/null 2>&1; then
    /usr/bin/memory_pressure 2>/dev/null |
        awk '
            /System-wide memory free percentage:/ {
                print
            }
        '
else
    echo "memory_pressure command is unavailable."
fi

echo

if (( used_percent >= CRITICAL_THRESHOLD )); then
    log "CRITICAL" \
        "Memory usage is critical at ${used_percent}%."
    exit 2

elif (( used_percent >= WARNING_THRESHOLD )); then
    log "WARNING" \
        "Memory usage is elevated at ${used_percent}%."
    exit 1

else
    log "PASS" \
        "Memory usage is healthy at ${used_percent}%."
    exit 0
fi