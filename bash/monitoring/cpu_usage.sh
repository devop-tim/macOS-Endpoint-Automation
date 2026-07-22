#!/bin/bash

###############################################################################
# Script Name: cpu_usage.sh
#
# Description:
#   Reports CPU utilization and identifies the top CPU-consuming processes.
#
# Checks:
#   - CPU Usage
#   - System Load Average
#   - Top 10 CPU Processes
#
# Exit Codes:
#   0 = Healthy
#   1 = Warning
#   2 = Critical
###############################################################################

set -u

readonly WARNING_THRESHOLD=75
readonly CRITICAL_THRESHOLD=90
readonly LOG_FILE="/tmp/cpu_usage.log"

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

echo "===================================================="
echo "             macOS CPU Health Report"
echo "===================================================="

cpu_line=$(top -l 1 | grep "CPU usage")

echo
echo "CPU Summary"
echo "-----------"
echo "$cpu_line"

user_cpu=$(echo "$cpu_line" | awk -F'[:,%]' '{gsub(/ /,"",$2); print int($2)}')
system_cpu=$(echo "$cpu_line" | awk -F'[:,%]' '{gsub(/ /,"",$4); print int($4)}')

total_cpu=$((user_cpu + system_cpu))

echo
echo "Total CPU Utilization : ${total_cpu}%"

echo
echo "Load Average"
echo "------------"
uptime

echo
echo "Top 10 CPU Processes"
echo "--------------------"

ps -Ao pid,ppid,user,%cpu,%mem,comm \
    | sort -k4 -nr \
    | head -11

echo

if (( total_cpu >= CRITICAL_THRESHOLD )); then

    log "CRITICAL" \
        "CPU utilization is ${total_cpu}%."

    exit 2

elif (( total_cpu >= WARNING_THRESHOLD )); then

    log "WARNING" \
        "CPU utilization is ${total_cpu}%."

    exit 1

else

    log "PASS" \
        "CPU utilization is healthy at ${total_cpu}%."

    exit 0

fi