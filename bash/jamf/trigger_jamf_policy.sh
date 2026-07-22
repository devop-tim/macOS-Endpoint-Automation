#!/bin/bash

###############################################################################
# Script Name: trigger_jamf_policy.sh
#
# Description:
#   Runs Jamf policies using either:
#   - The default recurring check-in trigger
#   - A custom event trigger
#
# Usage:
#   sudo ./trigger_jamf_policy.sh
#   sudo ./trigger_jamf_policy.sh <custom_event>
#
# Examples:
#   sudo ./trigger_jamf_policy.sh
#   sudo ./trigger_jamf_policy.sh install-chrome
#
# Exit Codes:
#   0 = Policy completed successfully
#   1 = Jamf binary not found
#   2 = Script was not run as root
#   3 = Policy execution failed
###############################################################################

set -u

readonly JAMF="/usr/local/bin/jamf"
readonly LOG_FILE="/tmp/trigger_jamf_policy.log"

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

echo "========================================"
echo " Jamf Policy Trigger"
echo "========================================"

if [[ $EUID -ne 0 ]]; then
    log "ERROR" "This script must be run with sudo or as root."
    exit 2
fi

if [[ ! -x "$JAMF" ]]; then
    log "ERROR" "Jamf binary was not found at $JAMF."
    exit 1
fi

custom_event="${1:-}"

if [[ -n "$custom_event" ]]; then
    log "INFO" "Running Jamf policy with custom event: $custom_event"

    policy_output="$("$JAMF" policy -event "$custom_event" 2>&1)"
    command_result=$?
else
    log "INFO" "Running Jamf policies using the default recurring check-in trigger."

    policy_output="$("$JAMF" policy 2>&1)"
    command_result=$?
fi

printf '%s\n' "$policy_output" | tee -a "$LOG_FILE"

if [[ $command_result -eq 0 ]]; then
    log "PASS" "Jamf policy execution completed successfully."
    exit 0
else
    log "FAIL" "Jamf policy execution failed with exit code $command_result."
    exit 3
fi