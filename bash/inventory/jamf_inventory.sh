#!/bin/bash

###############################################################################
# Script Name: jamf_inventory.sh
#
# Description:
#   Runs a Jamf inventory update using `jamf recon`.
#   Verifies that the Jamf binary exists before execution and logs the result.
#
# Exit Codes:
#   0 = Inventory update completed successfully
#   1 = Jamf binary not found
#   2 = Inventory update failed
###############################################################################

set -u

readonly JAMF="/usr/local/bin/jamf"
readonly LOG_FILE="/tmp/jamf_inventory.log"

log() {
    local message="$1"
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$message" | tee -a "$LOG_FILE"
}

echo "========================================"
echo " Jamf Inventory Update"
echo "========================================"

if [[ ! -x "$JAMF" ]]; then
    log "ERROR: Jamf binary was not found at $JAMF."
    exit 1
fi

log "INFO: Jamf binary detected."
log "INFO: Starting inventory update."

inventory_output="$("$JAMF" recon 2>&1)"
command_result=$?

printf '%s\n' "$inventory_output" | tee -a "$LOG_FILE"

if [[ $command_result -eq 0 ]]; then
    log "PASS: Jamf inventory update completed successfully."
    exit 0
else
    log "FAIL: Jamf inventory update failed with exit code $command_result."
    exit 2
fi