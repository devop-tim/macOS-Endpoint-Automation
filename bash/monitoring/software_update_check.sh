#!/bin/bash

###############################################################################
# Script Name: software_update_check.sh
#
# Description:
#   Checks for available macOS software updates.
#   Optionally installs all available updates.
#
# Usage:
#   ./software_update_check.sh
#   sudo ./software_update_check.sh --install
#
# Exit Codes:
#   0 = No updates available or updates installed successfully
#   1 = Updates available
#   2 = Installation failed
###############################################################################

set -u

readonly SOFTWAREUPDATE="/usr/sbin/softwareupdate"
readonly SW_VERS="/usr/bin/sw_vers"
readonly LOG_FILE="/tmp/software_update_check.log"

INSTALL_UPDATES=false

if [[ "${1:-}" == "--install" ]]; then
    INSTALL_UPDATES=true
fi

log() {
    local level="$1"
    local message="$2"

    printf '%s [%s] %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$level" \
        "$message" | tee -a "$LOG_FILE"
}

echo "===================================================="
echo "          macOS Software Update Check"
echo "===================================================="

echo
echo "Current macOS Version"
echo "---------------------"
echo "Product Name    : $($SW_VERS -productName)"
echo "Product Version : $($SW_VERS -productVersion)"
echo "Build Version   : $($SW_VERS -buildVersion)"
echo

log "INFO" "Checking for available software updates..."

update_output="$($SOFTWAREUPDATE --list 2>&1)"

echo "$update_output"
echo

if echo "$update_output" | grep -q "No new software available."; then
    log "PASS" "No software updates are available."
    exit 0
fi

if echo "$update_output" | grep -q "\*"; then
    log "WARNING" "Software updates are available."

    restart_required="No"

    if echo "$update_output" | grep -qi "restart"; then
        restart_required="Yes"
    fi

    echo
    echo "Summary"
    echo "-------"
    echo "Updates Available : Yes"
    echo "Restart Required  : $restart_required"
    echo

    if [[ "$INSTALL_UPDATES" == true ]]; then

        log "INFO" "Installing all available updates..."

        install_output="$($SOFTWAREUPDATE --install --all 2>&1)"
        install_result=$?

        echo "$install_output"

        if [[ $install_result -eq 0 ]]; then
            log "PASS" "Software updates installed successfully."
            exit 0
        else
            log "FAIL" "Software update installation failed."
            exit 2
        fi
    fi

    exit 1
fi

log "PASS" "Software update check completed."
exit 0