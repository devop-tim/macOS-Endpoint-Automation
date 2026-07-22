#!/bin/bash

# check_filevault.sh
# Checks whether FileVault is enabled on a macOS device.
# Exit codes:
#   0 = FileVault is enabled
#   1 = FileVault is disabled
#   2 = Unable to determine FileVault status

set -u

readonly FDESETUP="/usr/bin/fdesetup"

log() {
    printf '%s\n' "$1"
}

if [[ ! -x "$FDESETUP" ]]; then
    log "ERROR: fdesetup command was not found."
    exit 2
fi

filevault_status="$("$FDESETUP" status 2>&1)"
command_result=$?

if [[ $command_result -ne 0 ]]; then
    log "ERROR: Unable to determine FileVault status."
    log "$filevault_status"
    exit 2
fi

case "$filevault_status" in
    *"FileVault is On"*)
        log "PASS: FileVault is enabled."
        exit 0
        ;;
    *"FileVault is Off"*)
        log "FAIL: FileVault is disabled."
        exit 1
        ;;
    *"Encryption in progress"*)
        log "WARNING: FileVault encryption is currently in progress."
        log "$filevault_status"
        exit 1
        ;;
    *"Decryption in progress"*)
        log "WARNING: FileVault decryption is currently in progress."
        log "$filevault_status"
        exit 1
        ;;
    *)
        log "ERROR: Unexpected FileVault status."
        log "$filevault_status"
        exit 2
        ;;
esac