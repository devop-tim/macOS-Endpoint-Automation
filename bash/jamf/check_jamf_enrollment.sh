#!/bin/bash

###############################################################################
# Script Name: check_jamf_enrollment.sh
#
# Description:
#   Checks the macOS MDM enrollment status and reports whether the Mac is:
#   - Enrolled in MDM
#   - Enrolled through Automated Device Enrollment
#   - User Approved
#   - Managed by a Jamf-related MDM server
#
# Exit Codes:
#   0 = MDM enrollment detected
#   1 = Not enrolled in MDM
#   2 = Unable to determine enrollment status
###############################################################################

set -u

readonly PROFILES="/usr/bin/profiles"
readonly JAMF="/usr/local/bin/jamf"

print_header() {
    echo "========================================"
    echo " Jamf and MDM Enrollment Check"
    echo "========================================"
}

print_header

if [[ ! -x "$PROFILES" ]]; then
    echo "ERROR: profiles command was not found."
    exit 2
fi

enrollment_output="$("$PROFILES" status -type enrollment 2>&1)"
command_result=$?

if [[ $command_result -ne 0 ]]; then
    echo "ERROR: Unable to retrieve enrollment status."
    echo "$enrollment_output"
    exit 2
fi

echo "$enrollment_output"
echo

mdm_enrolled="No"
ade_enrolled="Unknown"
user_approved="Unknown"
mdm_server="Unknown"

if echo "$enrollment_output" | grep -q "MDM enrollment: Yes"; then
    mdm_enrolled="Yes"
fi

if echo "$enrollment_output" | grep -Eq "Enrolled via (DEP|Automated Device Enrollment): Yes"; then
    ade_enrolled="Yes"
elif echo "$enrollment_output" | grep -Eq "Enrolled via (DEP|Automated Device Enrollment): No"; then
    ade_enrolled="No"
fi

if echo "$enrollment_output" | grep -q "User Approved"; then
    user_approved="Yes"
elif echo "$enrollment_output" | grep -q "MDM enrollment: Yes"; then
    user_approved="Not reported"
fi

server_line="$(echo "$enrollment_output" | grep -m1 "MDM server:" || true)"

if [[ -n "$server_line" ]]; then
    mdm_server="${server_line#MDM server: }"
fi

echo "Summary"
echo "----------------------------------------"
echo "MDM Enrolled       : $mdm_enrolled"
echo "ADE/DEP Enrolled   : $ade_enrolled"
echo "User Approved MDM  : $user_approved"
echo "MDM Server         : $mdm_server"

if [[ -x "$JAMF" ]]; then
    jamf_version="$("$JAMF" version 2>/dev/null || echo "Unable to determine")"
    echo "Jamf Binary        : Installed"
    echo "Jamf Version       : $jamf_version"
else
    echo "Jamf Binary        : Not installed"
fi

echo "----------------------------------------"

if [[ "$mdm_enrolled" == "Yes" ]]; then
    echo "PASS: The Mac is enrolled in MDM."
    exit 0
else
    echo "FAIL: The Mac is not enrolled in MDM."
    exit 1
fi