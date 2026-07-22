#!/bin/bash

###############################################################################
# Script Name: check_jamf_binary.sh
#
# Description:
#   Verifies whether the Jamf binary is installed on the Mac.
#   If installed, displays the installed version.
#
# Exit Codes:
#   0 = Jamf binary installed
#   1 = Jamf binary missing
###############################################################################

set -u

readonly JAMF="/usr/local/bin/jamf"

echo "========================================"
echo " Jamf Binary Verification"
echo "========================================"

# Check if Jamf binary exists
if [[ -x "$JAMF" ]]; then

    version=$("$JAMF" version)

    echo "Status : INSTALLED"
    echo "Path   : $JAMF"
    echo "Version: $version"

    exit 0

else

    echo "Status : NOT INSTALLED"
    echo "Jamf binary was not found."

    exit 1

fi