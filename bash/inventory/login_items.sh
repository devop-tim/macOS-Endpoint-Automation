#!/bin/bash

###############################################################################
# Script Name: login_items.sh
#
# Description:
#   Audits common macOS persistence mechanisms.
#
# Checks:
#   - Login Items
#   - System LaunchAgents
#   - User LaunchAgents
#   - System LaunchDaemons
#   - Running launchd services
#   - Recently modified persistence files
#   - Writable LaunchDaemons (security risk)
#
# Exit Codes:
#   0 = Audit completed successfully
###############################################################################

set -u

readonly LAUNCHCTL="/bin/launchctl"
readonly FIND="/usr/bin/find"

echo "===================================================="
echo "        macOS Persistence Audit"
echo "===================================================="

####################################################
# Login Items
####################################################

echo
echo "Login Items"
echo "-----------"

osascript <<EOF 2>/dev/null
tell application "System Events"
    get the name of every login item
end tell
EOF

####################################################
# User LaunchAgents
####################################################

echo
echo "User LaunchAgents"
echo "-----------------"

if [[ -d "$HOME/Library/LaunchAgents" ]]; then
    ls -lh "$HOME/Library/LaunchAgents"
else
    echo "No user LaunchAgents directory found."
fi

####################################################
# System LaunchAgents
####################################################

echo
echo "System LaunchAgents"
echo "-------------------"

if [[ -d "/Library/LaunchAgents" ]]; then
    ls -lh /Library/LaunchAgents
else
    echo "No system LaunchAgents found."
fi

####################################################
# System LaunchDaemons
####################################################

echo
echo "System LaunchDaemons"
echo "--------------------"

if [[ -d "/Library/LaunchDaemons" ]]; then
    ls -lh /Library/LaunchDaemons
else
    echo "No LaunchDaemons found."
fi

####################################################
# Running launchd Services
####################################################

echo
echo "Running launchd Services"
echo "------------------------"

"$LAUNCHCTL" list

####################################################
# Recently Modified Persistence Files
####################################################

echo
echo "Modified in Last 30 Days"
echo "------------------------"

"$FIND" \
    /Library/LaunchAgents \
    /Library/LaunchDaemons \
    "$HOME/Library/LaunchAgents" \
    -type f \
    -mtime -30 \
    2>/dev/null

####################################################
# Writable LaunchDaemons
####################################################

echo
echo "Checking for Writable LaunchDaemons"
echo "-----------------------------------"

find /Library/LaunchDaemons \
    -type f \
    -perm -002 \
    2>/dev/null

####################################################
# Summary
####################################################

echo
echo "===================================================="
echo "Persistence audit completed."
echo "===================================================="

exit 0