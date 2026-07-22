#!/bin/bash

###############################################################################
# Script Name: system_health.sh
#
# Description:
#   Performs a basic macOS health assessment.
#
# Checks:
#   - macOS Version
#   - Uptime
#   - CPU Usage
#   - Memory Usage
#   - Disk Usage
#   - Battery Status (Laptop)
#   - FileVault Status
#   - Firewall Status
#
# Exit Codes:
#   0 = Health check completed
###############################################################################

echo "===================================================="
echo "          macOS System Health Report"
echo "===================================================="

############################
# macOS Version
############################

echo
echo "Operating System"
echo "----------------"
sw_vers

############################
# Uptime
############################

echo
echo "System Uptime"
echo "-------------"
uptime

############################
# CPU Usage
############################

echo
echo "CPU Usage"
echo "---------"

top -l 1 | grep "CPU usage"

############################
# Memory
############################

echo
echo "Memory Usage"
echo "------------"

vm_stat

############################
# Disk
############################

echo
echo "Disk Usage"
echo "----------"

df -h /

############################
# Battery
############################

echo
echo "Battery"
echo "-------"

if command -v pmset >/dev/null 2>&1; then
    pmset -g batt
else
    echo "Battery information unavailable."
fi

############################
# FileVault
############################

echo
echo "FileVault"
echo "----------"

fdesetup status

############################
# Firewall
############################

echo
echo "Firewall"
echo "----------"

sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate

echo
echo "===================================================="
echo "System health check completed successfully."
echo "===================================================="

exit 0