#!/bin/bash

###############################################################################
# Script Name: network_diagnostics.sh
#
# Description:
#   Collects macOS network configuration and performs basic connectivity tests.
#
# Checks:
#   - Active network interface
#   - Local IP address
#   - Default gateway
#   - DNS servers
#   - Wi-Fi SSID and signal information
#   - Gateway connectivity
#   - Internet connectivity
#   - DNS resolution
#   - Routing table
#   - ARP table
#
# Exit Codes:
#   0 = Network diagnostics completed and internet connectivity detected
#   1 = Diagnostics completed but internet connectivity failed
#   2 = Unable to identify an active network interface
###############################################################################

set -u

readonly NETWORKSETUP="/usr/sbin/networksetup"
readonly IPCONFIG="/usr/sbin/ipconfig"
readonly ROUTE="/sbin/route"
readonly PING="/sbin/ping"
readonly SCUTIL="/usr/sbin/scutil"
readonly ARP="/usr/sbin/arp"
readonly NETSTAT="/usr/sbin/netstat"
readonly AIRPORT="/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
readonly LOG_FILE="/tmp/network_diagnostics.log"

log() {
    local message="$1"

    printf '%s %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$message" | tee -a "$LOG_FILE"
}

section() {
    echo
    echo "===================================================="
    echo "$1"
    echo "===================================================="
}

get_active_interface() {
    "$ROUTE" get default 2>/dev/null |
        awk '/interface:/{print $2; exit}'
}

get_default_gateway() {
    "$ROUTE" get default 2>/dev/null |
        awk '/gateway:/{print $2; exit}'
}

get_wifi_device() {
    "$NETWORKSETUP" -listallhardwareports 2>/dev/null |
        awk '
            /Hardware Port: (Wi-Fi|AirPort)/ {
                getline
                if ($1 == "Device:") {
                    print $2
                    exit
                }
            }
        '
}

echo "===================================================="
echo "          macOS Network Diagnostics"
echo "===================================================="

active_interface="$(get_active_interface)"

if [[ -z "$active_interface" ]]; then
    log "ERROR: Unable to identify an active network interface."
    exit 2
fi

local_ip="$("$IPCONFIG" getifaddr "$active_interface" 2>/dev/null || true)"
default_gateway="$(get_default_gateway)"
wifi_device="$(get_wifi_device)"

section "Basic Network Information"

echo "Active Interface : $active_interface"
echo "Local IP Address : ${local_ip:-Not assigned}"
echo "Default Gateway  : ${default_gateway:-Not found}"
echo "Wi-Fi Device     : ${wifi_device:-Not found}"

section "DNS Configuration"

dns_servers="$("$SCUTIL" --dns 2>/dev/null |
    awk '/nameserver\[[0-9]+\]/{print $3}' |
    awk '!seen[$0]++')"

if [[ -n "$dns_servers" ]]; then
    echo "$dns_servers"
else
    echo "No DNS servers detected."
fi

section "Wi-Fi Information"

if [[ -n "$wifi_device" && "$active_interface" == "$wifi_device" ]]; then
    ssid="$("$NETWORKSETUP" -getairportnetwork "$wifi_device" 2>/dev/null || true)"
    echo "${ssid:-SSID information unavailable.}"

    if [[ -x "$AIRPORT" ]]; then
        "$AIRPORT" -I 2>/dev/null || echo "Wi-Fi signal information unavailable."
    else
        echo "The airport diagnostic utility was not found."
    fi
else
    echo "The active connection does not appear to be Wi-Fi."
fi

section "Gateway Connectivity Test"

gateway_reachable="No"

if [[ -n "$default_gateway" ]]; then
    if "$PING" -c 3 -W 1000 "$default_gateway" >/dev/null 2>&1; then
        echo "PASS: Default gateway is reachable."
        gateway_reachable="Yes"
    else
        echo "FAIL: Default gateway is not reachable."
    fi
else
    echo "SKIPPED: No default gateway was detected."
fi

section "Internet Connectivity Test"

internet_reachable="No"

if "$PING" -c 3 -W 1000 8.8.8.8 >/dev/null 2>&1; then
    echo "PASS: Internet connectivity is available by IP address."
    internet_reachable="Yes"
else
    echo "FAIL: Unable to reach the internet by IP address."
fi

section "DNS Resolution Test"

dns_working="No"

if /usr/bin/dig +short apple.com 2>/dev/null | grep -q .; then
    echo "PASS: DNS resolution is working."
    dns_working="Yes"
else
    echo "FAIL: DNS resolution failed."
fi

section "Network Interpretation"

if [[ "$gateway_reachable" == "No" ]]; then
    echo "Possible issue: Local network, Wi-Fi, VLAN, DHCP, or default gateway."
elif [[ "$internet_reachable" == "No" ]]; then
    echo "Possible issue: Upstream routing, firewall, VPN, ISP, or internet outage."
elif [[ "$dns_working" == "No" ]]; then
    echo "Possible issue: DNS server configuration or DNS filtering."
else
    echo "Network connectivity and DNS resolution appear healthy."
fi

section "Routing Table"

"$NETSTAT" -rn 2>/dev/null || echo "Routing table unavailable."

section "ARP Table"

"$ARP" -a 2>/dev/null || echo "ARP table unavailable."

section "Diagnostic Summary"

echo "Active Interface     : $active_interface"
echo "Local IP Address     : ${local_ip:-Not assigned}"
echo "Default Gateway      : ${default_gateway:-Not found}"
echo "Gateway Reachable    : $gateway_reachable"
echo "Internet Reachable   : $internet_reachable"
echo "DNS Working          : $dns_working"
echo "Log File             : $LOG_FILE"

if [[ "$internet_reachable" == "Yes" && "$dns_working" == "Yes" ]]; then
    log "PASS: Network diagnostics completed successfully."
    exit 0
else
    log "FAIL: Network diagnostics detected a connectivity problem."
    exit 1
fi