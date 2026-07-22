#!/bin/bash

###############################################################################
# Script Name: dns_diagnostics.sh
#
# Description:
#   Performs DNS troubleshooting on macOS.
#
# Checks:
#   - Configured DNS servers
#   - Forward lookup
#   - Reverse lookup
#   - Response time
#   - Reachability
#   - DNS cache information
#
# Exit Codes:
#   0 = DNS healthy
#   1 = DNS problems detected
###############################################################################

set -u

readonly SCUTIL="/usr/sbin/scutil"
readonly DIG="/usr/bin/dig"
readonly NSLOOKUP="/usr/bin/nslookup"
readonly PING="/sbin/ping"
readonly LOG="/tmp/dns_diagnostics.log"

PASS=0
FAIL=0

log() {

    printf "%s\n" "$1"

    printf "%s %s\n" \
        "$(date '+%Y-%m-%d %H:%M:%S')" \
        "$1" >> "$LOG"
}

echo "===================================================="
echo "            macOS DNS Diagnostics"
echo "===================================================="

echo > "$LOG"

###########################################################
echo
echo "Configured DNS Servers"
echo "----------------------"

DNS_SERVERS=$(
"$SCUTIL" --dns |
awk '/nameserver\[[0-9]+\]/{print $3}' |
sort -u
)

if [[ -z "$DNS_SERVERS" ]]; then

    log "[FAIL] No DNS servers configured."
    ((FAIL++))

else

    echo "$DNS_SERVERS"

    ((PASS++))

fi

###########################################################

echo
echo "Testing DNS Server Reachability"
echo "-------------------------------"

for server in $DNS_SERVERS
do

    if "$PING" -c 2 "$server" >/dev/null 2>&1
    then

        log "[PASS] $server reachable"

    else

        log "[FAIL] $server unreachable"

        ((FAIL++))

    fi

done

###########################################################

echo
echo "Forward Lookup"
echo "--------------"

START=$(date +%s)

if "$DIG" apple.com +short

then

    END=$(date +%s)

    TIME=$((END-START))

    log "[PASS] Forward lookup successful"

    echo "Response Time: ${TIME}s"

    ((PASS++))

else

    log "[FAIL] Forward lookup failed"

    ((FAIL++))

fi

###########################################################

echo
echo "Reverse Lookup"
echo "--------------"

if "$DIG" -x 8.8.8.8 +short

then

    log "[PASS] Reverse lookup successful"

    ((PASS++))

else

    log "[FAIL] Reverse lookup failed"

    ((FAIL++))

fi

###########################################################

echo
echo "NSLOOKUP Test"
echo "-------------"

"$NSLOOKUP" apple.com

###########################################################

echo
echo "DNS Cache"
echo "---------"

scutil --dns

###########################################################

echo
echo "===================================================="
echo "Summary"
echo "===================================================="

echo "Passed : $PASS"
echo "Failed : $FAIL"

echo

if (( FAIL > 0 ))

then

    echo "RESULT : DNS ISSUES DETECTED"

    exit 1

else

    echo "RESULT : DNS HEALTHY"

    exit 0

fi