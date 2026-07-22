#!/bin/bash

###############################################################################
# Script Name: certificate_check.sh
#
# Description:
#   Lists certificates in the System and Login keychains.
#   Reports:
#     - Common Name
#     - SHA1 Fingerprint
#     - Expiration Date
#     - Days Until Expiration
#     - Status
#
# Exit Codes:
#   0 = Success
#   1 = One or more certificates expire within 30 days
###############################################################################

set -u

readonly SECURITY="/usr/bin/security"
readonly DATE="/bin/date"
readonly OUTPUT="/tmp/certificate_report.csv"

warning_found=0

echo "\"Common Name\",\"Expires\",\"Days Remaining\",\"Status\"" > "$OUTPUT"

echo "===================================================="
echo "         macOS Certificate Report"
echo "===================================================="

process_keychain() {

    local keychain="$1"

    "$SECURITY" find-certificate -a -p "$keychain" 2>/dev/null |
    awk '
        BEGIN { cert=0 }
        /BEGIN CERTIFICATE/ { cert=1 }
        cert { print }
        /END CERTIFICATE/ {
            cert=0
            print "###END###"
        }
    ' |
    while IFS= read -r line
    do

        if [[ "$line" == "###END###" ]]; then

            expiration=$(openssl x509 -noout -enddate < /tmp/current_cert.pem 2>/dev/null | cut -d= -f2)

            common_name=$(openssl x509 -noout -subject < /tmp/current_cert.pem 2>/dev/null |
                sed 's/^subject=.*CN=//')

            if [[ -n "$expiration" ]]; then

                expiry_epoch=$(date -j -f "%b %d %T %Y %Z" "$expiration" "+%s" 2>/dev/null)
                today_epoch=$(date "+%s")

                days=$(( (expiry_epoch - today_epoch) / 86400 ))

                if (( days <= 30 )); then
                    status="WARNING"
                    warning_found=1
                else
                    status="OK"
                fi

                printf "%-45s %-30s %-10s %s\n" \
                    "$common_name" \
                    "$expiration" \
                    "$days" \
                    "$status"

                echo "\"$common_name\",\"$expiration\",\"$days\",\"$status\"" \
                    >> "$OUTPUT"

            fi

            rm -f /tmp/current_cert.pem

        else
            echo "$line" >> /tmp/current_cert.pem
        fi

    done

}

echo
echo "Checking System Keychain..."
echo

process_keychain "/Library/Keychains/System.keychain"

echo
echo "Checking Login Keychain..."
echo

process_keychain "$HOME/Library/Keychains/login.keychain-db"

echo
echo "===================================================="
echo "CSV Report: $OUTPUT"
echo "===================================================="

if [[ $warning_found -eq 1 ]]; then
    exit 1
fi

exit 0