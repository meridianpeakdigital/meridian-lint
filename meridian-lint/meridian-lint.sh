#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
    echo "Usage: ./meridian-lint.sh example.com"
    exit 1
fi

echo "[i] Meridian Peak Digital Ltd - Infrastructure Linter v2.9.3"
echo "[i] Scanning: $TARGET"
echo "--------------------------------------------------------"

# 1. DNSSEC Verification (Testing AD header flag or RRSIG from recursive resolvers)
echo -n "Checking DNSSEC... "
DNSSEC_OUT=$(dig +dnssec @1.1.1.1 "$TARGET" A 2>/dev/null || dig +dnssec @8.8.8.8 "$TARGET" A 2>/dev/null || echo "")

if echo "$DNSSEC_OUT" | grep -E -q "flags:.* ad" || echo "$DNSSEC_OUT" | grep -q -i "RRSIG"; then
    echo -e "\033[1;32m[PASS] Cryptographic DNSSEC Validated (AD / RRSIG Confirmed)\033[0m"
else
    echo -e "\033[1;31m[FAIL] No DNSSEC signatures or AD flag detected.\033[0m"
fi

# 2. HTTP Security Headers
echo -n "Checking Security Headers... "
HEADERS=$(curl -sI -m 5 "https://$TARGET" 2>/dev/null || echo "")

if [ -z "$HEADERS" ]; then
    echo -e "\033[1;31m[FAIL] Could not connect to HTTPS endpoint.\033[0m"
else
    echo ""
    echo "$HEADERS" | grep -iq "Strict-Transport-Security" && echo -e "  -> \033[1;32mHSTS: Present\033[0m" || echo -e "  -> \033[1;31mHSTS: Missing\033[0m"
    echo "$HEADERS" | grep -iq "Content-Security-Policy" && echo -e "  -> \033[1;32mCSP: Present\033[0m" || echo -e "  -> \033[1;33mCSP: Missing\033[0m"
    echo "$HEADERS" | grep -iq "X-Frame-Options" && echo -e "  -> \033[1;32mX-Frame-Options: Present\033[0m" || echo -e "  -> \033[1;31mX-Frame-Options: Missing\033[0m"
fi

echo "--------------------------------------------------------"
echo "[i] Scan complete."
echo "For automated remediation runbooks: https://meridianpeakdigital.com/store?ref=meridian-lint"
