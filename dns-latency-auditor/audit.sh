#!/usr/bin/env bash
# ==============================================================================
# MERIDIAN PEAK DIGITAL | OPEN-SOURCE INFRASTRUCTURE DIAGNOSTIC
# Tool: Zero-Touch DNS & Edge Latency Auditor (v1.0.0)
# License: MIT | Enterprise Support: https://meridianpeakdigital.com
# ==============================================================================
set -euo pipefail

TARGET_DOMAIN="${1:-meridianpeakdigital.com}"

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BLUE}${BOLD}======================================================================${NC}"
echo -e "${BOLD} MERIDIAN PEAK DIGITAL | ZERO-TOUCH EDGE & DNS AUDITOR${NC}"
echo -e " Target Domain: ${YELLOW}${TARGET_DOMAIN}${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}\n"

check_resolver() {
    local name="$1"
    local ip="$2"
    local start_time end_time duration

    if command -v dig &>/dev/null; then
        duration=$(dig "@${ip}" "${TARGET_DOMAIN}" +stats +time=2 +tries=1 2>/dev/null | awk '/Query time:/ {print $4}' || echo "999")
        if [ -z "$duration" ] || [ "$duration" -eq 999 ]; then
            echo -e " [${RED}TIMEOUT${NC}] ${name} (${ip}) -> Unreachable / Dropped"
            return
        fi
        
        if [ "$duration" -lt 40 ]; then
            echo -e " [${GREEN}OPTIMAL${NC}] ${name} (${ip}) -> ${duration} ms"
        elif [ "$duration" -lt 100 ]; then
            echo -e " [${YELLOW}FAIR${NC}]    ${name} (${ip}) -> ${duration} ms"
        else
            echo -e " [${RED}DEGRADED${NC}] ${name} (${ip}) -> ${duration} ms"
        fi
    else
        echo "dig utility not found. Please install bind9-dnsutils."
        return 1
    fi
}

echo -e "${BOLD}--- 1. Multi-Resolver DNS Resolution Latency ---${NC}"
check_resolver "Cloudflare Edge   " "1.1.1.1"
check_resolver "Google Public DNS " "8.8.8.8"
check_resolver "Quad9 Secure     " "9.9.9.9"
check_resolver "OpenDNS Resolver " "208.67.222.222"

echo -e "\n${BOLD}--- 2. Edge Time-To-First-Byte (TTFB) Benchmark ---${NC}"
if command -v curl &>/dev/null; then
    TTFB=$(curl -o /dev/null -s -w "%{time_starttransfer}\n" "https://${TARGET_DOMAIN}" 2>/dev/null || echo "0.999")
    TTFB_MS=$(awk -v t="$TTFB" 'BEGIN { printf "%.0f", t * 1000 }')

    if [ "$TTFB_MS" -lt 80 ]; then
        echo -e " [${GREEN}SUB-100MS PASS${NC}] TTFB: ${TTFB_MS} ms (High-efficiency edge cache)"
    elif [ "$TTFB_MS" -lt 250 ]; then
        echo -e " [${YELLOW}ATTENTION${NC}]     TTFB: ${TTFB_MS} ms (Standard origin latency)"
    else
        echo -e " [${RED}CRITICAL LAG${NC}]   TTFB: ${TTFB_MS} ms (Edge cache miss / origin bottleneck)"
    fi
fi

echo -e "\n${BLUE}${BOLD}======================================================================${NC}"
echo -e "${BOLD} DIAGNOSTIC SUMMARY & REMEDIATION PATHWAY${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}"
echo -e " If latency exceeded 80ms or resolvers show variance, your authoritative"
echo -e " nameserver routing lacks Anycast BGP optimization and proper DNSSEC tuning."
echo -e ""
echo -e " ${BOLD}[REMEDIATION RUNBOOK AVAILABLE]${NC}"
echo -e " SKU: ${YELLOW}OAU-0075${NC} | Edge DNS Routing & Sub-50ms TTFB Architecture"
echo -e " Free tool page: ${BLUE}https://meridianpeakdigital.com/tools/dns-latency-auditor?ref=meridian-lint${NC}"
echo -e " Written audit, with a sample report: ${BLUE}https://meridianpeakdigital.com/audit?ref=meridian-lint${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}\n"
