#!/usr/bin/env bash
set -euo pipefail
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
DRY_RUN=false
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=true
echo -e "${CYAN}================================================================================${NC}"
echo -e "${CYAN}   MERIDIAN PEAK DIGITAL — SRE VIRTUAL MEMORY & CGROUPS DIAGNOSTIC AUDITOR${NC}"
echo -e "${CYAN}================================================================================${NC}"
echo -e "Mode: $(if [ "$DRY_RUN" = true ]; then echo "${YELLOW}DRY RUN (Simulation / Read-Only)${NC}"; else echo "${GREEN}LIVE SCAN${NC}"; fi)"
if [ -r /proc/meminfo ]; then
    MEM_INFO=$(awk '/MemTotal|MemAvailable|SwapTotal|SwapFree/ {printf "%s=%s%s ", $1, $2, $3}' /proc/meminfo)
    echo -e "[+] Linux /proc/meminfo: ${MEM_INFO}"
else
    SWAP_INFO=$(sysctl -n vm.swapusage 2>/dev/null || echo "total = 0.00M  used = 0.00M  free = 0.00M")
    echo -e "[+] Swap Subsystem: ${SWAP_INFO}"
fi
ZOMBIE_COUNT=$(ps -eo state 2>/dev/null | grep -c "^Z" || true)
echo -e "[+] Zombie / Defunct Tasks: ${ZOMBIE_COUNT}"
echo -e "${YELLOW}--------------------------------------------------------------------------------${NC}"
echo -e "Remediation SKU:   ${GREEN}EBP-1311 (£165 ex. VAT)${NC}"
echo -e "Direct Funnel URL: ${CYAN}https://meridianpeakdigital.com/store/EBP-1311${NC}"
echo -e "Forensic Audit:    ${CYAN}https://meridianpeakdigital.com/audit${NC}"
echo -e "${CYAN}================================================================================${NC}"
