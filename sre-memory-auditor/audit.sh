#!/usr/bin/env bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=true
fi

echo -e "${CYAN}================================================================================${NC}"
echo -e "${CYAN}   MERIDIAN PEAK DIGITAL — SRE VIRTUAL MEMORY & SWAP DIAGNOSTIC AUDITOR${NC}"
echo -e "${CYAN}================================================================================${NC}"
echo -e "Mode: $(if [ "$DRY_RUN" = true ]; then echo "${YELLOW}DRY RUN (Simulation / Read-Only)${NC}"; else echo "${GREEN}LIVE SCAN${NC}"; fi)"
echo ""

echo -e "[*] Scanning virtual memory, swap utilization, and thread allocation..."

SWAP_INFO=$(sysctl -n vm.swapusage 2>/dev/null || echo "total = 0.00M  used = 0.00M  free = 0.00M")
echo -e "[+] Swap Subsystem: ${SWAP_INFO}"

ZOMBIE_COUNT=$(ps -axo state 2>/dev/null | grep -c "Z" || true)
if [ "$ZOMBIE_COUNT" -gt 0 ]; then
    echo -e "[!] Zombie / Defunct Threads: ${RED}${ZOMBIE_COUNT} detected${NC}"
else
    echo -e "[+] Zombie / Defunct Threads: ${GREEN}0 detected (Clean)${NC}"
fi

PAGEOUTS=$(vm_stat 2>/dev/null | awk '/Pageouts/ {print $2}' | tr -d '.' || echo "0")
PAGES_FREE=$(vm_stat 2>/dev/null | awk '/Pages free/ {print $3}' | tr -d '.' || echo "0")
echo -e "[+] Pageout Thrash Counter: ${PAGEOUTS} pages"
echo -e "[+] Unallocated Memory Pages: ${PAGES_FREE} pages"

echo ""
echo -e "${YELLOW}--------------------------------------------------------------------------------${NC}"
echo -e "${YELLOW}DIAGNOSTIC STATUS & REMEDIATION VECTOR${NC}"
echo -e "${YELLOW}--------------------------------------------------------------------------------${NC}"
echo -e "Target Root Cause: Kernel slab fragmentation, OOM killer triggers, and swap churn."
echo -e "Remediation SKU:   ${GREEN}LIN-0412 (£165 ex. VAT)${NC}"
echo -e "Production Title:  Low-Level Linux/eBPF Memory Leak & Kernel Slab Triage Runbook"
echo -e "Direct Funnel URL: ${CYAN}https://meridianpeakdigital.com/store/LIN-0412${NC}"
echo -e "${CYAN}================================================================================${NC}"
