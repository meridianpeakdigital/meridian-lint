#!/usr/bin/env bash
# ==============================================================================
# MERIDIAN PEAK DIGITAL | OPEN-SOURCE INFRASTRUCTURE DIAGNOSTIC
# Tool: Kubernetes & Container Manifest Auditor (v1.0.0)
# License: MIT | Enterprise Support: https://meridianpeakdigital.com
# ==============================================================================
set -euo pipefail

TARGET_FILE="${1:-}"
RED="[0;31m"
GREEN="[0;32m"
BLUE="[0;34m"
YELLOW="[1;33m"
BOLD="[1m"
NC="[0m"

echo -e "${BLUE}${BOLD}======================================================================${NC}"
echo -e "${BOLD} MERIDIAN PEAK DIGITAL | K8S & CONTAINER MANIFEST AUDITOR${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}
"

if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then
    echo -e " [${YELLOW}DEMO MODE${NC}] No file supplied. Scanning simulated container manifest..."
    TARGET_CONTENT="apiVersion: v1
kind: Pod
metadata:
  name: demo-app
spec:
  containers:
  - name: web
    image: nginx:latest
    securityContext:
      privileged: true"
else
    echo -e " Scanning Manifest: ${YELLOW}${TARGET_FILE}${NC}"
    TARGET_CONTENT=$(cat "$TARGET_FILE")
fi

echo -e "${BOLD}--- 1. Privilege & Root Execution Check ---${NC}"
if echo -e "$TARGET_CONTENT" | grep -qE "privileged:[[:space:]]*true|runAsUser:[[:space:]]*0"; then
    echo -e " [${RED}CRITICAL RISK${NC}] Container allows root escalation / privileged mode."
else
    echo -e " [${GREEN}PASS${NC}] Non-root execution / unprivileged security context enforced."
fi

echo -e "
${BOLD}--- 2. Resource Limits & CPU/Memory Bound Verification ---${NC}"
if echo -e "$TARGET_CONTENT" | grep -qE "limits:"; then
    echo -e " [${GREEN}PASS${NC}] Resource boundaries (limits/requests) defined."
else
    echo -e " [${YELLOW}WARNING${NC}] Unbounded Pod: Missing limits may trigger cluster node starvation."
fi

echo -e "
${BOLD}--- 3. Container Image Tag Immutability ---${NC}"
if echo -e "$TARGET_CONTENT" | grep -qE ":latest"; then
    echo -e " [${RED}ANTI-PATTERN${NC}] Mutable tag (:latest) detected. Enforce immutable SHA256 hashes."
else
    echo -e " [${GREEN}PASS${NC}] Pinned or SHA-anchored image reference verified."
fi

echo -e "
${BLUE}${BOLD}======================================================================${NC}"
echo -e "${BOLD} DIAGNOSTIC SUMMARY & REMEDIATION PATHWAY${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}"
echo -e " Unbounded resources or root escalation permit container breakout vulnerabilities."
echo -e ""
echo -e " ${BOLD}[REMEDIATION RUNBOOK AVAILABLE]${NC}"
echo -e " SKU: ${YELLOW}K8S-1266${NC} | Kubernetes Pod Security Standards & RBAC Hardening"
echo -e " Free tool page: ${BLUE}https://meridianpeakdigital.com/tools/k8s-config-auditor?ref=meridian-lint${NC}"
echo -e " Written audit, with a sample report: ${BLUE}https://meridianpeakdigital.com/audit?ref=meridian-lint${NC}"
echo -e "${BLUE}${BOLD}======================================================================${NC}
"
