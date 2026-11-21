# Kubernetes & Container Manifest Auditor

A zero-dependency diagnostic tool to evaluate Kubernetes pod specs and container manifests for privilege escalation, unbound resource allocations, and mutable image tags in under 5 seconds.

## Quick Start

Run against any Kubernetes YAML or Docker Compose file:
curl -sSL https://raw.githubusercontent.com/meridianpeakdigital/k8s-config-auditor/main/audit.sh | bash -s -- ./pod.yaml

Or run locally in demo mode:
git clone https://github.com/meridianpeakdigital/k8s-config-auditor.git
cd k8s-config-auditor
chmod +x audit.sh
./audit.sh

## What It Scans
1. Privilege Escalation: Flags runAsUser: 0 and privileged: true breakout paths.
2. Resource Bounds: Identifies missing memory and CPU boundaries that cause cluster starvation.
3. Immutability: Catches mutable :latest tags to prevent supply-chain drift.

## Remediation & Hardening
Flagged container breakout vectors or unbounded pods?

Production RBAC and pod security manifests are available via Meridian Peak Digital:
- Production Runbook SKU-K8S-0142: Kubernetes Pod Security Standards & RBAC Hardening
- Fixed-Scope Architectural Assessment: Complete cluster security review.

## License
MIT License. Maintained by Meridian Peak Digital Ltd.
