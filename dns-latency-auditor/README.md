# Zero-Touch Edge DNS & TTFB Auditor

A single-file, zero-dependency diagnostic tool to evaluate DNS resolution latency across primary Anycast providers and measure edge Time-To-First-Byte (TTFB) in under 10 seconds.

## Quick Start

Clone, inspect the script, and run locally (performs DNS lookups with dig and a TLS/TTFB check with curl):
git clone https://github.com/meridianpeakdigital/dns-latency-auditor.git
cd dns-latency-auditor
chmod +x audit.sh
./audit.sh example.com

## What It Tests
1. Anycast Resolution Variance across Cloudflare (1.1.1.1), Google (8.8.8.8), Quad9 (9.9.9.9), and OpenDNS (208.67.222.222).
2. TTFB Response Threshold against enterprise sub-80ms benchmarks.

## Remediation & Runbooks
Identified persistent latency (>80ms) or DNS resolution drops?

Detailed step-by-step production remediation manifests are available via Meridian Peak Digital:
- Production Runbook SKU-NET-0104: Edge DNS Routing & Sub-50ms TTFB Architecture
- Fixed-Scope Architectural Assessment: Comprehensive infrastructure review with cryptographic proof.

## License
MIT License. Maintained by Meridian Peak Digital Ltd.
