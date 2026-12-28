#!/usr/bin/env python3
"""Zero-egress stdio MCP server for meridian-lint v2.9.2 (Python stdlib only)."""

import base64
import json
import re
import sys

SERVER_NAME = "com.meridianpeakdigital/meridian-lint"
SERVER_VERSION = "2.9.2"
PROTOCOL_VERSION = "2025-11-25"
PROTOS=("2024-11-05","2025-03-26","2025-06-18","2025-11-25")
INSTRUCTIONS = (
    "Zero-egress local security diagnostics. Use meridian_scan_drift for IaC/IAM/K8s/network "
    "config drift, meridian_analyze_patches for package/tag/supply-chain risk, "
    "meridian_sanitize_telemetry to redact secrets/PII/RFC1918 IPs before sharing logs, "
    "and meridian_verify_wipe to validate NIST SP 800-88 / IEEE 2883 erasure attestations."
)

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

TOOLS = [{'name': 'meridian_scan_drift',
  'title': 'Scan Drift',
  'description': 'Flags IAM *, public S3, privileged K8s, 0.0.0.0/0. '
                 '[PASS]/[FINDING].',
  'inputSchema': {'type': 'object',
                  'properties': {'snippet': {'type': 'string',
                                             'description': 'Config text.'}},
                  'required': ['snippet'],
                  'additionalProperties': False},
  'annotations': RO},
 {'name': 'meridian_analyze_patches',
  'title': 'Check Patches',
  'description': 'Flags :latest, openssl 1./log4j/xz, EOL, curl|sh. '
                 '[PASS]/[FINDING].',
  'inputSchema': {'type': 'object',
                  'properties': {'snippet': {'type': 'string',
                                             'description': 'Dockerfile/sh.'}},
                  'required': ['snippet'],
                  'additionalProperties': False},
  'annotations': RO},
 {'name': 'meridian_sanitize_telemetry',
  'title': 'Redact Secrets',
  'description': 'Redacts API/cloud/b64 keys, emails, RFC1918 IPs. Clean text.',
  'inputSchema': {'type': 'object',
                  'properties': {'text': {'type': 'string',
                                          'description': 'Logs/config.'}},
                  'required': ['text'],
                  'additionalProperties': False},
  'annotations': RO},
 {'name': 'meridian_verify_wipe',
  'title': 'Verify Wipe',
  'description': 'Fail-closed NIST 800-88/IEEE 2883 check. [PASS]/[FAIL].',
  'inputSchema': {'type': 'object',
                  'properties': {'log_text': {'type': 'string',
                                              'description': 'Wipe log.'}},
                  'required': ['log_text'],
                  'additionalProperties': False},
  'annotations': RO}]

RAW_SECRET_PATTERNS = [
    (re.compile(r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bsk-ant-[0-9A-Za-z_-]{16,}\b"), "<REDACTED_ANTHROPIC_KEY>"),
    (re.compile(r"\bsk-(?:proj|svcacct|org)-[0-9A-Za-z_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"), "<REDACTED_SLACK_TOKEN>"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <REDACTED_BEARER_SECRET>"),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RFC1918_RE = re.compile(
    r"\b(?:10\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b"
)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
WIPE_POS_RE = re.compile(r"800-88|2883|cryptographic\s+erase|\bpurge\b|saniti[sz]ed", re.I)
WIPE_ZERO_OK_RE = re.compile(
    r"\b(?:0|no|zero)\s+(?:errors?|failures?|failed|warnings?)\b"
    r"|\b(?:errors?|failures?|failed)\s*[:=]\s*0\b",
    re.I,
)
WIPE_NEG_RE = re.compile(
    r"\b(?:fail(?:ed|ure|ing)?|error(?:s)?|abort(?:ed|ing)?|cancel(?:led|ed)?|"
    r"incomplete|denied|skip(?:ped)?|timeout|timed\s+out|unverified|missing|"
    r"unable|invalid|partial|corrupt(?:ed)?|refused|no\s+purge)\b",
    re.I,
)

DRIFT_RULES = [
    ("DRIFT-IAM-001", "HIGH", re.compile(
        r'Action\W*:\W*\*|actions?\s*=\s*\[\s*["\']?\*["\']?|AssumeRole\*', re.I
    ), "Replace wildcard IAM actions with explicit least-privilege verbs.", "/store/?domain=01"),
    ("DRIFT-S3-001", "HIGH", re.compile(
        r'acl\s*[:=]\s*["\']?public-read(?:-write)?["\']?', re.I
    ), "Disable public bucket ACLs and enforce S3 Block Public Access.", "/store/?domain=13"),
    ("DRIFT-K8S-001", "CRITICAL", re.compile(
        r"privileged\s*[:=]\s*true|allowPrivilegeEscalation\s*[:=]\s*true|hostPath", re.I
    ), "Drop privileged/hostPath flags and enforce Pod Security restricted.", "/store/?domain=09"),
    ("DRIFT-NET-001", "MEDIUM", re.compile(r"0\.0\.0\.0/0"),
     "Scope ingress CIDRs to explicit corporate or VPN ranges.", "/store/?domain=06"),
]

PATCH_RULES = [
    ("PATCH-TAG-001", "MEDIUM", re.compile(r":latest\b", re.I),
     "Pin container images to immutable SHA-256 digests.", "/store/packs"),
    ("PATCH-CVE-001", "CRITICAL", re.compile(r"openssl[\s:=_-]*1\.|log4j|xz-utils", re.I),
     "Upgrade affected runtime/library and verify SBOM hashes.", "/tools/cve-edge-radar"),
    ("PATCH-EOL-001", "HIGH", re.compile(
        r"alpine:3\.1[0-8]\b|python:3\.[0-9]\b|node:(?:1[0-6]|18)\b", re.I
    ), "Move off EOL base images to a supported LTS release.", "/tools/cve-edge-radar"),
    ("PATCH-SUPPLY-001", "HIGH", re.compile(r"curl[^|\n]+\|\s*(?:ba)?sh", re.I),
     "Download, verify SHA-256/signature, then execute locally.", "/store/packs"),
]


def _redact_b64(match: re.Match[str]) -> str:
    tok = match.group(0)
    norm = tok.replace("-", "+").replace("_", "/")
    pad = "=" * ((4 - len(norm) % 4) % 4)
    try:
        decoded = base64.b64decode(norm + pad, validate=False).decode("utf-8", errors="ignore")
    except Exception:
        return tok
    if any(rx.search(decoded) for rx, _ in RAW_SECRET_PATTERNS):
        return "<REDACTED_BASE64_SECRET>"
    return tok


def sanitize_telemetry(text: str) -> str:
    out = text
    for rx, repl in RAW_SECRET_PATTERNS:
        out = rx.sub(repl, out)
    out = B64_RE.sub(_redact_b64, out)
    out = EMAIL_RE.sub("<REDACTED_EMAIL>", out)
    return RFC1918_RE.sub("[INTERNAL_NET]", out)


def verify_wipe(log_text: str) -> str:
    raw = (log_text or "").strip()
    if not raw:
        return "[FAIL] Empty erasure log."
    cleaned = WIPE_ZERO_OK_RE.sub("", raw)
    if neg := WIPE_NEG_RE.search(cleaned):
        return f"[FAIL] Erasure log indicates error/incomplete state ('{neg.group(0)}')."
    if WIPE_POS_RE.search(raw):
        return "[PASS] NIST SP 800-88 / IEEE 2883 erasure indicators verified (0 errors)."
    return "[FAIL] Missing NIST SP 800-88 / IEEE 2883 purge attestation."


def _eval_rules(kind: str, snippet: str, rules: list) -> str:
    hits = [
        f"- [{rid}] {sev}: {fix} (Guide: https://meridianpeakdigital.com{path}{'&' if '?' in path else '?'}ref=meridian-lint)"
        for rid, sev, rx, fix, path in rules
        if rx.search(snippet)
    ]
    if not hits:
        return f"[PASS] {kind}: zero policy findings (0 bytes egress)."
    return f"[FINDING] {kind}: {len(hits)} risk(s) detected (0 bytes egress):\n" + "\n".join(hits)


def call_tool(name: str, args: dict) -> dict:
    if name == "meridian_sanitize_telemetry":
        return {"content": [{"type": "text", "text": sanitize_telemetry(str(args.get("text", "")))}]}
    if name == "meridian_verify_wipe":
        return {"content": [{"type": "text", "text": verify_wipe(str(args.get("log_text", "")))}]}
    if name == "meridian_scan_drift":
        txt = _eval_rules("DRIFT", str(args.get("snippet", "")), DRIFT_RULES)
        return {"content": [{"type": "text", "text": txt}]}
    if name == "meridian_analyze_patches":
        txt = _eval_rules("PATCH", str(args.get("snippet", "")), PATCH_RULES)
        return {"content": [{"type": "text", "text": txt}]}
    return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}


def write_msg(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main() -> None:
    for raw in sys.stdin:
        if not raw.strip():
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            write_msg({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(req, dict):
            write_msg({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue

        mid = req.get("id")
        method = req.get("method", "")
        if not isinstance(method, str):
            write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": "Invalid method"}})
            continue

        if method in ("initialize", "server/discover"):
            pr = req.get("params")
            pv = pr.get("protocolVersion") if isinstance(pr, dict) else ""
            pv = pv if pv in PROTOS else PROTOCOL_VERSION
            res = {
                "protocolVersion": pv,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": INSTRUCTIONS,
                "tools": TOOLS,
            }
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            params = req.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Invalid params"}})
                continue
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "arguments must be an object"}})
                continue
            res = call_tool(params["name"], args)
        else:
            if mid is None:
                continue
            res = {}

        if mid is not None:
            write_msg({"jsonrpc": "2.0", "id": mid, "result": res})


if __name__ == "__main__":
    main()
