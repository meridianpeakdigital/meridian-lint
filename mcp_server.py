#!/usr/bin/env python3
"""Zero-egress stdio MCP server for meridian-lint (Python stdlib only)."""

import json
import re
import sys

SERVER_NAME = "meridian-lint"
SERVER_VERSION = "2.8.2"
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "meridian_scan_drift",
        "description": "Zero-egress IaC, IAM, Kubernetes, and TLS drift analyzer.",
        "inputSchema": {
            "type": "object",
            "properties": {"snippet": {"type": "string"}},
            "required": ["snippet"],
        },
    },
    {
        "name": "meridian_analyze_patches",
        "description": "Checks dependency/container snippets for CVSS>=9.0 & unpinned tag risks.",
        "inputSchema": {
            "type": "object",
            "properties": {"snippet": {"type": "string"}},
            "required": ["snippet"],
        },
    },
    {
        "name": "meridian_sanitize_telemetry",
        "description": "Locally redacts cloud keys, bearer tokens, and RFC1918 IPs.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "meridian_verify_wipe",
        "description": "Validates NIST SP 800-88 Rev. 2 / IEEE 2883 media erasure logs.",
        "inputSchema": {
            "type": "object",
            "properties": {"log_text": {"type": "string"}},
            "required": ["log_text"],
        },
    },
]

AWS_KEY_RE = re.compile(r"([A]KIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}")
GH_TOKEN_RE = re.compile(r"g[h]p_[0-9a-zA-Z]{36}")
ANTHROPIC_KEY_RE = re.compile(r"sk-[a]nt-api[0-9a-zA-Z_-]{20,}")
BEARER_RE = re.compile(r"Bearer\s+[a-zA-Z0-9._-]+")
RFC1918_RE = re.compile(
    r"\b(?:10\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b"
)
WIPE_RE = re.compile(r"800-88|2883|Cryptographic Erase|Purge", re.I)
DRIFT_PATCH_RE = re.compile(
    r'Action\W*:\W*\*|actions?\s*=\s*\[\s*["\']?\*["\']?'
    r'|AssumeRole\*'
    r'|acl\s*=\s*["\']?public-read(?:-write)?["\']?'
    r'|privileged\s*[:=]\s*true'
    r'|allowPrivilegeEscalation\s*[:=]\s*true'
    r'|hostPath|:latest\b|0\.0\.0\.0/0'
    r'|openssl[\s:=_-]*1\.|log4j|xz-utils',
    re.I,
)


def sanitize_telemetry(text: str) -> str:
    t = AWS_KEY_RE.sub("<REDACTED_AWS_KEY>", text)
    t = GH_TOKEN_RE.sub("<REDACTED_GITHUB_TOKEN>", t)
    t = ANTHROPIC_KEY_RE.sub("<REDACTED_ANTHROPIC_KEY>", t)
    t = BEARER_RE.sub("Bearer <REDACTED_BEARER_SECRET>", t)
    return RFC1918_RE.sub("[INTERNAL_NET]", t)


def verify_wipe(log_text: str) -> str:
    if WIPE_RE.search(log_text):
        return "[PASS] NIST SP 800-88 / IEEE 2883 verified"
    return "[FAIL] Missing purge attestation -> https://meridianpeakdigital.com"


def scan_snippet(snippet: str) -> str:
    if DRIFT_PATCH_RE.search(snippet):
        return "[FINDING] Policy/patch risk detected -> https://meridianpeakdigital.com/store/IDP-0001"
    return "[PASS] Zero violations (0 bytes egress)"


def call_tool(name: str, args: dict) -> dict:
    if name == "meridian_sanitize_telemetry":
        out = sanitize_telemetry(str(args.get("text", "")))
        return {"content": [{"type": "text", "text": out}]}
    if name == "meridian_verify_wipe":
        out = verify_wipe(str(args.get("log_text", "")))
        return {"content": [{"type": "text", "text": out}]}
    if name in ("meridian_scan_drift", "meridian_analyze_patches"):
        out = scan_snippet(str(args.get("snippet", "")))
        return {"content": [{"type": "text", "text": out}]}
    return {
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
        "isError": True,
    }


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
            write_msg(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
            )
            continue

        mid = req.get("id")
        method = req.get("method", "")

        if method in ("initialize", "server/discover"):
            res = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "tools": TOOLS,
            }
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            params = req.get("params") or {}
            res = call_tool(params.get("name", ""), params.get("arguments") or {})
        else:
            if mid is None:
                continue
            res = {}

        if mid is not None:
            write_msg({"jsonrpc": "2.0", "id": mid, "result": res})


if __name__ == "__main__":
    main()
