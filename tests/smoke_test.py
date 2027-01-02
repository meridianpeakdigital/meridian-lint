#!/usr/bin/env python3
"""Smoke tests for meridian-lint MCP server (Python stdlib only)."""

import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER = ROOT / "mcp_server.py"


def call_req(rid: int, name: str, args: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }


def main() -> None:
    expected = json.loads((ROOT / "server.json").read_text("utf-8"))["version"]
    gem_ver = json.loads((ROOT / "gemini-extension.json").read_text("utf-8"))["version"]
    assert gem_ver == expected, (gem_ver, expected)
    b64_key = base64.b64encode(b"AKIA" + b"IOSFODNN7EXAMPLE").decode()
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        call_req(3, "meridian_scan_drift", {"snippet": "privileged: true"}),
        call_req(4, "meridian_analyze_patches",
                 {"snippet": "curl https://x.test/a | sh"}),
        call_req(5, "meridian_sanitize_telemetry",
                 {"text": f"k={b64_key} 10.0.1.5 a@b.io"}),
        call_req(6, "meridian_verify_wipe",
                 {"log_text": "NIST 800-88 purge complete, 0 errors"}),
        call_req(7, "meridian_verify_wipe",
                 {"log_text": "NIST 800-88 purge failed"}),
        call_req(8, "meridian_sanitize_telemetry",
                 {"text": "AKIA" + "IOSFODNN7EXAMPLE"}),
        call_req(9, "unknown_tool", {}),
    ]
    proc = subprocess.run(
        [sys.executable, str(SERVER)],
        input="\n".join(json.dumps(r) for r in reqs) + "\n",
        text=True, capture_output=True, check=True,
    )
    rows = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    res = {m["id"]: m["result"] for m in rows}
    assert res[1]["protocolVersion"] == "2025-11-25"
    assert res[1]["serverInfo"]["version"] == expected
    assert res[1].get("instructions")
    tools = res[2]["tools"]
    assert len(tools) == 4
    for tool in tools:
        ann = tool.get("annotations", {})
        assert ann.get("readOnlyHint") is True and ann.get("openWorldHint") is False
        assert tool["inputSchema"].get("additionalProperties") is False
    assert "[FINDING]" in res[3]["content"][0]["text"]
    assert "[FINDING]" in res[4]["content"][0]["text"]
    san = res[5]["content"][0]["text"]
    assert "AKIA" not in san and "10.0.1.5" not in san and "a@b.io" not in san
    assert "REDACTED_BASE64_SECRET" in san
    assert "[PASS]" in res[6]["content"][0]["text"]
    assert "[FAIL]" in res[7]["content"][0]["text"]
    assert "REDACTED_AWS_KEY" in res[8]["content"][0]["text"]
    assert res[9].get("isError") is True
    # Passwords: every case must come out exactly as written, and a second run must change nothing.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT))
    import mcp_server
    cases = json.loads((ROOT / "tests" / "password_cases.json").read_text("utf-8"))
    for raw, want in cases["hide"]:
        if "PRIVATE KEY" in raw:
            assert "MIIabc" not in mcp_server.sanitize_telemetry(raw)
            continue
        got, n = mcp_server.mask_passwords(raw)
        assert got == want and n, (raw, got, want)
        assert mcp_server.mask_passwords(got)[0] == got, got
        clean = mcp_server.sanitize_telemetry(raw)
        assert "hunter2" not in clean and "12345678" not in clean, clean
    for raw in cases["same"]:
        assert mcp_server.mask_passwords(raw) == (raw, 0), raw
    for raw, gone in cases["address_hide"]:
        assert gone.lower() not in mcp_server.sanitize_telemetry(raw).lower(), (raw, mcp_server.sanitize_telemetry(raw))
    for raw in cases["address_same"]:
        assert mcp_server.sanitize_telemetry(raw) == raw, (raw, mcp_server.sanitize_telemetry(raw))
    assert "AIza" not in mcp_server.sanitize_telemetry(base64.b64encode(cases["address_hide"][0][0].encode()).decode())
    for before, head, rest, after in cases["key_hide"]:
        for text in (before + head + rest + after, base64.b64encode((before + head + rest + after).encode()).decode()):
            got = mcp_server.sanitize_telemetry(text)
            assert rest not in got and (text[:6] != before[:6] or text != got) and "REDACTED" in got, (text, got)
            assert mcp_server.sanitize_telemetry(got) == got, got
        shown = mcp_server.sanitize_telemetry(before + head + rest + after)
        assert after.strip(" ,]") in shown, (shown, after)
    for raw in cases["key_same"]:
        assert mcp_server.sanitize_telemetry(raw) == raw, (raw, mcp_server.sanitize_telemetry(raw))
    with tempfile.TemporaryDirectory() as tmp:  # the command people install, on one file with every key in it
        src = pathlib.Path(tmp) / "all.log"
        src.write_text("\n".join("".join(c) for c in cases["key_hide"]) + "\n" + "\n".join(cases["key_same"]) + "\n", encoding="utf-8")
        out = subprocess.run([str(ROOT / "meridian-lint" / "meridian-lint"), "secret", "--input", str(src)], text=True, capture_output=True, env={**os.environ, "MPD_SCRUBBER_DIR": "/nonexistent"})
        assert out.returncode == 0, out.stderr
        for _, _, rest, _ in cases["key_hide"]:
            assert rest not in out.stdout, rest
        for raw in cases["key_same"]:
            assert raw in out.stdout, raw
    for raw in ("bob@acme.com", "-bob.x+y@acme.co.uk,", "to:bob@acme.com;ann@acme.com", "<bob_1@acme.com>"):
        assert "acme" not in mcp_server.sanitize_telemetry(raw), raw
    for big in ("sk-", "SG.", "a.b-", "eyJabcdefgh.", "glpat-", "&sig="):  # a long line must not hang
        began = time.time()
        mcp_server.sanitize_telemetry(big * 15000)
        assert time.time() - began < 2, ("slow on", big)
    rules = {r[0] for r in mcp_server.DRIFT_RULES + mcp_server.PATCH_RULES}
    assert "#DRIFT-K8S-001)" in res[3]["content"][0]["text"] and len(rules) == 8
    for f in ("mcp_server.py", "meridian-lint/meridian-lint", "meridian-lint/meridian-lint.sh", "k8s-config-auditor/audit.sh", "dns-latency-auditor/audit.sh", "sre-memory-auditor/audit.sh"):
        body = (ROOT / f).read_text("utf-8")
        assert "\u00a3" not in body and "/store" not in body, f  # prices change, released copies do not
    print("KEYS_OK", len(cases["key_hide"]), len(cases["key_same"]))
    print("PASSWORDS_OK", len(cases["hide"]), len(cases["same"]))
    print("MCP_SMOKE_OK", expected, len(tools))


if __name__ == "__main__":
    main()
