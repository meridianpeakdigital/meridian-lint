#!/usr/bin/env python3
"""Zero-egress stdio MCP server for meridian-lint v2.9.8 (Python stdlib only)."""

from __future__ import annotations

import base64
import bisect
import json
import re
import sys
from collections.abc import Iterator

SERVER_NAME = "com.meridianpeakdigital/meridian-lint"
SERVER_VERSION = "2.9.8"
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
  'description': 'Redacts passwords, API/cloud/b64 keys, emails, MACs, private IPs. Clean text.',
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

# Keys known by their own shape, so they are hidden with no label beside them. The command-line tool uses this list too.
# The website has the same list in src/data/sanitizeText.js; tests/password_cases.json checks all three.
_NB = r"(?<![0-9A-Za-z])"
BARE_KEYS = [
    (re.compile(_NB + r"[sr]k_(?:live|test)_[0-9A-Za-z]{16,}"), "<REDACTED_STRIPE_KEY>"),
    (re.compile(_NB + r"whsec_[0-9A-Za-z+/]{24,}={0,2}"), "<REDACTED_STRIPE_KEY>"),
    (re.compile(_NB + r"sk-[0-9A-Za-z]{32,}"), "<REDACTED_API_KEY>"),
    (re.compile(r"(?<=hooks\.slack\.com/)(?:services|workflows|triggers)/[0-9A-Za-z/_-]{20,}"), "<REDACTED_SLACK_URL>"),
    (re.compile(_NB + r"xapp-\d-[0-9A-Za-z-]{20,}"), "<REDACTED_SLACK_TOKEN>"),
    (re.compile(_NB + r"gl(?:pat|ptt|dt|rt|cbt|ft|soat|agent|imt|oas|ffct)-[0-9A-Za-z_-]{20,}(?:\.[0-9A-Za-z_]{2,}){0,2}"), "<REDACTED_GITLAB_TOKEN>"),
    (re.compile(_NB + r"npm_[0-9A-Za-z]{36}(?![0-9A-Za-z])"), "<REDACTED_NPM_TOKEN>"),
    (re.compile(_NB + r"ya29\.[0-9A-Za-z_-]{20,}"), "<REDACTED_GOOGLE_TOKEN>"),
    (re.compile(_NB + r"1//0[0-9A-Za-z_-]{30,}"), "<REDACTED_GOOGLE_TOKEN>"),
    (re.compile(_NB + r"GOCSPX-[0-9A-Za-z_-]{20,}"), "<REDACTED_GOOGLE_TOKEN>"),
    (re.compile(_NB + r"eyJ[0-9A-Za-z_-]{8,}\.(?:eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]*|[0-9A-Za-z_-]*\.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+)"), "<REDACTED_JWT>"),
    (re.compile(r"(?<=AccountKey=)[0-9A-Za-z+/]{40,}={0,2}"), "<REDACTED_AZURE_KEY>"),
    (re.compile(r"(?<=[?&]sig=)[0-9A-Za-z%+/_-]{30,}=?"), "<REDACTED_AZURE_KEY>"),
    (re.compile(_NB + r"SG\.[0-9A-Za-z_-]{20,24}\.[0-9A-Za-z_-]{40,46}"), "<REDACTED_API_KEY>"),
    (re.compile(_NB + r"hf_[0-9A-Za-z]{34}(?![0-9A-Za-z])"), "<REDACTED_API_KEY>"),
    (re.compile(_NB + r"do[opr]_v1_[0-9a-f]{64}"), "<REDACTED_API_KEY>"),
    (re.compile(_NB + r"dckr_pat_[0-9A-Za-z_-]{20,}"), "<REDACTED_API_KEY>"),
    (re.compile(_NB + r"pypi-AgE[0-9A-Za-z_-]{50,}"), "<REDACTED_API_KEY>"),
    (re.compile(_NB + r"hv[sb]\.[0-9A-Za-z_-]{24,}"), "<REDACTED_API_KEY>"),
]
RAW_SECRET_PATTERNS = [
    (re.compile(r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bsk-ant-[0-9A-Za-z_-]{16,}\b"), "<REDACTED_ANTHROPIC_KEY>"),
    (re.compile(r"\bsk-(?:proj|svcacct|org)-[0-9A-Za-z_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"), "<REDACTED_SLACK_TOKEN>"),
    *BARE_KEYS,
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <REDACTED_BEARER_SECRET>"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "<REDACTED_GCP_KEY>"),
]
MAC_RE = re.compile(r"(?<![0-9A-Fa-f])(?<![0-9A-Fa-f]{2}[:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![:-]?[0-9A-Fa-f])")
# Private IPv6 only, as with private IPv4. ::/0 stays, because it shows that something is open to everyone.
PRIVATE_V6_RE = re.compile(r"(?<![0-9A-Za-z:])(?:f[cd][0-9a-f]{2}|fe80)(?=[0-9a-f:]*::|(?::[0-9a-f]{1,4}){7})(?::[0-9a-f]{0,4}){2,7}(?![0-9A-Za-z])", re.I)
# At most 64 characters back (the longest normal name), or once per run: quick on long lines, and joined addresses are all found.
EMAIL_RE = re.compile(r"(?:(?<![A-Za-z0-9])[A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}|(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{65,})@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])(?:@[A-Za-z0-9.-]+)*")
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
    ), "Replace wildcard IAM actions with explicit least-privilege verbs."),
    ("DRIFT-S3-001", "HIGH", re.compile(
        r'acl\s*[:=]\s*["\']?public-read(?:-write)?["\']?', re.I
    ), "Disable public bucket ACLs and enforce S3 Block Public Access."),
    ("DRIFT-K8S-001", "CRITICAL", re.compile(
        r"privileged\s*[:=]\s*true|allowPrivilegeEscalation\s*[:=]\s*true|hostPath", re.I
    ), "Drop privileged/hostPath flags and enforce Pod Security restricted."),
    ("DRIFT-NET-001", "MEDIUM", re.compile(r"0\.0\.0\.0/0"),
     "Scope ingress CIDRs to explicit corporate or VPN ranges."),
]

PATCH_RULES = [
    ("PATCH-TAG-001", "MEDIUM", re.compile(r":latest\b", re.I),
     "Pin container images to immutable SHA-256 digests."),
    ("PATCH-CVE-001", "CRITICAL", re.compile(r"openssl[\s:=_-]*1\.|log4j|xz-utils", re.I),
     "Upgrade affected runtime/library and verify SBOM hashes."),
    ("PATCH-EOL-001", "HIGH", re.compile(
        r"alpine:3\.1[0-8]\b|python:3\.[0-9]\b|node:(?:1[0-6]|18)\b", re.I
    ), "Move off EOL base images to a supported LTS release."),
    ("PATCH-SUPPLY-001", "HIGH", re.compile(r"curl[^|\n]+\|\s*(?:ba)?sh", re.I),
     "Download, verify SHA-256/signature, then execute locally."),
]


# ---- Context: read the whole rule or policy statement around a line, not the line alone ----
_OPEN_CIDR = re.compile(r"0\.0\.0\.0/0|(?<![\w:])::/0")
_OUT = re.compile(r"egress|outbound|destination|\broutes?\b|_route\b|route_table|nat_gateway", re.I)
_IN = re.compile(r"ingress|inbound|source_(?:ranges|address|cidr)|sourceRanges|authorized_(?:networks|ip)|public_access_cidrs|publicAccessCidrs|security_ips|allow(?:ed|list)|whitelist", re.I)
_STMT = re.compile(r"""(?:^|[{,])\s*(?:-\s*)?["']?(?:effect|actions?|not_?actions?)["']?\s*[:=]""", re.I | re.M)


class _Layout:
    """Brackets and indents of one file, worked out once, so that a very long file stays quick to scan."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        # Same length as the file, with ${...} blanked out so that its braces do not count.
        raw = "\n".join(lines)
        self.text = re.sub(r"\$\{[^{}]*\}", lambda m: " " * len(m.group(0)), raw)
        self.first_brace = raw.find("{")
        self.starts, at = [], 0
        for ln in lines:
            self.starts.append(at)
            at += len(ln) + 1
        self.marks: list[int] = []  # where each bracket is
        self.inside: list[int] = []  # the innermost bracket still open after it, or -1
        self.outer: dict[int, int] = {}
        self.close: dict[int, int] = {}
        stack: list[int] = []
        for m in re.finditer(r"[{}\[\]]", self.text):
            k = m.start()
            if m.group(0) in "{[":
                self.outer[k] = stack[-1] if stack else -1
                stack.append(k)
            elif stack:
                self.close[stack.pop()] = k
            self.marks.append(k)
            self.inside.append(stack[-1] if stack else -1)
        self.dash = [ln.lstrip().startswith("- ") for ln in lines]
        self.blank = [not ln.strip() for ln in lines]
        self.indent = []
        for ln in lines:
            m = re.match(r"(\s*)(-\s+)?", ln)
            self.indent.append(len(m.group(1)) + (1 if m.group(2) else 0))


_last: list[_Layout] = []


def _layout(lines: list[str]) -> _Layout:
    if not _last or _last[0].lines is not lines:
        _last[:] = [_Layout(lines)]
    return _last[0]


def parents(lines: list[str], idx: int) -> Iterator[tuple[str, str]]:
    """(header, body) of each block around line idx, inner one first. Works for braces (HCL, JSON) and for YAML indents."""
    line, lay = lines[idx], _layout(lines)
    yaml_line = re.match(r"\s*(?:-\s+)?[\w.-]+:(?:\s|$)", line)
    if 0 <= lay.first_brace < lay.starts[idx] + len(line) and not yaml_line:
        text = lay.text
        col = max(line.rfind("0.0.0.0/0"), line.rfind("*"), 0)
        n = bisect.bisect_left(lay.marks, lay.starts[idx] + col)
        at = lay.inside[n - 1] if n else -1
        while at >= 0:
            head = text[text.rfind("\n", 0, at) + 1: at]
            if not head.strip():
                k = at
                while k > 0 and text[k - 1].isspace():
                    k -= 1
                head = text[text.rfind("\n", 0, k) + 1: k] if text[max(k - 1, 0):k] in (":", "=") else ""
            yield re.split(r"[{\[,]", head)[-1], text[at: lay.close.get(at, len(text) - 1) + 1]
            at = lay.outer[at]
        return

    level, i = lay.indent[idx] + (1 if lay.dash[idx] else 0), idx
    while i >= 0 and level > 0:
        if not lay.blank[i] and lay.indent[i] < level or (i == idx and lay.dash[i]):
            level = lay.indent[i]
            end = i + 1
            while end < len(lines) and (lay.blank[end] or lay.indent[end] > level or (not lay.dash[i] and lay.dash[end] and lay.indent[end] >= level)):
                end += 1
            yield lines[i], "\n".join(lines[i:end])
        i -= 1


def open_to_internet(lines: list[str], idx: int) -> bool | None:
    """True: an inbound rule lets in any address. False: outbound, a route or a deny rule. None: the text does not say."""
    line = lines[idx]
    around = list(parents(lines, idx))
    for _, body in around:
        if len(body) < 1500 and re.search(r"^\s*deny\s*\{", body, re.I | re.M) and not re.search(r"^\s*allow\s*\{", body, re.I | re.M):
            return False
    for head, body in [(line, line), *around]:
        if len(body) < 4000 and re.search(r"""(?:type|direction)["']?\s*[:=]\s*["']?(?:egress|outbound)|(?:rule_action|access|action)["']?\s*[:=]\s*["']?(?:deny|drop|reject|block)\b|^\s*deny\s*[{:]""", body if head is not line else line, re.I | re.M) and not re.search(r"^\s*(?:resource|module)\b.*security_group\"\s", head):
            return False
        if len(body) < 2500 and re.search(r"""(?:type|direction)["']?\s*[:=]\s*["']?(?:ingress|inbound)""", body, re.I):
            return True
        key = re.split(r"0\.0\.0\.0/0", head)[0]
        if _OUT.search(key):
            return False
        if _IN.search(key):
            return True
        if re.match(r"\s*resource\b|\s*[\w-]+:\s*$", head) and _IN.search(body) and not _OUT.search(body):
            return True
    return None


def statement(lines: list[str], idx: int) -> str:
    """The IAM policy statement that this line belongs to, or nothing."""
    for head, body in parents(lines, idx):
        if _STMT.search(body) and not re.search(r"statements?[\"']?\s*[:=]\s*\[|^\s*(?:data|resource)\b", head, re.I) and not re.match(r"\s*(?:-\s*)?[\"']?(?:not_?)?(?:actions?|resources?|principals?|condition)\b", head, re.I):
            return body
    return ""


_ANY = r"""["']?\*["']?"""
_ANY_PRINCIPAL = re.compile(rf"""principals?["']?\s*[:=]\s*{_ANY}\s*(?:[,}}\n]|$)|["']?AWS["']?\s*[:=]\s*\[?\s*{_ANY}|identifiers\s*=\s*\[\s*["']\*["']""", re.I)
_ALL_ACTIONS = re.compile(r"""\b(?<!not)actions?["']?\s*[:=]\s*\[?\s*["']?\*["']?\s*(?:[,\]}]|$)""", re.I | re.M)


def iam_problem(lines: list[str], idx: int) -> str:
    """"trust" (anyone may use it), "assume" (may take on any role), "all" (every action), or nothing. Reads the whole statement."""
    line = lines[idx]
    if "*" not in line:
        return ""
    st = statement(lines, idx)
    if not st:
        if _ALL_ACTIONS.search(line):
            return "all"
        return "trust" if _ANY_PRINCIPAL.search(line) else ""
    if re.search(r"""effect["']?\s*[:=]\s*["']?deny""", st, re.I):
        return ""
    limited = re.search(r"""\bconditions?["']?\s*(?:[:={])""", st, re.I)
    if _ALL_ACTIONS.search(line):
        return "all"
    if _ANY_PRINCIPAL.search(line) or (re.search(r"identifiers", line) and re.search(r"""["']\*["']""", line)):
        return "" if limited else "trust"
    roles = re.search(r"sts:AssumeRole(?![A-Za-z])|sts:\*", st)
    if roles and not limited and re.search(rf"""\bresources?["']?\s*[:=]\s*\[?\s*{_ANY}\s*(?:[,\]}}]|$)""", line, re.I):
        return "assume"
    return ""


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


# Passwords: a name such as password, DB_PASSWORD, clientSecret or api_key, then its value. The command-line tool uses this too.
_PW_NAME = (
    r"(?:password|passwd|passphrase|passcode|secret(?:[_-]?key)?|(?<!jsonweb)token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"""|(?<![A-Za-z])(?:pwd|pass(?=["']?[ \t]*=|["'])))"""
)
_PW_VALUE = (
    r"""\$\{[^}\s]*\}(?=[\s,;"']|$)|\\"[^\n]*?\\"|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\[[^\]\s][^\]\n]*\]"""
    r"""|(?!\{+(?:["'\s}]|$)|\$\(|\$\{\{|!(?:Ref|GetAtt|Sub|ImportValue|Select|Join|FindInMap|Split|If)\s|\[(?:\s|$)|[|>][-+0-9]*[ \t]*(?:\n|$))(?:(?![,;&][\w.-]{1,40}[=:]|[,;]["'{]|[,;})\]"'\\]{1,4}(?:[\s,;]|$))\S)+"""
)
_PW_KEEP = re.compile(r"(?:<REDACTED_\w+>|\[REDACTED\w*\]|\$\{[^}]*\}|[\^~]?\d+\.\d+\.\d+|true|false|null|none|undefined|required|optional|enabled|disabled)", re.I)
_PW_REF = re.compile(
    r"\$[A-Z_][A-Z0-9_]*|(?:var|local|module|data|each|self|env|os|process\.env|random_password|(?:aws|google|azurerm)_[a-z_]+)"
    r"""\.[A-Za-z_][\w.\[\]"'*()-]*"""
)
_PW_KV_RE = re.compile(rf"""({_PW_NAME}(?:\\?["'])?[ \t]*(?:=>|:=|={{1,3}}|:)[ \t]*)({_PW_VALUE})""", re.I)
_PW_OPT_RE = re.compile(rf"(--[\w-]{{0,40}}?{_PW_NAME}[ \t]+)(?!-)({_PW_VALUE})", re.I)
_PW_BLOCK_RE = re.compile(rf"""^([ \t]*)([^\n]*?{_PW_NAME}["']?[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*\n)((?:\1[ \t]+[^\n]*(?:\n|\Z))+)""", re.I | re.M)
_PW_URL_RE = re.compile(r"""(://[^\s:/@"']*:)([^\s/?#"']+)@""")
_PW_AUTH_RE = re.compile(r"""(Authorization["']?[ \t]*[:=][ \t]*["']?Basic[ \t]+)[A-Za-z0-9+/_-]+=*""", re.I)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)")


def mask_passwords(text: str, token: str = "<REDACTED_SECRET>", found: list[str] | None = None) -> tuple[str, int]:
    """Hides the value, keeps the name. Leaves empty values, references such as var.db_password, and words such as true."""
    hits = 0

    def note(value: str) -> None:
        nonlocal hits
        hits += 1
        if found is not None:
            found.append(value)

    def kv(m: re.Match[str]) -> str:
        head, val = m.group(1), m.group(2)
        q = next((x for x in ('\\"', '"', "'") if val.startswith(x)), "")
        inner = val[len(q):-len(q)] if q and len(val) >= 2 * len(q) and val.endswith(q) else val
        if not inner or _PW_KEEP.fullmatch(inner) or (not q and _PW_REF.fullmatch(inner)):
            return m.group(0)
        note(inner)
        if inner != val:
            return head + q + token + q
        if val[0] == "[" and val[-1] == "]":
            return f'{head}["{token}"]'
        # A bare number after a quoted name is JSON: keep the file readable.
        return f'{head}"{token}"' if re.search(r'"\s*:\s*$', head) and val.isdigit() else head + token

    def block(m: re.Match[str]) -> str:
        if token in m.group(3):
            return m.group(0)
        note(m.group(3).strip())
        return f"{m.group(1)}{m.group(2)}{m.group(1)}  {token}\n"

    def url(m: re.Match[str]) -> str:
        if _PW_KEEP.fullmatch(m.group(2)):
            return m.group(0)
        note(m.group(2))
        return m.group(1) + token + "@"

    def auth(m: re.Match[str]) -> str:
        nonlocal hits
        hits += 1
        return m.group(1) + token

    text = _PW_AUTH_RE.sub(auth, text)
    text = _PW_URL_RE.sub(url, text)
    text = _PW_BLOCK_RE.sub(block, text)
    text = _PW_KV_RE.sub(kv, text)
    text = _PW_OPT_RE.sub(kv, text)
    return text, hits


def sanitize_telemetry(text: str) -> str:
    out = _PEM_RE.sub("<REDACTED_PRIVATE_KEY>", text)
    for rx, repl in RAW_SECRET_PATTERNS:
        out = rx.sub(repl, out)
    out, _ = mask_passwords(out)
    out = B64_RE.sub(_redact_b64, out)
    out = EMAIL_RE.sub("<REDACTED_EMAIL>", out)
    out = MAC_RE.sub("<REDACTED_MAC>", out)
    out = PRIVATE_V6_RE.sub("[INTERNAL_NET]", out)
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
        f"- [{rid}] {sev}: {fix} (How to fix: https://meridianpeakdigital.com/tools/meridian-lint?ref=meridian-lint#{rid})"
        for rid, sev, rx, fix in rules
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
        snippet = str(args.get("snippet", ""))
        rows = snippet.splitlines()
        # An open address counts unless the text shows that it is outbound, a route or a deny rule.
        skip = {"DRIFT-NET-001"} if not any(_OPEN_CIDR.search(r) and open_to_internet(rows, i) is not False for i, r in enumerate(rows)) else set()
        txt = _eval_rules("DRIFT", snippet, [r for r in DRIFT_RULES if r[0] not in skip])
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
