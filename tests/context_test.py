#!/usr/bin/env python3
"""Rules that read the whole block: inbound or outbound, allow or deny, with or without a condition."""
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "meridian-lint" / "meridian-lint"
OPEN = '    cidr_blocks = ["0.0.0.0/0"]\n'
TRUST = 'resource "aws_iam_role" "r" {\n  assume_role_policy = jsonencode({\n    Statement = [\n      {\n        Effect    = "%s"\n        Principal = { AWS = "*" }\n        Action    = "sts:AssumeRole"\n%s      },\n    ]\n  })\n}\n'
DOC = 'data "aws_iam_policy_document" "d" {\n  statement {\n    effect    = "%s"\n    actions   = ["%s"]\n    resources = ["*"]\n%s  }\n}\n'
CASES = [
    ("in.tf", 'resource "aws_security_group" "s" {\n  ingress {\n' + OPEN + "  }\n}\n", {"F-14"}),
    ("out.tf", 'resource "aws_security_group" "s" {\n  egress {\n' + OPEN + "  }\n}\n", set()),
    ("rule_in.tf", 'resource "aws_security_group_rule" "s" {\n  type = "ingress"\n' + OPEN + "}\n", {"F-14"}),
    ("rule_out.tf", 'resource "aws_security_group_rule" "s" {\n' + OPEN + '  type = "egress"\n}\n', set()),
    ("route.tf", 'resource "aws_route" "r" {\n  destination_cidr_block = "0.0.0.0/0"\n}\n', set()),
    ("gcp.tf", 'resource "google_compute_firewall" "f" {\n  source_ranges = ["0.0.0.0/0"]\n  allow {\n    protocol = "tcp"\n  }\n}\n', {"F-14"}),
    ("gcp_deny.tf", 'resource "google_compute_firewall" "f" {\n  source_ranges = ["0.0.0.0/0"]\n  deny {\n    protocol = "tcp"\n  }\n}\n', set()),
    ("sg.yaml", "Resources:\n  S:\n    Properties:\n      SecurityGroupIngress:\n        - IpProtocol: tcp\n          CidrIp: 0.0.0.0/0\n", {"F-14"}),
    ("sg_out.yaml", "Resources:\n  S:\n    Properties:\n      SecurityGroupEgress:\n        - IpProtocol: tcp\n          CidrIp: 0.0.0.0/0\n", set()),
    ("net.yaml", "spec:\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n", set()),
    ("drop.json", '{\n  "default_block_ingress": {\n    "action": "DROP",\n    "source_ip": "0.0.0.0/0"\n  }\n}\n', set()),
    ("trust.tf", TRUST % ("Allow", ""), {"F-07"}),
    ("trust_deny.tf", TRUST % ("Deny", ""), set()),
    ("trust_cond.tf", TRUST % ("Allow", '        Condition = { StringEquals = { "sts:ExternalId" = "x" } }\n'), set()),
    ("assume.tf", DOC % ("Allow", "sts:AssumeRole", ""), {"F-07"}),
    ("assume_cond.tf", DOC % ("Allow", "sts:AssumeRole", '    condition {\n      test = "StringEquals"\n    }\n'), set()),
    ("metric.tf", DOC % ("Allow", "cloudwatch:PutMetricData", ""), set()),
    ("all.tf", DOC % ("Allow", "*", ""), {"F-13"}),
    ("all_deny.tf", DOC % ("Deny", "*", ""), set()),
    ("one_line.json", '{\n  "Statement": [{ "Effect": "Allow", "Action": "sts:AssumeRole*", "Resource": "*" }]\n}\n', {"F-07"}),
    ("one_line_deny.json", '{ "Statement": [{ "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*" }] }\n', set()),
    ("one_line_two.json", '{ "Statement": [{ "Effect": "Deny", "Action": "*", "Resource": "*" },\n { "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject", "Resource": "a" }] }\n', {"F-07"}),
    ("one_line_sg.tf", 'resource "aws_security_group" "s" {\n  egress  { cidr_blocks = ["0.0.0.0/0"] }\n}\n', set()),
    ("one_line_in.tf", 'resource "aws_security_group" "s" {\n  ingress { cidr_blocks = ["0.0.0.0/0"] }\n}\n', {"F-14"}),
    ("policy.json", '{"Statement": [{\n  "Effect": "Allow",\n  "Action": "*",\n  "Resource": "*"\n}]}\n', {"F-13"}),
]


def main() -> None:
    env = {**os.environ, "MPD_SCRUBBER_DIR": "/nonexistent"}
    with tempfile.TemporaryDirectory() as td:
        for name, text, want in CASES:
            f = pathlib.Path(td) / name
            f.write_text(text, encoding="utf-8")
            run = subprocess.run(["bash", str(CLI), "drift", str(f)], capture_output=True, text=True, env=env)
            got = {ln.split()[1] for ln in run.stdout.splitlines() if ln.startswith("[DRIFT]")}
            assert got == want and run.returncode == (1 if want else 0), (name, want, run.stdout, run.stderr)
        # Very long files must stay quick. 2.9.3 took more than a minute on files like these.
        policy = {"Statement": [{"Effect": "Allow", "Action": ["s3:Get*"], "Resource": [f"arn:aws:s3:::b{i}/*"]} for i in range(3000)]}
        policy["Statement"].append({"Effect": "Allow", "Action": "*", "Resource": "*"})
        rules = "ingress:\n" + "".join(f"  - port: {i}\n    cidrBlocks:\n      - 0.0.0.0/0\n" for i in range(3000))
        for name, text, want in (("long.json", json.dumps(policy, indent=1), {"F-13"}), ("long.yaml", rules, {"F-14"})):
            f = pathlib.Path(td) / name
            f.write_text(text, encoding="utf-8")
            run = subprocess.run(["bash", str(CLI), "drift", str(f)], capture_output=True, text=True, env=env, timeout=30)
            assert {ln.split()[1] for ln in run.stdout.splitlines() if ln.startswith("[DRIFT]")} == want, (name, run.stdout[:300], run.stderr[:300])
            f.unlink()
        # A planted module in the scanned folder must never be loaded.
        (pathlib.Path(td) / "mcp_server.py").write_text("raise SystemExit(99)\n")
        run = subprocess.run(["bash", str(CLI), "drift", "."], capture_output=True, text=True, env=env, cwd=td)
        assert run.returncode == 1 and "[DRIFT]" in run.stdout, run.stderr
        # Secret removal must work with nothing but this folder.
        f = pathlib.Path(td) / "log.txt"
        f.write_text('password = "hunter2hunter2"\na@b.io 10.0.1.5\n')
        run = subprocess.run(["bash", str(CLI), "secret", "--input", str(f)], capture_output=True, text=True, env=env)
        assert run.returncode == 0 and not any(x in run.stdout for x in ("hunter2", "a@b.io", "10.0.1.5")), run.stderr
        # Each password case on its own, then a folder: nothing may be left, and references must survive.
        cases = json.loads((ROOT / "tests" / "password_cases.json").read_text("utf-8"))
        src, out = pathlib.Path(td) / "src", pathlib.Path(td) / "out"
        src.mkdir()
        (src / "json.py").write_text("raise SystemExit(98)\n")
        (src / "all.log").write_text("\n".join(raw for raw, _ in cases["hide"]) + "\n", encoding="utf-8")
        (src / "main.tf").write_text('a = var.db_password\npassword = var.db_password\nDB_PASSWORD = "hunter2secret"\nnote = "hunter2secret"\n')
        (src / ".env").write_text("DB_PASSWORD=zebra4242zebra\n")
        (src / "x.yaml").write_text("seen: zebra4242zebra\n")
        run = subprocess.run(["bash", str(CLI), "sanitize", "--input", "all.log"], capture_output=True, text=True, env=env, cwd=src)
        assert run.returncode == 0 and "REDACTED" in run.stdout, run.stderr
        left = [ln for ln in run.stdout.splitlines() if any(x in ln for x in ("hunter2", "12345678", "MIIabc", "Ym9iOmh1"))]
        assert not left, left
        public = "peer 2001:db9:1:2::5 up"  # a public IPv6 address: the command line hides these as well
        for raw, gone in [*cases["address_hide"], [public, "db9"]]:
            (src / "one.log").write_text(raw + "\n")
            run = subprocess.run(["bash", str(CLI), "sanitize", "--input", "one.log"], capture_output=True, text=True, env=env, cwd=src)
            assert run.returncode == 0 and run.stdout.strip() and gone.lower() not in run.stdout.lower(), (raw, run.stdout, run.stderr)
        same = "\n".join(cases["address_same"]) + "\n"
        (src / "one.log").write_text(same)
        run = subprocess.run(["bash", str(CLI), "sanitize", "--input", "one.log"], capture_output=True, text=True, env=env, cwd=src)
        assert run.stdout == same, run.stdout
        run = subprocess.run(["bash", str(CLI), "collect", str(src), "--out", str(out)], capture_output=True, text=True, env=env, cwd=src)
        assert run.returncode == 0, run.stdout + run.stderr
        got = "".join(f.read_text("utf-8") for f in out.rglob("*") if f.is_file())
        assert not any(x in got for x in ("hunter2", "zebra4242", "MIIabc")), got
        assert "password = var.db_password" in got, got
    print("CONTEXT_OK", len(CASES))


if __name__ == "__main__":
    main()
