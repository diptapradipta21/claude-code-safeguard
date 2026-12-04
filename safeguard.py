#!/usr/bin/env python3
"""
claude-code-safeguard — Zero-Leak Secret Interceptor & Security Sandbox for Claude Code CLI.
Scans prompts, tool calls, and file reads to prevent inadvertent leaking of API keys,
passwords, JWT tokens, AWS credentials, and .env files to LLM contexts.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

__version__ = "0.5.0"

# High-entropy & known API key regex patterns (specific patterns first, generic fallback last)
SECRET_PATTERNS: List[Tuple[str, str]] = [
    (r"\bghp_[a-zA-Z0-9]{36}\b", "GitHub Personal Access Token (Classic)"),
    (r"\bgithub_pat_[a-zA-Z0-9_]{82}\b", "GitHub Fine-Grained Personal Access Token"),
    (r"\bghs_[a-zA-Z0-9]{36}\b", "GitHub App Installation Token"),
    (r"\bghu_[a-zA-Z0-9]{36}\b", "GitHub User-to-Server Token"),
    (r"\bghr_[a-zA-Z0-9]{36}\b", "GitHub Refresh Token"),
    (r"\bgho_[a-zA-Z0-9]{36}\b", "GitHub OAuth Access Token"),
    (r"\bglpat-[a-zA-Z0-9_\-]{20,}\b", "GitLab Personal Access Token"),
    (r"\bnpm_[a-zA-Z0-9]{36}\b", "NPM Access Token"),
    (r"\b[MN][A-Za-z\d]{23,26}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}\b", "Discord Bot Token"),
    (r"\bsk-ant-[a-zA-Z0-9_\-]{80,}\b", "Anthropic API Key"),
    (r"\bsk-ant-admin-[a-zA-Z0-9_\-]{32,}\b", "Anthropic Workspace Key"),
    (r"\bsk-[a-zA-Z0-9]{48}\b", "OpenAI API Key"),
    (r"\bsk-[a-f0-9]{32}\b", "DeepSeek API Key"),
    (r"\bsbp_[a-zA-Z0-9]{40}\b", "Supabase Service Token"),
    (r"\bSG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}\b", "SendGrid API Key"),
    (r"(?:sk|rk)_live_[0-9a-zA-Z]{24,}", "Stripe Live Secret Key"),
    (r"\b[0-9]{8,10}:[a-zA-Z0-9_-]{35}\b", "Telegram Bot Token"),
    (r"\bhf_[a-zA-Z0-9]{34,}\b", "Hugging Face Access Token"),
    (r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+", "Slack Webhook URL"),
    (r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b", "JSON Web Token (JWT)"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS Access Key ID"),
    (r"\bAC[a-f0-9]{32}\b", "Twilio Account SID"),
    (r"\bkey-[0-9a-zA-Z]{32}\b", "Mailgun API Key"),
    (r"\bpypi-AgEIcHlwaS5vcmcCJ[A-Za-z0-9_\-]{50,}\b", "PyPI Upload Token"),
    (r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b", "Postman API Key"),
    (r"\bAIza[0-9A-Za-z-_]{35}\b", "Google API Key"),
    (r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----", "Private Cryptographic Key"),
    (r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", "Private Cryptographic Key"),
    (r"(?i)Bearer\s+([a-zA-Z0-9_\-\.]{25,})", "Bearer Authentication Token"),
    (r"(?i)(api[_-]?key|secret|token|password|passwd|auth)[\s:=]+['\"]?([a-zA-Z0-9_\-\.]{16,})['\"]?", "Generic Secret/API Key"),
]


def get_staged_files() -> List[str]:
    """Retrieve list of staged git files using git diff --cached."""
    import subprocess
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True,
            text=True,
            check=True
        )
        return [f.strip() for f in res.stdout.splitlines() if f.strip()]
    except Exception:
        return []


def scan_text(
    text: str,
    redact: bool = True,
    allowlist: Optional[Set[str]] = None
) -> Tuple[List[Tuple[str, str]], str]:
    found_secrets: List[Tuple[str, str]] = []
    sanitized_text = text
    allowed = allowlist or set()

    for pattern, name in SECRET_PATTERNS:
        matches = list(re.finditer(pattern, sanitized_text))
        for m in matches:
            secret_val = m.group(0)
            # --allow accepts substrings as documented, not only exact values.
            if secret_val in allowed or any(tok in secret_val for tok in allowed):
                continue
            found_secrets.append((name, secret_val))
            sanitized_text = sanitized_text.replace(
                secret_val,
                f"[REDACTED_{name.upper().replace(' ', '_').replace('/', '_').replace('(', '').replace(')', '')}]"
            )

    return found_secrets, sanitized_text if redact else text


def read_text_safely(file_path: Path) -> Optional[str]:
    """Return decoded UTF-8 text, or None for binary/non-UTF8 files.

    Decoding with errors="ignore" and writing the result back would corrupt
    binary files during --redact, so undecodable files are skipped entirely.
    """
    try:
        data = file_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_file(
    file_path: str,
    redact: bool = False,
    quiet: bool = False,
    allowlist: Optional[Set[str]] = None,
    stats: Optional[Dict[str, int]] = None
) -> Tuple[bool, List[Dict[str, str]]]:
    p = Path(file_path)
    if not p.exists():
        if not quiet:
            print(f"[-] File not found: {file_path}", file=sys.stderr)
        return False, []

    content = read_text_safely(p)
    if content is None:
        if stats is not None:
            stats["skipped"] = stats.get("skipped", 0) + 1
        if not quiet:
            print(f"[~] Skipped binary/non-UTF8 file: {file_path}", file=sys.stderr)
        return True, []
    secrets, sanitized = scan_text(content, redact=redact, allowlist=allowlist)

    findings: List[Dict[str, str]] = []
    for name, val in secrets:
        preview = val[:8] + "..." + val[-4:] if len(val) > 16 else "[HIDDEN]"
        findings.append({
            "type": name,
            "preview": preview,
            "path": str(p)
        })

    if secrets:
        if not quiet:
            print(f"🚨 [DANGER] Found {len(secrets)} sensitive credentials in {file_path}:")
            for f in findings:
                print(f"   • {f['type']}: {f['preview']}")
        if redact:
            p.write_text(sanitized, encoding="utf-8")
            if not quiet:
                print(f"   [✓] File automatically sanitized & redacted.")
        return False, findings
    else:
        if not quiet:
            print(f"✅ [CLEAN] No leaked credentials detected in {file_path}.")
        return True, []


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Leak Security Interceptor for Claude Code CLI.")
    parser.add_argument("target", nargs="?", default=".", help="File or directory path to audit for secret leaks")
    parser.add_argument("--redact", action="store_true", help="Automatically redact secrets in-place with safe placeholders")
    parser.add_argument("--check", action="store_true", help="CI/Audit mode: fail with exit 1 if secrets found, no file writes")
    parser.add_argument("--stdin", action="store_true", help="Read input text directly from standard input (pipe mode)")
    parser.add_argument("--json", action="store_true", help="Output audit report as structured JSON")
    parser.add_argument("--exclude-dir", nargs="*", default=[], help="Directory names to ignore during scanning")
    parser.add_argument("--allow", "--allowlist", default="", help="Comma-separated tokens/substrings to exempt from detection")
    parser.add_argument("--staged", action="store_true", help="Audit git staged files before commit (pre-commit guard)")
    parser.add_argument("--max-file-size", type=int, default=2048, metavar="KB",
                        help="Skip files larger than this many kilobytes (default: 2048)")

    parser.add_argument("--version", action="version", version=f"claude-code-safeguard {__version__}")

    args = parser.parse_args()

    if args.check and args.redact:
        print("[x] --check is read-only and cannot be combined with --redact.", file=sys.stderr)
        sys.exit(2)
    if args.check:
        args.redact = False
    if args.max_file_size <= 0:
        print("[x] --max-file-size must be a positive number of kilobytes.", file=sys.stderr)
        sys.exit(2)

    allow_set = set(t.strip() for t in args.allow.split(",") if t.strip())

    if args.stdin:
        input_data = sys.stdin.read()
        secrets, clean = scan_text(input_data, redact=True, allowlist=allow_set)
        if secrets and not args.json:
            print(f"[!] Safeguard intercepted {len(secrets)} credentials.", file=sys.stderr)
        if args.json:
            report = {
                "input": "stdin",
                "clean": len(secrets) == 0,
                "findings_count": len(secrets),
                "findings": [{"type": s[0], "preview": s[1][:8] + "..." + s[1][-4:] if len(s[1]) > 16 else "[HIDDEN]"} for s in secrets]
            }
            print(json.dumps(report, indent=2))
        else:
            sys.stdout.write(clean)
        sys.exit(0 if len(secrets) == 0 else 1)

    if args.staged:
        staged_files = get_staged_files()
        if not staged_files:
            if not args.json:
                print("[*] No staged git files detected to scan.")
            else:
                print(json.dumps({"staged": True, "files_scanned": 0, "findings_count": 0, "clean": True, "findings": []}, indent=2))
            sys.exit(0)

        all_findings: List[Dict[str, str]] = []
        scanned_count = 0
        all_clean = True
        stats: Dict[str, int] = {"skipped": 0}
        max_bytes = args.max_file_size * 1024
        for sf in staged_files:
            p = Path(sf)
            if not p.is_file():
                continue
            if p.stat().st_size > max_bytes:
                stats["skipped"] += 1
                continue
            scanned_count += 1
            clean, findings = scan_file(str(p), redact=args.redact, quiet=args.json, allowlist=allow_set, stats=stats)
            if not clean:
                all_clean = False
                all_findings.extend(findings)

        if args.json:
            report = {
                "staged": True,
                "files_scanned": scanned_count,
                "findings_count": len(all_findings),
                "files_skipped": stats["skipped"],
                "clean": all_clean,
                "findings": all_findings
            }
            print(json.dumps(report, indent=2))
        sys.exit(0 if all_clean else 1)

    target_path = Path(args.target)
    quiet_mode = args.json

    excluded_dirs = set(args.exclude_dir) | {"node_modules", ".git", "__pycache__", ".venv", "venv"}

    all_findings: List[Dict[str, str]] = []
    scanned_count = 0
    all_clean = True
    stats = {"skipped": 0}
    max_bytes = args.max_file_size * 1024

    if target_path.is_file():
        if target_path.stat().st_size > max_bytes:
            stats["skipped"] += 1
            if not quiet_mode:
                print(f"[~] Skipped oversized file ({target_path.stat().st_size} bytes): {target_path}", file=sys.stderr)
        else:
            scanned_count = 1
            clean, findings = scan_file(str(target_path), redact=args.redact, quiet=quiet_mode, allowlist=allow_set, stats=stats)
            all_clean = clean
            all_findings.extend(findings)
    else:
        for f in target_path.rglob("*"):
            if not f.is_file():
                continue
            # Skip hidden parent directories or explicitly excluded directories
            if any(part.startswith(".") for part in f.parts[:-1]) or any(part in excluded_dirs for part in f.parts):
                continue
            # Skip hidden dotfiles, except .env* files which are common leak vectors
            if f.name.startswith(".") and not f.name.startswith(".env"):
                continue
            if f.stat().st_size > max_bytes:
                stats["skipped"] += 1
                if not quiet_mode:
                    print(f"[~] Skipped oversized file ({f.stat().st_size} bytes): {f}", file=sys.stderr)
                continue
            scanned_count += 1
            clean, findings = scan_file(str(f), redact=args.redact, quiet=quiet_mode, allowlist=allow_set, stats=stats)
            if not clean:
                all_clean = False
                all_findings.extend(findings)

    if args.json:
        report = {
            "target": str(target_path),
            "files_scanned": scanned_count,
            "findings_count": len(all_findings),
            "files_skipped": stats["skipped"],
            "clean": all_clean,
            "findings": all_findings
        }
        print(json.dumps(report, indent=2))

    sys.exit(0 if all_clean else 1)


if __name__ == "__main__":
    main()
