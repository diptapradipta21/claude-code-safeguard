# 🛡️ Claude Code Safeguard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Security Tested](https://img.shields.io/badge/Security-Zero%20Leak-red.svg)](#)
[![Claude Code CLI](https://img.shields.io/badge/CLI-Claude%20Code-purple.svg)](https://claude.ai/)

> **Zero-Leak Secret Interceptor & Security Sandbox for Claude Code CLI. Pre-scans files, intercepts tool arguments, and redacts exposed credentials before they enter LLM prompts.**

---

## 💡 The Problem
When using autonomous coding agents, developers frequently ask Claude to analyze `.env` files, read configuration dumps, or inspect logs. AI agents accidentally ingest live private keys, AWS secrets, and database passwords into remote prompt contexts, risking severe credential leaks.

## 🚀 The Solution
`claude-code-safeguard` provides an automated pre-execution defense layer:
- **Catches High-Entropy Keys:** GitHub PATs & OAuth (`ghp_*`, `gho_*`, `ghs_*`, `ghu_*`, `ghr_*`), Anthropic `sk-ant-*`, OpenAI keys, DeepSeek keys, PyPI upload tokens, Postman API keys, Supabase tokens, SendGrid credentials, Bearer tokens, AWS keys, Telegram bot tokens, Stripe live secrets, HuggingFace tokens, Slack webhooks, and private RSA keys.
- **Pipe / Pre-Hook Mode:** Intercepts terminal outputs before feeding into Claude.
- **In-Place Redaction:** Safely replaces secrets with harmless `[REDACTED]` tokens.
- **CI / Audit Mode:** Fail builds immediately if secrets are detected with `--check`.
- **Structured JSON Telemetry:** Pipe machine-readable security findings directly to MCP servers or security dashboards with `--json`.

---

## ⚡ Quick Start

```bash
# Scan a directory for credentials
python3 safeguard.py ./my-project

# Auto-sanitize files in-place
python3 safeguard.py ./my-project --redact

# Output structured JSON audit report for CI/CD or agent pipelines
python3 safeguard.py ./my-project --json

# Exclude custom directories (auto-skips node_modules, .venv, .git)
python3 safeguard.py ./my-project --exclude-dir build dist cache

# Run in CI mode (exit code 1 on leak, no file modification)
python3 safeguard.py ./my-project --check

# Audit git staged files before commit (pre-commit guard)
python3 safeguard.py --staged

# Pipe terminal output before passing to Claude
cat production.env | python3 safeguard.py --stdin

# Print version
python3 safeguard.py --version
```

`--check` is strictly read-only: it exits 1 when secrets are present and exits 2 if
combined with `--redact`, so a CI job can never rewrite a working tree by accident.

Private key blocks (RSA/EC/OPENSSH/PGP) are redacted as a whole block including the
base64 body, not just the `-----BEGIN ...-----` header.

`--allow` exempts exact values and substrings, so `--allow sk-test-` silences fixtures
without disabling the rule. Binary and non-UTF8 files are skipped untouched, so
`--redact` can never corrupt images or compiled artifacts, and files above
`--max-file-size` KB (default 2048) are skipped with a `files_skipped` count in JSON.

---

## 📄 License
MIT License - Copyright (c) 2026 Fajar Indra Pradipta Gajah.

## 🧪 Testing

```bash
python3 -m unittest discover tests
```
