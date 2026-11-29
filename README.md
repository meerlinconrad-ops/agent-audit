# 🛡️ `agent-audit` — Fast, Zero-Dependency Security Scanner for AI Agents, MCP Configs & Local LLMs

[![CI](https://github.com/meerlinconrad-ops/agent-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/meerlinconrad-ops/agent-audit/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-forbid(unsafe__code)-orange.svg)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-0_(Pure_std)-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **A single static Rust binary (`0` external crates, `#![forbid(unsafe_code)]`, runs in < 50 ms) that audits AI agent setups, MCP configurations, `SKILL.md` / `AGENTS.md` / `CLAUDE.md` prompt-injection vectors, leaked secrets, and exposed local LLM ports — with native GitHub Code Scanning SARIF 2.1.0 output.**

---

## Why `agent-audit`?

Developers install third-party MCP servers, agent skills (`SKILL.md`), and local AI services (`Ollama`, `llama-server`, `n8n`, `Qdrant`) every day — with almost zero security auditing. `agent-audit` catches the real-world risks before they hit production or compromise your workstation:

| Rule ID | Category | What It Catches |
|---|---|---|
| `AA-SEC-001..008` | **OWASP-LLM02 / CWE-798** | Plaintext API keys (`sk-ant-`, `sk-proj-`, `ghp_`, `gho_`, `hf_`, `AIza`, `xoxb-`, `AKIA`) in MCP configs, `.env`, JSON/YAML/TOML — **always redacted in output** |
| `AA-INJ-001` | **OWASP-LLM01** | **Invisible Unicode Tag Smuggling** (`U+E0001..U+E007F`) hiding prompt injections inside `SKILL.md` / `AGENTS.md` / `CLAUDE.md` |
| `AA-INJ-002` | **OWASP-LLM01** | Explicit system-prompt override directives inside untrusted agent docs |
| `AA-RCE-001` | **OWASP-LLM01 / CWE-78** | Piped remote shell execution (`curl ... \| bash`, reverse shells) embedded in agent skills |
| `AA-EXF-001` | **OWASP-LLM02** | SSH/AWS credential exfiltration patterns targeting `~/.ssh` or `~/.aws` |
| `AA-MCP-001` | **OWASP-LLM03** | Unpinned `npx -y` MCP servers vulnerable to upstream supply-chain takeover |
| `AA-NET-001..002` | **CWE-668** | Wildcard `0.0.0.0` binds in configs + live probe (`--ports`) for local AI services (`11434`, `8080`, `5678`, `6333`, `1234`) |

---

## Install & Run

### Option 1: Pre-built Binaries (macOS Apple Silicon & Linux x86_64)
Download the latest archive from [GitHub Releases](https://github.com/meerlinconrad-ops/agent-audit/releases/latest) (includes SHA-256 checksums).

### Option 2: Build from Source (`cargo`)
```bash
cargo install --git https://github.com/meerlinconrad-ops/agent-audit

# Pre-install audit ANY GitHub Agent Skill Pack or MCP repo before installing it!
agent-audit github:obra/superpowers
agent-audit https://github.com/meerlinconrad-ops/otp-verification

# Audit current repository (outputs Trust Score 0-100 + PASS/REVIEW/BLOCK)
agent-audit .

# Audit repo + check active local AI ports (Ollama, llama-server, n8n, Qdrant, LM Studio)
agent-audit . --ports

# Export GitHub Code Scanning SARIF 2.1.0 or JSON for CI
agent-audit . --format sarif > agent-audit.sarif
agent-audit . --format json
```

## GitHub Actions CI Integration

```yaml
- name: Audit AI Agent Configs & Skills
  run: |
    cargo install --git https://github.com/meerlinconrad-ops/agent-audit
    agent-audit . --format sarif > agent-audit.sarif
```
