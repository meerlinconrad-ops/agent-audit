# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` | Yes |
| `< 0.3.0` | Upgrade to latest release |

## Security Architecture & Invariants

`agent-audit` is designed with strict supply-chain and memory-safety guarantees:

- **`#![forbid(unsafe_code)]`**: Guaranteed zero `unsafe` blocks across the entire binary and library.
- **Zero External Crates**: Built exclusively on the Rust standard library (`std`), eliminating third-party transitive supply-chain risk.
- **Secret Redaction**: Detected API keys and tokens are never echoed in full in terminal, JSON, or SARIF outputs.
- **Git Flag-Injection Hardening**: Remote `github:` and `https://` inputs reject `-` prefixes, whitespace, and `--` arguments before invoking `git clone --depth 1 --`.

## Reporting a Vulnerability

If you discover a security vulnerability in `agent-audit` (for example, a secret-echo leak, bypass in Unicode/prompt-injection detection, or unsafe CLI argument handling), please do **not** open a public issue with live exploit details.

Instead, report it privately via GitHub Security Advisories (`Security` → `Advisories` → `Report a vulnerability`) or contact **merlin@conrad-ki.com**.
