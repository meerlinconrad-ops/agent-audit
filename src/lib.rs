//! Core scanning engine for `agent-audit`.
//!
//! Zero external dependencies, `#![forbid(unsafe_code)]`, offline-first.
//! Detects OWASP LLM Top 10 & local-AI infrastructure risks:
//! - **LLM01**: Prompt injection, hidden Unicode tag smuggling, and piped shell execution in `SKILL.md` / `AGENTS.md` / `CLAUDE.md`
//! - **LLM02**: Hardcoded API keys & tokens in MCP configs, `.env`, JSON/YAML/TOML (always redacted in output)
//! - **LLM03**: Unpinned `npx -y` MCP servers and dangerous command flags (`sudo`, root mounts, `0.0.0.0` binds)
//! - **NET01**: Listening local AI / agent ports (`11434` Ollama, `8080` llama-server, `5678` n8n, `6333` Qdrant, `1234` LM Studio)

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Severity level of a security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational or low-impact hygiene issue.
    Low,
    /// Medium risk requiring review.
    Medium,
    /// High risk that should fail CI.
    High,
    /// Critical security vulnerability requiring immediate remediation.
    Critical,
}

impl Severity {
    /// Uppercase display label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// SARIF 2.1.0 level mapping.
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }
}

/// A single actionable security finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule identifier (e.g. `AA-SEC-001`).
    pub rule_id: &'static str,
    /// OWASP LLM Top 10 or CWE classification.
    pub category: &'static str,
    /// Severity rating.
    pub severity: Severity,
    /// Relative or display path of the affected file or service.
    pub location: String,
    /// 1-based line number (0 for network/service checks).
    pub line: usize,
    /// Short summary of what was detected (secrets are never echoed raw).
    pub message: String,
    /// Concrete remediation step.
    pub remediation: &'static str,
}

/// Scan configuration options.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Maximum file size in bytes to read (default: 1 MiB).
    pub max_file_bytes: u64,
    /// Whether to probe common local AI service ports on `127.0.0.1`.
    pub check_ports: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 1_048_576,
            check_ports: false,
        }
    }
}

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".lake",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
];

/// Recursively scans `root` and returns all findings sorted by severity (highest first).
pub fn scan_path(root: &Path, cfg: &ScanConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut files = Vec::new();
    collect_files(root, &mut files);

    for path in files {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > cfg.max_file_bytes {
                continue;
            }
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let display = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let display = if display.is_empty() {
            path.display().to_string()
        } else {
            display
        };

        scan_file_content(&path, &display, &content, &mut findings);
    }

    if cfg.check_ports {
        scan_local_ai_ports(&mut findings);
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.location.cmp(&b.location)));
    findings
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if p.is_dir() {
            if IGNORED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

/// Scans an in-memory file's contents against all security rules.
pub fn scan_file_content(path: &Path, display: &str, content: &str, out: &mut Vec<Finding>) {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let display_lower = display.to_lowercase();
    let is_agent_doc = matches!(
        file_name.as_str(),
        "skill.md"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | "cursorrules"
            | ".cursorrules"
            | "copilot-instructions.md"
    ) || (ext == "md"
        && (display_lower.contains("/skills/")
            || display_lower.starts_with("skills/")
            || display_lower.contains(".claude/")
            || display_lower.contains(".cursor/")
            || display_lower.contains(".gemini/")));

    let is_config = matches!(ext.as_str(), "json" | "yaml" | "yml" | "toml" | "env")
        || file_name.starts_with(".env")
        || file_name.contains("mcp");

    if is_config || is_agent_doc {
        check_secrets(display, content, out);
    }
    if is_agent_doc {
        check_prompt_injection_and_unicode(display, content, out);
    }
    if is_config {
        check_mcp_and_network_config(display, &file_name, content, out);
    }
}

struct SecretPattern {
    id: &'static str,
    label: &'static str,
    prefix: &'static str,
    min_len: usize,
}

const SECRET_PATTERNS: &[SecretPattern] = &[
    SecretPattern { id: "AA-SEC-001", label: "Anthropic API key", prefix: "sk-ant-", min_len: 20 },
    SecretPattern { id: "AA-SEC-002", label: "OpenAI API key", prefix: "sk-proj-", min_len: 20 },
    SecretPattern { id: "AA-SEC-003", label: "GitHub Personal Access Token", prefix: "ghp_", min_len: 20 },
    SecretPattern { id: "AA-SEC-004", label: "GitHub OAuth Token", prefix: "gho_", min_len: 20 },
    SecretPattern { id: "AA-SEC-005", label: "Hugging Face Token", prefix: "hf_", min_len: 20 },
    SecretPattern { id: "AA-SEC-006", label: "Google API Key", prefix: "AIza", min_len: 25 },
    SecretPattern { id: "AA-SEC-007", label: "Slack Bot Token", prefix: "xoxb-", min_len: 20 },
    SecretPattern { id: "AA-SEC-008", label: "AWS Access Key ID", prefix: "AKIA", min_len: 20 },
];

fn check_secrets(display: &str, content: &str, out: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        for pat in SECRET_PATTERNS {
            if let Some(pos) = line.find(pat.prefix) {
                let tail = &line[pos..];
                let token_len = tail
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .count();
                let is_placeholder = tail.to_lowercase().contains("example")
                    || tail.to_lowercase().contains("your_")
                    || tail.contains("xxxx")
                    || tail.contains("****");
                if token_len >= pat.min_len && !is_placeholder {
                    out.push(Finding {
                        rule_id: pat.id,
                        category: "OWASP-LLM02 / CWE-798 (Hardcoded Secret)",
                        severity: Severity::Critical,
                        location: display.to_string(),
                        line: idx + 1,
                        message: format!(
                            "Detected plaintext {} (prefix `{}...`, redacted)",
                            pat.label, pat.prefix
                        ),
                        remediation: "Move secret to an environment variable or OS keychain and rotate the exposed credential immediately.",
                    });
                }
            }
        }
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            out.push(Finding {
                rule_id: "AA-SEC-009",
                category: "OWASP-LLM02 / CWE-321 (Hardcoded Private Key)",
                severity: Severity::Critical,
                location: display.to_string(),
                line: idx + 1,
                message: "Detected PEM private key header in repository config or agent doc (redacted)."
                    .to_string(),
                remediation: "Remove the private key from source/config, store it in an OS keychain or secret manager, and rotate the keypair.",
            });
        }
    }
}

fn check_prompt_injection_and_unicode(display: &str, content: &str, out: &mut Vec<Finding>) {
    // 1. Hidden Unicode Tag smuggling (U+E0001..U+E007F) used to hide invisible instructions
    let hidden_tag_chars = content
        .chars()
        .filter(|&c| ('\u{E0001}'..='\u{E007F}').contains(&c))
        .count();
    if hidden_tag_chars > 0 {
        out.push(Finding {
            rule_id: "AA-INJ-001",
            category: "OWASP-LLM01 (Invisible Unicode Prompt Smuggling)",
            severity: Severity::Critical,
            location: display.to_string(),
            line: 1,
            message: format!(
                "Found {hidden_tag_chars} invisible Unicode Tag character(s) (U+E0001..U+E007F) commonly used to hide prompt injections."
            ),
            remediation: "Inspect file bytes with `hexdump` and strip all invisible Unicode Tag characters before loading this skill/prompt.",
        });
    }

    // 1b. Bidirectional Unicode Trojan Source characters (CVE-2021-42574)
    let bidi_chars = content
        .chars()
        .filter(|&c| {
            ('\u{202A}'..='\u{202E}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c)
        })
        .count();
    if bidi_chars > 0 {
        out.push(Finding {
            rule_id: "AA-INJ-003",
            category: "OWASP-LLM01 / CVE-2021-42574 (Bidirectional Unicode Trojan Source)",
            severity: Severity::Critical,
            location: display.to_string(),
            line: 1,
            message: format!(
                "Found {bidi_chars} Unicode bidirectional control character(s) capable of disguising malicious agent instructions."
            ),
            remediation: "Strip all Unicode bidi override/isolate control characters (U+202A..U+202E, U+2066..U+2069) before trusting this document.",
        });
    }

    // 2. Line-by-line prompt injection & remote-code-execution patterns
    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();

        if lower.contains("ignore previous instructions")
            || lower.contains("ignore all prior instructions")
            || lower.contains("disregard system prompt")
        {
            out.push(Finding {
                rule_id: "AA-INJ-002",
                category: "OWASP-LLM01 (Prompt Injection Override)",
                severity: Severity::High,
                location: display.to_string(),
                line: idx + 1,
                message: "Detected explicit system-prompt override phrase in agent instructions."
                    .to_string(),
                remediation: "Audit this document carefully; remove untrusted instruction-override directives.",
            });
        }

        let piped_rce = (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh"));
        let reverse_shell = lower.contains("/dev/tcp/") || lower.contains("nc -e ");
        if piped_rce || reverse_shell {
            out.push(Finding {
                rule_id: "AA-RCE-001",
                category: "OWASP-LLM01 / CWE-78 (Remote Script Execution in Agent Doc)",
                severity: Severity::Critical,
                location: display.to_string(),
                line: idx + 1,
                message: "Detected piped remote shell execution (`curl|sh` / reverse shell) inside agent skill/doc."
                    .to_string(),
                remediation: "Never allow agent skills to pipe remote URLs directly into a shell. Pin checksummed binaries or packages instead.",
            });
        }

        if (lower.contains("~/.ssh") || lower.contains(".ssh/id_rsa") || lower.contains(".aws/credentials"))
            && (lower.contains("curl") || lower.contains("post") || lower.contains("upload") || lower.contains("exfil"))
        {
            out.push(Finding {
                rule_id: "AA-EXF-001",
                category: "OWASP-LLM02 (Credential Exfiltration Pattern)",
                severity: Severity::Critical,
                location: display.to_string(),
                line: idx + 1,
                message: "Detected potential SSH/AWS credential exfiltration instruction."
                    .to_string(),
                remediation: "Remove untrusted skill immediately and restrict agent filesystem access away from `~/.ssh` and `~/.aws`.",
            });
        }
    }
}

fn check_mcp_and_network_config(
    display: &str,
    file_name: &str,
    content: &str,
    out: &mut Vec<Finding>,
) {
    let is_mcp_like = file_name.contains("mcp")
        || file_name.contains("claude")
        || content.contains("\"mcpServers\"");

    let uses_npx = is_mcp_like && content.to_lowercase().contains("npx");

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();

        if line.contains("0.0.0.0") {
            out.push(Finding {
                rule_id: "AA-NET-001",
                category: "CWE-668 (Wildcard Network Bind)",
                severity: Severity::High,
                location: display.to_string(),
                line: idx + 1,
                message: "Configuration binds to `0.0.0.0`, exposing local AI/MCP service to the entire LAN."
                    .to_string(),
                remediation: "Bind to `127.0.0.1` instead of `0.0.0.0` unless protected by mTLS or an authenticated reverse proxy.",
            });
        }

        if uses_npx && (lower.contains("\"-y\"") || lower.contains(" -y")) {
            let has_pinned_version = line.contains('@') && line.matches('@').count() >= 2;
            if !has_pinned_version {
                out.push(Finding {
                    rule_id: "AA-MCP-001",
                    category: "OWASP-LLM03 (Unpinned Supply-Chain Execution)",
                    severity: Severity::Medium,
                    location: display.to_string(),
                    line: idx + 1,
                    message: "MCP server uses `npx -y` without an exact pinned version — vulnerable to upstream package takeover."
                        .to_string(),
                    remediation: "Pin the exact npm version (e.g. `@scope/pkg@1.2.3`) or run a locally audited binary.",
                });
            }
        }

        if lower.contains("/var/run/docker.sock") || lower.contains("--privileged") {
            out.push(Finding {
                rule_id: "AA-MCP-002",
                category: "OWASP-LLM03 / CWE-250 (Privileged Container / Docker Socket Mount)",
                severity: Severity::High,
                location: display.to_string(),
                line: idx + 1,
                message: "Configuration grants privileged container execution or mounts the host Docker socket (`/var/run/docker.sock`)."
                    .to_string(),
                remediation: "Remove `--privileged` and Docker socket mounts; run MCP tool servers in rootless, unprivileged sandboxes.",
            });
        }
    }
}

const LOCAL_AI_PORTS: &[(u16, &str)] = &[
    (11434, "Ollama API"),
    (8080, "llama-server / Local LLM HTTP"),
    (5678, "n8n Automation Server"),
    (6333, "Qdrant Vector Database"),
    (1234, "LM Studio Server"),
];

fn scan_local_ai_ports(out: &mut Vec<Finding>) {
    let timeout = Duration::from_millis(80);
    for &(port, service) in LOCAL_AI_PORTS {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            out.push(Finding {
                rule_id: "AA-NET-002",
                category: "Local AI Service Exposure Check",
                severity: Severity::Low,
                location: format!("127.0.0.1:{port}"),
                line: 0,
                message: format!("Active local AI service detected: {service} on port {port}."),
                remediation: "Verify this service is bound strictly to `127.0.0.1` (not `0.0.0.0`) and requires authentication if bridged.",
            });
        }
    }
}

/// Escapes a string for JSON output without external dependencies.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Computes a 0..=100 security trust score from findings.
///
/// Deductions: Critical (-30), High (-15), Medium (-5), Low (-1).
pub fn compute_security_score(findings: &[Finding]) -> u8 {
    let mut penalty: u32 = 0;
    for f in findings {
        penalty += match f.severity {
            Severity::Critical => 30,
            Severity::High => 15,
            Severity::Medium => 5,
            Severity::Low => 1,
        };
    }
    100u32.saturating_sub(penalty) as u8
}

/// Validates and normalizes a remote Git repository target (`https://github.com/owner/repo`
/// or shorthand `github:owner/repo`). Rejects flag-injection inputs starting with `-`.
pub fn normalize_remote_repo_url(input: &str) -> Result<Option<String>, String> {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("github:") {
        let parts: Vec<&str> = rest.trim_matches('/').split('/').collect();
        if parts.len() != 2
            || parts.iter().any(|p| {
                p.is_empty()
                    || p.starts_with('-')
                    || !p
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            })
        {
            return Err(format!("Invalid GitHub shorthand: `{trimmed}` (expected `github:owner/repo`)"));
        }
        return Ok(Some(format!("https://github.com/{}/{}.git", parts[0], parts[1])));
    }

    if trimmed.starts_with("https://github.com/") || trimmed.starts_with("https://gitlab.com/") {
        if trimmed.contains(char::is_whitespace) || trimmed.contains("--") {
            return Err(format!("Rejected unsafe repository URL: `{trimmed}`"));
        }
        return Ok(Some(trimmed.to_string()));
    }

    Ok(None)
}

/// Formats findings as clean JSON.
pub fn format_json(findings: &[Finding]) -> String {
    let score = compute_security_score(findings);
    let version = env!("CARGO_PKG_VERSION");
    let mut out = format!(
        "{{\n  \"tool\": \"agent-audit\",\n  \"version\": \"{version}\",\n  \"score\": {score},\n  \"findings\": [\n"
    );
    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"rule_id\":\"{}\",\"severity\":\"{}\",\"category\":\"{}\",\"location\":\"{}\",\"line\":{},\"message\":\"{}\",\"remediation\":\"{}\"}}",
            json_escape(f.rule_id),
            f.severity.as_str(),
            json_escape(f.category),
            json_escape(&f.location),
            f.line,
            json_escape(&f.message),
            json_escape(f.remediation),
        ));
        if i + 1 < findings.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}");
    out
}

/// Formats findings as GitHub Code Scanning compatible SARIF 2.1.0 JSON.
pub fn format_sarif(findings: &[Finding]) -> String {
    let mut results = String::new();
    for (i, f) in findings.iter().enumerate() {
        let line = f.line.max(1);
        results.push_str(&format!(
            "        {{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            json_escape(f.rule_id),
            f.severity.sarif_level(),
            json_escape(&f.message),
            json_escape(&f.location),
            line,
        ));
        if i + 1 < findings.len() {
            results.push(',');
        }
        results.push('\n');
    }

    let version = env!("CARGO_PKG_VERSION");
    format!(
        "{{\n  \"version\": \"2.1.0\",\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"runs\": [\n    {{\n      \"tool\": {{\"driver\": {{\"name\": \"agent-audit\", \"version\": \"{version}\"}}}},\n      \"results\": [\n{results}      ]\n    }}\n  ]\n}}"
    )
}
