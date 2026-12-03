#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_audit::{
    compute_security_score, format_json, format_sarif, normalize_remote_repo_url, scan_path,
    ScanConfig, Severity,
};

#[derive(Clone, Copy)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    eprintln!(
        "agent-audit {VERSION} — Pre-install security scanner for AI agents, skills, MCPs & local LLMs\n\
         \n\
         USAGE:\n\
           agent-audit [PATH | https://github.com/owner/repo | github:owner/repo] [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --ports             Also probe common local AI ports (11434, 8080, 5678, 6333, 1234)\n\
           --format <fmt>      Output format: text (default), json, sarif\n\
           --fail-on <sev>     Exit code 1 if finding >= severity: low, medium, high (default), critical, none\n\
           -V, --version       Print version information\n\
           -h, --help          Show this help message"
    );
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s.to_lowercase().as_str() {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn shallow_clone_temp(url: &str) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = env::temp_dir().join(format!("agent-audit-{}-{ts}", std::process::id()));
    let status = Command::new("git")
        .args(["clone", "--depth", "1", "--quiet", "--", url])
        .arg(&temp_dir)
        .status()
        .map_err(|e| format!("Failed to launch `git`: {e}"))?;
    if !status.success() {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(format!("`git clone --depth 1` failed for `{url}`"));
    }
    Ok(temp_dir)
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut target_arg = String::from(".");
    let mut check_ports = false;
    let mut format = OutputFormat::Text;
    let mut fail_on: Option<Severity> = Some(Severity::High);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("agent-audit {VERSION}");
                return ExitCode::SUCCESS;
            }
            "--ports" => check_ports = true,
            "--format" => match args.next().as_deref() {
                Some("text") => format = OutputFormat::Text,
                Some("json") => format = OutputFormat::Json,
                Some("sarif") => format = OutputFormat::Sarif,
                other => {
                    eprintln!("Unsupported --format value: {:?}", other);
                    return ExitCode::from(2);
                }
            },
            "--fail-on" => match args.next().as_deref() {
                Some("none") => fail_on = None,
                Some(s) => match parse_severity(s) {
                    Some(sev) => fail_on = Some(sev),
                    None => {
                        eprintln!("Invalid --fail-on severity: {s}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("Missing value for --fail-on");
                    return ExitCode::from(2);
                }
            },
            p if !p.starts_with('-') => target_arg = p.to_string(),
            other => {
                eprintln!("Unknown option: {other}");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    let remote_url = match normalize_remote_repo_url(&target_arg) {
        Ok(url) => url,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };

    let (scan_dir, cleanup_dir) = match &remote_url {
        Some(url) => match shallow_clone_temp(url) {
            Ok(dir) => (dir.clone(), Some(dir)),
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::from(1);
            }
        },
        None => (PathBuf::from(&target_arg), None),
    };

    let cfg = ScanConfig {
        check_ports,
        ..ScanConfig::default()
    };
    let findings = scan_path(&scan_dir, &cfg);
    let score = compute_security_score(&findings);

    if let Some(dir) = cleanup_dir {
        let _ = fs::remove_dir_all(dir);
    }

    match format {
        OutputFormat::Json => println!("{}", format_json(&findings)),
        OutputFormat::Sarif => println!("{}", format_sarif(&findings)),
        OutputFormat::Text => {
            let verdict = if findings.iter().any(|f| f.severity >= Severity::High) {
                "BLOCK"
            } else if !findings.is_empty() {
                "REVIEW"
            } else {
                "PASS"
            };
            println!(
                "agent-audit {VERSION}: {verdict} | Score: {score}/100 | {} finding(s) in `{target_arg}`",
                findings.len()
            );
            if !findings.is_empty() {
                println!();
                for f in &findings {
                    let loc = if f.line > 0 {
                        format!("{}:{}", f.location, f.line)
                    } else {
                        f.location.clone()
                    };
                    println!(
                        "[{}] {} ({}) @ {}",
                        f.severity.as_str(),
                        f.rule_id,
                        f.category,
                        loc
                    );
                    println!("  Issue: {}", f.message);
                    println!("  Fix:   {}\n", f.remediation);
                }
            }
        }
    }

    if let Some(threshold) = fail_on {
        if findings.iter().any(|f| f.severity >= threshold) {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}
