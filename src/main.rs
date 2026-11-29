#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use agent_audit::{format_json, format_sarif, scan_path, ScanConfig, Severity};

#[derive(Clone, Copy)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

fn print_usage() {
    eprintln!(
        "agent-audit 0.1.0 — Security scanner for AI agents, MCP configs & local LLM setups\n\
         \n\
         USAGE:\n\
           agent-audit [PATH] [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --ports             Also probe common local AI ports (11434, 8080, 5678, 6333, 1234)\n\
           --format <fmt>      Output format: text (default), json, sarif\n\
           --fail-on <sev>     Exit code 1 if finding >= severity: low, medium, high (default), critical, none\n\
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

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut target = PathBuf::from(".");
    let mut check_ports = false;
    let mut format = OutputFormat::Text;
    let mut fail_on: Option<Severity> = Some(Severity::High);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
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
            p if !p.starts_with('-') => target = PathBuf::from(p),
            other => {
                eprintln!("Unknown option: {other}");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    let cfg = ScanConfig {
        check_ports,
        ..ScanConfig::default()
    };
    let findings = scan_path(&target, &cfg);

    match format {
        OutputFormat::Json => println!("{}", format_json(&findings)),
        OutputFormat::Sarif => println!("{}", format_sarif(&findings)),
        OutputFormat::Text => {
            if findings.is_empty() {
                println!("agent-audit: PASS — 0 security findings in `{}`", target.display());
            } else {
                println!(
                    "agent-audit: {} finding(s) in `{}`\n",
                    findings.len(),
                    target.display()
                );
                for f in &findings {
                    let loc = if f.line > 0 {
                        format!("{}:{}", f.location, f.line)
                    } else {
                        f.location.clone()
                    };
                    println!("[{}] {} ({}) @ {}", f.severity.as_str(), f.rule_id, f.category, loc);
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
