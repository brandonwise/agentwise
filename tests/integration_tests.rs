use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn agentwise() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentwise"))
}

fn temp_path(prefix: &str, ext: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("agentwise-{}-{}.{}", prefix, nanos, ext))
}

fn write_scan_json_report(scan_target: &str) -> std::path::PathBuf {
    let output = agentwise()
        .args(["scan", scan_target, "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Scan failed for '{}': {}",
        scan_target,
        String::from_utf8_lossy(&output.stderr)
    );

    let path = temp_path("report", "json");
    fs::write(&path, &output.stdout).unwrap();
    path
}

// ── CLI basics ──────────────────────────────────────────────

#[test]
fn test_cli_version() {
    let output = agentwise().arg("--version").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agentwise"));
}

#[test]
fn test_cli_help() {
    let output = agentwise().arg("--help").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("scan"));
}

#[test]
fn test_scan_help() {
    let output = agentwise().args(["scan", "--help"]).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--format"));
    assert!(stdout.contains("--fail-on"));
}

// ── Scanning files ──────────────────────────────────────────

#[test]
fn test_scan_vulnerable_file() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("CRITICAL"));
}

#[test]
fn test_scan_clean_file() {
    let output = agentwise()
        .args(["scan", "testdata/clean-mcp.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Score:"));
}

#[test]
fn test_scan_directory() {
    let output = agentwise().args(["scan", "testdata/"]).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agentwise"));
}

#[test]
fn test_scan_empty_config() {
    let output = agentwise()
        .args(["scan", "testdata/empty-config.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("100"));
}

#[test]
fn test_scan_context_servers_format() {
    let cfg = temp_path("ctx", "json");
    fs::write(
        &cfg,
        r#"{
            "context_servers": {
                "zed": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-fetch@1.0.0"]
                }
            }
        }"#,
    )
    .unwrap();

    let output = agentwise()
        .args(["scan", cfg.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
}

#[test]
fn test_scan_nested_context_servers() {
    let cfg = temp_path("ctx-nested", "json");
    fs::write(
        &cfg,
        r#"{
            "lsp": {
                "context_servers": {
                    "nested": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-fetch@1.0.0"]
                    }
                }
            }
        }"#,
    )
    .unwrap();

    let output = agentwise()
        .args(["scan", cfg.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert_eq!(parsed["servers_scanned"], 1);
}

#[test]
fn test_scan_codex_toml_file() {
    let output = agentwise()
        .args(["scan", "testdata/codex-config.toml", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(parsed["configs_scanned"], 1);
    assert_eq!(parsed["servers_scanned"], 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule_id"], "AW-005");
}

#[test]
fn test_json_output() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["findings"].is_array());
    assert!(parsed["score"].is_number());
    assert!(parsed["remediation_plan"].is_object());
    assert!(parsed["remediation_plan"]["fix_now"].as_u64().unwrap() > 0);
    assert!(parsed["remediation_plan"]["top_actions"].is_array());
}

#[test]
fn test_markdown_output_includes_remediation_priority() {
    let output = agentwise()
        .args([
            "scan",
            "testdata/vulnerable-mcp.json",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("## Remediation priority"));
    assert!(stdout.contains("| Fix now |"));
    assert!(stdout.contains("| Priority | Rule | Action | Affected |"));
}

#[test]
fn test_html_output_includes_remediation_priority() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "html"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Remediation priority"));
    assert!(stdout.contains("priority-lane"));
    assert!(stdout.contains("action-row"));
}

#[test]
fn test_inspect_json_output() {
    let output = agentwise()
        .args([
            "inspect",
            "testdata/vulnerable-mcp.json",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["servers"].is_array());
    assert!(parsed["servers_scanned"].is_number());
    assert!(parsed["high_risk_servers"].is_number());
}

#[test]
fn test_inspect_terminal_output() {
    let output = agentwise()
        .args(["inspect", "testdata/vulnerable-mcp.json"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agentwise inspect"));
    assert!(stdout.contains("risk_tags"));
}

#[test]
fn test_sarif_output() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "sarif"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["version"], "2.1.0");
    assert!(parsed["runs"].is_array());
}

#[test]
fn test_json_clean_config() {
    let output = agentwise()
        .args(["scan", "testdata/clean-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["score"].as_i64().unwrap() > 50);
}

// ── --fail-on flag ──────────────────────────────────────────

#[test]
fn test_fail_on_critical_with_criticals() {
    let output = agentwise()
        .args([
            "scan",
            "testdata/vulnerable-mcp.json",
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn test_fail_on_critical_clean_config() {
    let output = agentwise()
        .args(["scan", "testdata/clean-mcp.json", "--fail-on", "critical"])
        .output()
        .unwrap();
    // Clean config shouldn't have critical findings
    assert!(output.status.success());
}

#[test]
fn test_fail_on_low_catches_everything() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--fail-on", "low"])
        .output()
        .unwrap();
    // Should fail because there are findings at or above low
    assert!(!output.status.success());
}

// ── Specific rule detections ────────────────────────────────

#[test]
fn test_detects_sse_no_auth() {
    let output = agentwise()
        .args(["scan", "testdata/sse-no-auth.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-001"));
}

#[test]
fn test_detects_insecure_transport() {
    let output = agentwise()
        .args(["scan", "testdata/sse-no-auth.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-005"));
}

#[test]
fn test_detects_insecure_websocket_transport() {
    let output = agentwise()
        .args(["scan", "testdata/ws-no-auth.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "AW-005"
                && f["message"].as_str().is_some_and(|m| m.contains("WS"))),
        "Expected AW-005 finding for ws:// endpoint, got: {}",
        stdout
    );
}

#[test]
fn test_detects_wildcard_bind_exposure() {
    let output = agentwise()
        .args(["scan", "testdata/wildcard-bind.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(
        findings.iter().any(|f| f["rule_id"] == "AW-005"
            && f["title"] == "Wildcard bind address"
            && f["message"].as_str().is_some_and(|m| m.contains("0.0.0.0"))),
        "Expected AW-005 wildcard bind finding, got: {}",
        stdout
    );
}

#[test]
fn test_detects_secrets() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-004"));
}

#[test]
fn test_detects_shell_access() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-003"));
}

#[test]
fn test_detects_filesystem_issues() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-002"));
}

#[test]
fn test_detects_known_cves() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-006"));
}

#[test]
fn test_detects_injection_risk() {
    let output = agentwise()
        .args(["scan", "testdata/injection-risk.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-010"));
}

#[test]
fn test_detects_missing_allowlist() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-007"));
}

#[test]
fn test_snake_case_allowlist_and_directories_are_respected() {
    let output = agentwise()
        .args(["scan", "testdata/snake-case-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(
        !findings
            .iter()
            .any(|f| f["rule_id"] == "AW-002" || f["rule_id"] == "AW-007"),
        "Expected no AW-002/AW-007 findings for snake_case allowlist fields, got: {}",
        stdout
    );
}

#[test]
fn test_detects_pattern_wildcard_allowlist() {
    let output = agentwise()
        .args([
            "scan",
            "testdata/allowlist-pattern-wildcard.json",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "AW-007"
                && f["title"]
                    .as_str()
                    .is_some_and(|title| title.contains("Wildcard-pattern"))
        }),
        "Expected AW-007 wildcard-pattern finding, got: {}",
        stdout
    );
}

#[test]
fn test_detects_network_access() {
    let output = agentwise()
        .args(["scan", "testdata/vulnerable-mcp.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    // fetch server in vulnerable config should trigger AW-009
    assert!(findings.iter().any(|f| f["rule_id"] == "AW-009"));
}

#[test]
fn test_detects_docker_host_control() {
    let output = agentwise()
        .args([
            "scan",
            "testdata/docker-host-control.json",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "AW-013"
                && f["severity"] == "Critical"
                && f["title"] == "Docker socket exposed to agent"
        }),
        "Expected AW-013 critical Docker socket finding, got: {}",
        stdout
    );
    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "AW-013"
                && f["severity"] == "High"
                && f["title"] == "Privileged Docker host controls enabled"
        }),
        "Expected AW-013 high privileged Docker finding, got: {}",
        stdout
    );
}

#[test]
fn test_detects_cve_in_claude_desktop() {
    let output = agentwise()
        .args(["scan", "testdata/claude-desktop.json", "--format", "json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    // Should detect CVE for filesystem@0.5.0 and git@0.6.2
    let cve_findings: Vec<_> = findings
        .iter()
        .filter(|f| f["rule_id"] == "AW-006")
        .collect();
    assert!(
        cve_findings.len() >= 2,
        "Expected at least 2 CVE findings, got {}",
        cve_findings.len()
    );
}

// ── scan --auto ─────────────────────────────────────────────

#[test]
fn test_scan_auto_runs_discovery() {
    let output = agentwise()
        .args(["scan", "--auto", "--format", "json"])
        .output()
        .unwrap();
    // --auto should succeed (exit 0) whether or not configs exist on this machine
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stdout.is_empty() {
        // No configs found — stderr should say so
        assert!(
            stderr.contains("No MCP configurations found"),
            "Expected 'No MCP configurations found' in stderr, got: {}",
            stderr
        );
    } else {
        // Configs found — output should be valid JSON with findings array
        let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert!(parsed["findings"].is_array());
        assert!(parsed["score"].is_number());
    }
}

#[test]
fn test_scan_auto_discovers_codex_config() {
    let home = temp_path("codex-home", "dir");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(
        codex_dir.join("config.toml"),
        r#"
[mcp_servers.github]
url = "http://api.example.com/mcp"
bearer_token_env_var = "GITHUB_TOKEN"
enabled_tools = ["search_repositories"]
"#,
    )
    .unwrap();

    let output = agentwise()
        .env("HOME", &home)
        .args(["scan", "--auto", "--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["configs_scanned"].as_u64().unwrap() >= 1);
    assert!(parsed["servers_scanned"].as_u64().unwrap() >= 1);

    fs::remove_dir_all(&home).ok();
}

// ── Nonexistent paths ───────────────────────────────────────

#[test]
fn test_scan_nonexistent_path() {
    let output = agentwise()
        .args(["scan", "nonexistent/path/file.json"])
        .output()
        .unwrap();
    // Should still succeed (just no findings)
    assert!(output.status.success());
}

// ── Baseline / ignore support ───────────────────────────────

#[test]
fn test_scan_uses_auto_detected_baseline() {
    let output = agentwise()
        .args([
            "scan",
            "testdata/baseline-test/vulnerable-mcp.json",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(!findings.iter().any(|f| f["rule_id"] == "AW-007"));
    assert!(!findings.iter().any(|f| f["rule_id"] == "AW-009"));
    assert!(
        parsed["suppressed_count"].as_u64().unwrap_or(0) >= 2,
        "Expected at least 2 suppressed findings"
    );
}

#[test]
fn test_expired_baseline_rule_is_not_suppressed() {
    let baseline_path = temp_path("expired-baseline", "json");
    fs::write(
        &baseline_path,
        r#"{
  "version": 1,
  "ignore": [
    {
      "rule": "AW-007",
      "server": null,
      "reason": "Expired temporary waiver",
      "expires": "2000-01-01"
    }
  ]
}"#,
    )
    .unwrap();

    let output = agentwise()
        .args([
            "scan",
            "testdata/vulnerable-mcp.json",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();

    assert!(findings.iter().any(|f| f["rule_id"] == "AW-007"));
    assert_eq!(parsed["suppressed_count"], 0);
}

#[test]
fn test_baseline_cli_add_remove_prune() {
    let dir = temp_path("baseline-cli", "dir");
    fs::create_dir_all(&dir).unwrap();

    let init = Command::new(env!("CARGO_BIN_EXE_agentwise"))
        .current_dir(&dir)
        .args(["baseline", "init"])
        .output()
        .unwrap();
    assert!(init.status.success());

    let add = Command::new(env!("CARGO_BIN_EXE_agentwise"))
        .current_dir(&dir)
        .args([
            "baseline",
            "add",
            "--rule",
            "AW-007",
            "--server",
            "fetcher",
            "--reason",
            "temporary",
            "--expires",
            "2099-12-31",
        ])
        .output()
        .unwrap();
    assert!(add.status.success());

    let show = Command::new(env!("CARGO_BIN_EXE_agentwise"))
        .current_dir(&dir)
        .args(["baseline", "show"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_text = String::from_utf8_lossy(&show.stdout);
    assert!(show_text.contains("AW-007"));

    let remove = Command::new(env!("CARGO_BIN_EXE_agentwise"))
        .current_dir(&dir)
        .args([
            "baseline", "remove", "--rule", "AW-007", "--server", "fetcher",
        ])
        .output()
        .unwrap();
    assert!(remove.status.success());

    let show2 = Command::new(env!("CARGO_BIN_EXE_agentwise"))
        .current_dir(&dir)
        .args(["baseline", "show"])
        .output()
        .unwrap();
    assert!(show2.status.success());
    let show2_text = String::from_utf8_lossy(&show2.stdout);
    assert!(!show2_text.contains("AW-007"));
}

// ── Diff mode ───────────────────────────────────────────────

#[test]
fn test_diff_terminal_output() {
    let before = write_scan_json_report("testdata/vulnerable-mcp.json");
    let after = write_scan_json_report("testdata/clean-mcp.json");

    let output = agentwise()
        .args(["diff", before.to_str().unwrap(), after.to_str().unwrap()])
        .output()
        .unwrap();

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agentwise diff"));
    assert!(stdout.contains("fixed"));
}

#[test]
fn test_diff_json_output_valid() {
    let before = write_scan_json_report("testdata/clean-mcp.json");
    let after = write_scan_json_report("testdata/vulnerable-mcp.json");

    let output = agentwise()
        .args([
            "diff",
            before.to_str().unwrap(),
            after.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    assert!(parsed["before_score"].is_number());
    assert!(parsed["after_score"].is_number());
    assert!(parsed["score_delta"].is_number());
    assert!(parsed["fixed"].is_array());
    assert!(parsed["new"].is_array());
    assert!(parsed["unchanged"].is_array());
}
