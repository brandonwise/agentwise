use crate::scanner::ScanResult;
use serde::Serialize;

#[derive(Serialize)]
struct JsonReport<'a> {
    version: &'static str,
    configs_scanned: usize,
    servers_scanned: usize,
    score: i32,
    grade: &'a str,
    duration_ms: u64,
    suppressed_count: usize,
    findings: &'a [crate::rules::Finding],
    summary: Summary,
}

#[derive(Serialize)]
struct SummaryReport<'a> {
    version: &'static str,
    configs_scanned: usize,
    servers_scanned: usize,
    score: i32,
    grade: &'a str,
    duration_ms: u64,
    suppressed_count: usize,
    summary: Summary,
}

#[derive(Serialize, Clone, Copy)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub total: usize,
}

fn build_summary(result: &ScanResult) -> Summary {
    use crate::rules::Severity;

    Summary {
        critical: result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
        high: result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count(),
        medium: result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count(),
        low: result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Low)
            .count(),
        total: result.findings.len(),
    }
}

pub fn render(result: &ScanResult) -> String {
    let report = JsonReport {
        version: env!("CARGO_PKG_VERSION"),
        configs_scanned: result.configs_scanned,
        servers_scanned: result.servers_scanned,
        score: result.score,
        grade: &result.grade,
        duration_ms: result.duration_ms,
        suppressed_count: result.suppressed_count,
        findings: &result.findings,
        summary: build_summary(result),
    };

    serde_json::to_string_pretty(&report).unwrap()
}

pub fn render_summary(result: &ScanResult) -> String {
    let report = SummaryReport {
        version: env!("CARGO_PKG_VERSION"),
        configs_scanned: result.configs_scanned,
        servers_scanned: result.servers_scanned,
        score: result.score,
        grade: &result.grade,
        duration_ms: result.duration_ms,
        suppressed_count: result.suppressed_count,
        summary: build_summary(result),
    };

    serde_json::to_string_pretty(&report).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Finding, Severity};

    #[test]
    fn test_json_output_valid() {
        let result = ScanResult {
            findings: vec![Finding {
                rule_id: "AW-001".to_string(),
                severity: Severity::Critical,
                title: "Test".to_string(),
                message: "Test message".to_string(),
                fix: "Fix it".to_string(),
                config_file: "test.json".to_string(),
                server_name: "test".to_string(),
                source: None,
                epss: None,
                sub_items: None,
            }],
            configs_scanned: 1,
            servers_scanned: 1,
            score: 80,
            grade: "B".to_string(),
            duration_ms: 1,
            osv_stats: None,
            suppressed_count: 0,
        };
        let output = render(&result);
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["score"], 80);
        assert_eq!(parsed["suppressed_count"], 0);
        assert_eq!(parsed["summary"]["critical"], 1);
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_json_empty_findings() {
        let result = ScanResult {
            findings: vec![],
            configs_scanned: 0,
            servers_scanned: 0,
            score: 100,
            grade: "A".to_string(),
            duration_ms: 0,
            osv_stats: None,
            suppressed_count: 0,
        };
        let output = render(&result);
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["summary"]["total"], 0);
    }

    #[test]
    fn test_summary_output_excludes_findings() {
        let result = ScanResult {
            findings: vec![Finding {
                rule_id: "AW-004".to_string(),
                severity: Severity::High,
                title: "Secret".to_string(),
                message: "Plaintext secret".to_string(),
                fix: "Move to env vars".to_string(),
                config_file: "test.json".to_string(),
                server_name: "secrets".to_string(),
                source: None,
                epss: None,
                sub_items: None,
            }],
            configs_scanned: 1,
            servers_scanned: 1,
            score: 90,
            grade: "A".to_string(),
            duration_ms: 2,
            osv_stats: None,
            suppressed_count: 0,
        };

        let output = render_summary(&result);
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["summary"]["high"], 1);
        assert!(parsed.get("findings").is_none());
    }
}
