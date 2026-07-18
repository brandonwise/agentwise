use crate::rules::{Finding, Severity};
use serde::Serialize;

const MAX_TOP_ACTIONS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemediationPlan {
    pub fix_now: usize,
    pub schedule_next: usize,
    pub monitor: usize,
    pub top_actions: Vec<RemediationAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemediationAction {
    pub severity: Severity,
    pub lane: &'static str,
    pub rule_id: String,
    pub title: String,
    pub fix: String,
    pub affected: usize,
    pub affected_servers: Vec<String>,
}

pub fn build(findings: &[Finding]) -> RemediationPlan {
    let mut fix_now = 0;
    let mut schedule_next = 0;
    let mut monitor = 0;
    let mut actions: Vec<RemediationAction> = Vec::new();

    for finding in findings {
        match lane_for_severity(finding.severity) {
            "fix_now" => fix_now += 1,
            "schedule_next" => schedule_next += 1,
            _ => monitor += 1,
        }

        let affected = format!("{} -> {}", finding.config_file, finding.server_name);

        if let Some(action) = actions.iter_mut().find(|action| {
            action.severity == finding.severity
                && action.rule_id == finding.rule_id
                && action.title == finding.title
                && action.fix == finding.fix
        }) {
            if !action.affected_servers.contains(&affected) {
                action.affected_servers.push(affected);
            }
            continue;
        }

        actions.push(RemediationAction {
            severity: finding.severity,
            lane: lane_for_severity(finding.severity),
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            fix: finding.fix.clone(),
            affected: 1,
            affected_servers: vec![affected],
        });
    }

    for action in &mut actions {
        action.affected_servers.sort();
        action.affected = action.affected_servers.len();
    }

    actions.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.affected.cmp(&a.affected))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.title.cmp(&b.title))
    });
    actions.truncate(MAX_TOP_ACTIONS);

    RemediationPlan {
        fix_now,
        schedule_next,
        monitor,
        top_actions: actions,
    }
}

pub fn lane_for_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "fix_now",
        Severity::Medium => "schedule_next",
        Severity::Low => "monitor",
    }
}

pub fn lane_label(lane: &str) -> &'static str {
    match lane {
        "fix_now" => "Fix now",
        "schedule_next" => "Schedule next",
        _ => "Monitor",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity, rule_id: &str, title: &str, server_name: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            severity,
            title: title.to_string(),
            message: "message".to_string(),
            fix: "Apply the recommended control".to_string(),
            config_file: ".mcp.json".to_string(),
            server_name: server_name.to_string(),
            source: None,
            epss: None,
            sub_items: None,
        }
    }

    #[test]
    fn build_counts_priority_lanes() {
        let plan = build(&[
            finding(Severity::Critical, "AW-001", "No auth", "remote"),
            finding(Severity::High, "AW-004", "Secret", "slack"),
            finding(Severity::Medium, "AW-007", "No allowlist", "github"),
            finding(Severity::Low, "AW-013", "Low signal", "demo"),
        ]);

        assert_eq!(plan.fix_now, 2);
        assert_eq!(plan.schedule_next, 1);
        assert_eq!(plan.monitor, 1);
    }

    #[test]
    fn build_groups_duplicate_actions_by_rule_title_and_fix() {
        let plan = build(&[
            finding(Severity::Critical, "AW-001", "No auth", "remote-a"),
            finding(Severity::Critical, "AW-001", "No auth", "remote-b"),
            finding(Severity::Medium, "AW-007", "No allowlist", "github"),
        ]);

        assert_eq!(plan.top_actions[0].rule_id, "AW-001");
        assert_eq!(plan.top_actions[0].affected, 2);
        assert_eq!(plan.top_actions[0].lane, "fix_now");
        assert_eq!(plan.top_actions[1].lane, "schedule_next");
    }
}
