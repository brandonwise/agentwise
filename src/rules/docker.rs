use crate::config::McpServer;
use crate::rules::{Finding, Rule, Severity};

const DOCKER_SOCKET_MARKERS: &[&str] = &["/var/run/docker.sock", "docker.sock"];
const HOST_NAMESPACE_FLAGS: &[&str] = &["--pid=host", "--network=host", "--net=host"];
const HOST_CAPABILITIES: &[&str] = &["all", "sys_admin", "sys-admin"];

/// AW-013: Flag Docker host-control exposure from agent configs.
pub struct DockerRule;

impl DockerRule {
    fn is_docker_related(server_name: &str, server: &McpServer) -> bool {
        let mut text = server_name.to_lowercase();

        if let Some(command) = &server.command {
            text.push(' ');
            text.push_str(&command.to_lowercase());
        }

        if let Some(args) = &server.args {
            text.push(' ');
            text.push_str(&args.join(" ").to_lowercase());
        }

        if let Some(env) = &server.env {
            for (key, value) in env {
                text.push(' ');
                text.push_str(&key.to_lowercase());
                text.push('=');
                text.push_str(&value.to_lowercase());
            }
        }

        text.contains("docker") || text.contains("container")
    }

    fn docker_socket_signals(server: &McpServer) -> Vec<String> {
        let mut signals = Vec::new();

        if let Some(args) = &server.args {
            for arg in args {
                let lower = arg.to_lowercase();
                if DOCKER_SOCKET_MARKERS
                    .iter()
                    .any(|marker| lower.contains(marker))
                {
                    signals.push(format!("argument exposes {}", arg));
                }
            }
        }

        if let Some(env) = &server.env {
            for (key, value) in env {
                let combined = format!("{}={}", key, value).to_lowercase();
                if DOCKER_SOCKET_MARKERS
                    .iter()
                    .any(|marker| combined.contains(marker))
                {
                    signals.push(format!("env var {} points at Docker socket", key));
                }
            }
        }

        signals
    }

    fn privileged_signals(server: &McpServer) -> Vec<String> {
        let mut signals = Vec::new();
        let Some(args) = &server.args else {
            return signals;
        };

        for (idx, arg) in args.iter().enumerate() {
            let lower = arg.to_lowercase();

            if lower == "--privileged" || lower.starts_with("--privileged=") {
                signals.push("uses --privileged".to_string());
            }

            if HOST_NAMESPACE_FLAGS.iter().any(|flag| lower == *flag) {
                signals.push(format!("uses {}", arg));
            }

            if (lower == "--pid" || lower == "--network" || lower == "--net")
                && args
                    .get(idx + 1)
                    .is_some_and(|next| next.eq_ignore_ascii_case("host"))
            {
                signals.push(format!("uses {} host", arg));
            }

            if let Some(value) = lower.strip_prefix("--cap-add=") {
                if HOST_CAPABILITIES.contains(&value) {
                    signals.push(format!("adds host capability {}", arg));
                }
            } else if lower == "--cap-add" {
                if let Some(next) = args.get(idx + 1) {
                    let next_lower = next.to_lowercase();
                    if HOST_CAPABILITIES.contains(&next_lower.as_str()) {
                        signals.push(format!("adds host capability {}", next));
                    }
                }
            }

            if !Self::previous_arg_is_mount_flag(args, idx) && Self::contains_host_root_bind(arg) {
                signals.push(format!("binds host root via {}", arg));
            }

            if (lower == "-v" || lower == "--volume" || lower == "--mount")
                && args
                    .get(idx + 1)
                    .is_some_and(|next| Self::contains_host_root_bind(next))
            {
                signals.push(format!(
                    "binds host root via {} {}",
                    arg,
                    args.get(idx + 1).unwrap()
                ));
            }
        }

        signals.sort();
        signals.dedup();
        signals
    }

    fn contains_host_root_bind(value: &str) -> bool {
        let lower = value.to_lowercase();

        if let Some(volume) = lower
            .strip_prefix("--volume=")
            .or_else(|| lower.strip_prefix("-v="))
        {
            return Self::short_volume_binds_root(volume);
        }

        if lower.starts_with("--mount=") {
            return Self::mount_binds_root(&lower);
        }

        Self::short_volume_binds_root(&lower) || Self::mount_binds_root(&lower)
    }

    fn previous_arg_is_mount_flag(args: &[String], idx: usize) -> bool {
        idx > 0
            && matches!(
                args[idx - 1].to_lowercase().as_str(),
                "-v" | "--volume" | "--mount"
            )
    }

    fn short_volume_binds_root(value: &str) -> bool {
        let mut parts = value.split(':');
        let Some(host_path) = parts.next() else {
            return false;
        };
        let Some(container_path) = parts.next() else {
            return false;
        };

        Self::is_host_root(host_path) && !container_path.trim().is_empty()
    }

    fn mount_binds_root(value: &str) -> bool {
        value
            .split(',')
            .filter_map(|part| part.split_once('='))
            .any(|(key, val)| {
                matches!(key.trim(), "src" | "source" | "from") && Self::is_host_root(val.trim())
            })
    }

    fn is_host_root(path: &str) -> bool {
        let trimmed = path.trim().trim_matches('"').trim_matches('\'');
        trimmed == "/" || trimmed == "c:\\" || trimmed == "c:/"
    }
}

impl Rule for DockerRule {
    fn id(&self) -> &'static str {
        "AW-013"
    }

    fn check(&self, server_name: &str, server: &McpServer, config_file: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        if !Self::is_docker_related(server_name, server) {
            return findings;
        }

        let socket_signals = Self::docker_socket_signals(server);
        if !socket_signals.is_empty() {
            findings.push(Finding {
                rule_id: self.id().to_string(),
                severity: Severity::Critical,
                title: "Docker socket exposed to agent".to_string(),
                message: format!(
                    "Server '{}' can reach the host Docker daemon, which can become host-level code execution",
                    server_name
                ),
                fix: "Remove Docker socket mounts/DOCKER_HOST from agent configs, or proxy Docker behind a least-privilege service with explicit allowedTools".to_string(),
                config_file: config_file.to_string(),
                server_name: server_name.to_string(),
                source: None,
                epss: None,
                sub_items: Some(socket_signals),
            });
        }

        let privileged_signals = Self::privileged_signals(server);
        if !privileged_signals.is_empty() {
            findings.push(Finding {
                rule_id: self.id().to_string(),
                severity: Severity::High,
                title: "Privileged Docker host controls enabled".to_string(),
                message: format!(
                    "Server '{}' uses Docker host-level flags that weaken the container boundary",
                    server_name
                ),
                fix: "Remove host namespace, host root mount, --privileged, and broad --cap-add flags from MCP server launch args".to_string(),
                config_file: config_file.to_string(),
                server_name: server_name.to_string(),
                source: None,
                epss: None,
                sub_items: Some(privileged_signals),
            });
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_docker_socket_mount_flagged_critical() {
        let rule = DockerRule;
        let server = McpServer {
            command: Some("docker".to_string()),
            args: Some(vec![
                "run".to_string(),
                "-v".to_string(),
                "/var/run/docker.sock:/var/run/docker.sock".to_string(),
                "mcp/docker-tools".to_string(),
            ]),
            ..Default::default()
        };

        let findings = rule.check("docker", &server, "test.json");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_docker_host_env_flagged_critical() {
        let rule = DockerRule;
        let mut env = HashMap::new();
        env.insert(
            "DOCKER_HOST".to_string(),
            "unix:///var/run/docker.sock".to_string(),
        );
        let server = McpServer {
            command: Some("npx".to_string()),
            args: Some(vec!["docker-mcp-server".to_string()]),
            env: Some(env),
            ..Default::default()
        };

        let findings = rule.check("docker", &server, "test.json");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_privileged_flags_flagged_high() {
        let rule = DockerRule;
        let server = McpServer {
            command: Some("docker".to_string()),
            args: Some(vec![
                "run".to_string(),
                "--privileged".to_string(),
                "--network=host".to_string(),
                "--cap-add".to_string(),
                "SYS_ADMIN".to_string(),
                "-v".to_string(),
                "/:/host".to_string(),
                "mcp/docker-tools".to_string(),
            ]),
            ..Default::default()
        };

        let findings = rule.check("docker", &server, "test.json");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(
            findings[0].sub_items.as_ref().unwrap(),
            &vec![
                "adds host capability SYS_ADMIN".to_string(),
                "binds host root via -v /:/host".to_string(),
                "uses --network=host".to_string(),
                "uses --privileged".to_string(),
            ]
        );
    }

    #[test]
    fn test_scoped_docker_container_ok() {
        let rule = DockerRule;
        let server = McpServer {
            command: Some("docker".to_string()),
            args: Some(vec![
                "run".to_string(),
                "--read-only".to_string(),
                "-v".to_string(),
                "/tmp/project:/workspace:ro".to_string(),
                "mcp/docker-tools".to_string(),
            ]),
            ..Default::default()
        };

        let findings = rule.check("docker", &server, "test.json");
        assert!(findings.is_empty());
    }

    #[test]
    fn test_non_docker_server_ignored() {
        let rule = DockerRule;
        let server = McpServer {
            command: Some("npx".to_string()),
            args: Some(vec!["mcp-memory-server".to_string()]),
            ..Default::default()
        };

        let findings = rule.check("memory", &server, "test.json");
        assert!(findings.is_empty());
    }
}
