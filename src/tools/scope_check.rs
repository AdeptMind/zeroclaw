use super::traits::{Tool, ToolResult};
use crate::security::ScopePolicy;
use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;

/// Advisory tool that lets the LLM pre-validate an action against [`ScopePolicy`]
/// before executing it. Returns a structured JSON verdict.
pub struct ScopeCheckTool {
    scope_policy: Option<Arc<ScopePolicy>>,
}

impl ScopeCheckTool {
    pub fn new(scope_policy: Option<Arc<ScopePolicy>>) -> Self {
        Self { scope_policy }
    }
}

#[async_trait]
impl Tool for ScopeCheckTool {
    fn name(&self) -> &str {
        "scope_check"
    }

    fn description(&self) -> &str {
        "Pre-validate an action against the scope policy before execution. \
         Returns whether the action would be allowed and the reason."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action_type": {
                    "type": "string",
                    "enum": ["http", "shell", "git", "file"],
                    "description": "The type of action to check"
                },
                "target": {
                    "type": "string",
                    "description": "The target to check (URL, command, git URL, or file path)"
                }
            },
            "required": ["action_type", "target"]
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        let policy = match &self.scope_policy {
            Some(p) => p,
            None => {
                return Ok(ToolResult {
                    success: true,
                    output: json!({
                        "allowed": true,
                        "reason": "scope policy not configured"
                    })
                    .to_string(),
                    error: None,
                });
            }
        };

        let action_type = args
            .get("action_type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'action_type' parameter"))?;

        let target = args
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'target' parameter"))?;

        let result = match action_type {
            "http" => policy.check_http_url(target),
            "shell" => policy.check_shell_command(target),
            "git" => policy.check_git_repo(target),
            "file" => policy.check_file_path(target),
            other => {
                return Ok(ToolResult {
                    success: true,
                    output: json!({
                        "allowed": false,
                        "reason": format!("unknown action type: {other}")
                    })
                    .to_string(),
                    error: None,
                });
            }
        };

        let (allowed, reason) = match result {
            Ok(()) => (true, "action is within scope".to_string()),
            Err(violation) => (false, violation.reason),
        };

        Ok(ToolResult {
            success: true,
            output: json!({ "allowed": allowed, "reason": reason }).to_string(),
            error: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{ScopePolicyConfig, ScopedRepo};

    fn enabled_policy() -> Option<Arc<ScopePolicy>> {
        Some(Arc::new(ScopePolicy::from_config(ScopePolicyConfig {
            enabled: true,
            allowed_repos: vec![ScopedRepo {
                repo: "acme/zeroclaw".into(),
                paths: vec!["/".into()],
            }],
            allowed_http_domains: vec!["api.github.com".into()],
            allowed_file_paths: vec!["/home/user/project".into()],
            scoped_commands: vec!["gh".into()],
        })))
    }

    fn disabled_policy() -> Option<Arc<ScopePolicy>> {
        Some(Arc::new(ScopePolicy::from_config(ScopePolicyConfig {
            enabled: false,
            ..Default::default()
        })))
    }

    #[test]
    fn tool_name() {
        let tool = ScopeCheckTool::new(None);
        assert_eq!(tool.name(), "scope_check");
    }

    #[test]
    fn tool_schema_has_required_fields() {
        let tool = ScopeCheckTool::new(None);
        let schema = tool.parameters_schema();
        assert_eq!(schema["properties"]["action_type"]["type"], "string");
        assert_eq!(schema["properties"]["target"]["type"], "string");
        let required = schema["required"].as_array().unwrap();
        assert!(required.contains(&json!("action_type")));
        assert!(required.contains(&json!("target")));
    }

    #[tokio::test]
    async fn no_policy_returns_allowed() {
        let tool = ScopeCheckTool::new(None);
        let result = tool
            .execute(json!({"action_type": "http", "target": "https://evil.com"}))
            .await
            .unwrap();
        assert!(result.success);
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
        assert_eq!(output["reason"], "scope policy not configured");
    }

    #[tokio::test]
    async fn disabled_policy_allows_everything() {
        let tool = ScopeCheckTool::new(disabled_policy());
        let result = tool
            .execute(json!({"action_type": "http", "target": "https://evil.com"}))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
    }

    #[tokio::test]
    async fn http_allowed_domain() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "http",
                "target": "https://api.github.com/repos/acme/zeroclaw/pulls"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
    }

    #[tokio::test]
    async fn http_denied_domain() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({"action_type": "http", "target": "https://evil.com/data"}))
            .await
            .unwrap();
        assert!(result.success);
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], false);
        assert!(output["reason"].as_str().unwrap().contains("evil.com"));
    }

    #[tokio::test]
    async fn shell_allowed_command() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "shell",
                "target": "gh --repo acme/zeroclaw pr list"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
    }

    #[tokio::test]
    async fn shell_denied_repo() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "shell",
                "target": "gh --repo other/repo pr list"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], false);
    }

    #[tokio::test]
    async fn git_allowed() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "git",
                "target": "https://github.com/acme/zeroclaw.git"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
    }

    #[tokio::test]
    async fn git_denied() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "git",
                "target": "git@github.com:evil/repo.git"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], false);
    }

    #[tokio::test]
    async fn file_allowed() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({
                "action_type": "file",
                "target": "/home/user/project/src/main.rs"
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], true);
    }

    #[tokio::test]
    async fn file_denied() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({"action_type": "file", "target": "/etc/shadow"}))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], false);
    }

    #[tokio::test]
    async fn unknown_action_type() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool
            .execute(json!({"action_type": "ftp", "target": "ftp://server"}))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(output["allowed"], false);
        assert!(output["reason"].as_str().unwrap().contains("unknown"));
    }

    #[tokio::test]
    async fn missing_action_type_is_error() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool.execute(json!({"target": "https://example.com"})).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn missing_target_is_error() {
        let tool = ScopeCheckTool::new(enabled_policy());
        let result = tool.execute(json!({"action_type": "http"})).await;
        assert!(result.is_err());
    }
}
