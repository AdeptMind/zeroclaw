use crate::config::schema::ScopePolicyConfig;
use std::collections::HashMap;
use std::path::PathBuf;

/// Violation returned when an action exceeds the allowed scope.
#[derive(Debug, Clone)]
pub struct ScopeViolation {
    pub tool: String,
    pub target: String,
    pub reason: String,
}

impl std::fmt::Display for ScopeViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "scope violation on {}: {} ({})",
            self.tool, self.reason, self.target
        )
    }
}

impl std::error::Error for ScopeViolation {}

/// Runtime scope policy compiled from [`ScopePolicyConfig`].
///
/// When enabled, restricts tool actions to explicitly allowed repos,
/// HTTP domains, file paths, and commands.
#[derive(Debug, Clone)]
pub struct ScopePolicy {
    enabled: bool,
    /// org/repo (lowercase) -> allowed path prefixes
    repos: HashMap<String, Vec<String>>,
    /// Allowed HTTP domains (lowercase)
    http_domains: Vec<String>,
    /// Allowed file path prefixes
    file_paths: Vec<PathBuf>,
    /// Commands subject to scope enforcement (lowercase)
    scoped_commands: Vec<String>,
}

impl ScopePolicy {
    /// Compile a [`ScopePolicyConfig`] into a runtime [`ScopePolicy`].
    pub fn from_config(config: ScopePolicyConfig) -> Self {
        let mut repos = HashMap::new();
        for entry in config.allowed_repos {
            repos.insert(entry.repo.to_lowercase(), entry.paths);
        }

        Self {
            enabled: config.enabled,
            repos,
            http_domains: config
                .allowed_http_domains
                .into_iter()
                .map(|d| d.to_lowercase())
                .collect(),
            file_paths: config
                .allowed_file_paths
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            scoped_commands: config
                .scoped_commands
                .into_iter()
                .map(|c| c.to_lowercase())
                .collect(),
        }
    }

    /// Check an HTTP URL against scope policy.
    ///
    /// - Validates the domain against `http_domains` (if non-empty).
    /// - Extracts org/repo (and file path for `contents/` endpoints) from
    ///   `api.github.com/repos/ORG/REPO/...` and checks against `repos`.
    pub fn check_http_url(&self, url: &str) -> Result<(), ScopeViolation> {
        if !self.enabled {
            return Ok(());
        }

        let host = extract_host(url).unwrap_or_default().to_lowercase();

        // Domain allowlist check
        if !self.http_domains.is_empty() && !self.http_domains.contains(&host) {
            return Err(ScopeViolation {
                tool: "http_request".into(),
                target: url.into(),
                reason: format!("domain '{}' not in allowed list", host),
            });
        }

        // GitHub API repo extraction (with optional path for contents/ endpoints)
        if host == "api.github.com" {
            if let Some((org_repo, path)) = extract_github_api_repo(url) {
                self.check_repo("http_request", url, &org_repo, path.as_deref())?;
            }
        }

        Ok(())
    }

    /// Check a shell command against scope policy.
    ///
    /// If the command's first word is in `scoped_commands`, extracts `--repo`
    /// or `--project` flag values and checks them against `repos`.
    /// Commands not in `scoped_commands` pass through.
    pub fn check_shell_command(&self, command: &str) -> Result<(), ScopeViolation> {
        if !self.enabled {
            return Ok(());
        }

        let trimmed = command.trim();
        let first_word = trimmed.split_whitespace().next().unwrap_or_default();

        if !self.scoped_commands.contains(&first_word.to_lowercase()) {
            return Ok(());
        }

        // Extract --repo or --project values (no file path at this level)
        let args: Vec<&str> = trimmed.split_whitespace().collect();
        for flag in &["--repo", "--project"] {
            if let Some(value) = extract_flag_value(&args, flag) {
                self.check_repo("shell", command, &value.to_lowercase(), None)?;
            }
        }

        Ok(())
    }

    /// Check a git repository URL against scope policy.
    ///
    /// Supports HTTPS (`https://github.com/ORG/REPO.git`) and
    /// SSH (`git@github.com:ORG/REPO.git`) formats.
    pub fn check_git_repo(&self, url: &str) -> Result<(), ScopeViolation> {
        if !self.enabled {
            return Ok(());
        }

        if self.repos.is_empty() {
            return Ok(());
        }

        let org_repo = extract_git_repo(url).ok_or_else(|| ScopeViolation {
            tool: "git".into(),
            target: url.into(),
            reason: "could not extract org/repo from git URL".into(),
        })?;

        self.check_repo("git", url, &org_repo, None)
    }

    /// Check a file path against scope policy.
    ///
    /// If `file_paths` is empty, all paths are allowed.
    pub fn check_file_path(&self, path: &str) -> Result<(), ScopeViolation> {
        if !self.enabled {
            return Ok(());
        }

        if self.file_paths.is_empty() {
            return Ok(());
        }

        let target = PathBuf::from(path);
        let allowed = self
            .file_paths
            .iter()
            .any(|prefix| target.starts_with(prefix));

        if !allowed {
            return Err(ScopeViolation {
                tool: "file".into(),
                target: path.into(),
                reason: "path not under any allowed prefix".into(),
            });
        }

        Ok(())
    }

    /// Internal helper: check org/repo (and optional file path) against allowed repos.
    ///
    /// If `path` is provided, it must start with one of the repo's allowed path
    /// prefixes. The prefix `"/"` acts as a wildcard (all paths allowed).
    fn check_repo(
        &self,
        tool: &str,
        target: &str,
        org_repo: &str,
        path: Option<&str>,
    ) -> Result<(), ScopeViolation> {
        if self.repos.is_empty() {
            return Ok(());
        }

        let allowed_paths = self.repos.get(org_repo).ok_or_else(|| ScopeViolation {
            tool: tool.into(),
            target: target.into(),
            reason: format!("repo '{}' not in allowed list", org_repo),
        })?;

        if let Some(file_path) = path {
            let path_ok = allowed_paths
                .iter()
                .any(|prefix| prefix == "/" || file_path.starts_with(prefix.as_str()));

            if !path_ok {
                return Err(ScopeViolation {
                    tool: tool.into(),
                    target: target.into(),
                    reason: format!(
                        "path '{}' not under allowed prefixes {:?} for repo '{}'",
                        file_path, allowed_paths, org_repo
                    ),
                });
            }
        }

        Ok(())
    }
}

// ── Helpers ────────────────────────────────────────────────────

/// Extract the host from a URL (e.g. `https://api.github.com/repos/...` → `api.github.com`).
fn extract_host(url: &str) -> Option<&str> {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    Some(after_scheme.split('/').next().unwrap_or(after_scheme))
}

/// Extract `(org/repo, optional_file_path)` from a GitHub API URL.
///
/// For `contents/` endpoints the file path is returned as `Some("/path/to/file")`.
/// For all other endpoints (pulls, issues, etc.) the path is `None`.
///
/// Example:
/// - `…/repos/Org/Repo/pulls` → `("org/repo", None)`
/// - `…/repos/Org/Repo/contents/terraform/main.tf` → `("org/repo", Some("/terraform/main.tf"))`
fn extract_github_api_repo(url: &str) -> Option<(String, Option<String>)> {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let path = after_scheme.strip_prefix("api.github.com/")?;
    let segments: Vec<&str> = path.split('/').collect();
    // Expected: ["repos", ORG, REPO, ...]
    if segments.len() >= 3 && segments[0] == "repos" {
        let org_repo = format!("{}/{}", segments[1], segments[2]).to_lowercase();
        // contents/ endpoint: ["repos", ORG, REPO, "contents", PATH...]
        let file_path = if segments.len() >= 5 && segments[3] == "contents" {
            Some(format!("/{}", segments[4..].join("/")))
        } else {
            None
        };
        Some((org_repo, file_path))
    } else {
        None
    }
}

/// Extract org/repo from a git URL (HTTPS or SSH).
fn extract_git_repo(url: &str) -> Option<String> {
    // HTTPS: https://github.com/ORG/REPO.git
    if let Some(after_scheme) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        let path = after_scheme.split('/').skip(1).collect::<Vec<_>>();
        if path.len() >= 2 {
            let org = path[0];
            let repo = path[1].strip_suffix(".git").unwrap_or(path[1]);
            return Some(format!("{}/{}", org, repo).to_lowercase());
        }
    }

    // SSH: git@github.com:ORG/REPO.git
    if let Some(after_at) = url.strip_prefix("git@") {
        let after_host = after_at.split(':').nth(1)?;
        let parts: Vec<&str> = after_host.split('/').collect();
        if parts.len() >= 2 {
            let org = parts[0];
            let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
            return Some(format!("{}/{}", org, repo).to_lowercase());
        }
    }

    None
}

/// Extract the value of a `--flag=VALUE` or `--flag VALUE` from argument list.
fn extract_flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    for (i, arg) in args.iter().enumerate() {
        // --flag=VALUE
        if let Some(val) = arg
            .strip_prefix(flag)
            .and_then(|rest| rest.strip_prefix('='))
        {
            return Some(val);
        }
        // --flag VALUE
        if *arg == flag {
            return args.get(i + 1).copied();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{ScopePolicyConfig, ScopedRepo};

    fn make_policy(enabled: bool) -> ScopePolicy {
        ScopePolicy::from_config(ScopePolicyConfig {
            enabled,
            allowed_repos: vec![ScopedRepo {
                repo: "acme/zeroclaw".into(),
                paths: vec!["/".into()],
            }],
            allowed_http_domains: vec!["api.github.com".into()],
            allowed_file_paths: vec!["/home/user/project".into()],
            scoped_commands: vec!["gh".into(), "gcloud".into()],
        })
    }

    fn disabled_policy() -> ScopePolicy {
        make_policy(false)
    }

    fn enabled_policy() -> ScopePolicy {
        make_policy(true)
    }

    // ── disabled ────────────────────────────────────────────────

    #[test]
    fn disabled_allows_everything() {
        let p = disabled_policy();
        assert!(p.check_http_url("https://evil.com/hack").is_ok());
        assert!(p.check_shell_command("gh --repo evil/repo pr list").is_ok());
        assert!(p.check_git_repo("git@github.com:evil/repo.git").is_ok());
        assert!(p.check_file_path("/etc/shadow").is_ok());
    }

    // ── check_http_url ──────────────────────────────────────────

    #[test]
    fn check_http_url_allowed_domain() {
        let p = enabled_policy();
        assert!(p
            .check_http_url("https://api.github.com/repos/acme/zeroclaw/pulls")
            .is_ok());
    }

    #[test]
    fn check_http_url_denied_domain() {
        let p = enabled_policy();
        assert!(p.check_http_url("https://evil.com/data").is_err());
    }

    #[test]
    fn check_http_url_github_api_allowed_repo() {
        let p = enabled_policy();
        assert!(p
            .check_http_url("https://api.github.com/repos/acme/zeroclaw/issues")
            .is_ok());
    }

    #[test]
    fn check_http_url_github_api_denied_repo() {
        let p = enabled_policy();
        let result = p.check_http_url("https://api.github.com/repos/other/repo/issues");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.reason.contains("other/repo"));
    }

    // ── path filtering ──────────────────────────────────────────

    fn policy_with_paths(paths: Vec<&str>) -> ScopePolicy {
        ScopePolicy::from_config(ScopePolicyConfig {
            enabled: true,
            allowed_repos: vec![ScopedRepo {
                repo: "acme/zeroclaw".into(),
                paths: paths.into_iter().map(String::from).collect(),
            }],
            allowed_http_domains: vec!["api.github.com".into()],
            allowed_file_paths: vec![],
            scoped_commands: vec![],
        })
    }

    #[test]
    fn check_repo_path_allowed() {
        let p = policy_with_paths(vec!["/terraform/"]);
        assert!(p
            .check_http_url(
                "https://api.github.com/repos/acme/zeroclaw/contents/terraform/main.tf"
            )
            .is_ok());
    }

    #[test]
    fn check_repo_path_denied() {
        let p = policy_with_paths(vec!["/terraform/"]);
        let result = p.check_http_url(
            "https://api.github.com/repos/acme/zeroclaw/contents/src/main.rs",
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.reason.contains("/src/main.rs"));
        assert!(err.reason.contains("/terraform/"));
    }

    #[test]
    fn check_repo_path_wildcard_slash_allows_all() {
        let p = policy_with_paths(vec!["/"]);
        assert!(p
            .check_http_url(
                "https://api.github.com/repos/acme/zeroclaw/contents/anywhere/file.txt"
            )
            .is_ok());
    }

    #[test]
    fn check_repo_no_path_in_url_skips_path_check() {
        // pulls endpoint has no contents/ path — path check must be skipped
        let p = policy_with_paths(vec!["/terraform/"]);
        assert!(p
            .check_http_url("https://api.github.com/repos/acme/zeroclaw/pulls")
            .is_ok());
    }

    #[test]
    fn check_repo_multiple_allowed_paths() {
        let p = policy_with_paths(vec!["/terraform/", "/k8s/"]);
        assert!(p
            .check_http_url(
                "https://api.github.com/repos/acme/zeroclaw/contents/k8s/deploy.yaml"
            )
            .is_ok());
        assert!(p
            .check_http_url(
                "https://api.github.com/repos/acme/zeroclaw/contents/src/lib.rs"
            )
            .is_err());
    }

    // ── check_shell_command ─────────────────────────────────────

    #[test]
    fn check_shell_command_unscoped_passes() {
        let p = enabled_policy();
        assert!(p.check_shell_command("cargo build --release").is_ok());
    }

    #[test]
    fn check_shell_command_scoped_allowed() {
        let p = enabled_policy();
        assert!(p
            .check_shell_command("gh --repo acme/zeroclaw pr list")
            .is_ok());
    }

    #[test]
    fn check_shell_command_scoped_allowed_equals() {
        let p = enabled_policy();
        assert!(p
            .check_shell_command("gh --repo=acme/zeroclaw pr list")
            .is_ok());
    }

    #[test]
    fn check_shell_command_scoped_denied() {
        let p = enabled_policy();
        let result = p.check_shell_command("gh --repo other/repo pr list");
        assert!(result.is_err());
    }

    // ── check_git_repo ──────────────────────────────────────────

    #[test]
    fn check_git_repo_https_allowed() {
        let p = enabled_policy();
        assert!(p
            .check_git_repo("https://github.com/acme/zeroclaw.git")
            .is_ok());
    }

    #[test]
    fn check_git_repo_ssh_allowed() {
        let p = enabled_policy();
        assert!(p.check_git_repo("git@github.com:acme/zeroclaw.git").is_ok());
    }

    #[test]
    fn check_git_repo_ssh_denied() {
        let p = enabled_policy();
        let result = p.check_git_repo("git@github.com:evil/repo.git");
        assert!(result.is_err());
    }

    #[test]
    fn check_git_repo_empty_repos_allows_all() {
        let p = ScopePolicy::from_config(ScopePolicyConfig {
            enabled: true,
            allowed_repos: vec![],
            ..Default::default()
        });
        assert!(p.check_git_repo("git@github.com:any/repo.git").is_ok());
    }

    // ── check_file_path ─────────────────────────────────────────

    #[test]
    fn check_file_path_allowed_prefix() {
        let p = enabled_policy();
        assert!(p.check_file_path("/home/user/project/src/main.rs").is_ok());
    }

    #[test]
    fn check_file_path_denied() {
        let p = enabled_policy();
        assert!(p.check_file_path("/etc/passwd").is_err());
    }

    #[test]
    fn check_file_path_empty_allows_all() {
        let p = ScopePolicy::from_config(ScopePolicyConfig {
            enabled: true,
            allowed_file_paths: vec![],
            ..Default::default()
        });
        assert!(p.check_file_path("/anywhere/at/all").is_ok());
    }
}
