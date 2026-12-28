use serde::{Deserialize, Serialize};
use url::Url;

use crate::protocol::ResourceKind;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObotApiKeyScopes {
    #[serde(default, rename = "canAccessAPI")]
    pub can_access_api: bool,
    #[serde(default, rename = "canAccessSkills")]
    pub can_access_skills: bool,
    #[serde(default, rename = "canAccessLLMProxy")]
    pub can_access_llm_proxy: bool,
    #[serde(default, rename = "canAccessDeviceScans")]
    pub can_access_device_scans: bool,
    #[serde(
        default,
        rename = "mcpServerIds",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub mcp_server_ids: Vec<String>,
}

fn mcp_scope_covered(granted: &[String], req_id: &str) -> bool {
    if req_id == "*" {
        return granted.iter().any(|g| g == "*");
    }
    granted.iter().any(|g| g == "*" || g == req_id)
}

/// Verify that `granted` API key scopes satisfy all `required` scopes, mirroring
/// Obot's `apiclient.TokenHasScopes` semantics.
pub fn scopes_satisfy(
    granted: &ObotApiKeyScopes,
    required: &ObotApiKeyScopes,
) -> Result<(), String> {
    let mut missing = Vec::new();
    let flag_checks = [
        (required.can_access_api, granted.can_access_api, "api"),
        (
            required.can_access_skills,
            granted.can_access_skills || granted.can_access_api,
            "skills",
        ),
        (
            required.can_access_llm_proxy,
            granted.can_access_llm_proxy || granted.can_access_api,
            "llm",
        ),
        (
            required.can_access_device_scans,
            granted.can_access_device_scans,
            "device-scans",
        ),
    ];
    for (req, ok, label) in flag_checks {
        if req && !ok {
            missing.push(label.to_string());
        }
    }
    for req_id in &required.mcp_server_ids {
        if !mcp_scope_covered(&granted.mcp_server_ids, req_id) {
            let label = if req_id == "*" {
                "all-mcp".to_string()
            } else {
                format!("mcp:{req_id}")
            };
            missing.push(label);
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("missing required scope(s): {}", missing.join(", ")))
    }
}

pub fn extract_vmcp_id(resource_url: &str) -> Option<String> {
    let parsed = Url::parse(resource_url).ok()?;
    let segments: Vec<&str> = parsed.path_segments()?.collect();
    for pair in segments.windows(2) {
        if pair[0] == "mcp-connect" {
            let id = pair[1].trim();
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|s| s == item) {
        list.push(item.to_string());
    }
}

fn apply_explicit_scope(scopes: &mut ObotApiKeyScopes, item: &str) -> Result<(), String> {
    match item {
        "api" => scopes.can_access_api = true,
        "skills" => scopes.can_access_skills = true,
        "llm" => scopes.can_access_llm_proxy = true,
        "device-scans" => scopes.can_access_device_scans = true,
        "all-mcp" => push_unique(&mut scopes.mcp_server_ids, "*"),
        other if other.starts_with("mcp:") => {
            let id = other.trim_start_matches("mcp:").trim();
            if id.is_empty() {
                return Err("Empty `mcp:` scope identifier.".to_string());
            }
            push_unique(&mut scopes.mcp_server_ids, id);
        }
        other => {
            return Err(format!(
                "Unsupported Obot scope `{other}` (supported: api, all-mcp, mcp:<id>, skills, llm, device-scans)."
            ));
        }
    }
    Ok(())
}

pub fn derive_scopes(
    resource_kind: ResourceKind,
    resource_url: &str,
    explicit_scopes: &[String],
) -> Result<(ObotApiKeyScopes, Vec<String>), String> {
    if !explicit_scopes.is_empty() {
        let mut scopes = ObotApiKeyScopes::default();
        let mut labels = Vec::new();
        for item in explicit_scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            apply_explicit_scope(&mut scopes, item)?;
            labels.push(item.to_string());
        }
        return Ok((scopes, labels));
    }

    match resource_kind {
        ResourceKind::Registry => Ok((
            ObotApiKeyScopes {
                can_access_api: true,
                ..Default::default()
            },
            vec!["api".to_string()],
        )),
        ResourceKind::McpServer => {
            let vmcp_id = extract_vmcp_id(resource_url).ok_or_else(|| {
                format!(
                    "Could not derive a least-privilege Obot MCP server ID from `{resource_url}` (expected `/mcp-connect/<id>`). Pass `--scope mcp:<id>` or `--scope all-mcp`."
                )
            })?;
            Ok((
                ObotApiKeyScopes {
                    mcp_server_ids: vec![vmcp_id.clone()],
                    ..Default::default()
                },
                vec![format!("mcp:{vmcp_id}")],
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_least_privilege_scopes_for_registry_and_vmcp() {
        let (reg_scopes, reg_labels) = derive_scopes(
            ResourceKind::Registry,
            "https://obot.example.com/v0.1/servers",
            &[],
        )
        .unwrap();
        assert!(reg_scopes.can_access_api);
        assert!(reg_scopes.mcp_server_ids.is_empty());
        assert!(!reg_scopes.can_access_skills);
        assert_eq!(reg_labels, vec!["api"]);

        let (vmcp_scopes, vmcp_labels) = derive_scopes(
            ResourceKind::McpServer,
            "https://obot.example.com/mcp-connect/vmcp1tickets",
            &[],
        )
        .unwrap();
        assert!(!vmcp_scopes.can_access_api);
        assert_eq!(vmcp_scopes.mcp_server_ids, vec!["vmcp1tickets"]);
        assert_eq!(vmcp_labels, vec!["mcp:vmcp1tickets"]);
    }

    #[test]
    fn explicit_scopes_override_defaults_and_reject_unknown() {
        let (scopes, labels) = derive_scopes(
            ResourceKind::McpServer,
            "https://obot.example.com/custom",
            &["api".into(), "mcp:vmcp1a".into()],
        )
        .unwrap();
        assert!(scopes.can_access_api);
        assert_eq!(scopes.mcp_server_ids, vec!["vmcp1a"]);
        assert_eq!(labels, vec!["api", "mcp:vmcp1a"]);

        assert!(
            derive_scopes(
                ResourceKind::McpServer,
                "https://obot.example.com/custom",
                &[]
            )
            .is_err()
        );
        assert!(
            derive_scopes(
                ResourceKind::Registry,
                "https://obot.example.com/v0.1/servers",
                &["invalid-scope".into()]
            )
            .is_err()
        );
    }

    #[test]
    fn checks_granted_scopes_against_required_scopes() {
        let default_cli = ObotApiKeyScopes {
            can_access_skills: true,
            can_access_llm_proxy: true,
            can_access_device_scans: true,
            ..Default::default()
        };
        let registry_req = ObotApiKeyScopes {
            can_access_api: true,
            ..Default::default()
        };
        assert!(scopes_satisfy(&default_cli, &registry_req).is_err());

        let api_key = ObotApiKeyScopes {
            can_access_api: true,
            ..Default::default()
        };
        assert!(scopes_satisfy(&api_key, &registry_req).is_ok());

        let vmcp_req = ObotApiKeyScopes {
            mcp_server_ids: vec!["vmcp1jira".into()],
            ..Default::default()
        };
        assert!(scopes_satisfy(&api_key, &vmcp_req).is_err());

        let exact_vmcp = ObotApiKeyScopes {
            mcp_server_ids: vec!["vmcp1jira".into()],
            ..Default::default()
        };
        assert!(scopes_satisfy(&exact_vmcp, &vmcp_req).is_ok());

        let wildcard = ObotApiKeyScopes {
            mcp_server_ids: vec!["*".into()],
            ..Default::default()
        };
        assert!(scopes_satisfy(&wildcard, &vmcp_req).is_ok());
    }
}
