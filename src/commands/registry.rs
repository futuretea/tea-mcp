use std::collections::BTreeMap;

use chrono::Utc;
use serde_json::{Value, json};
use url::Url;

use crate::auth::load_registered_provider;
use crate::cli::{RegistryAction, RegistryAddArgs, RegistryShowArgs};
use crate::config::LoadedTarget;
use crate::error::{AppError, ExitStatus, RedactedSecret};
use crate::output::format_timestamp;
use crate::registry::{
    RegistryClient, RegistryClientConfig, select_connectable_remote, to_server_show,
    validate_discovered_remote_url,
};
use crate::storage::registries::{
    RegistryRecord, RegistryStore, derive_registry_session_name, normalize_registry_base_url,
    validate_registry_name,
};
use crate::storage::sessions::SessionTargetSpec;

use super::CommandContext;
use super::registry_search::{
    ResolvedRegistrySource, collect_all_configured_sources, execute_search, warn_if_insecure,
};

const REGISTRY_RECORD_FIELDS: &[&str] = &[
    "name",
    "baseUrl",
    "profile",
    "credentialProvider",
    "insecure",
    "createdAt",
    "updatedAt",
];

const REGISTRY_SHOW_FIELDS: &[&str] = &[
    "registry",
    "name",
    "title",
    "description",
    "readme",
    "version",
    "transport",
    "connectUrl",
    "connectRef",
    "suggestedName",
    "configurationRequired",
    "configurationMessage",
    "remotes",
    "packages",
    "websiteUrl",
    "repository",
    "_meta",
];

pub async fn run(ctx: &CommandContext, action: RegistryAction) -> Result<(), AppError> {
    match action {
        RegistryAction::Add(args) => run_add(ctx, args),
        RegistryAction::List => run_list(ctx),
        RegistryAction::Remove { name } => run_remove(ctx, name),
        RegistryAction::Search(args) => {
            let sources = if let Some(raw) = &args.registry {
                vec![resolve_registry_source(
                    ctx,
                    raw,
                    args.profile.as_deref(),
                    args.no_profile,
                )?]
            } else {
                collect_all_configured_sources(ctx, args.profile.as_deref(), args.no_profile)?
            };
            execute_search(ctx, sources, args).await
        }
        RegistryAction::Show(args) => run_show(ctx, args).await,
    }
}

pub fn record_to_json(rec: &RegistryRecord, is_tty: bool) -> Value {
    json!({
        "name": rec.name,
        "baseUrl": rec.base_url,
        "profile": rec.profile,
        "credentialProvider": rec.credential_provider,
        "insecure": rec.insecure,
        "createdAt": format_timestamp(rec.created_at, is_tty),
        "updatedAt": format_timestamp(rec.updated_at, is_tty),
    })
}

pub fn parse_registry_ref(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix("registry:")?;
    let (alias, server) = rest.split_once('/')?;
    if alias.trim().is_empty() || server.trim().is_empty() {
        return None;
    }
    Some((alias.trim(), server.trim()))
}

fn looks_like_direct_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains("://") || trimmed.starts_with('[') {
        return true;
    }
    let host_part = trimmed.split('/').next().unwrap_or("");
    let host_only = host_part.split(':').next().unwrap_or("");
    host_only.eq_ignore_ascii_case("localhost") || host_only.contains('.')
}

pub(super) fn resolve_named_registry_only(
    ctx: &CommandContext,
    alias: &str,
    cli_profile: Option<&str>,
    no_profile: bool,
) -> Result<ResolvedRegistrySource, AppError> {
    let trimmed = alias.trim();
    let cfg = RegistryStore::new(ctx.paths.clone()).load()?;
    let rec = cfg.registries.get(trimmed).ok_or_else(|| {
        AppError::not_found(
            format!("Registry `{trimmed}` not found."),
            Some("List configured registries with `tea-mcp registry list`.".into()),
        )
    })?;
    let profile = if no_profile {
        None
    } else {
        cli_profile
            .map(ToString::to_string)
            .or_else(|| rec.profile.clone())
    };
    let explicit_profile = !no_profile && (cli_profile.is_some() || rec.profile.is_some());
    Ok(ResolvedRegistrySource {
        label: rec.name.clone(),
        is_named_alias: true,
        client_cfg: RegistryClientConfig {
            base_url: rec.base_url.clone(),
            profile,
            explicit_profile,
            no_profile,
            credential_provider: if no_profile {
                None
            } else {
                rec.credential_provider.clone()
            },
            insecure: ctx.insecure || rec.insecure,
            timeout: ctx.timeout,
        },
    })
}

pub(super) fn resolve_registry_source(
    ctx: &CommandContext,
    raw_source: &str,
    cli_profile: Option<&str>,
    no_profile: bool,
) -> Result<ResolvedRegistrySource, AppError> {
    let trimmed = raw_source.trim();
    match resolve_named_registry_only(ctx, trimmed, cli_profile, no_profile) {
        Ok(named) => return Ok(named),
        Err(err) if err.exit == ExitStatus::NotFound => {}
        Err(err) => return Err(err),
    }

    if looks_like_direct_url(trimmed) {
        let base_url = normalize_registry_base_url(trimmed)?;
        let profile = if no_profile {
            None
        } else {
            cli_profile.map(ToString::to_string)
        };
        return Ok(ResolvedRegistrySource {
            label: base_url.clone(),
            is_named_alias: false,
            client_cfg: RegistryClientConfig {
                base_url,
                profile,
                explicit_profile: !no_profile && cli_profile.is_some(),
                no_profile,
                credential_provider: None,
                insecure: ctx.insecure,
                timeout: ctx.timeout,
            },
        });
    }

    Err(AppError::not_found(
        format!("Registry `{trimmed}` not found."),
        Some("List registries with `tea-mcp registry list` or pass a direct URL like `--registry https://obot.example.com`.".into()),
    ))
}

fn run_add(ctx: &CommandContext, args: RegistryAddArgs) -> Result<(), AppError> {
    let name = validate_registry_name(&args.name)?;
    let base_url = normalize_registry_base_url(&args.url)?;
    let insecure = ctx.insecure || args.insecure;
    if insecure {
        eprintln!(
            "WARNING: TLS certificate verification is disabled for registry `{name}`. Do not use in production."
        );
    }
    let profile = args
        .profile
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    let credential_provider = args
        .provider
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    if let Some(provider_name) = &credential_provider {
        load_registered_provider(&ctx.paths, provider_name)?;
    }

    let now = Utc::now();
    let store = RegistryStore::new(ctx.paths.clone());
    let saved = store.update(|cfg| {
        let created_at = cfg
            .registries
            .get(&name)
            .map(|r| r.created_at)
            .unwrap_or(now);
        let rec = RegistryRecord {
            name: name.clone(),
            base_url: base_url.clone(),
            profile: profile.clone(),
            credential_provider: credential_provider.clone(),
            insecure,
            created_at,
            updated_at: now,
        };
        cfg.registries.insert(name.clone(), rec.clone());
        Ok(rec)
    })?;

    if ctx.output.json {
        ctx.emit_json(
            record_to_json(&saved, ctx.output.is_tty),
            REGISTRY_RECORD_FIELDS,
        )?;
    } else {
        println!("Saved registry `{}` -> {}", saved.name, saved.base_url);
    }
    Ok(())
}

fn run_list(ctx: &CommandContext) -> Result<(), AppError> {
    let cfg = RegistryStore::new(ctx.paths.clone()).load()?;
    let rows: Vec<Value> = cfg
        .registries
        .values()
        .map(|r| record_to_json(r, ctx.output.is_tty))
        .collect();

    if ctx.output.json {
        ctx.emit_json(Value::Array(rows), REGISTRY_RECORD_FIELDS)?;
    } else if rows.is_empty() {
        println!(
            "No registries configured. Add one with `tea-mcp registry add <name> <url>` or query directly via `tea-mcp registry search --registry <url>`."
        );
    } else {
        for r in cfg.registries.values() {
            let profile = r.profile.as_deref().unwrap_or("default");
            let provider = r
                .credential_provider
                .as_deref()
                .map(|p| format!(", provider `{p}`"))
                .unwrap_or_default();
            let tls = if r.insecure { " [insecure]" } else { "" };
            println!(
                "{} -> {} (profile `{}`{provider}){tls}",
                r.name, r.base_url, profile
            );
        }
    }
    Ok(())
}

fn run_remove(ctx: &CommandContext, name: String) -> Result<(), AppError> {
    let trimmed = name.trim();
    let store = RegistryStore::new(ctx.paths.clone());
    let removed = store.update(|cfg| Ok(cfg.registries.remove(trimmed).is_some()))?;
    if !removed {
        return Err(AppError::not_found(
            format!("Registry `{trimmed}` not found."),
            Some("List configured registries with `tea-mcp registry list`.".into()),
        ));
    }
    if ctx.output.json {
        ctx.emit_json(
            json!({ "name": trimmed, "removed": true }),
            &["name", "removed"],
        )?;
    } else {
        println!("Removed registry `{trimmed}`.");
    }
    Ok(())
}

fn resolve_show_source_and_server(
    ctx: &CommandContext,
    args: &RegistryShowArgs,
) -> Result<(ResolvedRegistrySource, String), AppError> {
    if let Some(raw_reg) = &args.registry {
        if args.server.starts_with("registry:") {
            return Err(AppError::usage(
                "Cannot combine `--registry` with a `registry:<alias>/<server>` argument.",
                None,
            ));
        }
        let src = resolve_registry_source(ctx, raw_reg, args.profile.as_deref(), args.no_profile)?;
        return Ok((src, args.server.trim().to_string()));
    }
    if let Some((alias, server)) = parse_registry_ref(&args.server) {
        let src =
            resolve_named_registry_only(ctx, alias, args.profile.as_deref(), args.no_profile)?;
        return Ok((src, server.to_string()));
    }
    let cfg = RegistryStore::new(ctx.paths.clone()).load()?;
    match cfg.registries.len() {
        0 => Err(AppError::not_found(
            "No MCP registries configured.",
            Some(
                "Pass `--registry <url>` or add one with `tea-mcp registry add <name> <url>`."
                    .into(),
            ),
        )),
        1 => {
            let only = cfg.registries.values().next().unwrap();
            let src = resolve_named_registry_only(
                ctx,
                &only.name,
                args.profile.as_deref(),
                args.no_profile,
            )?;
            Ok((src, args.server.trim().to_string()))
        }
        _ => {
            let names: Vec<&str> = cfg.registries.keys().map(String::as_str).collect();
            Err(AppError::usage(
                format!(
                    "Multiple registries configured ({}); specify one with `--registry` or `registry:<alias>/<server>`.",
                    names.join(", ")
                ),
                None,
            ))
        }
    }
}

async fn run_show(ctx: &CommandContext, args: RegistryShowArgs) -> Result<(), AppError> {
    let (src, server_name) = resolve_show_source_and_server(ctx, &args)?;
    warn_if_insecure(&src);
    let base_url = src.client_cfg.base_url.clone();
    let client = RegistryClient::new(src.client_cfg, ctx.paths.clone(), ctx.store_choice.clone())?;
    let entry = client.get_server(&server_name).await?;
    let mut show = to_server_show(&src.label, &base_url, src.is_named_alias, &entry);
    if let Some(url) = show.connect_url.as_deref()
        && validate_discovered_remote_url(&base_url, url)
            .await
            .is_err()
    {
        show.connect_url = None;
    }

    if ctx.output.json {
        let val = serde_json::to_value(&show).map_err(|e| {
            AppError::server(format!("Failed to serialize server details: {e}"), None)
        })?;
        ctx.emit_json(val, REGISTRY_SHOW_FIELDS)?;
    } else {
        println!("Registry:    {}", show.registry);
        println!("Name:        {}", show.name);
        println!("Title:       {}", show.title);
        println!("Version:     {}", show.version);
        if let Some(url) = &show.connect_url {
            println!("Connect URL: {url}");
        }
        if let Some(cref) = &show.connect_ref {
            println!("Connect Ref: {cref}");
        }
        println!("Suggested:   {}", show.suggested_name);
        if !show.description.is_empty() {
            println!("\n{}", show.description);
        }
        if let Some(readme) = &show.readme
            && readme.trim() != show.description.trim()
        {
            println!("\n{readme}");
        }
    }
    Ok(())
}

pub(super) struct ResolvedRegistryConnect {
    pub target: LoadedTarget,
    pub effective_insecure: bool,
    pub inherited_profile: Option<String>,
}

/// Resolve a registry server into a connectable target for `session connect`.
///
/// Security invariants:
/// - Validates discovered remote URL against IMDS/link-local and non-loopback→loopback SSRF.
/// - Propagates `registry.insecure` and `registry.profile` ONLY when the remote URL is strictly
///   same-origin with the registry `base_url`.
pub(super) async fn resolve_registry_connect_target(
    ctx: &CommandContext,
    raw_registry: &str,
    server_name: &str,
    named_only: bool,
    profile: Option<&str>,
    no_profile: bool,
    cli_headers: &[(String, RedactedSecret)],
) -> Result<ResolvedRegistryConnect, AppError> {
    let src = if named_only {
        resolve_named_registry_only(ctx, raw_registry, profile, no_profile)?
    } else {
        resolve_registry_source(ctx, raw_registry, profile, no_profile)?
    };
    let registry_insecure = src.client_cfg.insecure;
    if registry_insecure && !ctx.insecure {
        warn_if_insecure(&src);
    }
    let client = RegistryClient::new(
        src.client_cfg.clone(),
        ctx.paths.clone(),
        ctx.store_choice.clone(),
    )?;
    let entry = client.get_server(server_name).await?;
    let (_, url) = select_connectable_remote(&entry.server)?;
    validate_discovered_remote_url(&src.client_cfg.base_url, &url).await?;

    let same_origin = Url::parse(&src.client_cfg.base_url)
        .ok()
        .zip(Url::parse(&url).ok())
        .is_some_and(|(reg_u, rem_u)| reg_u.origin() == rem_u.origin());

    let effective_insecure = ctx.insecure || (same_origin && registry_insecure);
    let inherited_profile = if !no_profile && profile.is_none() && same_origin {
        src.client_cfg.profile.clone()
    } else {
        None
    };

    let suggested_name =
        derive_registry_session_name(entry.server.title.as_deref(), &entry.server.name);
    let mut headers = BTreeMap::new();
    for (k, v) in cli_headers {
        headers.insert(k.clone(), v.clone());
    }
    Ok(ResolvedRegistryConnect {
        target: LoadedTarget {
            suggested_name,
            spec: SessionTargetSpec::Http { url },
            headers,
            stdio_env: BTreeMap::new(),
        },
        effective_insecure,
        inherited_profile,
    })
}
