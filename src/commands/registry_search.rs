use serde_json::json;
use tokio::task::JoinSet;

use crate::cli::RegistrySearchArgs;
use crate::error::{AppError, redact_text};
use crate::registry::{
    RegistryClient, RegistryClientConfig, RegistrySearchError, RegistrySearchItem, to_search_item,
};
use crate::storage::registries::RegistryStore;

use super::CommandContext;

const REGISTRY_SEARCH_FIELDS: &[&str] = &["servers", "count", "nextCursor", "errors"];

#[derive(Debug, Clone)]
pub(super) struct ResolvedRegistrySource {
    pub label: String,
    pub is_named_alias: bool,
    pub client_cfg: RegistryClientConfig,
}

pub(super) fn warn_if_insecure(src: &ResolvedRegistrySource) {
    if src.client_cfg.insecure {
        eprintln!(
            "WARNING: TLS certificate verification is disabled for registry `{}`. Do not use in production.",
            src.label
        );
    }
}

pub(super) fn collect_all_configured_sources(
    ctx: &CommandContext,
    profile_override: Option<&str>,
    no_profile: bool,
) -> Result<Vec<ResolvedRegistrySource>, AppError> {
    let cfg = RegistryStore::new(ctx.paths.clone()).load()?;
    if cfg.registries.is_empty() {
        return Err(AppError::not_found(
            "No MCP registries configured.",
            Some(
                "Add one with `tea-mcp registry add obot https://obot.example.com` or query directly with `--registry <url>`."
                    .into(),
            ),
        ));
    }
    let mut sources = Vec::with_capacity(cfg.registries.len());
    for rec in cfg.registries.values() {
        let profile = if no_profile {
            None
        } else {
            profile_override
                .map(ToString::to_string)
                .or_else(|| rec.profile.clone())
        };
        let explicit_profile = !no_profile && (profile_override.is_some() || rec.profile.is_some());
        sources.push(ResolvedRegistrySource {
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
        });
    }
    Ok(sources)
}

async fn search_single_source(
    ctx: &CommandContext,
    src: &ResolvedRegistrySource,
    args: &RegistrySearchArgs,
) -> Result<(Vec<RegistrySearchItem>, Option<String>), AppError> {
    warn_if_insecure(src);
    let client = RegistryClient::new(
        src.client_cfg.clone(),
        ctx.paths.clone(),
        ctx.store_choice.clone(),
    )?;
    let outcome = client
        .list_servers(
            args.query.as_deref(),
            args.limit,
            args.cursor.as_deref(),
            args.all_pages,
        )
        .await?;
    let items = outcome
        .servers
        .iter()
        .map(|e| to_search_item(&src.label, &src.client_cfg.base_url, src.is_named_alias, e))
        .collect();
    Ok((items, outcome.next_cursor))
}

fn spawn_multi_search_tasks(
    ctx: &CommandContext,
    sources: Vec<ResolvedRegistrySource>,
    args: &RegistrySearchArgs,
) -> JoinSet<(String, Result<Vec<RegistrySearchItem>, AppError>)> {
    let mut join_set = JoinSet::new();
    for src in sources {
        warn_if_insecure(&src);
        let paths = ctx.paths.clone();
        let store_choice = ctx.store_choice.clone();
        let query = args.query.clone();
        let limit = args.limit;
        let all_pages = args.all_pages;
        join_set.spawn(async move {
            let res = async {
                let base_url = src.client_cfg.base_url.clone();
                let client = RegistryClient::new(src.client_cfg.clone(), paths, store_choice)?;
                let outcome = client
                    .list_servers(query.as_deref(), limit, None, all_pages)
                    .await?;
                Ok::<Vec<RegistrySearchItem>, AppError>(
                    outcome
                        .servers
                        .iter()
                        .map(|e| to_search_item(&src.label, &base_url, src.is_named_alias, e))
                        .collect(),
                )
            }
            .await;
            (src.label, res)
        });
    }
    join_set
}

async fn search_multiple_sources(
    ctx: &CommandContext,
    sources: Vec<ResolvedRegistrySource>,
    args: &RegistrySearchArgs,
) -> Result<(Vec<RegistrySearchItem>, Vec<RegistrySearchError>), AppError> {
    if args.cursor.as_deref().is_some_and(|c| !c.trim().is_empty()) {
        return Err(AppError::usage(
            "`--cursor` pagination requires a single `--registry` target.",
            Some("Specify `--registry <name-or-url>` when paginating with `--cursor`.".into()),
        ));
    }
    let mut join_set = spawn_multi_search_tasks(ctx, sources, args);
    let mut all_items = Vec::new();
    let mut errors = Vec::new();
    let mut first_err: Option<AppError> = None;
    let mut succeeded = 0usize;

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((_, Ok(items))) => {
                succeeded += 1;
                all_items.extend(items);
            }
            Ok((label, Err(err))) => {
                let safe_msg = redact_text(&err.message, &[]);
                let safe_hint = err.hint.as_deref().map(|h| redact_text(h, &[]));
                errors.push(RegistrySearchError {
                    registry: label,
                    code: err.exit.as_u8(),
                    category: err.category.clone(),
                    message: safe_msg,
                    hint: safe_hint,
                });
                first_err.get_or_insert(err);
            }
            Err(join_err) => {
                first_err.get_or_insert_with(|| {
                    AppError::server(format!("Registry task failed: {join_err}"), None)
                });
            }
        }
    }

    if succeeded == 0
        && let Some(err) = first_err
    {
        return Err(err);
    }
    errors.sort_by(|a, b| a.registry.cmp(&b.registry));
    for err in &errors {
        eprintln!(
            "WARNING: registry `{}` failed: {}",
            err.registry, err.message
        );
    }
    all_items.sort_by(|a, b| {
        a.registry
            .cmp(&b.registry)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok((all_items, errors))
}

fn emit_search_output(
    ctx: &CommandContext,
    items: Vec<RegistrySearchItem>,
    next_cursor: Option<String>,
    errors: Vec<RegistrySearchError>,
) -> Result<(), AppError> {
    if ctx.output.json {
        let payload = json!({
            "servers": items,
            "count": items.len(),
            "nextCursor": next_cursor,
            "errors": errors,
        });
        return ctx.emit_json(payload, REGISTRY_SEARCH_FIELDS);
    }
    if items.is_empty() {
        println!("No MCP servers found.");
        return Ok(());
    }
    for item in &items {
        let url = item.connect_url.as_deref().unwrap_or("-");
        println!(
            "[{}] {} ({}) - {}",
            item.registry, item.title, item.name, item.description
        );
        if let Some(cref) = &item.connect_ref {
            println!("  connect: {cref}  ({url})");
        } else {
            println!("  url: {url}");
        }
    }
    if let Some(cursor) = next_cursor {
        println!("More results available (--cursor {cursor}).");
    }
    Ok(())
}

pub(super) async fn execute_search(
    ctx: &CommandContext,
    sources: Vec<ResolvedRegistrySource>,
    args: RegistrySearchArgs,
) -> Result<(), AppError> {
    if sources.len() == 1 {
        let (items, next_cursor) = search_single_source(ctx, &sources[0], &args).await?;
        return emit_search_output(ctx, items, next_cursor, vec![]);
    }
    let (items, errors) = search_multiple_sources(ctx, sources, &args).await?;
    emit_search_output(ctx, items, None, errors)
}
