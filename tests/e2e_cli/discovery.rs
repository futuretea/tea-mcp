use std::path::Path;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use tea_mcp::paths::AppPaths;
use tea_mcp::storage::sessions::SessionStore;
use tempfile::TempDir;
use tokio::sync::Barrier;

use crate::common::{cleanup_sessions, force_kill_bridge_and_wait, run_cli, spawn_mcp_server};

async fn query(home: &Path, args: &[&str]) -> Value {
    let result = run_cli(home, None, args, &[], None).await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[tokio::test]
async fn local_queries_do_not_start_the_tokio_worker_pool() {
    let home = TempDir::new().unwrap();
    // Tokio rejects zero when it builds the multithreaded runtime.
    let env = [("TOKIO_WORKER_THREADS", "0")];
    for args in [
        &["--version"][..],
        &["help", "--skill"],
        &["--json"],
        &["session", "list", "--json"],
        &["session", "logs", "demo", "--json"],
        &["auth", "list", "--json"],
        &["registry", "list", "--json"],
        &["clean", "--all", "--dry-run", "--json"],
    ] {
        let result = run_cli(home.path(), None, args, &env, None).await;
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!result.stdout.is_empty());
    }
    let result = run_cli(home.path(), None, &["--unknown", "--json"], &env, None).await;
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stderr).unwrap()["error"]["category"],
        "usage"
    );
}

#[tokio::test]
async fn tool_get_stops_at_the_first_match_but_propagates_errors_before_it() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    srv.catalog.paginate_tools.store(true, Ordering::SeqCst);
    query(
        home.path(),
        &[
            "session", "connect", &srv.url, "--name", "demo", "--json", "--fields", "name",
        ],
    )
    .await;
    let all = query(home.path(), &["tool", "list", "--json"]).await;
    let second = query(home.path(), &["tool", "get", "create-item", "--json"]).await;
    let missing = run_cli(
        home.path(),
        None,
        &["tool", "get", "SEARCH-DOCS", "--json"],
        &[],
        None,
    )
    .await;
    srv.catalog.fail_second_page.store(true, Ordering::SeqCst);
    let first = run_cli(
        home.path(),
        None,
        &["tool", "get", "search-docs", "--json"],
        &[],
        None,
    )
    .await;
    let error = run_cli(
        home.path(),
        None,
        &["tool", "get", "create-item", "--json"],
        &[],
        None,
    )
    .await;
    cleanup_sessions(home.path(), &[]).await;

    assert_eq!(all.as_array().unwrap().len(), 4);
    assert_eq!(second, all[1]);
    assert_eq!(missing.status.code(), Some(5));
    assert!(missing.stdout.is_empty());
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&first.stdout).unwrap(),
        all[0]
    );
    assert_eq!(error.status.code(), Some(2));
    assert!(error.stdout.is_empty());
    assert!(String::from_utf8_lossy(&error.stderr).contains("second page failed"));
    // Two pages each for list, second, missing and error; only one for first.
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 9);
}

#[tokio::test]
async fn connect_only_lists_tools_when_the_summary_needs_a_count() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    let info = query(
        home.path(),
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "info",
            "--json",
            "--fields",
            "name,serverInfo,capabilities",
        ],
    )
    .await;
    assert_eq!(info["name"], "info");
    assert!(info["capabilities"]["tools"].is_object());
    assert_eq!(info["capabilities"], info["serverInfo"]["capabilities"]);
    assert!(info.get("toolCount").is_none());
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 0);

    let count = query(
        home.path(),
        &[
            "session",
            "connect",
            &srv.url,
            "--name",
            "count",
            "--json",
            "--fields",
            "toolCount",
        ],
    )
    .await;
    assert_eq!(count, json!({"toolCount": 4}));
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 1);

    let human = run_cli(
        home.path(),
        None,
        &["session", "connect", &srv.url, "--name", "human"],
        &[],
        None,
    )
    .await;
    cleanup_sessions(home.path(), &[]).await;
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("4 tools"));
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn grep_overlaps_catalog_requests_after_a_single_bridge_recovery() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    let paths = AppPaths::resolve(Some(home.path().to_owned()));
    let store = SessionStore::new(paths);
    let connected = query(
        home.path(),
        &[
            "session", "connect", &srv.url, "--name", "demo", "--json", "--fields", "name",
        ],
    )
    .await;
    assert_eq!(connected, json!({"name":"demo"}));
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 0);
    let before = store
        .load_sessions()
        .unwrap()
        .sessions
        .remove("demo")
        .unwrap();
    force_kill_bridge_and_wait(
        before.bridge_pid.unwrap(),
        Path::new(&before.bridge_lock_path),
    )
    .await;

    // No list can return until all three have reached the upstream server.
    srv.catalog.rendezvous.set(Barrier::new(3)).unwrap();
    let result = run_cli(home.path(), None, &["grep", ".", "-E", "--json"], &[], None).await;
    let after = store
        .load_sessions()
        .unwrap()
        .sessions
        .remove("demo")
        .unwrap();
    cleanup_sessions(home.path(), &[]).await;
    assert_ne!(before.instance_id, after.instance_id);
    assert_eq!(srv.catalog.discoveries.load(Ordering::SeqCst), 2);
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 1);
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let groups: Value = serde_json::from_slice(&result.stdout).unwrap();
    let group = &groups[0];
    assert_eq!(group["session"], "demo");
    assert_eq!(group["tools"][0]["name"], "search-docs");
    assert_eq!(group["resources"][0]["name"], "readme");
    assert_eq!(group["prompts"][0]["name"], "greet");
    assert_eq!(
        group["instructions"][0],
        "Search docs and manage demo items."
    );
}

#[cfg(unix)]
async fn grep_with_low_fd_limit(home: &Path, args: &[&str]) -> std::process::Output {
    tokio::process::Command::new("/bin/sh")
        .env_clear()
        .env("TEA_MCP_HOME", home)
        .env("TOKIO_WORKER_THREADS", "1")
        .args([
            "-c",
            r#"ulimit -n 64 && exec "$@""#,
            "sh",
            env!("CARGO_BIN_EXE_tea-mcp"),
            "grep",
            "--json",
        ])
        .args(args)
        .output()
        .await
        .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn grep_recovers_all_offline_sessions_under_a_low_descriptor_limit() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    let store = SessionStore::new(AppPaths::resolve(Some(home.path().to_owned())));
    query(
        home.path(),
        &[
            "session", "connect", &srv.url, "--name", "demo", "--json", "--fields", "name",
        ],
    )
    .await;
    let template = store
        .load_sessions()
        .unwrap()
        .sessions
        .remove("demo")
        .unwrap();
    query(home.path(), &["session", "close", "demo", "--json"]).await;
    store
        .update_sessions(|reg| {
            for i in 0..32 {
                let mut session = template.clone();
                session.name = format!("offline-{i:02}");
                reg.sessions.insert(session.name.clone(), session);
            }
            Ok(())
        })
        .unwrap();

    let output = grep_with_low_fd_limit(home.path(), &["--tools", "search-docs"]).await;
    cleanup_sessions(home.path(), &[]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let groups: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(groups.len(), 32);
    for (i, group) in groups.iter().enumerate() {
        assert_eq!(group["session"], format!("offline-{i:02}"));
        assert_eq!(group["tools"][0]["name"], "search-docs");
    }
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 32);
}

#[cfg(unix)]
#[tokio::test]
async fn grep_keeps_every_session_under_a_low_descriptor_limit() {
    use tea_mcp::storage::sessions::SessionTargetSpec;

    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    query(
        home.path(),
        &[
            "session", "connect", &srv.url, "--name", "demo", "--json", "--fields", "name",
        ],
    )
    .await;
    // Reuse one real bridge for 24 logical sessions. A failed IPC connection
    // must not appear successful by launching a replacement in this test.
    let store = SessionStore::new(AppPaths::resolve(Some(home.path().to_owned())));
    let original = store
        .update_sessions(|reg| {
            let original = reg.sessions.remove("demo").unwrap();
            for i in 0..24 {
                let mut alias = original.clone();
                alias.name = format!("test-{i:02}");
                alias.target = SessionTargetSpec::Stdio {
                    command: home
                        .path()
                        .join("not-a-server")
                        .to_string_lossy()
                        .into_owned(),
                    args: vec![],
                    cwd: None,
                };
                reg.sessions.insert(alias.name.clone(), alias);
            }
            Ok(original)
        })
        .unwrap();
    let output = grep_with_low_fd_limit(home.path(), &["-E", "."]).await;
    store
        .update_sessions(|reg| {
            reg.sessions.clear();
            reg.sessions.insert(original.name.clone(), original);
            Ok(())
        })
        .unwrap();
    cleanup_sessions(home.path(), &[]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let groups: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(groups.len(), 24);
    for (i, group) in groups.iter().enumerate() {
        assert_eq!(group["session"], format!("test-{i:02}"));
        for key in ["tools", "instructions", "resources", "prompts"] {
            assert!(
                !group[key].as_array().unwrap().is_empty(),
                "missing {key} in session {i}"
            );
        }
    }
}

#[tokio::test]
async fn grep_projects_after_matching_and_limits_in_session_order() {
    let srv = spawn_mcp_server(true, None, None).await;
    let home = TempDir::new().unwrap();
    for name in ["zeta", "alpha"] {
        query(
            home.path(),
            &[
                "session", "connect", &srv.url, "--name", name, "--json", "--fields", "name",
            ],
        )
        .await;
    }
    let projected = query(
        home.path(),
        &[
            "grep",
            "readme",
            "-m",
            "1",
            "--json",
            "--fields",
            "session,tools",
        ],
    )
    .await;
    assert_eq!(projected, json!([{"session":"alpha", "tools":[]}]));
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 2);
    let scoped = query(
        home.path(),
        &["grep", "readme", "-s", "zeta", "--resources", "--json"],
    )
    .await;
    let absent = run_cli(
        home.path(),
        None,
        &["grep", "readme", "--tools", "--json"],
        &[],
        None,
    )
    .await;
    cleanup_sessions(home.path(), &[]).await;
    assert_eq!(scoped[0]["session"], "zeta");
    assert_eq!(scoped[0]["resources"][0]["name"], "readme");
    assert_eq!(srv.catalog.tool_lists.load(Ordering::SeqCst), 4);
    assert_eq!(absent.status.code(), Some(5));
    assert_eq!(absent.stdout, b"[]\n");
    assert!(absent.stderr.is_empty());
}
