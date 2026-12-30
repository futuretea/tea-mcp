use crate::error::AppError;
use crate::paths::AppPaths;
use crate::storage::{acquire_exclusive_lock, atomic_write_bytes};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Connecting,
    Live,
    Reconnecting,
    Disconnected,
    Crashed,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SessionTargetSpec {
    Http {
        url: String,
    },
    Stdio {
        command: String,
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceSubscriptionRecord {
    pub uri: String,
    pub abs_path: String,
}

/// Strictly non-sensitive session metadata persisted in sessions.json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub name: String,
    pub target: SessionTargetSpec,
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_provider: Option<String>,
    pub header_names: Vec<String>,
    pub env_names: Vec<String>,
    pub has_session_secrets: bool,
    pub proxy_bind: Option<String>,
    pub proxy_auth_required: bool,
    pub insecure: bool,
    pub subscriptions: Vec<ResourceSubscriptionRecord>,
    pub instance_id: String,
    #[serde(default)]
    pub bridge_pid: Option<u32>,
    pub ipc_endpoint: String,
    pub bridge_lock_path: String,
    pub protocol_version: Option<String>,
    pub status: SessionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_fingerprint: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionsRegistry {
    pub sessions: BTreeMap<String, SessionRecord>,
}

/// Strictly non-sensitive auth profile metadata persisted in profiles.json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProfileMeta {
    pub key: String,
    pub profile: String,
    pub server_url: String,
    pub issuer: Option<String>,
    pub grant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub store_backend: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfilesRegistry {
    pub profiles: BTreeMap<String, AuthProfileMeta>,
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    pub paths: AppPaths,
}

impl SessionStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    fn read_json_or_default<T: for<'de> Deserialize<'de> + Default>(
        path: &Path,
    ) -> Result<T, AppError> {
        match std::fs::read(path) {
            Ok(bytes) if bytes.is_empty() => Ok(T::default()),
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                AppError::server(
                    format!("Corrupted state file `{}`: {e}", path.display()),
                    Some("Inspect or clean stale state with `tea-mcp clean`.".into()),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(AppError::server(
                format!("Failed to read `{}`: {e}", path.display()),
                None,
            )),
        }
    }

    fn update_json_file<T, F, R>(
        &self,
        lock_path: &Path,
        data_path: &Path,
        label: &str,
        f: F,
    ) -> Result<R, AppError>
    where
        T: for<'de> Deserialize<'de> + Serialize + Default,
        F: FnOnce(&mut T) -> Result<R, AppError>,
    {
        let _lock = acquire_exclusive_lock(lock_path)?;
        let mut reg: T = Self::read_json_or_default(data_path)?;
        let out = f(&mut reg)?;
        let bytes = serde_json::to_vec_pretty(&reg)
            .map_err(|e| AppError::server(format!("Failed to serialize {label}: {e}"), None))?;
        atomic_write_bytes(data_path, &bytes, false)?;
        Ok(out)
    }

    pub fn load_sessions(&self) -> Result<SessionsRegistry, AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.sessions_lock_file())?;
        Self::read_json_or_default(&self.paths.sessions_file())
    }

    pub fn update_sessions<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut SessionsRegistry) -> Result<R, AppError>,
    {
        self.update_json_file(
            &self.paths.sessions_lock_file(),
            &self.paths.sessions_file(),
            "sessions",
            f,
        )
    }

    pub fn load_profiles(&self) -> Result<ProfilesRegistry, AppError> {
        let _lock = acquire_exclusive_lock(&self.paths.profiles_lock_file())?;
        Self::read_json_or_default(&self.paths.profiles_file())
    }

    pub fn update_profiles<F, R>(&self, f: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut ProfilesRegistry) -> Result<R, AppError>,
    {
        self.update_json_file(
            &self.paths.profiles_lock_file(),
            &self.paths.profiles_file(),
            "profiles",
            f,
        )
    }

    /// Atomically update an existing profile entry without creating `profiles.json` when absent.
    pub fn update_profile_if_present<F>(&self, key: &str, f: F) -> Result<bool, AppError>
    where
        F: FnOnce(&mut AuthProfileMeta),
    {
        let data_path = self.paths.profiles_file();
        if !data_path.exists() {
            return Ok(false);
        }
        let _lock = acquire_exclusive_lock(&self.paths.profiles_lock_file())?;
        if !data_path.exists() {
            return Ok(false);
        }
        let mut reg: ProfilesRegistry = Self::read_json_or_default(&data_path)?;
        let Some(meta) = reg.profiles.get_mut(key) else {
            return Ok(false);
        };
        f(meta);
        let bytes = serde_json::to_vec_pretty(&reg)
            .map_err(|e| AppError::server(format!("Failed to serialize profiles: {e}"), None))?;
        atomic_write_bytes(&data_path, &bytes, false)?;
        Ok(true)
    }
}

/// Hold this lock for the entire lifetime of a Bridge daemon; OS releases it automatically on crash.
pub fn acquire_bridge_liveness_lock(lock_path: &Path) -> Result<File, AppError> {
    if let Some(parent) = lock_path.parent() {
        crate::paths::create_private_dir(parent).map_err(|e| {
            AppError::server(format!("Failed to create bridge lock dir: {e}"), None)
        })?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| AppError::server(format!("Failed to open bridge lock file: {e}"), None))?;
    file.try_lock().map_err(|e| {
        AppError::server(
            format!("Bridge liveness lock already held or failed ({lock_path:?}): {e}"),
            None,
        )
    })?;
    Ok(file)
}

/// Probe whether a Bridge holding `lock_path` is alive without unsafe PID checks.
pub fn is_bridge_alive(lock_path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn sample_record(name: &str) -> SessionRecord {
        let now = Utc::now();
        SessionRecord {
            name: name.to_string(),
            target: SessionTargetSpec::Http {
                url: format!("https://{name}.example.com"),
            },
            profile: None,
            credential_provider: None,
            header_names: vec![],
            env_names: vec![],
            has_session_secrets: false,
            proxy_bind: None,
            proxy_auth_required: false,
            insecure: false,
            subscriptions: vec![],
            instance_id: format!("inst-{name}"),
            bridge_pid: None,
            ipc_endpoint: format!("/tmp/{name}.sock"),
            bridge_lock_path: format!("/tmp/{name}.lock"),
            protocol_version: Some("2026-07-28".into()),
            status: SessionStatus::Live,
            config_fingerprint: None,
            created_at: now,
            last_seen_at: now,
        }
    }

    #[test]
    fn sessions_concurrent_lock_and_atomic_write_no_loss() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(SessionStore::new(AppPaths::resolve(Some(
            dir.path().to_path_buf(),
        ))));
        let mut handles = Vec::new();
        for i in 0..8 {
            let s = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let name = format!("sess-{i}");
                s.update_sessions(|reg| {
                    reg.sessions.insert(name.clone(), sample_record(&name));
                    Ok(())
                })
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let reg = store.load_sessions().unwrap();
        assert_eq!(reg.sessions.len(), 8);
        for i in 0..8 {
            assert!(reg.sessions.contains_key(&format!("sess-{i}")));
        }
    }

    #[test]
    fn bridge_liveness_lock_detects_live_and_released_states() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("bridge.lock");
        assert!(!is_bridge_alive(&lock_path));
        let guard = acquire_bridge_liveness_lock(&lock_path).unwrap();
        assert!(is_bridge_alive(&lock_path));
        drop(guard);
        assert!(!is_bridge_alive(&lock_path));
    }
}
