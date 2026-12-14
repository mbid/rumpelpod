// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::extract::{State, WebSocketUpgrade};
use axum::response::Response;
use axum::Json;
use tokio::sync::watch;

use super::server::PodServerState;
use super::types::{AgyCredentials, AgyEvent, AgyHook, AgyState};
use crate::agy::{active_token, TOKEN_FILE, UNIFIED_SESSION, UNIFIED_TOKEN};
use crate::pty_session::{serve_ws_session_with_params, SessionSpec, SessionWatch};

const CREDENTIALS_INITIALIZED: &str = ".rumpelpod-agy-credentials-initialized";

fn has_login(home: &Path) -> Result<bool> {
    Ok(home.join(active_token(home)?).try_exists()?)
}

struct Session {
    id: u64,
    busy: HashSet<String>,
}

#[derive(Clone)]
pub(super) struct Activity {
    current: Arc<Mutex<Option<Session>>>,
    pub state: watch::Sender<Option<AgyState>>,
}

impl Activity {
    pub fn new() -> Self {
        Self {
            current: Arc::new(Mutex::new(None)),
            state: watch::Sender::new(None),
        }
    }

    // A null request only probes the pod. Never return a token to the
    // client or replace a login established while the keyring was open.
    pub fn initialize_credentials(
        &self,
        home: &Path,
        credentials: Option<&AgyCredentials>,
    ) -> Result<bool> {
        let current = self.current.lock().unwrap();
        if current.is_some()
            || has_login(home)?
            || home.join(CREDENTIALS_INITIALIZED).try_exists()?
        {
            return Ok(true);
        }
        executable()?;
        let Some(credentials) = credentials else {
            return Ok(false);
        };
        let (path, record) = match credentials {
            AgyCredentials::Legacy(record) => (home.join(TOKEN_FILE), record),
            AgyCredentials::Unified(record) => (home.join(UNIFIED_TOKEN), record),
        };
        let dir = path.parent().expect("Antigravity token has a parent");
        fs::create_dir_all(dir)?;
        // Publish a complete, owner-only file even if another client
        // or agy itself is signing in at the same time.
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut file, record)?;
        // Never activate a leftover token from a different account. An
        // interrupted import can leave the selector without its token.
        if path.try_exists()? {
            return Err(anyhow::anyhow!(
                "conflicting Antigravity credentials in pod"
            ));
        }
        let marker = home.join(UNIFIED_SESSION);
        match credentials {
            AgyCredentials::Unified(_) => {
                if !marker.try_exists()? {
                    tempfile::NamedTempFile::new_in(dir)?.persist_noclobber(marker)?;
                }
            }
            AgyCredentials::Legacy(_) => match fs::remove_file(marker) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
        }
        file.persist_noclobber(path)?;
        Ok(true)
    }

    fn started(self, id: u64, mut watch: SessionWatch) {
        {
            let mut current = self.current.lock().unwrap();
            *current = Some(Session {
                id,
                busy: HashSet::new(),
            });
            self.state.send_replace(Some(AgyState::Idle));
        }
        // Stop is a turn hook. The PTY is authoritative for process exit,
        // including crashes and a replacement racing the old child's exit.
        tokio::spawn(async move {
            while watch.changed().await {}
            let mut current = self.current.lock().unwrap();
            if current.as_ref().is_some_and(|s| s.id == id) {
                *current = None;
                self.state.send_replace(None);
            }
        });
    }

    fn update(&self, id: u64, event: AgyHook) {
        let mut current = self.current.lock().unwrap();
        let Some(session) = current.as_mut().filter(|s| s.id == id) else {
            return;
        };
        match event.hook_event_name {
            AgyEvent::PreInvocation => {
                session.busy.insert(event.conversation_id);
            }
            AgyEvent::Stop => {
                session.busy.remove(&event.conversation_id);
            }
        }
        let status = if session.busy.is_empty() {
            AgyState::Idle
        } else {
            AgyState::Processing
        };
        self.state.send_replace(Some(status));
    }
}

pub(super) async fn state_handler(
    State(state): State<PodServerState>,
    Json((id, event)): Json<(u64, AgyHook)>,
) {
    state.agy.update(id, event);
}

// A devcontainer mount can hide files installed during image preparation.
// Merge only the rumpelpod group and leave an up-to-date file untouched.
fn ensure_hooks(home: &Path) -> Result<()> {
    let dir = home.join(".gemini/config");
    fs::create_dir_all(&dir)?;
    let path = dir.join("hooks.json");
    let mut hooks = match fs::read(&path) {
        Ok(data) => serde_json::from_slice::<serde_json::Value>(&data)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(error) => return Err(error.into()),
    };
    let hook =
        serde_json::json!({"type": "command", "command": "/opt/rumpelpod/bin/rumpel agy-hook"});
    let group = serde_json::json!({"PreInvocation": [hook], "Stop": [hook]});
    let hooks = hooks
        .as_object_mut()
        .context("expected an object in Antigravity hooks.json")?;
    if hooks.get("rumpelpod") != Some(&group) {
        hooks.insert("rumpelpod".to_owned(), group);
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer_pretty(&mut file, hooks)?;
        file.persist(path)?;
    }
    Ok(())
}

fn executable() -> Result<std::path::PathBuf> {
    let bin = Path::new(crate::agy::CONTAINER_BIN);
    if bin.try_exists()? {
        return Ok(bin.to_owned());
    }
    crate::which("agy").context(
        "Antigravity CLI is missing from this pod. Install agy in the pod or create a new pod with rumpel agy.",
    )
}

pub(super) async fn session_handler(
    ws: WebSocketUpgrade,
    State(state): State<PodServerState>,
) -> Response {
    let workdir = state.repo_path.lock().await.clone();
    ws.on_upgrade(move |socket| {
        serve_ws_session_with_params(
            socket,
            state.pty_sessions,
            "agy".to_string(),
            false,
            |_| {},
            move |args| {
                let bin = executable()?;
                let home = super::server::server_home()?;
                ensure_hooks(&home)
                    .context("configuring Antigravity hooks in ~/.gemini/config/hooks.json")?;
                // A logout (including /logout in the TUI) must survive
                // reattachment and subsequent launches from other clients.
                if has_login(&home)? || args.first().is_some_and(|a| a == "logout") {
                    let marker = home.join(CREDENTIALS_INITIALIZED);
                    if !marker.try_exists()? {
                        fs::File::create_new(marker)?;
                    }
                }
                // remoteEnv can redirect HOME away from the account that owns
                // the token, activity hooks and conversation snapshots.
                let home = home.display();
                let mut cmd = vec![bin.to_string_lossy().into_owned()];
                cmd.extend(args);
                let id = rand::random::<u64>();
                Ok(Some(SessionSpec {
                    name: "agy".to_string(),
                    cmd,
                    workdir: Some(workdir.context("Antigravity workspace is not configured")?),
                    env: vec![
                        format!("HOME={home}"),
                        format!("RUMPELPOD_AGY_SESSION={id}"),
                        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1".to_string(),
                    ],
                    on_spawn: Some(Box::new(move |watch| state.agy.started(id, watch))),
                }))
            },
        )
    })
}

pub(super) fn archive_path<W: std::io::Write>(
    archive: &mut tar::Builder<W>,
    home: &Path,
    rel: &Path,
) -> Result<()> {
    let path = home.join(rel);
    if rel == Path::new(".gemini/antigravity-cli/conversations") {
        // The CLI stores one SQLite database per conversation. Exclude
        // transient locks, shared memory and WAL files from the archive.
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.path().extension().is_some_and(|ext| ext == "db")
            {
                super::server::archive_database(
                    archive,
                    home,
                    &rel.join(entry.file_name()),
                    "Antigravity",
                )?;
            }
        }
    } else if rel.extension().is_some_and(|ext| ext == "db") {
        super::server::archive_database(archive, home, rel, "Antigravity")?;
    } else if path.is_dir() {
        archive.append_dir_all(rel, path)?;
    } else {
        archive.append_path_with_name(path, rel)?;
    }
    Ok(())
}
