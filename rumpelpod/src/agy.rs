// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use crate::cli::AgyCommand;
use crate::daemon::{self, protocol::ClientContext};
use crate::enter::{confirm_pod_creation, launch_pod_with_progress};
use crate::git::get_repo_root;
use crate::image::OutputLine;
use crate::pty_attach::{self, AttachOutcome, PtyTransport, ReconnectConfig, WireParams};

pub(crate) const CONTAINER_BIN: &str = "/opt/rumpelpod/bin/agy";

pub fn agy(cmd: &AgyCommand) -> Result<()> {
    let repo_path = get_repo_root()?;
    let host = cmd.container_config.resolve_host()?;
    confirm_pod_creation(&cmd.name, &repo_path, cmd.create)?;
    let pod = launch_pod_with_progress(
        &cmd.name,
        host,
        cmd.container_config.devcontainer.clone(),
        true,
        |line| match line {
            OutputLine::Stdout(s) => println!("{s}"),
            OutputLine::Stderr(s) => eprintln!("{s}"),
        },
    )?;

    // Keep Google sign-in in the pod. A host API key may be for a
    // different billing account than the user's Antigravity plan.
    let outcome = pty_attach::attach(
        PtyTransport::Tcp {
            url: pod.container_url,
        },
        "/agy",
        &pod.container_token,
        WireParams::Attach {
            extra_args: cmd.args.clone(),
            client_context: ClientContext::default(),
        },
        Some(ReconnectConfig {
            daemon_socket: daemon::socket_path()?,
            repo_path,
            pod_name: cmd.name.clone(),
        }),
    )?;
    match outcome {
        AttachOutcome::Detached => eprintln!("[detached from session]"),
        AttachOutcome::SessionEnded => {}
    }
    Ok(())
}

/// An existing pod can acquire agy after its image was prepared.
pub(crate) fn write_hooks(home: &Path) -> Result<()> {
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
    hooks
        .as_object_mut()
        .context("expected an object in Antigravity hooks.json")?
        .insert(
            "rumpelpod".to_string(),
            serde_json::json!({"PreInvocation": [hook], "Stop": [hook]}),
        );
    fs::write(&path, serde_json::to_vec_pretty(&hooks)?)?;
    Ok(())
}
