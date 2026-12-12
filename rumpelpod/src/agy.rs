// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;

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
