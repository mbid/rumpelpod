// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `rumpel fork` -- spawn a new pod by cloning an existing one.
//!
//! The CLI is a thin wrapper: it validates the source/new names against
//! the daemon's pod list, optionally prompts on TTY when the source is
//! mid-turn, then forwards a `ForkPodRequest` to the daemon and streams
//! progress output back.

use std::io::{IsTerminal, Write};

use anyhow::{Context, Result};

use crate::cli::ForkCommand;
use crate::daemon;
use crate::daemon::protocol::{
    ClientContext, Daemon, DaemonClient, ForkPodRequest, LaunchProgress, PodListMode,
};
use crate::git::get_repo_root;
use crate::image::OutputLine;
use crate::pod::types::{AgyState, ClaudeState, CodexState};

pub(crate) fn processing_agents(
    claude: Option<ClaudeState>,
    codex: Option<CodexState>,
    agy: Option<AgyState>,
) -> String {
    let mut names = Vec::new();
    if claude == Some(ClaudeState::Processing) {
        names.push("claude");
    }
    if codex == Some(CodexState::Processing) {
        names.push("codex");
    }
    if agy == Some(AgyState::Processing) {
        names.push("agy");
    }
    names.join(" and ")
}

pub fn fork(cmd: &ForkCommand) -> Result<()> {
    let repo_root = get_repo_root()?;

    let socket_path = daemon::socket_path()?;
    let client = DaemonClient::new_unix(&socket_path);

    // Sanity-check names against the pod list before we ship the
    // request, so common mistakes (typo'd source, name collision)
    // surface as plain CLI errors instead of via the SSE stream.
    let pods = client.list_pods(repo_root.clone(), PodListMode::Offline, false)?;
    if !pods.iter().any(|p| p.name == cmd.source) {
        let source = &cmd.source;
        return Err(anyhow::anyhow!("source pod '{source}' does not exist"));
    }
    if pods.iter().any(|p| p.name == cmd.new_name) {
        let new_name = &cmd.new_name;
        return Err(anyhow::anyhow!("pod '{new_name}' already exists"));
    }

    // The daemon also enforces this, but the prompt is interactive so
    // it has to live here on the client side.  We default to "no"
    // because snapshotting mid-turn can pick up half-written claude
    // session state -- more conservative than `enter`'s default-yes.
    let allow_processing = if cmd.allow_processing {
        true
    } else {
        confirm_processing_if_needed(&pods, &cmd.source)?
    };

    let mut progress = client.fork_pod(ForkPodRequest {
        source: cmd.source.clone(),
        new_name: cmd.new_name.clone(),
        repo_path: repo_root,
        allow_processing,
        client_env: crate::enter::collect_client_env()?,
        client_context: ClientContext::current(),
    })?;
    for line in &mut progress {
        match line {
            OutputLine::Stdout(s) => println!("{s}"),
            OutputLine::Stderr(s) => eprintln!("{s}"),
        }
    }
    progress.finish()?;

    let new_name = &cmd.new_name;
    let source = &cmd.source;
    println!("pod '{new_name}' forked from '{source}'");
    Ok(())
}

/// If a source agent is mid-turn, ask the user whether to
/// proceed.  Default is "no".  When stdin/stderr are not both TTYs,
/// return false so the daemon errors out and the user has to opt in
/// explicitly with --allow-processing.
fn confirm_processing_if_needed(
    pods: &[crate::daemon::protocol::PodInfo],
    source: &str,
) -> Result<bool> {
    let pod = pods
        .iter()
        .find(|p| p.name == source)
        .with_context(|| format!("source pod '{source}' missing from list"))?;
    let agents = processing_agents(pod.claude_state, pod.codex_state, pod.agy_state);
    if agents.is_empty() {
        return Ok(true);
    }

    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        // Daemon will error out with a clear message; the false here
        // just propagates the policy.
        return Ok(false);
    }

    eprint!(
        "source pod '{source}' is processing ({agents}). \
         Forking now may capture half-written session state. Proceed? [y/N] "
    );
    std::io::stderr().flush().ok();
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("reading confirmation from stdin")?;
    let answer = input.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}
