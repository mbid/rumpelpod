// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::io::ErrorKind;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;

use crate::cli::AgyCommand;
use crate::daemon::{self, protocol::ClientContext};
use crate::enter::{confirm_pod_creation, launch_pod_with_progress};
use crate::git::get_repo_root;
use crate::image::OutputLine;
use crate::pod::{AgyCredentials, PodClient};
use crate::pty_attach::{self, AttachOutcome, PtyTransport, ReconnectConfig, WireParams};

#[cfg(target_os = "linux")]
mod secret_service;

pub(crate) const CONTAINER_BIN: &str = "/opt/rumpelpod/bin/agy";

pub(crate) const TOKEN_FILE: &str = ".gemini/antigravity-cli/antigravity-oauth-token";
pub(crate) const UNIFIED_TOKEN: &str = ".gemini/antigravity-cli/antigravity-oauth-token-unified";
pub(crate) const UNIFIED_SESSION: &str =
    ".gemini/antigravity-cli/antigravity-oauth-token-unified-session";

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

    // Explicit sign-in and sign-out must also work with a locked host keyring.
    let manages_login = match cmd.args.first().map(String::as_str) {
        Some("login") => !cmd.args.iter().any(|arg| arg == "--status"),
        Some("logout") => true,
        _ => false,
    };
    if !manages_login {
        let client = PodClient::new_with_timeout(
            &pod.container_url,
            &pod.container_token,
            Duration::from_secs(30),
        )?;
        // Ask before opening a keyring. Reattaching to a shared pod should
        // never request or transmit another user's credentials.
        if !client.agy_credentials_initialized(None)? {
            if let Some(credentials) = host_credentials()? {
                client
                    .agy_credentials_initialized(Some(&credentials))
                    .context("uploading Antigravity credentials")?;
            }
        }
    }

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

// agy selects the active account by the session marker. Both files
// can exist at once and may belong to different accounts.
pub(crate) fn active_token(home: &Path) -> Result<&'static str> {
    if home.join(UNIFIED_SESSION).try_exists()? {
        Ok(UNIFIED_TOKEN)
    } else {
        Ok(TOKEN_FILE)
    }
}

// Only copy the OAuth record. A Gemini API key or a host provider override
// can change the billing account for model requests.
fn host_credentials() -> Result<Option<AgyCredentials>> {
    let home = dirs::home_dir().context("could not determine home directory")?;
    #[cfg(target_os = "linux")]
    if secret_service::use_keyring().context("checking host Antigravity sign-in")? {
        // agy's desktop backend chooses the slot before trying either
        // store. A stale file from another slot can be a different account.
        let unified = home
            .join(".gemini/antigravity-unified-session")
            .try_exists()
            .context("checking host Antigravity sign-in")?;
        let (username, path) = if unified {
            ("antigravity-unified", UNIFIED_TOKEN)
        } else {
            ("antigravity", TOKEN_FILE)
        };
        if let Some(data) = secret_service::lookup(username)? {
            return credentials(path, &data).map(Some);
        }
        return file_credentials(&home, path);
    }
    let path = active_token(&home).context("checking host Antigravity sign-in")?;
    let login = file_credentials(&home, path)?;
    #[cfg(target_os = "macos")]
    if login.is_none() && std::env::var_os("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").is_none() {
        if let Some(data) = keyring_credentials()? {
            return credentials(path, &data).map(Some);
        }
    }
    Ok(login)
}

fn file_credentials(home: &Path, path: &str) -> Result<Option<AgyCredentials>> {
    match std::fs::read(home.join(path)) {
        Ok(data) => credentials(path, &data).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("reading host Antigravity credentials"),
    }
}

fn credentials(path: &str, data: &[u8]) -> Result<AgyCredentials> {
    let record = parse_credentials(data)?;
    match path {
        UNIFIED_TOKEN => Ok(AgyCredentials::Unified(record)),
        TOKEN_FILE => Ok(AgyCredentials::Legacy(record)),
        _ => unreachable!("unknown Antigravity token path"),
    }
}

fn parse_credentials(data: &[u8]) -> Result<Value> {
    // go-keyring wraps macOS passwords. Keep the entire native JSON record
    // so agy can refresh expired access tokens and recover account metadata.
    let data = data.trim_ascii();
    let decoded;
    let data = if let Some(encoded) = data.strip_prefix(b"go-keyring-base64:") {
        decoded = STANDARD
            .decode(encoded)
            .context("decoding Antigravity credentials")?;
        &decoded
    } else if let Some(encoded) = data.strip_prefix(b"go-keyring-encoded:") {
        decoded = hex::decode(encoded)
            .map_err(|_| anyhow::anyhow!("invalid host Antigravity credentials"))?;
        &decoded
    } else {
        data
    };
    let invalid = || anyhow::anyhow!("invalid host Antigravity credentials");
    let value: Value = serde_json::from_slice(data).map_err(|_| invalid())?;
    if value["auth_method"].as_str().is_none_or(str::is_empty)
        || !["access_token", "refresh_token"]
            .iter()
            .any(|key| value["token"][*key].as_str().is_some_and(|s| !s.is_empty()))
    {
        return Err(invalid());
    }
    Ok(value)
}

#[cfg(target_os = "macos")]
fn keyring_credentials() -> Result<Option<Vec<u8>>> {
    let output = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            "gemini",
            "-a",
            "antigravity",
            "-w",
        ])
        .output()
        .context("reading Antigravity credentials from Keychain")?;
    match output.status.code() {
        Some(0) => Ok(Some(output.stdout)),
        Some(44) => Ok(None), // errSecItemNotFound
        _ => Err(anyhow::anyhow!(
            "could not read Antigravity credentials from Keychain"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agy_decodes_keychain_record_without_losing_metadata() {
        let record = serde_json::json!({
            "auth_method": "consumer",
            "token": {"refresh_token": "fake"},
            "id_token_email": "agy@example.test"
        });
        let data = serde_json::to_vec(&record).unwrap();
        let encoded = STANDARD.encode(&data);
        let line = format!("go-keyring-base64:{encoded}\n");
        assert_eq!(parse_credentials(line.as_bytes()).unwrap(), record);
        let encoded = hex::encode(&data);
        let line = format!("go-keyring-encoded:{encoded}\n");
        assert_eq!(parse_credentials(line.as_bytes()).unwrap(), record);
        assert!(parse_credentials(br#"{"token":null}"#).is_err());
    }
}
