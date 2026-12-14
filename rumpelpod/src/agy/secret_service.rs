// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::env;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use zbus::address::Transport;
use zbus::connection::Builder;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Address, Proxy};

use crate::async_runtime;

const SERVICE: &str = "org.freedesktop.secrets";

pub(super) fn use_keyring() -> std::io::Result<bool> {
    // agy uses file storage in an SSH login shell even when systemd has
    // provided a user bus. The pod executor's SSH destination is unrelated.
    if env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        || ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
            .iter()
            .any(|key| env::var_os(key).is_some_and(|s| !s.is_empty()))
    {
        return Ok(false);
    }
    if let Some(address) = env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        return Ok(!address.is_empty());
    }
    match env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) => Path::new(&dir).join("bus").try_exists(),
        None => Ok(false),
    }
}

pub(super) fn lookup(username: &str) -> Result<Option<Vec<u8>>> {
    // Don't forward arbitrary D-Bus error details or secret payloads to
    // the terminal. A desktop service can also stall waiting for a prompt.
    async_runtime::block_on(async {
        match tokio::time::timeout(Duration::from_secs(10), read_secret(username)).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(_)) | Err(_) => Err(anyhow::anyhow!(
                "could not read Antigravity credentials from Secret Service"
            )),
        }
    })
}

async fn read_secret(username: &str) -> zbus::Result<Option<Vec<u8>>> {
    // The plain session below relies on the local user bus for privacy.
    let address = Address::session()?;
    if !matches!(address.transport(), Transport::Unix(_)) {
        return Err(zbus::Error::Unsupported);
    }
    let connection = match Builder::address(address)?.build().await {
        Ok(connection) => connection,
        Err(zbus::Error::InputOutput(e)) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let service = Proxy::new(
        &connection,
        SERVICE,
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
    )
    .await?;
    let attributes = HashMap::from([("service", "gemini"), ("username", username)]);
    let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
        match service.call("SearchItems", &(attributes,)).await {
            Err(zbus::Error::MethodError(name, _, _))
                if matches!(
                    name.as_str(),
                    "org.freedesktop.DBus.Error.ServiceUnknown"
                        | "org.freedesktop.DBus.Error.NameHasNoOwner"
                ) =>
            {
                return Ok(None)
            }
            result => result?,
        };
    // Never auto-unlock a collection or pick an arbitrary matching login.
    let path = match (unlocked.as_slice(), locked.as_slice()) {
        ([], []) => return Ok(None),
        ([path], []) => path,
        _ => return Err(zbus::Error::Failure("ambiguous or locked item".into())),
    };
    let item = Proxy::new(
        &connection,
        SERVICE,
        path.as_str(),
        "org.freedesktop.Secret.Item",
    )
    .await?;
    // This connection is private, so disconnecting releases the session.
    let (_, session): (OwnedValue, OwnedObjectPath) = service
        .call("OpenSession", &("plain", Value::from("")))
        .await?;
    let (returned, parameters, value, _): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) =
        item.call("GetSecret", &(&session,)).await?;
    if returned != session || !parameters.is_empty() {
        return Err(zbus::Error::Failure("invalid plain session".into()));
    }
    Ok(Some(value))
}
