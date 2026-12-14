// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use indoc::indoc;
use tokio::runtime::Runtime;
use zbus::connection::Builder;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;

use super::{run_agy, run_agy_with_env, setup, TEST_LOGIN};
use crate::common::{pod_command, write_test_devcontainer, TestHome};
use rumpelpod::CommandExt;

const ITEM: &str = "/org/freedesktop/secrets/collection/login/1";
const SESSION: &str = "/org/freedesktop/secrets/session/1";

enum Entry {
    Unlocked,
    Locked,
    Ambiguous,
}

struct Service {
    username: &'static str,
    entry: Entry,
}

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        let expected = HashMap::from([
            ("service".to_owned(), "gemini".to_owned()),
            ("username".to_owned(), self.username.to_owned()),
        ]);
        if attributes != expected {
            return (vec![], vec![]);
        }
        let item = ITEM.try_into().unwrap();
        match self.entry {
            Entry::Unlocked => (vec![item], vec![]),
            Entry::Locked => (vec![], vec![item]),
            Entry::Ambiguous => (vec![item, "/other".try_into().unwrap()], vec![]),
        }
    }

    fn open_session(&self, algorithm: &str, input: Value<'_>) -> (OwnedValue, OwnedObjectPath) {
        assert_eq!(algorithm, "plain");
        assert_eq!(input, Value::from(""));
        (input.try_into().unwrap(), SESSION.try_into().unwrap())
    }
}

struct Item;

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    fn get_secret(
        &self,
        session: OwnedObjectPath,
    ) -> ((OwnedObjectPath, Vec<u8>, Vec<u8>, String),) {
        assert_eq!(session.as_str(), SESSION);
        // GetSecret returns one (oayays) struct. agy stores the native
        // JSON directly in its value field on Linux.
        ((
            session,
            vec![],
            TEST_LOGIN.as_bytes().to_vec(),
            "text/plain".into(),
        ),)
    }
}

struct Bus(Child);

impl Drop for Bus {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            eprintln!("stopping private D-Bus daemon: {error}");
        }
        if let Err(error) = self.0.wait() {
            eprintln!("reaping private D-Bus daemon: {error}");
        }
    }
}

// Both the service and rumpel use the private address, even on a developer's
// desktop. There is deliberately no secret-tool on the client's PATH.
fn start(home: &TestHome, username: &'static str, entry: Entry) -> (Bus, Runtime, Connection) {
    let path = home.path().join("test-bus");
    let path = path.display();
    let mut bus = Bus(Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1"])
        .arg(format!("--address=unix:path={path}"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap());
    let mut address = String::new();
    BufReader::new(bus.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let runtime = Runtime::new().unwrap();
    let service = Builder::address(address.trim())
        .unwrap()
        .name("org.freedesktop.secrets")
        .unwrap()
        .serve_at("/org/freedesktop/secrets", Service { username, entry })
        .unwrap()
        .serve_at(ITEM, Item)
        .unwrap();
    let connection = runtime.block_on(service.build()).unwrap();
    (bus, runtime, connection)
}

#[test]
fn agy_imports_secret_service_login() {
    let (home, repo, _executor, daemon) = setup();
    // The managed CLI still needs the home used by the pod's credential writer.
    write_test_devcontainer(&repo, "", r#", "remoteEnv": {"HOME": "/tmp/other-home"}"#);
    let _service = start(&home, "antigravity", Entry::Unlocked);
    // A previous file-only login must not select the desktop account.
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("antigravity-oauth-token-unified-session"), b"").unwrap();
    fs::write(dir.join("antigravity-oauth-token-unified"), "stale").unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "bash",
            "-ec",
            indoc! {r#"
            unset HOME
            cd ~/.gemini/antigravity-cli
            test -f antigravity-oauth-token
            test ! -e antigravity-oauth-token-unified-session
            test ! -e antigravity-oauth-token-unified
        "#},
        ])
        .success()
        .unwrap();
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of agy@example.test"),
        "{logout}"
    );
}

#[test]
fn agy_imports_unified_secret_service_login() {
    let (home, repo, _executor, daemon) = setup();
    let _service = start(&home, "antigravity-unified", Entry::Unlocked);
    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    fs::write(home.path().join(".gemini/antigravity-unified-session"), b"").unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    assert!(!version.contains("fake-refresh"));
    let data = pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "sh",
            "-ec",
            indoc! {r#"
            cd "$HOME/.gemini/antigravity-cli"
            test -f antigravity-oauth-token-unified-session
            test ! -s antigravity-oauth-token-unified-session
            test "$(stat -c %a antigravity-oauth-token-unified)" = 600
            test ! -e antigravity-oauth-token
            cat antigravity-oauth-token-unified
        "#},
        ])
        .success()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&data).unwrap(),
        serde_json::from_str::<serde_json::Value>(TEST_LOGIN).unwrap(),
    );
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of agy@example.test"),
        "{logout}"
    );
    run_agy(&repo, &daemon, &["--version"], None);
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(logout.contains("Not currently signed in"), "{logout}");
}

#[test]
fn agy_missing_secret_service_login_only_tries_same_account_file() {
    let (home, repo, _executor, daemon) = setup();
    let _service = start(&home, "antigravity", Entry::Unlocked);
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    fs::write(home.path().join(".gemini/antigravity-unified-session"), b"").unwrap();
    fs::write(dir.join("antigravity-oauth-token"), "stale").unwrap();
    fs::write(
        dir.join("antigravity-oauth-token-unified"),
        TEST_LOGIN.replace("agy@", "file@"),
    )
    .unwrap();
    run_agy(&repo, &daemon, &["--version"], None);
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of file@example.test"),
        "{logout}"
    );
}

#[test]
fn agy_file_mode_ignores_desktop_login() {
    for env in [
        ("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1"),
        ("SSH_TTY", "/dev/pts/1"),
    ] {
        let (home, repo, _executor, daemon) = setup();
        let _service = start(&home, "antigravity", Entry::Unlocked);
        let dir = home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("antigravity-oauth-token-unified-session"), b"").unwrap();
        fs::write(
            dir.join("antigravity-oauth-token-unified"),
            TEST_LOGIN.replace("agy@", "file@"),
        )
        .unwrap();
        run_agy_with_env(&repo, &daemon, &["--version"], None, &[env]);
        let logout = run_agy(&repo, &daemon, &["logout"], None);
        assert!(
            logout.contains("Signed out of file@example.test"),
            "{env:?}: {logout}"
        );
    }
}

#[test]
fn agy_rejects_locked_or_ambiguous_logins() {
    for entry in [Entry::Locked, Entry::Ambiguous] {
        let (home, repo, _executor, daemon) = setup();
        let _service = start(&home, "antigravity", entry);
        // Only a missing entry permits a file fallback. This stale file
        // must never be imported in place of an inaccessible login.
        let dir = home.path().join(".gemini/antigravity-cli");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("antigravity-oauth-token"), TEST_LOGIN).unwrap();
        let path = home.path().join("test-bus");
        let path = path.display();
        let result = pod_command(&repo, &daemon)
            .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={path}"))
            .env_remove("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_CLIENT")
            .env_remove("SSH_TTY")
            .args(["agy", "--create", "test", "--", "--version"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{stderr}");
        assert!(
            stderr.contains("could not read Antigravity credentials from Secret Service"),
            "{stderr}"
        );
        assert!(!stderr.contains("fake-refresh"));
        let logout = run_agy(&repo, &daemon, &["logout"], None);
        assert!(logout.contains("Not currently signed in"), "{logout}");
    }
}
