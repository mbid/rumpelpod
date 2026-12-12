// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::{ErrorKind, Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::{Duration, Instant};

use indoc::indoc;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};

use crate::common::{pod_command, write_test_devcontainer, TestDaemon, TestHome, TestRepo};
use crate::executor::ExecutorResources;
use rumpelpod::CommandExt;

fn setup() -> (TestHome, TestRepo, ExecutorResources, TestDaemon) {
    let repo = TestRepo::new();
    // Only the daemon can use a real API key on a recording run.
    write_test_devcontainer(
        &repo,
        "",
        indoc! {r#",
        "remoteEnv": {
            "GEMINI_API_KEY": "fake-key-for-cache-proxy",
            "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:${containerEnv:RUMPELPOD_SERVER_PORT}/llm-cache-proxy/gemini"
        }"#},
    );
    let home = TestHome::new();
    let executor = ExecutorResources::setup(&home);
    let daemon = TestDaemon::start(&home);
    std::fs::write(repo.path().join(".rumpelpod.json"), &executor.json).unwrap();
    (home, repo, executor, daemon)
}

// Print mode still goes through rumpel's terminal attachment. Keep raw
// output because a short-lived child's screen is cleared on exit.
fn run_agy(repo: &TestRepo, daemon: &TestDaemon, args: &[&str], detach_at: Option<&str>) -> String {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 32,
            cols: 100,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let mut cmd = CommandBuilder::new("rumpel");
    cmd.env_clear();
    cmd.cwd(repo.path());
    cmd.env("HOME", &daemon.home_path);
    cmd.env("PATH", &daemon.bin_dir);
    cmd.env("RUMPELPOD_DAEMON_SOCKET", &daemon.socket_path);
    // Keep the developer's desktop keyring out of the test, even on macOS.
    if daemon.bin_dir.join("secret-tool").is_file() {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent");
    } else {
        cmd.env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    }
    cmd.env(
        "RUMPELPOD_TEST_LLM_OFFLINE",
        std::env::var("RUMPELPOD_TEST_LLM_OFFLINE").unwrap_or_else(|_| "1".into()),
    );
    cmd.args(["agy", "--create", "test", "--"]);
    cmd.args(args);
    let mut child = pair.slave.spawn_command(cmd).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let mut output = Vec::new();
    let mut screen = vt100::Parser::new(32, 100, 0);
    let mut waiting = detach_at;
    loop {
        let mut buf = [0; 8192];
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(e) => panic!("reading agy terminal: {e}"),
        };
        output.extend_from_slice(&buf[..n]);
        if let Some(needle) = waiting {
            screen.process(&buf[..n]);
            if screen.screen().contents().contains(needle) {
                writer.write_all(b"\x01d").unwrap();
                writer.flush().unwrap();
                waiting = None;
            }
        }
    }
    let output = String::from_utf8_lossy(&output).into_owned();
    assert!(child.wait().unwrap().success(), "{output}");
    assert!(waiting.is_none(), "{output}");
    output
}

const PROMPT: &[&str] = &[
    "--settings",
    r#"{"modelProvider":"gemini"}"#,
    "--model",
    "gemini-3.8-flash-low",
    "-p",
    "What is the capital of France? Answer in one word.",
];

#[test]
fn agy_smoke() {
    let (_home, repo, _executor, daemon) = setup();
    let output = run_agy(&repo, &daemon, PROMPT, None);
    assert!(output.contains("Paris"), "{output}");
    pod_command(&repo, &daemon)
        .args(["exec", "test", "--", "sh", "-c",
            r#"grep -F 'rumpelpod/' "$HOME/.gemini/GEMINI.md" && grep -F DESCRIPTION "$HOME/.gemini/GEMINI.md""#])
        .success()
        .expect("Antigravity global instructions");
}

#[test]
fn agy_reattaches_to_the_same_terminal() {
    let (home, repo, _executor, daemon) = setup();
    // The onboarding screen needs neither a Google sign-in nor a model call.
    let prompt = Some("Choose your color scheme");
    let first = run_agy(
        &repo,
        &daemon,
        &["--settings", r#"{"modelProvider":"gemini"}"#],
        prompt,
    );
    assert!(first.contains("[detached from session]"), "{first}");
    // A second client must not consult its own login for a live session.
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("antigravity-oauth-token"), "invalid credentials").unwrap();
    // A replacement process would print its version and exit immediately.
    let second = run_agy(&repo, &daemon, &["--version"], prompt);
    assert!(second.contains("[detached from session]"), "{second}");
}

#[test]
fn agy_status_guards_forks_and_preserves_history() {
    let (_home, repo, _executor, daemon) = setup();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");

    // Simulate a mounted configuration with its own hooks. The gates keep
    // cached inference from completing before we observe each transition.
    let shell = |script: &str| {
        pod_command(&repo, &daemon)
            .args(["exec", "test", "--", "sh", "-ec", script])
            .success()
            .unwrap()
    };
    shell(indoc! {r#"
        mkfifo /tmp/hook-release
        cat > "$HOME/.gemini/config/hooks.json" <<'EOF'
        {
          "test": {
            "PreInvocation": [{"type":"command","command":"timeout 15 cat /tmp/hook-release >/dev/null"}],
            "Stop": [{"type":"command","command":"timeout 15 cat /tmp/hook-release >/dev/null"}]
          }
        }
        EOF
    "#});
    let wait = |expected: Option<&str>| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let listing = pod_command(&repo, &daemon).arg("list").success().unwrap();
            let listing = String::from_utf8(listing).unwrap();
            let found = match expected {
                Some(status) => listing.contains("AGY") && listing.contains(status),
                None => !listing.contains("AGY"),
            };
            if found {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "waiting for {expected:?}: {listing}"
            );
            thread::sleep(Duration::from_millis(100));
        }
    };
    thread::scope(|scope| {
        let turn = scope.spawn(|| run_agy(&repo, &daemon, PROMPT, None));
        wait(Some("processing"));
        let blocked = pod_command(&repo, &daemon)
            .args(["fork", "test", "blocked"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&blocked.stderr);
        assert!(
            !blocked.status.success() && stderr.contains("processing (agy)"),
            "{stderr}"
        );
        shell("timeout 10 sh -c 'echo go > /tmp/hook-release'");
        wait(Some("idle"));
        shell("timeout 10 sh -c 'echo go > /tmp/hook-release'");
        let output = turn.join().unwrap();
        assert!(output.contains("Paris"), "{output}");
    });
    wait(None);
    pod_command(&repo, &daemon)
        .args(["fork", "test", "copy"])
        .success()
        .unwrap();
    let listing = pod_command(&repo, &daemon)
        .args([
            "exec",
            "copy",
            "--",
            "/opt/rumpelpod/bin/agy",
            "conversations",
            "list",
        ])
        .success()
        .unwrap();
    let listing = String::from_utf8(listing).unwrap();
    assert!(listing.contains("capital of France"), "{listing}");
}

#[test]
fn agy_recreate_before_sign_in() {
    let (_home, repo, _executor, daemon) = setup();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    pod_command(&repo, &daemon)
        .args(["recreate", "test"])
        .success()
        .unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
}

const TEST_LOGIN: &str = indoc! {r#"
    {
        "token": {
            "access_token": "fake-access",
            "refresh_token": "fake-refresh",
            "token_type": "Bearer",
            "expiry": "2099-12-01T00:00:00Z"
        },
        "auth_method": "consumer",
        "id_token_email": "agy@example.test"
    }
"#};

#[test]
fn agy_imports_host_login_once() {
    let (home, repo, _executor, daemon) = setup();
    // Simulate an interrupted unified import. A subsequent legacy login
    // must not be hidden by the leftover selector.
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "sh",
            "-ec",
            indoc! {r#"
            mkdir -p "$HOME/.gemini/antigravity-cli"
            touch "$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified-session"
        "#},
        ])
        .success()
        .unwrap();
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    let token = dir.join("antigravity-oauth-token");
    fs::write(&token, TEST_LOGIN).unwrap();
    fs::write(dir.join("settings.json"), r#"{"modelProvider":"gemini"}"#).unwrap();

    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    assert!(!version.contains("fake-refresh"));
    pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "sh",
            "-ec",
            indoc! {r#"
            cd "$HOME/.gemini/antigravity-cli"
            test "$(stat -c %a antigravity-oauth-token)" = 600
            test ! -f settings.json
            sed -i 's/agy@example.test/pod@example.test/' antigravity-oauth-token
        "#},
        ])
        .success()
        .unwrap();

    // A refresh in the pod takes precedence over a stale host login.
    // The native logout command identifies the account without an API call.
    fs::write(&token, "invalid credentials").unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of pod@example.test"),
        "{logout}"
    );
    fs::write(&token, TEST_LOGIN).unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "sh",
            "-ec",
            r#"test ! -e "$HOME/.gemini/antigravity-cli/antigravity-oauth-token""#,
        ])
        .success()
        .unwrap();
}

#[test]
fn agy_imports_the_active_unified_login() {
    let (home, repo, _executor, daemon) = setup();
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    // A headless Google sign-in with agy 1.5.30 creates both the new
    // credential and a zero-byte selector. Ignore any previous account.
    fs::write(
        dir.join("antigravity-oauth-token"),
        TEST_LOGIN.replace("agy@", "old@"),
    )
    .unwrap();
    fs::write(dir.join("antigravity-oauth-token-unified"), TEST_LOGIN).unwrap();
    fs::write(dir.join("antigravity-oauth-token-unified-session"), b"").unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    pod_command(&repo, &daemon)
        .args([
            "exec",
            "test",
            "--",
            "sh",
            "-ec",
            indoc! {r#"
            cd "$HOME/.gemini/antigravity-cli"
            test "$(stat -c %a antigravity-oauth-token-unified)" = 600
            test ! -e antigravity-oauth-token
        "#},
        ])
        .success()
        .unwrap();
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of agy@example.test"),
        "{logout}"
    );
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(logout.contains("Not currently signed in"), "{logout}");
}

#[cfg(target_os = "linux")]
#[test]
fn agy_imports_secret_service_login() {
    let (home, repo, _executor, daemon) = setup();
    // The managed CLI still needs the home used by the pod's credential writer.
    write_test_devcontainer(&repo, "", r#", "remoteEnv": {"HOME": "/tmp/other-home"}"#);
    let tool = home.bin_dir().join("secret-tool");
    fs::write(home.path().join("test-login"), TEST_LOGIN).unwrap();
    fs::write(
        &tool,
        indoc! {r#"
        #!/bin/sh
        set -eu
        test "$*" = "lookup service gemini username antigravity"
        cat "$HOME/test-login"
    "#},
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    let version = run_agy(&repo, &daemon, &["--version"], None);
    assert!(version.contains("1.5.30"), "{version}");
    let logout = run_agy(&repo, &daemon, &["logout"], None);
    assert!(
        logout.contains("Signed out of agy@example.test"),
        "{logout}"
    );
}
