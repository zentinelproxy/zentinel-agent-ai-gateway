//! The command line: how `--allowed-models` (`ALLOWED_MODELS`) is read.
//!
//! These tests run the agent binary. A value that is refused makes it exit
//! before it listens; a value that is accepted makes it create its socket,
//! and the test then stops it.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a test waits for the agent to exit or to create its socket.
const WAIT: Duration = Duration::from_secs(20);

static NEXT_SOCKET: AtomicUsize = AtomicUsize::new(0);

/// A socket path of its own for each run, so that tests do not share one.
fn socket_path() -> PathBuf {
    let n = NEXT_SOCKET.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("aig-cli-{}-{n}.sock", std::process::id()))
}

/// Start the agent on `socket` with `ALLOWED_MODELS` set to `value`, or with
/// `--allowed-models value` when `as_flag` is set.
fn start(value: &str, as_flag: bool, socket: &Path) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zentinel-ai-gateway-agent"));
    command
        .arg("--socket")
        .arg(socket)
        .env_remove("ALLOWED_MODELS")
        .env_remove("GRPC_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if as_flag {
        command.arg(format!("--allowed-models={value}"));
    } else {
        command.env("ALLOWED_MODELS", value);
    }
    command.spawn().expect("the agent binary starts")
}

/// A value that leaves no model name is refused at startup. It used to
/// become an empty list, which allows every model.
#[test]
fn allowed_models_without_a_usable_entry_is_refused_at_startup() {
    for value in [",", " ", " , ", ",,"] {
        for as_flag in [false, true] {
            let socket = socket_path();
            let mut child = start(value, as_flag, &socket);
            let what = format!("{value:?} (as_flag {as_flag})");

            let started = Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if started.elapsed() > WAIT {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    let _ = std::fs::remove_file(&socket);
                    panic!("{what}: the agent did not exit");
                }
                std::thread::sleep(Duration::from_millis(20));
            };

            let mut stderr = String::new();
            std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
            assert!(!status.success(), "{what}: exited with success");
            assert!(
                stderr.contains("ALLOWED_MODELS") && stderr.contains("no usable entries"),
                "{what}: {stderr}"
            );
            assert!(!socket.exists(), "{what}: the socket was created");
        }
    }
}

/// An empty value is no list (every model is allowed), and empty entries
/// next to a name are dropped: the agent starts with both.
#[test]
fn allowed_models_empty_or_with_a_trailing_comma_starts() {
    for value in ["", "gpt-4o,", " gpt-4o , , claude-3 "] {
        let socket = socket_path();
        let mut child = start(value, false, &socket);

        let started = Instant::now();
        let listening = loop {
            if socket.exists() {
                break true;
            }
            if child.try_wait().unwrap().is_some() || started.elapsed() > WAIT {
                break false;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        let _ = child.kill();
        let _ = child.wait();
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
        let _ = std::fs::remove_file(&socket);
        assert!(listening, "{value:?}: the agent did not start: {stderr}");
    }
}
