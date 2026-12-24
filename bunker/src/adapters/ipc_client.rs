//! Adapter module for communicating with `bunkerd` over the Unix Domain Socket.

use anyhow::{Context, Result};
use bunker_ipc::{recv_message, send_message, IpcRequest, IpcResponse, UiControlCommand};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Sends a control command (`ShowWindow` or `QuitUi`) to the running `bunker-ui` user socket.
pub fn send_ui_control_command(ui_socket_path: &str, cmd: &UiControlCommand) -> Result<()> {
    let mut stream = UnixStream::connect(ui_socket_path).with_context(|| {
        format!(
            "Failed to connect to bunker-ui socket '{}'. Is bunker-ui running?",
            ui_socket_path
        )
    })?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    send_message(&mut stream, cmd)?;
    Ok(())
}

/// Sends a single IPC request to `bunkerd` over the Unix socket and returns the response.
///
/// # Arguments
///
/// * `socket_path` - Filesystem path to the daemon Unix socket.
/// * `request` - `IpcRequest` payload to transmit.
///
/// # Returns
///
/// `IpcResponse` returned by `bunkerd`.
///
/// # Errors
///
/// Returns an error if `bunkerd` is not running, socket permissions deny access, or I/O times out.
pub fn query_daemon(socket_path: &str, request: &IpcRequest) -> Result<IpcResponse> {
    let mut stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "Failed to connect to daemon socket '{}'. Ensure bunkerd is running.",
            socket_path
        )
    })?;

    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    send_message(&mut stream, request)?;
    let response: IpcResponse = recv_message(&mut stream)?;
    Ok(response)
}
