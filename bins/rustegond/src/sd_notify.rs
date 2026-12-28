// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! systemd readiness protocol (FR-INS-002, PD-054, PD-780; linux.md §3): with `Type=notify`
//! the unit is `active` only once both listeners serve, and `systemctl stop` sees the drain.
//!
//! The protocol is one datagram of `KEY=VALUE` lines to the Unix socket named by
//! `NOTIFY_SOCKET` (a path, or `@name` for a Linux abstract socket), so it needs no library.
//! Outside systemd the variable is absent and nothing is sent. A failed send is logged and
//! otherwise ignored: the node serves either way, and systemd then fails the start at its
//! own timeout, which names the cause better than a refusal to run would.

/// Tells the service manager that the node serves (`READY=1`).
pub fn ready() {
    send("READY=1");
}

/// Tells the service manager that the node is shutting down (`STOPPING=1`).
pub fn stopping() {
    send("STOPPING=1");
}

#[cfg(unix)]
fn send(state: &str) {
    // The service manager's own variable, not a setting: read where it is used.
    if let Some(target) = std::env::var_os("NOTIFY_SOCKET") {
        send_to(&target, state);
    }
}

#[cfg(unix)]
fn send_to(target: &std::ffi::OsStr, state: &str) {
    use std::os::unix::{ffi::OsStrExt as _, net::UnixDatagram};

    let sent =
        UnixDatagram::unbound().and_then(|socket| match target.as_bytes().strip_prefix(b"@") {
            #[cfg(target_os = "linux")]
            Some(name) => {
                use std::os::linux::net::SocketAddrExt as _;
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                socket.send_to_addr(state.as_bytes(), &addr)
            }
            #[cfg(not(target_os = "linux"))]
            Some(_) => Err(std::io::Error::other("abstract sockets need Linux")),
            None => socket.send_to(state.as_bytes(), target),
        });
    if let Err(e) = sent {
        tracing::warn!(error = %e, state, "the service manager was not notified");
    }
}

#[cfg(not(unix))]
fn send(_state: &str) {}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::net::UnixDatagram;

    /// TC-INS-017 (PD-780): the datagram systemd waits for, on a path socket.
    #[test]
    fn tc_ins_017_ready_and_stopping_reach_the_notify_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path).unwrap();
        super::send_to(path.as_os_str(), "READY=1");
        super::send_to(path.as_os_str(), "STOPPING=1");
        let mut buf = [0u8; 32];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1");
        // A socket nobody listens on is logged, never fatal.
        super::send_to(dir.path().join("gone").as_os_str(), "READY=1");
    }
}
