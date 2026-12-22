//! Tor control port protocol client.
//!
//! Connects to a running Tor daemon's control port and issues commands
//! such as AUTHENTICATE and SIGNAL NEWNYM (circuit rotation).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Minimum interval between NEWNYM signals (Tor enforces 10 seconds).
const NEWNYM_MIN_INTERVAL: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors returned by Tor control port operations.
#[derive(Debug)]
pub enum TorError {
    /// Cannot connect to the control port.
    ControlPortRefused(String),
    /// Authentication was rejected by the Tor daemon.
    AuthFailed(String),
    /// SIGNAL NEWNYM was issued too soon after the previous one.
    NewnymTooFast {
        /// Milliseconds the caller should wait before retrying.
        wait_ms: u64,
    },
    /// A new circuit could not be built.
    CircuitBuildFailed,
    /// The Tor daemon process has exited unexpectedly.
    DaemonCrashed {
        /// Process ID of the crashed daemon.
        pid: u32,
    },
    /// The `tor` binary was not found on `$PATH`.
    NotInstalled,
    /// Generic I/O error.
    Io(String),
    /// Unexpected / malformed control-port response.
    Protocol(String),
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorError::ControlPortRefused(msg) => {
                write!(f, "tor control port refused: {msg}")
            }
            TorError::AuthFailed(msg) => write!(f, "tor auth failed: {msg}"),
            TorError::NewnymTooFast { wait_ms } => {
                write!(f, "NEWNYM too fast, wait {wait_ms}ms")
            }
            TorError::CircuitBuildFailed => write!(f, "circuit build failed"),
            TorError::DaemonCrashed { pid } => {
                write!(f, "tor daemon crashed (pid {pid})")
            }
            TorError::NotInstalled => write!(f, "tor binary not found"),
            TorError::Io(msg) => write!(f, "tor I/O error: {msg}"),
            TorError::Protocol(msg) => {
                write!(f, "tor protocol error: {msg}")
            }
        }
    }
}

impl std::error::Error for TorError {}

impl From<std::io::Error> for TorError {
    fn from(e: std::io::Error) -> Self {
        TorError::Io(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Supporting types
// ---------------------------------------------------------------------------

/// How to authenticate with the Tor control port.
#[derive(Debug, Clone)]
pub enum AuthMethod {
    /// No authentication required (ControlPort has no auth configured).
    None,
    /// Cookie-based authentication — read the cookie file and present it.
    Cookie(PathBuf),
    /// Password (hashed-password) authentication.
    Password(String),
    /// Try well-known cookie paths, then fall back to `None`.
    AutoDetect,
}

/// Ordered candidate control-auth cookie paths probed by
/// [`AuthMethod::AutoDetect`]:
///
/// 1. system Tor conventions (`/var/run/tor`, `/run/tor`, `/var/lib/tor`)
/// 2. the `/tmp/tor_data` manual-daemon layout used by Tallow ops
/// 3. Tallow managed-instance data dirs (`<data_dir>/instance_*/control_auth_cookie`)
///    — a daemon spawned by `TorManager::start` writes its cookie here, and
///    without this candidate every manager-spawned daemon fails control-port
///    auth with a 515 (audit finding B2).
///
/// Steps 1, 2 and the base-dir cookie are fixed paths; step 3 lists the
/// `instance_*` directories that exist under the base dir (one `read_dir`,
/// no cookie file is opened). See [`cookie_candidates_under`] for the
/// base-dir-parameterised form the tests drive.
pub fn autodetect_cookie_candidates() -> Vec<PathBuf> {
    cookie_candidates_under(tallow_tor_base_dir().as_deref())
}

/// [`autodetect_cookie_candidates`] with an explicit Tallow Tor base dir, so
/// the instance-dir enumeration can be tested against a directory the test
/// controls instead of whatever happens to exist under the user's home.
fn cookie_candidates_under(base: Option<&std::path::Path>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![
        "/var/run/tor/control.authcookie".into(),
        "/run/tor/control.authcookie".into(),
        "/var/lib/tor/control_auth_cookie".into(),
        "/tmp/tor_data/control_auth_cookie".into(),
    ];
    if let Some(base) = base {
        // An external daemon run with the data dir as its DataDirectory.
        out.push(base.join("control_auth_cookie"));
        // Managed instances: `instance_0`, `instance_1`, ...
        if let Ok(entries) = std::fs::read_dir(base) {
            let mut instances: Vec<_> = entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("instance_"))
                .collect();
            instances.sort_by_key(|e| e.file_name());
            for entry in instances {
                out.push(entry.path().join("control_auth_cookie"));
            }
        }
    }
    out
}

/// Tallow's managed-Tor data-dir root for the current platform
/// (`~/.local/share/tallow/tor` on Linux, the macOS Application Support
/// equivalent, or `%LOCALAPPDATA%\tallow\tor` on Windows).
fn tallow_tor_base_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("LOCALAPPDATA")
            .ok()
            .map(|d| PathBuf::from(d).join("tallow").join("tor"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME").ok().map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("tallow")
                .join("tor")
        })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var("HOME").ok().map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("tallow")
                .join("tor")
        })
    }
}

/// Information about a single Tor circuit.
#[derive(Debug, Clone)]
pub struct CircuitInfo {
    /// Circuit identifier.
    pub id: u32,
    /// Current status string (e.g. `"BUILT"`, `"EXTENDED"`).
    pub status: String,
    /// Relay fingerprints / nicknames forming the circuit path.
    pub path: Vec<String>,
}

// ---------------------------------------------------------------------------
// TorControlPort
// ---------------------------------------------------------------------------

/// A client for the Tor control-port protocol (spec: `control-spec.txt`).
///
/// All public methods require `&mut self` because the underlying TCP
/// connection is stateful.
pub struct TorControlPort {
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
    writer: tokio::io::WriteHalf<TcpStream>,
    authenticated: bool,
    last_newnym: Option<Instant>,
}

impl TorControlPort {
    /// Connect to a Tor control port at the given address.
    pub async fn connect(addr: SocketAddr) -> Result<Self, TorError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| TorError::ControlPortRefused(format!("{addr}: {e}")))?;

        let (read_half, write_half) = tokio::io::split(stream);

        Ok(Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            authenticated: false,
            last_newnym: None,
        })
    }

    /// Authenticate with the Tor daemon.
    pub async fn authenticate(&mut self, method: AuthMethod) -> Result<(), TorError> {
        // Resolve AutoDetect into a concrete method first to avoid
        // async recursion (which requires boxing).
        let resolved = match method {
            AuthMethod::AutoDetect => {
                // Probe well-known cookie locations, the `/tmp/tor_data`
                // manual-daemon layout used by Tallow ops, and Tallow's own
                // managed-instance data dirs (`~/.local/share/tallow/tor/
                // instance_*/control_auth_cookie`, etc.). A daemon spawned by
                // `TorManager::start` writes its cookie into its instance
                // data dir — without these candidates every manager-spawned
                // daemon fails control-port auth with a 515 (audit finding B2).
                let mut found = None;
                for path in autodetect_cookie_candidates() {
                    if tokio::fs::metadata(&path).await.is_ok() {
                        found = Some(AuthMethod::Cookie(path));
                        break;
                    }
                }
                found.unwrap_or(AuthMethod::None)
            }
            other => other,
        };

        match resolved {
            AuthMethod::None => {
                self.send_command("AUTHENTICATE\r\n").await?;
            }
            AuthMethod::Cookie(path) => {
                let cookie = tokio::fs::read(&path).await.map_err(|e| {
                    TorError::AuthFailed(format!("cannot read cookie {}: {e}", path.display()))
                })?;
                let hex = hex::encode(&cookie);
                self.send_command(&format!("AUTHENTICATE {hex}\r\n"))
                    .await?;
            }
            AuthMethod::Password(ref pw) => {
                let escaped = pw.replace('\\', "\\\\").replace('"', "\\\"");
                self.send_command(&format!("AUTHENTICATE \"{escaped}\"\r\n"))
                    .await?;
            }
            AuthMethod::AutoDetect => unreachable!(),
        }

        self.expect_ok().await?;
        self.authenticated = true;
        Ok(())
    }

    /// Request a new Tor circuit via `SIGNAL NEWNYM`.
    ///
    /// If fewer than 10 seconds have elapsed since the last NEWNYM, this
    /// method **sleeps** for the remaining time before issuing the signal
    /// (Tor silently ignores rapid NEWNYM requests).
    pub async fn signal_newnym(&mut self) -> Result<(), TorError> {
        if let Some(last) = self.last_newnym {
            let elapsed = last.elapsed();
            if elapsed < NEWNYM_MIN_INTERVAL {
                let remaining = NEWNYM_MIN_INTERVAL - elapsed;
                tokio::time::sleep(remaining).await;
            }
        }

        self.send_command("SIGNAL NEWNYM\r\n").await?;
        self.expect_ok().await?;
        self.last_newnym = Some(Instant::now());
        Ok(())
    }

    /// Issue a `GETINFO` command and return the value string.
    pub async fn get_info(&mut self, key: &str) -> Result<String, TorError> {
        validate_control_token("GETINFO", key)?;
        self.send_command(&format!("GETINFO {key}\r\n")).await?;
        let response = self.read_response().await?;

        // Successful GETINFO returns a multi-line reply:
        //   250-{key}={value}
        //   250 OK
        // We extract the value from the first line.
        for line in &response {
            // Match both "250-key=value" and "250+key=value"
            if let Some(rest) = line
                .strip_prefix("250-")
                .or_else(|| line.strip_prefix("250+"))
            {
                if let Some((_k, v)) = rest.split_once('=') {
                    return Ok(v.to_string());
                }
            }
            // Single-line "250 key=value" (some Tor versions)
            if let Some(rest) = line.strip_prefix("250 ") {
                if let Some((_k, v)) = rest.split_once('=') {
                    return Ok(v.to_string());
                }
            }
        }

        Err(TorError::Protocol(format!(
            "no value in GETINFO response: {response:?}"
        )))
    }

    /// Issue a `GETINFO` whose value is a multi-line data reply
    /// (`250+key=` … `.` … `250 OK`) and return the data lines. A single-line
    /// `250-key=value` reply is returned as one line.
    pub async fn get_info_lines(&mut self, key: &str) -> Result<Vec<String>, TorError> {
        validate_control_token("GETINFO", key)?;
        self.send_command(&format!("GETINFO {key}\r\n")).await?;
        let response = self.read_response().await?;
        parse_getinfo_lines(key, &response)
    }

    /// Address of the **exit relay** of the most recently built
    /// general-purpose circuit (from `GETINFO circuit-status` +
    /// `GETINFO ns/id/<fingerprint>`).
    ///
    /// This used to issue `GETINFO address`, which the control spec defines as
    /// "the best guess at our external IP address" — the *local* machine's
    /// public IP, not the exit's. Returning that as the "exit IP" told callers
    /// their own address was their Tor exit (and handed scripts the real IP).
    ///
    /// Caveat: with `IsolateSOCKSAuth`, different streams ride different
    /// circuits; this reports one current general-purpose circuit's exit relay
    /// address (its OR address, which is normally but not always the address
    /// the exit connects from). For a per-stream answer, fetch an IP-echo
    /// service through the same SOCKS credentials.
    pub async fn get_exit_ip(&mut self) -> Result<IpAddr, TorError> {
        let circuits = self.get_info_lines("circuit-status").await?;
        let fingerprint = exit_fingerprint_from_circuit_status(&circuits).ok_or_else(|| {
            TorError::Protocol("no BUILT general-purpose circuit to report an exit for".into())
        })?;
        let ns = self.get_info_lines(&format!("ns/id/{fingerprint}")).await?;
        exit_address_from_ns(&ns).ok_or_else(|| {
            TorError::Protocol(format!("no router status (r line) for exit {fingerprint}"))
        })
    }

    /// Resolve a hostname through the Tor network via the control-port
    /// `RESOLVE` command — DNS happens at the exit, so there is no local DNS
    /// leak. Returns the first resolved address.
    ///
    /// This is the real, daemon-backed primitive behind the stdlib
    /// `net.tor_resolve` facade (one documented API for .tl callers).
    pub async fn resolve(&mut self, hostname: &str) -> Result<IpAddr, TorError> {
        validate_resolve_hostname(hostname)?;
        self.send_command(&format!("RESOLVE {hostname}\r\n"))
            .await?;
        let response = self.read_response().await?;
        parse_resolve_response(&response)
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// Write a raw command string to the control port.
    async fn send_command(&mut self, cmd: &str) -> Result<(), TorError> {
        self.writer
            .write_all(cmd.as_bytes())
            .await
            .map_err(|e| TorError::Io(e.to_string()))?;
        self.writer
            .flush()
            .await
            .map_err(|e| TorError::Io(e.to_string()))?;
        Ok(())
    }

    /// Read a complete (possibly multi-line) control-port response.
    ///
    /// Responses consist of one or more lines:
    ///   - Continuation lines: `{code}-{text}`
    ///   - Final line:         `{code} {text}`
    async fn read_response(&mut self) -> Result<Vec<String>, TorError> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let n = self
                .reader
                .read_line(&mut line)
                .await
                .map_err(|e| TorError::Io(e.to_string()))?;
            if n == 0 {
                return Err(TorError::Io("control port connection closed".into()));
            }
            let trimmed = line.trim_end().to_string();

            // Reply lines are `NNN<sep>text`: sep ' ' = final line, '-' =
            // mid-reply line, '+' = data reply whose body follows on its own
            // lines up to a lone "." (control-spec §2.3). The body must be
            // consumed here: classifying body lines by their 4th byte made a
            // line like "123 BUILT ..." end the reply early and left the rest
            // (including the final "250 OK") to be misread by the next command.
            let sep = trimmed.as_bytes().get(3).copied();
            let is_final = sep.is_none_or(|ch| ch == b' ');
            let is_data = sep == Some(b'+');

            lines.push(trimmed);

            if is_data {
                loop {
                    let mut data = String::new();
                    let n = self
                        .reader
                        .read_line(&mut data)
                        .await
                        .map_err(|e| TorError::Io(e.to_string()))?;
                    if n == 0 {
                        return Err(TorError::Io(
                            "control port connection closed inside a data reply".into(),
                        ));
                    }
                    let data = data.trim_end_matches(['\r', '\n']);
                    if data == "." {
                        break;
                    }
                    // Dot-unstuffing: a leading ".." stands for ".".
                    let data = data.strip_prefix('.').filter(|d| d.starts_with('.')).unwrap_or(data);
                    lines.push(format!("{DATA_LINE_PREFIX}{data}"));
                }
                continue;
            }

            if is_final {
                break;
            }
        }
        Ok(lines)
    }

    /// Read a response and assert that the status code is 250 (OK).
    async fn expect_ok(&mut self) -> Result<(), TorError> {
        let lines = self.read_response().await?;
        let last = lines
            .last()
            .ok_or_else(|| TorError::Protocol("empty response".into()))?;

        if last.starts_with("250") {
            return Ok(());
        }
        if last.starts_with("515") {
            return Err(TorError::AuthFailed(last.clone()));
        }
        Err(TorError::Protocol(format!("expected 250, got: {last}")))
    }
}

/// Marker prepended to data-reply body lines in [`TorControlPort::read_response`]
/// output so they can never be mistaken for status lines.
const DATA_LINE_PREFIX: &str = "\u{0}data:";

/// Reject a command argument that would break out of its single control-port
/// line (whitespace / CR / LF would let a caller inject extra commands).
fn validate_control_token(command: &str, token: &str) -> Result<(), TorError> {
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TorError::Protocol(format!(
            "invalid {command} argument: {token:?}"
        )));
    }
    Ok(())
}

/// Extract the value lines of a `GETINFO key` reply (single-line or data reply).
fn parse_getinfo_lines(key: &str, response: &[String]) -> Result<Vec<String>, TorError> {
    let last = response
        .last()
        .ok_or_else(|| TorError::Protocol("empty GETINFO response".into()))?;
    if !last.starts_with("250") {
        return Err(TorError::Protocol(format!("GETINFO {key} failed: {last}")));
    }
    let mut out = Vec::new();
    for line in response {
        if let Some(data) = line.strip_prefix(DATA_LINE_PREFIX) {
            out.push(data.to_string());
        } else if let Some(rest) = line.strip_prefix("250-").or_else(|| line.strip_prefix("250 ")) {
            if let Some((k, v)) = rest.split_once('=') {
                if k == key && !v.is_empty() {
                    out.push(v.to_string());
                }
            }
        }
    }
    Ok(out)
}

/// Fingerprint (`$HEX` without the `$`) of the last hop of the most recently
/// listed BUILT, general-purpose, non-internal circuit in `circuit-status`.
fn exit_fingerprint_from_circuit_status(lines: &[String]) -> Option<String> {
    lines.iter().rev().find_map(|line| {
        let mut fields = line.split_whitespace();
        let _id = fields.next()?;
        if fields.next()? != "BUILT" {
            return None;
        }
        let path = fields.next()?;
        let rest: Vec<&str> = fields.collect();
        let general = rest.iter().any(|f| *f == "PURPOSE=GENERAL");
        let internal = rest.iter().any(|f| {
            f.strip_prefix("BUILD_FLAGS=")
                .is_some_and(|flags| flags.split(',').any(|x| x == "IS_INTERNAL" || x == "ONEHOP_TUNNEL"))
        });
        if !general || internal {
            return None;
        }
        let last_hop = path.rsplit(',').next()?;
        let fp = last_hop.strip_prefix('$')?;
        let fp = fp.split(['~', '=']).next()?;
        (fp.len() == 40 && fp.chars().all(|c| c.is_ascii_hexdigit())).then(|| fp.to_string())
    })
}

/// Address from the `r` line of a router status entry
/// (`r nickname identity digest date time IP ORPort DirPort`).
fn exit_address_from_ns(lines: &[String]) -> Option<IpAddr> {
    lines.iter().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() == Some(&"r") && fields.len() >= 9 {
            fields[6].parse::<IpAddr>().ok()
        } else {
            None
        }
    })
}

/// Reject hostnames that would break out of the single-line `RESOLVE`
/// command (whitespace / CR / LF would let a caller inject extra
/// control-port commands).
fn validate_resolve_hostname(hostname: &str) -> Result<(), TorError> {
    if hostname.is_empty()
        || hostname
            .chars()
            .any(|c| c.is_whitespace() || c == '\r' || c == '\n')
    {
        return Err(TorError::Protocol(format!(
            "invalid hostname for RESOLVE: {hostname:?}"
        )));
    }
    Ok(())
}

/// Parse a control-port `RESOLVE` reply into the first resolved address.
///
/// Successful replies look like (final line is `250 OK`, data lines carry
/// `hostname=ip`; a one-line reply is `250 hostname=ip`). Any non-250 status
/// (e.g. `511` — resolution failed at the exit) is an honest error.
fn parse_resolve_response(response: &[String]) -> Result<IpAddr, TorError> {
    let last = response
        .last()
        .ok_or_else(|| TorError::Protocol("empty RESOLVE response".into()))?;
    if !last.starts_with("250") {
        return Err(TorError::Protocol(format!(
            "RESOLVE failed at the exit: {last}"
        )));
    }
    for line in response {
        let rest = line
            .strip_prefix("250-")
            .or_else(|| line.strip_prefix("250+"))
            .or_else(|| line.strip_prefix("250 "));
        if let Some(rest) = rest {
            // Data line is "hostname=1.2.3.4" (possibly "ip1,ip2" answers).
            if let Some((_host, v)) = rest.split_once('=') {
                let first = v.split(',').next().unwrap_or(v).trim();
                if let Ok(ip) = first.parse::<IpAddr>() {
                    return Ok(ip);
                }
            }
        }
    }
    Err(TorError::Protocol(format!(
        "no address in RESOLVE response: {response:?}"
    )))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_error_display() {
        let e = TorError::ControlPortRefused("conn refused".into());
        assert!(e.to_string().contains("refused"));

        let e = TorError::AuthFailed("bad password".into());
        assert!(e.to_string().contains("auth failed"));

        let e = TorError::NewnymTooFast { wait_ms: 4200 };
        let msg = e.to_string();
        assert!(msg.contains("NEWNYM"));
        assert!(msg.contains("4200"));

        let e = TorError::CircuitBuildFailed;
        assert!(e.to_string().contains("circuit"));

        let e = TorError::DaemonCrashed { pid: 1234 };
        assert!(e.to_string().contains("1234"));

        let e = TorError::NotInstalled;
        assert!(e.to_string().contains("not found"));

        let e = TorError::Io("broken pipe".into());
        assert!(e.to_string().contains("broken pipe"));

        let e = TorError::Protocol("unexpected".into());
        assert!(e.to_string().contains("protocol"));
    }

    #[test]
    fn auth_method_autodetect_is_constructible() {
        let method = AuthMethod::AutoDetect;
        assert!(matches!(method, AuthMethod::AutoDetect));

        let method = AuthMethod::None;
        assert!(matches!(method, AuthMethod::None));

        let method = AuthMethod::Password("secret".into());
        assert!(matches!(method, AuthMethod::Password(_)));

        let method = AuthMethod::Cookie(PathBuf::from("/tmp/cookie"));
        assert!(matches!(method, AuthMethod::Cookie(_)));
    }

    #[test]
    fn circuit_info_is_constructible() {
        let ci = CircuitInfo {
            id: 42,
            status: "BUILT".into(),
            path: vec!["guard1".into(), "middle2".into(), "exit3".into()],
        };
        assert_eq!(ci.id, 42);
        assert_eq!(ci.status, "BUILT");
        assert_eq!(ci.path.len(), 3);
        assert_eq!(ci.path[2], "exit3");
    }

    #[test]
    fn autodetect_candidates_cover_system_tmp_and_tallow_layouts() {
        // The instance_* candidates are the directories that EXIST under the
        // base dir, so this test builds its own base dir rather than relying
        // on ~/.local/share/tallow/tor/instance_* existing on the test host
        // (it does not on CI or a fresh box, which is why this test failed).
        let root = std::env::temp_dir().join(format!(
            "tallow-tor-autodetect-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let base = root.join("tallow").join("tor");
        std::fs::create_dir_all(base.join("instance_1")).unwrap();
        std::fs::create_dir_all(base.join("instance_0")).unwrap();
        std::fs::create_dir_all(base.join("not_an_instance")).unwrap();
        let candidates = cookie_candidates_under(Some(&base));
        let _ = std::fs::remove_dir_all(&root);
        let strs: Vec<String> = candidates
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        // System Tor conventions (Debian /var/run, Arch /run, /var/lib).
        assert!(strs.iter().any(|s| s == "/var/run/tor/control.authcookie"));
        assert!(strs.iter().any(|s| s == "/run/tor/control.authcookie"));
        assert!(strs.iter().any(|s| s == "/var/lib/tor/control_auth_cookie"));
        // The /tmp/tor_data manual-daemon layout used by Tallow ops.
        assert!(
            strs.iter()
                .any(|s| s == "/tmp/tor_data/control_auth_cookie"),
            "AutoDetect must probe /tmp/tor_data/control_auth_cookie, got: {strs:?}"
        );
        // Tallow managed-instance data dir candidates (B2: manager-spawned
        // daemons write their cookie into instance_* dirs, never the
        // /var/run|/var/lib paths the old AutoDetect probed).
        assert!(
            strs.iter()
                .any(|s| s.contains("instance_") && s.ends_with("control_auth_cookie")),
            "AutoDetect must include instance_* cookie paths, got: {strs:?}"
        );
        // Base data dir itself (external daemon run with DataDirectory there).
        assert!(
            strs.iter()
                .any(|s| s.ends_with("/tallow/tor/control_auth_cookie")),
            "AutoDetect must include the tallow base data-dir cookie, got: {strs:?}"
        );
        // Instances are probed in name order and only instance_* dirs count.
        let inst: Vec<&String> = strs.iter().filter(|s| s.contains("instance_")).collect();
        assert_eq!(inst.len(), 2, "{strs:?}");
        assert!(inst[0].ends_with("instance_0/control_auth_cookie"), "{strs:?}");
        assert!(inst[1].ends_with("instance_1/control_auth_cookie"), "{strs:?}");
        assert!(!strs.iter().any(|s| s.contains("not_an_instance")), "{strs:?}");
    }

    #[test]
    fn autodetect_candidates_use_the_platform_base_dir() {
        // The public entry point must feed the platform base dir (the same
        // root TorManager spawns instance_N under) into the enumeration.
        assert_eq!(
            autodetect_cookie_candidates(),
            cookie_candidates_under(tallow_tor_base_dir().as_deref())
        );
        // Without a base dir only the fixed system and /tmp layouts remain.
        let fixed = cookie_candidates_under(None);
        assert_eq!(fixed.len(), 4);
        assert!(fixed.iter().any(|p| p == std::path::Path::new("/tmp/tor_data/control_auth_cookie")));
    }

    #[test]
    fn parse_resolve_response_extracts_address() {
        // Multi-line reply: data lines prefixed "250-", final "250 OK".
        let multi = vec![
            "250-example.com=93.184.216.34".to_string(),
            "250 OK".to_string(),
        ];
        let ip = parse_resolve_response(&multi).unwrap();
        assert_eq!(ip.to_string(), "93.184.216.34");

        // One-line reply: "250 hostname=ip".
        let single = vec!["250 example.com=93.184.216.34".to_string()];
        let ip = parse_resolve_response(&single).unwrap();
        assert_eq!(ip.to_string(), "93.184.216.34");

        // Multiple answers, comma separated — first wins.
        let multi_ip =
            vec!["250 example.com=93.184.216.34,2606:2800:220:1:248:1893:25c8:1946".to_string()];
        let ip = parse_resolve_response(&multi_ip).unwrap();
        assert_eq!(ip.to_string(), "93.184.216.34");
    }

    #[test]
    fn parse_resolve_response_fails_honestly() {
        // Exit refused to resolve (511) — must not fabricate an address.
        let refused = vec!["511 DNS resolution failed for example.invalid".to_string()];
        let err = parse_resolve_response(&refused).unwrap_err();
        assert!(err.to_string().contains("RESOLVE failed"));

        // No address lines at all.
        let empty = vec!["250 OK".to_string()];
        let err = parse_resolve_response(&empty).unwrap_err();
        assert!(err.to_string().contains("no address"));
    }

    const FP_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const FP_X: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn exit_fingerprint_picks_last_built_general_circuit() {
        let lines = vec![
            format!("7 BUILT ${FP_A}~g,${FP_A}~m,${FP_A}~e BUILD_FLAGS=IS_INTERNAL,NEED_CAPACITY PURPOSE=HS_CLIENT_REND"),
            format!("123 BUILT ${FP_A}~g,${FP_A}~m,${FP_X}~exit BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL TIME_CREATED=2026-12-14T00:00:00"),
            format!("124 EXTENDED ${FP_A}~g PURPOSE=GENERAL"),
            format!("125 BUILT ${FP_A}~g,${FP_A}~m BUILD_FLAGS=ONEHOP_TUNNEL PURPOSE=GENERAL"),
        ];
        assert_eq!(exit_fingerprint_from_circuit_status(&lines).as_deref(), Some(FP_X));
        assert_eq!(exit_fingerprint_from_circuit_status(&lines[2..]), None);
    }

    #[test]
    fn exit_address_reads_the_r_line() {
        let ns = vec![
            "r exitnick AAAA BBBB 2026-12-14 05:00:00 198.51.100.7 9001 0".to_string(),
            "s Exit Fast Running Stable Valid".to_string(),
        ];
        assert_eq!(exit_address_from_ns(&ns), Some("198.51.100.7".parse().unwrap()));
        assert_eq!(exit_address_from_ns(&ns[1..]), None);
    }

    #[test]
    fn getinfo_rejects_injection() {
        assert!(validate_control_token("GETINFO", "address\r\nSIGNAL NEWNYM").is_err());
        assert!(validate_control_token("GETINFO", "ns/id/AB CD").is_err());
        assert!(validate_control_token("GETINFO", "circuit-status").is_ok());
    }

    /// Regression (round-2 audit R2-5): `get_exit_ip` must report the exit
    /// relay, never `GETINFO address` (the local machine's own public IP), and
    /// data replies whose lines start "NNN " must not desync the reader.
    #[tokio::test]
    async fn get_exit_ip_uses_circuit_status_not_local_address() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(sock);
            let mut r = BufReader::new(r);
            let mut seen = Vec::new();
            loop {
                let mut cmd = String::new();
                if r.read_line(&mut cmd).await.unwrap() == 0 {
                    break;
                }
                let cmd = cmd.trim_end().to_string();
                seen.push(cmd.clone());
                let reply = if cmd == "GETINFO address" {
                    "250-address=203.0.113.99\r\n250 OK\r\n".to_string()
                } else if cmd == "GETINFO circuit-status" {
                    // Circuit id 123 makes "123 BUILT" look like a final line
                    // to a reader that ignores the data-reply framing.
                    format!(
                        "250+circuit-status=\r\n123 BUILT ${FP_A}~g,${FP_A}~m,${FP_X}~exit BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL\r\n.\r\n250 OK\r\n"
                    )
                } else if cmd == format!("GETINFO ns/id/{FP_X}") {
                    format!(
                        "250+ns/id/{FP_X}=\r\nr exitnick AAAA BBBB 2026-12-14 05:00:00 198.51.100.7 9001 0\r\ns Exit Fast Running Valid\r\n.\r\n250 OK\r\n"
                    )
                } else {
                    "510 Unrecognized command\r\n".to_string()
                };
                w.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });

        let mut ctrl = TorControlPort::connect(addr).await.unwrap();
        let ip = ctrl.get_exit_ip().await.unwrap();
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        drop(ctrl);
        let seen = server.await.unwrap();
        assert!(
            !seen.iter().any(|c| c == "GETINFO address"),
            "exit IP must not come from GETINFO address (local IP): {seen:?}"
        );
        assert_eq!(seen.len(), 2, "exactly circuit-status then ns/id: {seen:?}");
    }

    #[test]
    fn resolve_rejects_unsafe_hostnames() {
        // A hostname with CR/LF would be a control-port injection vector —
        // the guard must reject it before any bytes hit the wire.
        assert!(validate_resolve_hostname("").is_err());
        assert!(validate_resolve_hostname("example.com\r\nSIGNAL NEWNYM").is_err());
        assert!(validate_resolve_hostname("example.com\nSIGNAL NEWNYM").is_err());
        assert!(validate_resolve_hostname("exa mple.com").is_err());
        assert!(validate_resolve_hostname("example.com").is_ok());
    }
}
