//! Pure-Rust D-Bus wire-format parser, policy filter, and synthetic reply builder
//! for Snap/sandbox D-Bus proxy mediation.

use std::collections::HashSet;

use anyhow::{bail, ensure, Result};

/// Maximum allowed D-Bus message size in bytes (16 MiB).
pub const MAX_DBUS_MSG_BYTES: usize = 16 * 1024 * 1024;

/// D-Bus message type: `METHOD_CALL`.
pub const MSG_TYPE_METHOD_CALL: u8 = 1;
/// D-Bus message type: `METHOD_RETURN`.
pub const MSG_TYPE_METHOD_RETURN: u8 = 2;
/// D-Bus message type: `ERROR`.
pub const MSG_TYPE_ERROR: u8 = 3;
/// D-Bus message type: `SIGNAL`.
pub const MSG_TYPE_SIGNAL: u8 = 4;

/// D-Bus header flag: `NO_AUTO_START` (`0x02`).
pub const DBUS_FLAG_NO_AUTO_START: u8 = 0x02;

/// Object path for `StatusNotifierWatcher`.
pub const SNI_WATCHER_PATH: &str = "/StatusNotifierWatcher";
/// Standard object path for `StatusNotifierItem`.
pub const SNI_ITEM_PATH: &str = "/StatusNotifierItem";

/// Interface: `org.kde.StatusNotifierWatcher`.
pub const IFACE_KDE_SNI_WATCHER: &str = "org.kde.StatusNotifierWatcher";
/// Interface: `org.freedesktop.StatusNotifierWatcher`.
pub const IFACE_FDO_SNI_WATCHER: &str = "org.freedesktop.StatusNotifierWatcher";
/// Interface: `org.kde.StatusNotifierItem`.
pub const IFACE_KDE_SNI_ITEM: &str = "org.kde.StatusNotifierItem";
/// Interface: `org.freedesktop.StatusNotifierItem`.
pub const IFACE_FDO_SNI_ITEM: &str = "org.freedesktop.StatusNotifierItem";
/// Interface: `com.canonical.dbusmenu`.
pub const IFACE_DBUSMENU: &str = "com.canonical.dbusmenu";
/// Interface: `org.freedesktop.DBus.Properties`.
pub const IFACE_DBUS_PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// Interface: `org.freedesktop.DBus.Introspectable`.
pub const IFACE_DBUS_INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
/// Interface: `org.freedesktop.DBus.Peer`.
pub const IFACE_DBUS_PEER: &str = "org.freedesktop.DBus.Peer";

const HEADER_FIXED_LEN: usize = 16;

const HEADER_FIELD_PATH: u8 = 1;
const HEADER_FIELD_INTERFACE: u8 = 2;
const HEADER_FIELD_MEMBER: u8 = 3;
const HEADER_FIELD_ERROR_NAME: u8 = 4;
const HEADER_FIELD_REPLY_SERIAL: u8 = 5;
const HEADER_FIELD_DESTINATION: u8 = 6;
const HEADER_FIELD_SENDER: u8 = 7;
const HEADER_FIELD_SIGNATURE: u8 = 8;
const HEADER_FIELD_UNIX_FDS: u8 = 9;

/// Byte order of a D-Bus wire message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    /// Little-endian (`'l'`).
    Little,
    /// Big-endian (`'B'`).
    Big,
}

/// Framed size metadata extracted from the 16-byte fixed D-Bus header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbusFrameSizes {
    /// Wire byte order.
    pub endianness: Endianness,
    /// D-Bus message type (`1..=4`).
    pub msg_type: u8,
    /// D-Bus header flags.
    pub flags: u8,
    /// Message serial number.
    pub serial: u32,
    /// Length of the header fields array in bytes (excluding padding).
    pub fields_len: usize,
    /// Padding bytes between the header fields array and the message body.
    pub header_pad: usize,
    /// Byte offset where the message body begins.
    pub body_offset: usize,
    /// Length of the message body in bytes.
    pub body_len: usize,
    /// Total message length in bytes (`body_offset + body_len`).
    pub total_len: usize,
}

/// Parsed D-Bus message header including standard header fields (`1..=9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusMessageHeader {
    /// Framed size metadata from the 16-byte fixed header.
    pub frame: DbusFrameSizes,
    /// Object path (`HEADER_FIELD_PATH`, code 1).
    pub path: Option<String>,
    /// Interface name (`HEADER_FIELD_INTERFACE`, code 2).
    pub interface: Option<String>,
    /// Member name (`HEADER_FIELD_MEMBER`, code 3).
    pub member: Option<String>,
    /// Error name (`HEADER_FIELD_ERROR_NAME`, code 4).
    pub error_name: Option<String>,
    /// Reply serial (`HEADER_FIELD_REPLY_SERIAL`, code 5).
    pub reply_serial: Option<u32>,
    /// Destination bus name (`HEADER_FIELD_DESTINATION`, code 6).
    pub destination: Option<String>,
    /// Sender bus name (`HEADER_FIELD_SENDER`, code 7).
    pub sender: Option<String>,
    /// Body type signature (`HEADER_FIELD_SIGNATURE`, code 8).
    pub signature: Option<String>,
    /// Number of attached Unix file descriptors (`HEADER_FIELD_UNIX_FDS`, code 9).
    pub unix_fds: Option<u32>,
}

/// Extracted parameters from an `org.freedesktop.portal.OpenURI.OpenURI` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenUriCall {
    /// Caller-provided parent window identifier.
    pub parent_window: String,
    /// Target URI string.
    pub uri: String,
    /// Optional non-empty `activation_token` from `options`.
    pub activation_token: Option<String>,
    /// Optional non-empty `handle_token` from `options`.
    pub handle_token: Option<String>,
}

/// Policy classification for an outbound D-Bus message from a sandboxed client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapDbusDecision {
    /// Forward the message unchanged to the upstream bus.
    Forward,
    /// Intercept an `http`/`https` `OpenURI` portal call and open it via BunkerDesk.
    InterceptOpenUri {
        /// Target HTTP/HTTPS URI.
        uri: String,
        /// Optional Wayland/X11 activation token.
        activation_token: Option<String>,
        /// Optional portal request handle token.
        handle_token: Option<String>,
        /// Client message serial to use in synthetic replies.
        reply_serial: u32,
    },
    /// Block a non-HTTP(S) or malformed `OpenURI` portal call inside the proxy.
    BlockOpenUri {
        /// Extracted lowercase URI scheme, or `"malformed"` when the body failed to parse.
        scheme: String,
        /// Optional portal request handle token.
        handle_token: Option<String>,
        /// Whether the `OpenURI` body could not be parsed cleanly.
        malformed: bool,
        /// Client message serial to use in synthetic replies.
        reply_serial: u32,
    },
    /// Block a direct D-Bus call to a browser bus name outside this bunker.
    BlockCrossBunkerBrowser {
        /// Blocked destination bus name.
        destination: String,
        /// Client message serial to use in the synthetic error reply.
        reply_serial: u32,
    },
}

/// Parses the 16-byte fixed D-Bus message header into validated frame sizes.
///
/// # Arguments
///
/// * `prefix` - Fixed 16-byte prefix of a D-Bus wire message.
///
/// # Errors
///
/// Returns an error if the endianness byte is invalid, the protocol version is not `1`,
/// the message type is not in `1..=4`, arithmetic overflows, or `total_len` exceeds
/// `MAX_DBUS_MSG_BYTES`.
pub fn parse_frame_sizes(prefix: &[u8; HEADER_FIXED_LEN]) -> Result<DbusFrameSizes> {
    let endianness = match prefix[0] {
        b'l' => Endianness::Little,
        b'B' => Endianness::Big,
        other => bail!("invalid D-Bus endianness byte: 0x{other:02x}"),
    };

    let msg_type = prefix[1];
    ensure!(
        matches!(
            msg_type,
            MSG_TYPE_METHOD_CALL | MSG_TYPE_METHOD_RETURN | MSG_TYPE_ERROR | MSG_TYPE_SIGNAL
        ),
        "invalid D-Bus message type: {msg_type}"
    );

    let flags = prefix[2];
    let proto_version = prefix[3];
    ensure!(
        proto_version == 1,
        "unsupported D-Bus protocol version: {proto_version}"
    );

    let body_len = read_u32_raw(&prefix[4..8], endianness) as usize;
    let serial = read_u32_raw(&prefix[8..12], endianness);
    ensure!(serial != 0, "D-Bus message serial must be non-zero");
    let fields_len = read_u32_raw(&prefix[12..16], endianness) as usize;

    let header_pad = (8 - (fields_len % 8)) % 8;
    let body_offset = HEADER_FIXED_LEN
        .checked_add(fields_len)
        .and_then(|v| v.checked_add(header_pad))
        .ok_or_else(|| anyhow::anyhow!("D-Bus header size overflow"))?;
    let total_len = body_offset
        .checked_add(body_len)
        .ok_or_else(|| anyhow::anyhow!("D-Bus total message size overflow"))?;

    ensure!(
        total_len <= MAX_DBUS_MSG_BYTES,
        "D-Bus message exceeds maximum size ({total_len} > {MAX_DBUS_MSG_BYTES})"
    );

    Ok(DbusFrameSizes {
        endianness,
        msg_type,
        flags,
        serial,
        fields_len,
        header_pad,
        body_offset,
        body_len,
        total_len,
    })
}

/// Parses a complete D-Bus message header and its `(yv)` header fields array.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message (or at least `body_offset` bytes).
///
/// # Errors
///
/// Returns an error if the message is truncated, malformed, contains invalid UTF-8,
/// or has an unsupported header field variant layout.
pub fn parse_message_header(msg: &[u8]) -> Result<DbusMessageHeader> {
    ensure!(
        msg.len() >= HEADER_FIXED_LEN,
        "D-Bus message shorter than 16-byte fixed header"
    );
    let prefix: &[u8; HEADER_FIXED_LEN] = msg[..HEADER_FIXED_LEN]
        .try_into()
        .map_err(|_| anyhow::anyhow!("failed to slice 16-byte D-Bus header"))?;
    let frame = parse_frame_sizes(prefix)?;
    ensure!(
        msg.len() >= frame.body_offset,
        "D-Bus message truncated before body_offset ({} < {})",
        msg.len(),
        frame.body_offset
    );

    let mut header = DbusMessageHeader {
        frame,
        path: None,
        interface: None,
        member: None,
        error_name: None,
        reply_serial: None,
        destination: None,
        sender: None,
        signature: None,
        unix_fds: None,
    };

    let fields_end = HEADER_FIXED_LEN + frame.fields_len;
    let mut cursor = HEADER_FIXED_LEN;
    let endian = frame.endianness;

    while cursor < fields_end {
        cursor = align_up(cursor, 8);
        ensure!(
            cursor < fields_end,
            "aligned header field offset {cursor} exceeds fields_end {fields_end}"
        );

        let code = read_u8(msg, &mut cursor, fields_end)?;
        let sig = read_signature(msg, &mut cursor, fields_end)?;

        match code {
            HEADER_FIELD_PATH => {
                ensure!(sig == "o", "PATH header field must have signature 'o'");
                header.path = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_INTERFACE => {
                ensure!(sig == "s", "INTERFACE header field must have signature 's'");
                header.interface = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_MEMBER => {
                ensure!(sig == "s", "MEMBER header field must have signature 's'");
                header.member = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_ERROR_NAME => {
                ensure!(
                    sig == "s",
                    "ERROR_NAME header field must have signature 's'"
                );
                header.error_name = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_REPLY_SERIAL => {
                ensure!(
                    sig == "u",
                    "REPLY_SERIAL header field must have signature 'u'"
                );
                header.reply_serial = Some(read_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_DESTINATION => {
                ensure!(
                    sig == "s",
                    "DESTINATION header field must have signature 's'"
                );
                header.destination = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_SENDER => {
                ensure!(sig == "s", "SENDER header field must have signature 's'");
                header.sender = Some(read_string_u32(msg, &mut cursor, fields_end, endian)?);
            }
            HEADER_FIELD_SIGNATURE => {
                ensure!(sig == "g", "SIGNATURE header field must have signature 'g'");
                header.signature = Some(read_signature(msg, &mut cursor, fields_end)?);
            }
            HEADER_FIELD_UNIX_FDS => {
                ensure!(sig == "u", "UNIX_FDS header field must have signature 'u'");
                header.unix_fds = Some(read_u32(msg, &mut cursor, fields_end, endian)?);
            }
            _ => {
                if !skip_simple_variant(msg, &mut cursor, fields_end, endian, &sig)? {
                    bail!("unsupported complex variant '{sig}' in unknown header field {code}");
                }
            }
        }
    }

    Ok(header)
}

/// Parses the `ssa{sv}` body of an `org.freedesktop.portal.OpenURI.OpenURI` call.
///
/// Extracts `parent_window`, `uri`, and non-empty `"activation_token"` / `"handle_token"`
/// string entries from `options`. Scalar and string variants for other option keys are
/// skipped cleanly; if a complex container variant appears, scanning of remaining options
/// stops without error so `uri` is never lost.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message.
/// * `header` - Parsed header for `msg`.
///
/// # Errors
///
/// Returns an error if the message is truncated, the signature is not `"ssa{sv}"`,
/// or `parent_window` / `uri` / `options` array header cannot be parsed.
pub fn parse_open_uri_body(msg: &[u8], header: &DbusMessageHeader) -> Result<OpenUriCall> {
    ensure!(
        header.signature.as_deref() == Some("ssa{sv}"),
        "OpenURI body signature must be 'ssa{{sv}}', got {:?}",
        header.signature
    );
    ensure!(
        msg.len() >= header.frame.total_len,
        "D-Bus message truncated ({} < {})",
        msg.len(),
        header.frame.total_len
    );

    let endian = header.frame.endianness;
    let body_end = header.frame.total_len;
    let mut cursor = header.frame.body_offset;

    let parent_window = read_string_u32(msg, &mut cursor, body_end, endian)?;
    let uri = read_string_u32(msg, &mut cursor, body_end, endian)?;

    let array_len = read_u32(msg, &mut cursor, body_end, endian)? as usize;
    if array_len > 0 {
        cursor = align_up(cursor, 8);
    }
    let array_end = cursor
        .checked_add(array_len)
        .ok_or_else(|| anyhow::anyhow!("OpenURI options array length overflow"))?;
    ensure!(
        array_end <= body_end,
        "OpenURI options array extends past message body ({array_end} > {body_end})"
    );

    let mut activation_token: Option<String> = None;
    let mut handle_token: Option<String> = None;

    while cursor < array_end {
        cursor = align_up(cursor, 8);
        if cursor >= array_end {
            break;
        }

        let key = read_string_u32(msg, &mut cursor, array_end, endian)?;
        let val_sig = read_signature(msg, &mut cursor, array_end)?;

        if val_sig == "s" || val_sig == "o" {
            let val = read_string_u32(msg, &mut cursor, array_end, endian)?;
            if !val.is_empty() {
                if key == "activation_token" {
                    activation_token = Some(val);
                } else if key == "handle_token" {
                    handle_token = Some(val);
                }
            }
        } else if !skip_simple_variant(msg, &mut cursor, array_end, endian, &val_sig)? {
            // Complex container variant encountered; stop scanning remaining options
            // without failing so `uri` and already-extracted tokens are preserved.
            break;
        }
    }

    Ok(OpenUriCall {
        parent_window,
        uri,
        activation_token,
        handle_token,
    })
}

/// Parses the first string argument from an `org.freedesktop.DBus.RequestName` (`su`) body.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message.
/// * `header` - Parsed header for `msg`.
///
/// # Errors
///
/// Returns an error if the message is truncated, the signature is not `"su"`,
/// or the name string is malformed.
pub fn parse_request_name_body(msg: &[u8], header: &DbusMessageHeader) -> Result<String> {
    ensure!(
        header.signature.as_deref() == Some("su"),
        "RequestName body signature must be 'su', got {:?}",
        header.signature
    );
    ensure!(
        msg.len() >= header.frame.total_len,
        "D-Bus message truncated ({} < {})",
        msg.len(),
        header.frame.total_len
    );

    let mut cursor = header.frame.body_offset;
    read_string_u32(
        msg,
        &mut cursor,
        header.frame.total_len,
        header.frame.endianness,
    )
}

/// Parses a single string argument (`"s"`) from a D-Bus message body.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message.
/// * `header` - Parsed header for `msg`.
pub fn parse_single_string_body(msg: &[u8], header: &DbusMessageHeader) -> Option<String> {
    if header.signature.as_deref() != Some("s") || msg.len() < header.frame.total_len {
        return None;
    }

    let mut cursor = header.frame.body_offset;
    read_string_u32(
        msg,
        &mut cursor,
        header.frame.total_len,
        header.frame.endianness,
    )
    .ok()
}

/// Parses a single `u32` argument (`"u"`) from a D-Bus message body.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message.
/// * `header` - Parsed header for `msg`.
pub fn parse_single_u32_body(msg: &[u8], header: &DbusMessageHeader) -> Option<u32> {
    if header.signature.as_deref() != Some("u") || msg.len() < header.frame.total_len {
        return None;
    }

    let mut cursor = header.frame.body_offset;
    read_u32(
        msg,
        &mut cursor,
        header.frame.total_len,
        header.frame.endianness,
    )
    .ok()
}

/// Extracts an RFC 3986 URI scheme from `raw.trim()` and returns it in lowercase.
///
/// Returns `None` for local paths (e.g., `/a/b:c`, `./a:b`) or strings that do not start
/// with a valid RFC 3986 scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`).
///
/// # Arguments
///
/// * `raw` - Candidate URI or path string.
pub fn extract_uri_scheme(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let colon_pos = trimmed.find(':')?;
    if colon_pos == 0 {
        return None;
    }

    let scheme = &trimmed[..colon_pos];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }

    Some(scheme.to_ascii_lowercase())
}

/// Returns `true` if `uri` has an ASCII case-insensitive `http://` or `https://` scheme
/// with a non-empty host component.
///
/// # Arguments
///
/// * `uri` - Candidate URI string.
pub fn is_http_or_https_uri(uri: &str) -> bool {
    let rest = if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case("http://") {
        &uri[7..]
    } else if uri.len() >= 8 && uri[..8].eq_ignore_ascii_case("https://") {
        &uri[8..]
    } else {
        return false;
    };

    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty()
}

/// Returns `true` if `name` matches a known desktop browser D-Bus well-known name prefix.
///
/// # Arguments
///
/// * `name` - D-Bus destination or well-known bus name.
pub fn is_browser_bus_name(name: &str) -> bool {
    const BROWSER_PREFIXES: &[&str] = &[
        "org.mozilla.firefox",
        "org.mozilla.librewolf",
        "org.mozilla.waterfox",
        "org.mozilla.floorp",
        "org.chromium.",
        "com.google.chrome",
        "com.brave.browser",
        "com.vivaldi.vivaldi",
        "com.microsoft.edge",
        "com.opera.",
        "io.github.zen_browser.",
        "org.torproject.",
        "org.gnome.epiphany",
    ];

    BROWSER_PREFIXES.iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// Classifies an outbound client D-Bus message according to BunkerDesk Snap proxy policy.
///
/// Only `METHOD_CALL` messages are intercepted or blocked; all other message types
/// are forwarded.
///
/// # Arguments
///
/// * `msg` - Complete D-Bus wire message.
/// * `header` - Parsed header for `msg`.
/// * `local_owned_names` - Bus names owned by clients inside the same bunker/namespace.
pub fn classify_client_message(
    msg: &[u8],
    header: &DbusMessageHeader,
    local_owned_names: &HashSet<String>,
) -> SnapDbusDecision {
    if header.frame.msg_type != MSG_TYPE_METHOD_CALL {
        return SnapDbusDecision::Forward;
    }

    let is_portal_open_uri = header.member.as_deref() == Some("OpenURI")
        && (header.interface.as_deref() == Some("org.freedesktop.portal.OpenURI")
            || (header.path.as_deref() == Some("/org/freedesktop/portal/desktop")
                && header
                    .destination
                    .as_deref()
                    .is_some_and(|d| d == "org.freedesktop.portal.Desktop" || d.starts_with(':'))));

    if is_portal_open_uri {
        return match parse_open_uri_body(msg, header) {
            Ok(call) if is_http_or_https_uri(&call.uri) => SnapDbusDecision::InterceptOpenUri {
                uri: call.uri,
                activation_token: call.activation_token,
                handle_token: call.handle_token,
                reply_serial: header.frame.serial,
            },
            Ok(call) => {
                let scheme = extract_uri_scheme(&call.uri).unwrap_or_else(|| "unknown".to_string());
                SnapDbusDecision::BlockOpenUri {
                    scheme,
                    handle_token: call.handle_token,
                    malformed: false,
                    reply_serial: header.frame.serial,
                }
            }
            Err(_) => SnapDbusDecision::BlockOpenUri {
                scheme: "malformed".to_string(),
                handle_token: None,
                malformed: true,
                reply_serial: header.frame.serial,
            },
        };
    }

    if let Some(dest) = header.destination.as_deref() {
        if is_browser_bus_name(dest) && !local_owned_names.contains(dest) {
            return SnapDbusDecision::BlockCrossBunkerBrowser {
                destination: dest.to_string(),
                reply_serial: header.frame.serial,
            };
        }
    }

    SnapDbusDecision::Forward
}

/// Builds a valid D-Bus portal request object path for an intercepted `OpenURI` call.
///
/// # Arguments
///
/// * `sender` - Unique D-Bus sender name (e.g., `":1.42"`).
/// * `handle_token` - Optional caller-provided `handle_token`.
/// * `seq` - Monotonic fallback sequence number used when `handle_token` is absent or empty.
pub fn build_portal_request_path(sender: &str, handle_token: Option<&str>, seq: u64) -> String {
    let sanitized_sender = sanitize_dbus_path_component(sender.trim_start_matches(':'));
    let sender_part = if sanitized_sender.is_empty() {
        "client".to_string()
    } else {
        sanitized_sender
    };

    let token_part = match handle_token.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tok) => {
            let s = sanitize_dbus_path_component(tok);
            if s.is_empty() {
                format!("bunker_{seq}")
            } else {
                s
            }
        }
        None => format!("bunker_{seq}"),
    };

    format!("/org/freedesktop/portal/desktop/request/{sender_part}/{token_part}")
}

/// Builds a little-endian `METHOD_RETURN` reply for `OpenURI` containing `request_path` (`o`).
///
/// # Arguments
///
/// * `serial` - Outbound message serial number.
/// * `reply_serial` - Serial number of the intercepted `OpenURI` call.
/// * `destination` - Optional unique bus name of the calling client.
/// * `request_path` - Portal request object path returned to the caller.
///
/// # Errors
///
/// Returns an error if the resulting message exceeds `MAX_DBUS_MSG_BYTES`.
pub fn build_open_uri_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    request_path: &str,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    write_string_u32_le(&mut body, request_path);

    let mut fields = Vec::new();
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_string_le(
        &mut fields,
        HEADER_FIELD_SENDER,
        "s",
        "org.freedesktop.portal.Desktop",
    );
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "o");

    assemble_le_message(MSG_TYPE_METHOD_RETURN, 0, serial, &fields, &body)
}

/// Builds a little-endian `org.freedesktop.portal.Request.Response` signal (`ua{sv}`).
///
/// # Arguments
///
/// * `serial` - Outbound message serial number.
/// * `destination` - Optional unique bus name of the target client.
/// * `request_path` - Portal request object path.
/// * `response_code` - Portal response code (`0` for success, `1` cancelled, `2` failed).
///
/// # Errors
///
/// Returns an error if the resulting message exceeds `MAX_DBUS_MSG_BYTES`.
pub fn build_portal_response_signal(
    serial: u32,
    destination: Option<&str>,
    request_path: &str,
    response_code: u32,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&response_code.to_le_bytes());
    // Empty `a{sv}` dictionary (4-byte array length = 0).
    body.extend_from_slice(&0u32.to_le_bytes());

    let mut fields = Vec::new();
    write_header_string_le(&mut fields, HEADER_FIELD_PATH, "o", request_path);
    write_header_string_le(
        &mut fields,
        HEADER_FIELD_INTERFACE,
        "s",
        "org.freedesktop.portal.Request",
    );
    write_header_string_le(&mut fields, HEADER_FIELD_MEMBER, "s", "Response");
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_string_le(
        &mut fields,
        HEADER_FIELD_SENDER,
        "s",
        "org.freedesktop.portal.Desktop",
    );
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "ua{sv}");

    assemble_le_message(MSG_TYPE_SIGNAL, 0, serial, &fields, &body)
}

/// Builds a little-endian `ERROR` reply with a single string message (`s`).
///
/// # Arguments
///
/// * `serial` - Outbound message serial number.
/// * `reply_serial` - Serial number of the blocked `METHOD_CALL`.
/// * `destination` - Optional unique bus name of the calling client.
/// * `error_name` - D-Bus error name (e.g., `"org.freedesktop.DBus.Error.AccessDenied"`).
/// * `error_message` - Human-readable error description.
///
/// # Errors
///
/// Returns an error if the resulting message exceeds `MAX_DBUS_MSG_BYTES`.
pub fn build_dbus_error_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    error_name: &str,
    error_message: &str,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    write_string_u32_le(&mut body, error_message);

    let mut fields = Vec::new();
    write_header_string_le(&mut fields, HEADER_FIELD_ERROR_NAME, "s", error_name);
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_string_le(
        &mut fields,
        HEADER_FIELD_SENDER,
        "s",
        "org.freedesktop.DBus",
    );
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "s");

    assemble_le_message(MSG_TYPE_ERROR, 0, serial, &fields, &body)
}

/// Parameters for rewriting a D-Bus wire frame header without re-encoding its body slice.
#[derive(Debug, Clone, Copy, Default)]
pub struct DbusHeaderRewrite<'a> {
    /// New non-zero message serial number.
    pub serial: u32,
    /// Optional replacement object path (`HEADER_FIELD_PATH`); `None` preserves existing.
    pub path: Option<&'a str>,
    /// Optional replacement reply serial (`HEADER_FIELD_REPLY_SERIAL`); `None` preserves existing.
    pub reply_serial: Option<u32>,
    /// Optional replacement destination bus name (`HEADER_FIELD_DESTINATION`); `None` preserves existing.
    pub destination: Option<&'a str>,
}

/// Policy classification for an inbound host-to-bunker SNI D-Bus call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniHostToBunkerDecision {
    /// Allowed to be forwarded into the bunker.
    Allow,
    /// Answer locally with an empty `METHOD_RETURN` (`org.freedesktop.DBus.Peer.Ping`).
    ReplyPing,
    /// Reject with `org.freedesktop.DBus.Error.AccessDenied`.
    DenyAccess,
}

/// Rewrites a D-Bus message header without re-encoding the body slice (`body_offset..total_len`).
///
/// Preserves the original endianness, sets `NO_AUTO_START` (`0x02`) on `METHOD_CALL` frames,
/// applies `serial` / `path` / `reply_serial` / `destination` overrides, strips `sender` and
/// `unix_fds`, and aligns the header fields array to an 8-byte boundary before copying the body.
///
/// # Errors
///
/// Returns an error if `rewrite.serial` is zero, `msg` is shorter than `header.frame.total_len`,
/// or the rewritten frame exceeds `MAX_DBUS_MSG_BYTES`.
pub fn rewrite_dbus_frame_header(
    msg: &[u8],
    header: &DbusMessageHeader,
    rewrite: DbusHeaderRewrite<'_>,
) -> Result<Vec<u8>> {
    ensure!(rewrite.serial != 0, "D-Bus message serial must be non-zero");
    ensure!(
        msg.len() >= header.frame.total_len,
        "D-Bus message truncated ({} < {})",
        msg.len(),
        header.frame.total_len
    );

    let endian = header.frame.endianness;
    let body = &msg[header.frame.body_offset..header.frame.total_len];
    let flags = if header.frame.msg_type == MSG_TYPE_METHOD_CALL {
        header.frame.flags | DBUS_FLAG_NO_AUTO_START
    } else {
        header.frame.flags
    };

    let mut fields = Vec::new();
    if let Some(path) = rewrite.path.or(header.path.as_deref()) {
        write_header_string_endian(&mut fields, HEADER_FIELD_PATH, "o", path, endian);
    }
    if let Some(iface) = header.interface.as_deref() {
        write_header_string_endian(&mut fields, HEADER_FIELD_INTERFACE, "s", iface, endian);
    }
    if let Some(member) = header.member.as_deref() {
        write_header_string_endian(&mut fields, HEADER_FIELD_MEMBER, "s", member, endian);
    }
    if let Some(error_name) = header.error_name.as_deref() {
        write_header_string_endian(
            &mut fields,
            HEADER_FIELD_ERROR_NAME,
            "s",
            error_name,
            endian,
        );
    }
    if let Some(reply_serial) = rewrite.reply_serial.or(header.reply_serial) {
        write_header_u32_endian(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial, endian);
    }
    if let Some(dest) = rewrite.destination.or(header.destination.as_deref()) {
        write_header_string_endian(&mut fields, HEADER_FIELD_DESTINATION, "s", dest, endian);
    }
    // `sender` and `unix_fds` are intentionally stripped.
    if let Some(sig) = header.signature.as_deref() {
        write_header_signature_endian(&mut fields, HEADER_FIELD_SIGNATURE, sig);
    }

    assemble_message_endian(
        endian,
        header.frame.msg_type,
        flags,
        rewrite.serial,
        &fields,
        body,
    )
}

/// Returns `true` if `iface` is one of the SNI/DBusMenu interfaces allowed through the bridge.
pub fn is_allowed_sni_interface(iface: &str) -> bool {
    matches!(
        iface,
        IFACE_KDE_SNI_ITEM
            | IFACE_FDO_SNI_ITEM
            | IFACE_DBUSMENU
            | IFACE_DBUS_PROPERTIES
            | IFACE_DBUS_INTROSPECTABLE
    )
}

/// Classifies an inbound host-to-bunker D-Bus `METHOD_CALL` for the Wayland SNI bridge.
///
/// Only `org.kde.StatusNotifierItem`, `org.freedesktop.StatusNotifierItem`,
/// `com.canonical.dbusmenu`, `org.freedesktop.DBus.Properties`, and
/// `org.freedesktop.DBus.Introspectable` are allowed (plus `org.freedesktop.DBus.Peer.Ping`
/// answered locally). Frames with `unix_fds > 0` or any other interface (such as
/// `org.freedesktop.Application`, portals, or `systemd1`) are rejected with `DenyAccess`.
pub fn classify_sni_host_to_bunker_call(
    msg: &[u8],
    header: &DbusMessageHeader,
) -> SniHostToBunkerDecision {
    if header.unix_fds.unwrap_or(0) > 0 {
        return SniHostToBunkerDecision::DenyAccess;
    }
    if header.frame.msg_type != MSG_TYPE_METHOD_CALL {
        return SniHostToBunkerDecision::DenyAccess;
    }
    let Some(iface) = header.interface.as_deref() else {
        return SniHostToBunkerDecision::DenyAccess;
    };
    if iface == IFACE_DBUS_PEER && header.member.as_deref() == Some("Ping") {
        return SniHostToBunkerDecision::ReplyPing;
    }
    if !is_allowed_sni_interface(iface) {
        return SniHostToBunkerDecision::DenyAccess;
    }
    if iface == IFACE_DBUS_PROPERTIES {
        let sig = header.signature.as_deref();
        let target_iface = match (header.member.as_deref(), sig) {
            (Some("Get"), Some("ss")) | (Some("Set"), Some("ssv")) => {
                parse_two_strings_body_first(msg, header)
            }
            (Some("GetAll"), Some("s")) => parse_single_string_body(msg, header),
            _ => return SniHostToBunkerDecision::DenyAccess,
        };
        let Some(target) = target_iface else {
            return SniHostToBunkerDecision::DenyAccess;
        };
        if !matches!(
            target.as_str(),
            IFACE_KDE_SNI_ITEM | IFACE_FDO_SNI_ITEM | IFACE_DBUSMENU
        ) {
            return SniHostToBunkerDecision::DenyAccess;
        }
    }
    SniHostToBunkerDecision::Allow
}

/// Returns `true` if a bunker-to-host D-Bus signal is allowed through the Wayland SNI bridge.
///
/// Only `org.kde.StatusNotifierItem`, `org.freedesktop.StatusNotifierItem`,
/// `com.canonical.dbusmenu`, and `org.freedesktop.DBus.Properties.PropertiesChanged` signals
/// with zero attached Unix file descriptors are permitted.
pub fn is_allowed_sni_bunker_to_host_signal(msg: &[u8], header: &DbusMessageHeader) -> bool {
    if header.frame.msg_type != MSG_TYPE_SIGNAL || header.unix_fds.unwrap_or(0) > 0 {
        return false;
    }
    match header.interface.as_deref() {
        Some(IFACE_KDE_SNI_ITEM | IFACE_FDO_SNI_ITEM | IFACE_DBUSMENU) => true,
        Some(IFACE_DBUS_PROPERTIES) if header.member.as_deref() == Some("PropertiesChanged") => {
            if let Some(target) = parse_leading_string_body(msg, header) {
                matches!(
                    target.as_str(),
                    IFACE_KDE_SNI_ITEM | IFACE_FDO_SNI_ITEM | IFACE_DBUSMENU
                )
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Parses `(interface_name, property_name)` from a `Properties.Get` (`"ss"`) body.
pub fn parse_properties_get_body(
    msg: &[u8],
    header: &DbusMessageHeader,
) -> Option<(String, String)> {
    if header.signature.as_deref() != Some("ss") || msg.len() < header.frame.total_len {
        return None;
    }
    let mut cursor = header.frame.body_offset;
    let end = header.frame.total_len;
    let endian = header.frame.endianness;
    let iface = read_string_u32(msg, &mut cursor, end, endian).ok()?;
    let prop = read_string_u32(msg, &mut cursor, end, endian).ok()?;
    Some((iface, prop))
}

/// Parses `(name, old_owner, new_owner)` from a `NameOwnerChanged` (`"sss"`) signal body.
pub fn parse_name_owner_changed_body(
    msg: &[u8],
    header: &DbusMessageHeader,
) -> Option<(String, String, String)> {
    if header.signature.as_deref() != Some("sss") || msg.len() < header.frame.total_len {
        return None;
    }
    let mut cursor = header.frame.body_offset;
    let end = header.frame.total_len;
    let endian = header.frame.endianness;
    let name = read_string_u32(msg, &mut cursor, end, endian).ok()?;
    let old_owner = read_string_u32(msg, &mut cursor, end, endian).ok()?;
    let new_owner = read_string_u32(msg, &mut cursor, end, endian).ok()?;
    Some((name, old_owner, new_owner))
}

fn parse_two_strings_body_first(msg: &[u8], header: &DbusMessageHeader) -> Option<String> {
    if msg.len() < header.frame.total_len {
        return None;
    }
    let sig = header.signature.as_deref()?;
    if !sig.starts_with('s') {
        return None;
    }
    let mut cursor = header.frame.body_offset;
    read_string_u32(
        msg,
        &mut cursor,
        header.frame.total_len,
        header.frame.endianness,
    )
    .ok()
}

fn parse_leading_string_body(msg: &[u8], header: &DbusMessageHeader) -> Option<String> {
    parse_two_strings_body_first(msg, header)
}

/// Builds a little-endian empty `METHOD_RETURN` message (no body, no signature).
///
/// # Errors
///
/// Returns an error if `serial` is zero or message assembly fails.
pub fn build_empty_method_return(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    sender: Option<&str>,
) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    if let Some(snd) = sender {
        write_header_string_le(&mut fields, HEADER_FIELD_SENDER, "s", snd);
    }
    assemble_le_message(MSG_TYPE_METHOD_RETURN, 0, serial, &fields, &[])
}

/// Builds a synthetic `METHOD_RETURN` for `StatusNotifierWatcher`'s `Properties.Get`.
///
/// Supports:
/// - `IsStatusNotifierHostRegistered` -> variant `"b"` = `true`
/// - `ProtocolVersion` -> variant `"i"` = `0i32`
/// - `RegisteredStatusNotifierItems` -> variant `"as"` = `[]`
///
/// Returns `Ok(None)` if `property_name` is unknown.
///
/// # Errors
///
/// Returns an error if message assembly fails.
pub fn build_sni_watcher_property_get_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    property_name: &str,
) -> Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    match property_name {
        "IsStatusNotifierHostRegistered" => {
            write_signature_le(&mut body, "b");
            pad_to_4(&mut body);
            body.extend_from_slice(&1u32.to_le_bytes());
        }
        "ProtocolVersion" => {
            write_signature_le(&mut body, "i");
            pad_to_4(&mut body);
            body.extend_from_slice(&0i32.to_le_bytes());
        }
        "RegisteredStatusNotifierItems" => {
            write_signature_le(&mut body, "as");
            pad_to_4(&mut body);
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        _ => return Ok(None),
    }

    let mut fields = Vec::new();
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "v");

    assemble_le_message(MSG_TYPE_METHOD_RETURN, 0, serial, &fields, &body).map(Some)
}

/// Builds a synthetic `METHOD_RETURN` for `StatusNotifierWatcher`'s `Properties.GetAll` (`a{sv}`).
///
/// Contains:
/// - `IsStatusNotifierHostRegistered` = `true` (`b`)
/// - `ProtocolVersion` = `0i32` (`i`)
/// - `RegisteredStatusNotifierItems` = `[]` (`as`)
///
/// # Errors
///
/// Returns an error if message assembly fails.
pub fn build_sni_watcher_get_all_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> Result<Vec<u8>> {
    let mut dict = Vec::new();

    pad_to_8(&mut dict);
    write_string_u32_le(&mut dict, "IsStatusNotifierHostRegistered");
    write_signature_le(&mut dict, "b");
    pad_to_4(&mut dict);
    dict.extend_from_slice(&1u32.to_le_bytes());

    pad_to_8(&mut dict);
    write_string_u32_le(&mut dict, "ProtocolVersion");
    write_signature_le(&mut dict, "i");
    pad_to_4(&mut dict);
    dict.extend_from_slice(&0i32.to_le_bytes());

    pad_to_8(&mut dict);
    write_string_u32_le(&mut dict, "RegisteredStatusNotifierItems");
    write_signature_le(&mut dict, "as");
    pad_to_4(&mut dict);
    dict.extend_from_slice(&0u32.to_le_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    pad_to_8(&mut body);
    body.extend_from_slice(&dict);

    let mut fields = Vec::new();
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "a{sv}");

    assemble_le_message(MSG_TYPE_METHOD_RETURN, 0, serial, &fields, &body)
}

/// Introspection XML returned for `/StatusNotifierWatcher`.
pub const SNI_WATCHER_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.kde.StatusNotifierWatcher">
    <method name="RegisterStatusNotifierItem">
      <arg name="service" type="s" direction="in"/>
    </method>
    <method name="RegisterStatusNotifierHost">
      <arg name="service" type="s" direction="in"/>
    </method>
    <property name="RegisteredStatusNotifierItems" type="as" access="read"/>
    <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
    <property name="ProtocolVersion" type="i" access="read"/>
  </interface>
  <interface name="org.freedesktop.StatusNotifierWatcher">
    <method name="RegisterStatusNotifierItem">
      <arg name="service" type="s" direction="in"/>
    </method>
    <method name="RegisterStatusNotifierHost">
      <arg name="service" type="s" direction="in"/>
    </method>
    <property name="RegisteredStatusNotifierItems" type="as" access="read"/>
    <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
    <property name="ProtocolVersion" type="i" access="read"/>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
  </interface>
</node>
"#;

/// Builds a synthetic `METHOD_RETURN` for `org.freedesktop.DBus.Introspectable.Introspect`
/// on `/StatusNotifierWatcher`.
///
/// # Errors
///
/// Returns an error if message assembly fails.
pub fn build_sni_watcher_introspect_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    write_string_u32_le(&mut body, SNI_WATCHER_INTROSPECT_XML);

    let mut fields = Vec::new();
    write_header_u32_le(&mut fields, HEADER_FIELD_REPLY_SERIAL, reply_serial);
    if let Some(dest) = destination {
        write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", dest);
    }
    write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, "s");

    assemble_le_message(MSG_TYPE_METHOD_RETURN, 0, serial, &fields, &body)
}

/// Builds a little-endian `METHOD_CALL` with optional string/u32 body helpers used by the SNI bridge.
///
/// # Errors
///
/// Returns an error if `serial` is zero or the resulting message exceeds `MAX_DBUS_MSG_BYTES`.
pub fn build_method_call_le(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: Option<&str>,
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    write_header_string_le(&mut fields, HEADER_FIELD_PATH, "o", path);
    write_header_string_le(&mut fields, HEADER_FIELD_INTERFACE, "s", interface);
    write_header_string_le(&mut fields, HEADER_FIELD_MEMBER, "s", member);
    write_header_string_le(&mut fields, HEADER_FIELD_DESTINATION, "s", destination);
    if let Some(sig) = signature {
        write_header_signature_le(&mut fields, HEADER_FIELD_SIGNATURE, sig);
    }
    assemble_le_message(MSG_TYPE_METHOD_CALL, 0, serial, &fields, body)
}

/// Encodes a single D-Bus string (`"s"`) argument in little-endian wire format.
pub fn encode_single_string_body_le(s: &str) -> Vec<u8> {
    let mut body = Vec::new();
    write_string_u32_le(&mut body, s);
    body
}

/// Encodes a `RequestName` (`"su"`) body in little-endian wire format.
pub fn encode_request_name_body_le(name: &str, flags: u32) -> Vec<u8> {
    let mut body = Vec::new();
    write_string_u32_le(&mut body, name);
    pad_to_4(&mut body);
    body.extend_from_slice(&flags.to_le_bytes());
    body
}

fn sanitize_dbus_path_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn align_up(offset: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (offset + align - 1) & !(align - 1)
}

fn pad_to_8(buf: &mut Vec<u8>) {
    let rem = buf.len() % 8;
    if rem != 0 {
        buf.resize(buf.len() + (8 - rem), 0);
    }
}

fn pad_to_4(buf: &mut Vec<u8>) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
}

fn read_u32_raw(bytes: &[u8], endian: Endianness) -> u32 {
    let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match endian {
        Endianness::Little => u32::from_le_bytes(arr),
        Endianness::Big => u32::from_be_bytes(arr),
    }
}

fn read_u8(buf: &[u8], cursor: &mut usize, end: usize) -> Result<u8> {
    ensure!(*cursor < end, "unexpected end of D-Bus buffer reading u8");
    let val = buf[*cursor];
    *cursor += 1;
    Ok(val)
}

fn read_u32(buf: &[u8], cursor: &mut usize, end: usize, endian: Endianness) -> Result<u32> {
    let aligned = align_up(*cursor, 4);
    let next = aligned
        .checked_add(4)
        .ok_or_else(|| anyhow::anyhow!("u32 offset overflow"))?;
    ensure!(next <= end, "unexpected end of D-Bus buffer reading u32");
    let val = read_u32_raw(&buf[aligned..next], endian);
    *cursor = next;
    Ok(val)
}

fn read_signature(buf: &[u8], cursor: &mut usize, end: usize) -> Result<String> {
    let len = read_u8(buf, cursor, end)? as usize;
    let str_end = cursor
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("signature length overflow"))?;
    let nul_pos = str_end;
    let next = nul_pos
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("signature nul offset overflow"))?;
    ensure!(
        next <= end,
        "unexpected end of D-Bus buffer reading signature"
    );
    ensure!(buf[nul_pos] == 0, "D-Bus signature missing NUL terminator");
    let s = std::str::from_utf8(&buf[*cursor..str_end])
        .map_err(|e| anyhow::anyhow!("invalid UTF-8 in D-Bus signature: {e}"))?;
    *cursor = next;
    Ok(s.to_string())
}

fn read_string_u32(
    buf: &[u8],
    cursor: &mut usize,
    end: usize,
    endian: Endianness,
) -> Result<String> {
    let len = read_u32(buf, cursor, end, endian)? as usize;
    let str_end = cursor
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("string length overflow"))?;
    let nul_pos = str_end;
    let next = nul_pos
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("string nul offset overflow"))?;
    ensure!(next <= end, "unexpected end of D-Bus buffer reading string");
    ensure!(buf[nul_pos] == 0, "D-Bus string missing NUL terminator");
    let s = std::str::from_utf8(&buf[*cursor..str_end])
        .map_err(|e| anyhow::anyhow!("invalid UTF-8 in D-Bus string: {e}"))?;
    *cursor = next;
    Ok(s.to_string())
}

/// Skips scalar and string D-Bus variant values cleanly.
/// Returns `Ok(false)` if `sig` represents a complex container type.
fn skip_simple_variant(
    buf: &[u8],
    cursor: &mut usize,
    end: usize,
    endian: Endianness,
    sig: &str,
) -> Result<bool> {
    match sig {
        "y" => {
            let _ = read_u8(buf, cursor, end)?;
            Ok(true)
        }
        "n" | "q" => {
            let aligned = align_up(*cursor, 2);
            let next = aligned + 2;
            ensure!(next <= end, "truncated 16-bit variant");
            *cursor = next;
            Ok(true)
        }
        "b" | "i" | "u" | "h" => {
            let _ = read_u32(buf, cursor, end, endian)?;
            Ok(true)
        }
        "x" | "t" | "d" => {
            let aligned = align_up(*cursor, 8);
            let next = aligned + 8;
            ensure!(next <= end, "truncated 64-bit variant");
            *cursor = next;
            Ok(true)
        }
        "s" | "o" => {
            let _ = read_string_u32(buf, cursor, end, endian)?;
            Ok(true)
        }
        "g" => {
            let _ = read_signature(buf, cursor, end)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn write_u32_endian(buf: &mut Vec<u8>, val: u32, endian: Endianness) {
    pad_to_4(buf);
    match endian {
        Endianness::Little => buf.extend_from_slice(&val.to_le_bytes()),
        Endianness::Big => buf.extend_from_slice(&val.to_be_bytes()),
    }
}

fn write_string_u32_endian(buf: &mut Vec<u8>, s: &str, endian: Endianness) {
    write_u32_endian(buf, s.len() as u32, endian);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn write_string_u32_le(buf: &mut Vec<u8>, s: &str) {
    write_string_u32_endian(buf, s, Endianness::Little);
}

fn write_signature_le(buf: &mut Vec<u8>, sig: &str) {
    let len = sig.len() as u8;
    buf.push(len);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
}

fn write_header_string_endian(
    buf: &mut Vec<u8>,
    code: u8,
    sig: &str,
    val: &str,
    endian: Endianness,
) {
    pad_to_8(buf);
    buf.push(code);
    write_signature_le(buf, sig);
    write_string_u32_endian(buf, val, endian);
}

fn write_header_string_le(buf: &mut Vec<u8>, code: u8, sig: &str, val: &str) {
    write_header_string_endian(buf, code, sig, val, Endianness::Little);
}

fn write_header_u32_endian(buf: &mut Vec<u8>, code: u8, val: u32, endian: Endianness) {
    pad_to_8(buf);
    buf.push(code);
    write_signature_le(buf, "u");
    write_u32_endian(buf, val, endian);
}

fn write_header_u32_le(buf: &mut Vec<u8>, code: u8, val: u32) {
    write_header_u32_endian(buf, code, val, Endianness::Little);
}

fn write_header_signature_endian(buf: &mut Vec<u8>, code: u8, val: &str) {
    pad_to_8(buf);
    buf.push(code);
    write_signature_le(buf, "g");
    write_signature_le(buf, val);
}

fn write_header_signature_le(buf: &mut Vec<u8>, code: u8, val: &str) {
    write_header_signature_endian(buf, code, val);
}

fn assemble_message_endian(
    endian: Endianness,
    msg_type: u8,
    flags: u8,
    serial: u32,
    fields: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    ensure!(serial != 0, "D-Bus message serial must be non-zero");
    let fields_len = fields.len();
    let header_pad = (8 - (fields_len % 8)) % 8;
    let total_len = HEADER_FIXED_LEN
        .checked_add(fields_len)
        .and_then(|v| v.checked_add(header_pad))
        .and_then(|v| v.checked_add(body.len()))
        .ok_or_else(|| anyhow::anyhow!("D-Bus assembled message size overflow"))?;

    ensure!(
        total_len <= MAX_DBUS_MSG_BYTES,
        "assembled D-Bus message exceeds MAX_DBUS_MSG_BYTES ({total_len} > {MAX_DBUS_MSG_BYTES})"
    );

    let mut out = Vec::with_capacity(total_len);
    out.push(match endian {
        Endianness::Little => b'l',
        Endianness::Big => b'B',
    });
    out.push(msg_type);
    out.push(flags);
    out.push(1);
    let push_u32 = |buf: &mut Vec<u8>, v: u32| match endian {
        Endianness::Little => buf.extend_from_slice(&v.to_le_bytes()),
        Endianness::Big => buf.extend_from_slice(&v.to_be_bytes()),
    };
    push_u32(&mut out, body.len() as u32);
    push_u32(&mut out, serial);
    push_u32(&mut out, fields_len as u32);
    out.extend_from_slice(fields);
    out.resize(out.len() + header_pad, 0);
    out.extend_from_slice(body);
    Ok(out)
}

fn assemble_le_message(
    msg_type: u8,
    flags: u8,
    serial: u32,
    fields: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    assemble_message_endian(Endianness::Little, msg_type, flags, serial, fields, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_u32_endian(buf: &mut Vec<u8>, val: u32, endian: Endianness) {
        pad_to_4(buf);
        match endian {
            Endianness::Little => buf.extend_from_slice(&val.to_le_bytes()),
            Endianness::Big => buf.extend_from_slice(&val.to_be_bytes()),
        }
    }

    fn write_str_endian(buf: &mut Vec<u8>, s: &str, endian: Endianness) {
        write_u32_endian(buf, s.len() as u32, endian);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    struct TestMethodCall<'a> {
        endian: Endianness,
        serial: u32,
        path: Option<&'a str>,
        interface: Option<&'a str>,
        member: Option<&'a str>,
        destination: Option<&'a str>,
        sender: Option<&'a str>,
        signature: Option<&'a str>,
        body: &'a [u8],
    }

    fn build_method_call(args: TestMethodCall<'_>) -> Vec<u8> {
        let endian = args.endian;
        let mut fields = Vec::new();
        if let Some(p) = args.path {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_PATH);
            write_signature_le(&mut fields, "o");
            write_str_endian(&mut fields, p, endian);
        }
        if let Some(iface) = args.interface {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_INTERFACE);
            write_signature_le(&mut fields, "s");
            write_str_endian(&mut fields, iface, endian);
        }
        if let Some(m) = args.member {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_MEMBER);
            write_signature_le(&mut fields, "s");
            write_str_endian(&mut fields, m, endian);
        }
        if let Some(d) = args.destination {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_DESTINATION);
            write_signature_le(&mut fields, "s");
            write_str_endian(&mut fields, d, endian);
        }
        if let Some(s) = args.sender {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_SENDER);
            write_signature_le(&mut fields, "s");
            write_str_endian(&mut fields, s, endian);
        }
        if let Some(sig) = args.signature {
            pad_to_8(&mut fields);
            fields.push(HEADER_FIELD_SIGNATURE);
            write_signature_le(&mut fields, "g");
            write_signature_le(&mut fields, sig);
        }

        let header_pad = (8 - (fields.len() % 8)) % 8;
        let endian_byte = match endian {
            Endianness::Little => b'l',
            Endianness::Big => b'B',
        };
        let mut msg = vec![endian_byte, MSG_TYPE_METHOD_CALL, 0, 1];
        let push_u32 = |buf: &mut Vec<u8>, v: u32| match endian {
            Endianness::Little => buf.extend_from_slice(&v.to_le_bytes()),
            Endianness::Big => buf.extend_from_slice(&v.to_be_bytes()),
        };
        push_u32(&mut msg, args.body.len() as u32);
        push_u32(&mut msg, args.serial);
        push_u32(&mut msg, fields.len() as u32);
        msg.extend_from_slice(&fields);
        msg.resize(msg.len() + header_pad, 0);
        msg.extend_from_slice(args.body);
        msg
    }

    fn build_open_uri_body_bytes(
        endian: Endianness,
        parent_window: &str,
        uri: &str,
        include_complex_option: bool,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        write_str_endian(&mut body, parent_window, endian);
        write_str_endian(&mut body, uri, endian);

        let mut dict = Vec::new();

        // 1. Scalar bool option: "writable" -> true
        pad_to_8(&mut dict);
        write_str_endian(&mut dict, "writable", endian);
        write_signature_le(&mut dict, "b");
        write_u32_endian(&mut dict, 1, endian);

        // 2. activation_token -> "tok-wayland-123"
        pad_to_8(&mut dict);
        write_str_endian(&mut dict, "activation_token", endian);
        write_signature_le(&mut dict, "s");
        write_str_endian(&mut dict, "tok-wayland-123", endian);

        // 3. handle_token -> "handle_abc"
        pad_to_8(&mut dict);
        write_str_endian(&mut dict, "handle_token", endian);
        write_signature_le(&mut dict, "s");
        write_str_endian(&mut dict, "handle_abc", endian);

        // 4. Unknown complex variant option (e.g. a{ss}) to verify graceful stop
        if include_complex_option {
            pad_to_8(&mut dict);
            write_str_endian(&mut dict, "extra_map", endian);
            write_signature_le(&mut dict, "a{ss}");
            write_u32_endian(&mut dict, 0, endian);
        }

        write_u32_endian(&mut body, dict.len() as u32, endian);
        if !dict.is_empty() {
            pad_to_8(&mut body);
        }
        body.extend_from_slice(&dict);
        body
    }

    #[test]
    fn round_trip_le_and_be_headers() {
        for endian in [Endianness::Little, Endianness::Big] {
            let mut body = Vec::new();
            write_str_endian(&mut body, "org.example.App", endian);
            write_u32_endian(&mut body, 0, endian);

            let msg = build_method_call(TestMethodCall {
                endian,
                serial: 42,
                path: Some("/org/freedesktop/DBus"),
                interface: Some("org.freedesktop.DBus"),
                member: Some("RequestName"),
                destination: Some("org.freedesktop.DBus"),
                sender: Some(":1.99"),
                signature: Some("su"),
                body: &body,
            });

            let hdr = parse_message_header(&msg).expect("header should parse");
            assert_eq!(hdr.frame.endianness, endian);
            assert_eq!(hdr.frame.serial, 42);
            assert_eq!(hdr.frame.total_len, msg.len());
            assert_eq!(hdr.path.as_deref(), Some("/org/freedesktop/DBus"));
            assert_eq!(hdr.interface.as_deref(), Some("org.freedesktop.DBus"));
            assert_eq!(hdr.member.as_deref(), Some("RequestName"));
            assert_eq!(hdr.destination.as_deref(), Some("org.freedesktop.DBus"));
            assert_eq!(hdr.sender.as_deref(), Some(":1.99"));
            assert_eq!(hdr.signature.as_deref(), Some("su"));

            let req_name = parse_request_name_body(&msg, &hdr).expect("RequestName should parse");
            assert_eq!(req_name, "org.example.App");
        }
    }

    #[test]
    fn open_uri_parses_tokens_and_stops_on_complex_variant() {
        for endian in [Endianness::Little, Endianness::Big] {
            let body =
                build_open_uri_body_bytes(endian, "x11:0x1234", "https://example.com/a?b=1", true);
            let msg = build_method_call(TestMethodCall {
                endian,
                serial: 77,
                path: Some("/org/freedesktop/portal/desktop"),
                interface: Some("org.freedesktop.portal.OpenURI"),
                member: Some("OpenURI"),
                destination: Some("org.freedesktop.portal.Desktop"),
                sender: Some(":1.55"),
                signature: Some("ssa{sv}"),
                body: &body,
            });

            let hdr = parse_message_header(&msg).unwrap();
            let call = parse_open_uri_body(&msg, &hdr).unwrap();
            assert_eq!(call.parent_window, "x11:0x1234");
            assert_eq!(call.uri, "https://example.com/a?b=1");
            assert_eq!(call.activation_token.as_deref(), Some("tok-wayland-123"));
            assert_eq!(call.handle_token.as_deref(), Some("handle_abc"));
        }
    }

    #[test]
    fn http_and_https_uri_validation() {
        assert!(is_http_or_https_uri("http://example.com"));
        assert!(is_http_or_https_uri("HTTPS://Example.ORG/path?x=1#frag"));
        assert!(is_http_or_https_uri("http://127.0.0.1:8080"));
        assert!(!is_http_or_https_uri("http://"));
        assert!(!is_http_or_https_uri("https:///only-path"));
        assert!(!is_http_or_https_uri("https://?query=1"));
        assert!(!is_http_or_https_uri("tg://resolve?domain=bunker"));
        assert!(!is_http_or_https_uri("file:///etc/passwd"));
    }

    #[test]
    fn extract_uri_scheme_rfc3986_validation() {
        assert_eq!(
            extract_uri_scheme("https://example.com").as_deref(),
            Some("https")
        );
        assert_eq!(
            extract_uri_scheme("  HTTP://EXAMPLE.ORG  ").as_deref(),
            Some("http")
        );
        assert_eq!(
            extract_uri_scheme("tg://resolve?domain=test").as_deref(),
            Some("tg")
        );
        assert_eq!(
            extract_uri_scheme("MAILTO:user@example.com").as_deref(),
            Some("mailto")
        );
        assert_eq!(
            extract_uri_scheme("magnet:?xt=urn:btih:123").as_deref(),
            Some("magnet")
        );
        assert_eq!(
            extract_uri_scheme("file:///etc/passwd").as_deref(),
            Some("file")
        );
        assert_eq!(
            extract_uri_scheme("custom+v1.2-a:payload").as_deref(),
            Some("custom+v1.2-a")
        );

        assert_eq!(extract_uri_scheme("/a/b:c"), None);
        assert_eq!(extract_uri_scheme("./a:b"), None);
        assert_eq!(extract_uri_scheme("12:30.png"), None);
        assert_eq!(extract_uri_scheme(":leading-colon"), None);
        assert_eq!(extract_uri_scheme("no-scheme-here"), None);
    }

    #[test]
    fn classify_open_uri_http_vs_non_http_and_malformed() {
        let local = HashSet::new();

        let http_body =
            build_open_uri_body_bytes(Endianness::Little, "", "https://bunkerdesk.io", false);
        let http_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 10,
            path: Some("/org/freedesktop/portal/desktop"),
            interface: None,
            member: Some("OpenURI"),
            destination: Some("org.freedesktop.portal.Desktop"),
            sender: Some(":1.10"),
            signature: Some("ssa{sv}"),
            body: &http_body,
        });
        let http_hdr = parse_message_header(&http_msg).unwrap();
        assert_eq!(
            classify_client_message(&http_msg, &http_hdr, &local),
            SnapDbusDecision::InterceptOpenUri {
                uri: "https://bunkerdesk.io".to_string(),
                activation_token: Some("tok-wayland-123".to_string()),
                handle_token: Some("handle_abc".to_string()),
                reply_serial: 10,
            }
        );

        // Unique bus name destination (e.g., :1.42) with portal path & member
        let unique_dest_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 15,
            path: Some("/org/freedesktop/portal/desktop"),
            interface: None,
            member: Some("OpenURI"),
            destination: Some(":1.42"),
            sender: Some(":1.10"),
            signature: Some("ssa{sv}"),
            body: &http_body,
        });
        let unique_dest_hdr = parse_message_header(&unique_dest_msg).unwrap();
        assert_eq!(
            classify_client_message(&unique_dest_msg, &unique_dest_hdr, &local),
            SnapDbusDecision::InterceptOpenUri {
                uri: "https://bunkerdesk.io".to_string(),
                activation_token: Some("tok-wayland-123".to_string()),
                handle_token: Some("handle_abc".to_string()),
                reply_serial: 15,
            }
        );

        for (non_http, expected_scheme) in [
            ("tg://resolve?domain=test", "tg"),
            ("mailto:user@example.com", "mailto"),
            ("magnet:?xt=urn:btih:deadbeef", "magnet"),
            ("file:///home/user/doc.pdf", "file"),
            ("https:///bad", "https"),
        ] {
            let body = build_open_uri_body_bytes(Endianness::Little, "", non_http, false);
            let msg = build_method_call(TestMethodCall {
                endian: Endianness::Little,
                serial: 11,
                path: Some("/org/freedesktop/portal/desktop"),
                interface: Some("org.freedesktop.portal.OpenURI"),
                member: Some("OpenURI"),
                destination: Some(":1.42"),
                sender: Some(":1.10"),
                signature: Some("ssa{sv}"),
                body: &body,
            });
            let hdr = parse_message_header(&msg).unwrap();
            assert_eq!(
                classify_client_message(&msg, &hdr, &local),
                SnapDbusDecision::BlockOpenUri {
                    scheme: expected_scheme.to_string(),
                    handle_token: Some("handle_abc".to_string()),
                    malformed: false,
                    reply_serial: 11,
                }
            );
        }

        // Malformed OpenURI body (wrong signature) -> BlockOpenUri { scheme: "malformed", malformed: true }
        let malformed_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 12,
            path: Some("/org/freedesktop/portal/desktop"),
            interface: Some("org.freedesktop.portal.OpenURI"),
            member: Some("OpenURI"),
            destination: Some("org.freedesktop.portal.Desktop"),
            sender: Some(":1.10"),
            signature: Some("s"),
            body: &[],
        });
        let malformed_hdr = parse_message_header(&malformed_msg).unwrap();
        assert_eq!(
            classify_client_message(&malformed_msg, &malformed_hdr, &local),
            SnapDbusDecision::BlockOpenUri {
                scheme: "malformed".to_string(),
                handle_token: None,
                malformed: true,
                reply_serial: 12,
            }
        );
    }

    #[test]
    fn classify_browser_block_vs_local_owned_and_systemd_forward() {
        let mut local = HashSet::new();
        local.insert("org.mozilla.firefox.Profile1".to_string());

        let blocked_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 20,
            path: Some("/org/mozilla/firefox"),
            interface: Some("org.freedesktop.Application"),
            member: Some("Open"),
            destination: Some("org.mozilla.firefox"),
            sender: Some(":1.20"),
            signature: None,
            body: &[],
        });
        let blocked_hdr = parse_message_header(&blocked_msg).unwrap();
        assert_eq!(
            classify_client_message(&blocked_msg, &blocked_hdr, &local),
            SnapDbusDecision::BlockCrossBunkerBrowser {
                destination: "org.mozilla.firefox".to_string(),
                reply_serial: 20,
            }
        );

        let local_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 21,
            path: Some("/org/mozilla/firefox"),
            interface: Some("org.freedesktop.Application"),
            member: Some("Open"),
            destination: Some("org.mozilla.firefox.Profile1"),
            sender: Some(":1.20"),
            signature: None,
            body: &[],
        });
        let local_hdr = parse_message_header(&local_msg).unwrap();
        assert_eq!(
            classify_client_message(&local_msg, &local_hdr, &local),
            SnapDbusDecision::Forward
        );

        let systemd_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 22,
            path: Some("/org/freedesktop/systemd1"),
            interface: Some("org.freedesktop.systemd1.Manager"),
            member: Some("ListUnits"),
            destination: Some("org.freedesktop.systemd1"),
            sender: Some(":1.20"),
            signature: None,
            body: &[],
        });
        let systemd_hdr = parse_message_header(&systemd_msg).unwrap();
        assert_eq!(
            classify_client_message(&systemd_msg, &systemd_hdr, &local),
            SnapDbusDecision::Forward
        );
    }

    #[test]
    fn synthetic_replies_reparse_cleanly() {
        let req_path = build_portal_request_path(":1.42", Some("tok-1.2"), 9);
        assert_eq!(
            req_path,
            "/org/freedesktop/portal/desktop/request/1_42/tok_1_2"
        );

        let fallback_path = build_portal_request_path(":1.42", None, 9);
        assert_eq!(
            fallback_path,
            "/org/freedesktop/portal/desktop/request/1_42/bunker_9"
        );

        let reply = build_open_uri_reply(100, 10, Some(":1.42"), &req_path).unwrap();
        let reply_hdr = parse_message_header(&reply).unwrap();
        assert_eq!(reply_hdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply_hdr.reply_serial, Some(10));
        assert_eq!(reply_hdr.destination.as_deref(), Some(":1.42"));
        assert_eq!(reply_hdr.signature.as_deref(), Some("o"));
        let mut cursor = reply_hdr.frame.body_offset;
        let parsed_path = read_string_u32(
            &reply,
            &mut cursor,
            reply_hdr.frame.total_len,
            Endianness::Little,
        )
        .unwrap();
        assert_eq!(parsed_path, req_path);

        let sig = build_portal_response_signal(101, Some(":1.42"), &req_path, 0).unwrap();
        let sig_hdr = parse_message_header(&sig).unwrap();
        assert_eq!(sig_hdr.frame.msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(sig_hdr.path.as_deref(), Some(req_path.as_str()));
        assert_eq!(
            sig_hdr.interface.as_deref(),
            Some("org.freedesktop.portal.Request")
        );
        assert_eq!(sig_hdr.member.as_deref(), Some("Response"));
        assert_eq!(sig_hdr.signature.as_deref(), Some("ua{sv}"));

        let err = build_dbus_error_reply(
            102,
            20,
            Some(":1.42"),
            "org.freedesktop.DBus.Error.AccessDenied",
            "Cross-bunker browser D-Bus call blocked",
        )
        .unwrap();
        let err_hdr = parse_message_header(&err).unwrap();
        assert_eq!(err_hdr.frame.msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            err_hdr.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
        assert_eq!(err_hdr.reply_serial, Some(20));
        assert_eq!(err_hdr.signature.as_deref(), Some("s"));
    }

    #[test]
    fn oversized_and_malformed_messages_are_rejected() {
        // Invalid endianness
        let mut bad_endian = [b'x', 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_sizes(&bad_endian).is_err());

        // Unsupported protocol version
        bad_endian[0] = b'l';
        bad_endian[3] = 2;
        assert!(parse_frame_sizes(&bad_endian).is_err());

        // Oversized body (> 16 MiB)
        let mut oversized = [b'l', 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let too_big = (MAX_DBUS_MSG_BYTES as u32).to_le_bytes();
        oversized[4..8].copy_from_slice(&too_big);
        assert!(parse_frame_sizes(&oversized).is_err());

        // Truncated header
        assert!(parse_message_header(&[b'l', 1, 0, 1]).is_err());

        // Missing NUL terminator in string body
        let bad_body = [1u8, 0, 0, 0, b'a', b'x']; // len=1, 'a', non-NUL 'x'
        let bad_msg = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 5,
            path: None,
            interface: None,
            member: Some("RequestName"),
            destination: Some("org.freedesktop.DBus"),
            sender: None,
            signature: Some("su"),
            body: &bad_body,
        });
        let hdr = parse_message_header(&bad_msg).unwrap();
        assert!(parse_request_name_body(&bad_msg, &hdr).is_err());
    }

    #[test]
    fn rewrite_header_preserves_endian_body_and_strips_sender_and_fds() {
        for endian in [Endianness::Little, Endianness::Big] {
            // Raw opaque body bytes to prove body slice is never re-encoded.
            let raw_body = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
            let mut fields = Vec::new();
            write_header_string_endian(
                &mut fields,
                HEADER_FIELD_PATH,
                "o",
                "/StatusNotifierItem",
                endian,
            );
            write_header_string_endian(
                &mut fields,
                HEADER_FIELD_INTERFACE,
                "s",
                IFACE_KDE_SNI_ITEM,
                endian,
            );
            write_header_string_endian(&mut fields, HEADER_FIELD_MEMBER, "s", "Activate", endian);
            write_header_string_endian(
                &mut fields,
                HEADER_FIELD_DESTINATION,
                "s",
                "org.kde.StatusNotifierItem-123-1",
                endian,
            );
            write_header_string_endian(&mut fields, HEADER_FIELD_SENDER, "s", ":1.999", endian);
            write_header_u32_endian(&mut fields, HEADER_FIELD_UNIX_FDS, 2, endian);
            write_header_signature_endian(&mut fields, HEADER_FIELD_SIGNATURE, "ii");

            let orig =
                assemble_message_endian(endian, MSG_TYPE_METHOD_CALL, 0, 7, &fields, &raw_body)
                    .unwrap();
            let orig_hdr = parse_message_header(&orig).unwrap();

            let rewritten = rewrite_dbus_frame_header(
                &orig,
                &orig_hdr,
                DbusHeaderRewrite {
                    serial: 55,
                    path: Some("/org/ayatana/NotificationItem/app"),
                    reply_serial: Some(99),
                    destination: Some(":1.42"),
                },
            )
            .unwrap();
            let new_hdr = parse_message_header(&rewritten).unwrap();
            assert_eq!(new_hdr.frame.endianness, endian);
            assert_eq!(new_hdr.frame.msg_type, MSG_TYPE_METHOD_CALL);
            assert_eq!(
                new_hdr.frame.flags & DBUS_FLAG_NO_AUTO_START,
                DBUS_FLAG_NO_AUTO_START
            );
            assert_eq!(new_hdr.frame.serial, 55);
            assert_eq!(
                new_hdr.path.as_deref(),
                Some("/org/ayatana/NotificationItem/app")
            );
            assert_eq!(new_hdr.interface.as_deref(), Some(IFACE_KDE_SNI_ITEM));
            assert_eq!(new_hdr.member.as_deref(), Some("Activate"));
            assert_eq!(new_hdr.reply_serial, Some(99));
            assert_eq!(new_hdr.destination.as_deref(), Some(":1.42"));
            assert_eq!(new_hdr.sender, None);
            assert_eq!(new_hdr.unix_fds, None);
            assert_eq!(new_hdr.frame.body_offset % 8, 0);
            assert_eq!(
                &rewritten[new_hdr.frame.body_offset..new_hdr.frame.total_len],
                raw_body.as_slice()
            );
        }

        // SIGNAL must NOT have NO_AUTO_START forced.
        let mut sig_fields = Vec::new();
        write_header_string_le(&mut sig_fields, HEADER_FIELD_PATH, "o", "/app/item");
        write_header_string_le(
            &mut sig_fields,
            HEADER_FIELD_INTERFACE,
            "s",
            IFACE_KDE_SNI_ITEM,
        );
        write_header_string_le(&mut sig_fields, HEADER_FIELD_MEMBER, "s", "NewIcon");
        write_header_string_le(&mut sig_fields, HEADER_FIELD_SENDER, "s", ":1.5");
        let sig = assemble_le_message(MSG_TYPE_SIGNAL, 0, 1, &sig_fields, &[]).unwrap();
        let sig_hdr = parse_message_header(&sig).unwrap();
        let rewritten_sig = rewrite_dbus_frame_header(
            &sig,
            &sig_hdr,
            DbusHeaderRewrite {
                serial: 9,
                path: Some(SNI_ITEM_PATH),
                ..Default::default()
            },
        )
        .unwrap();
        let new_sig_hdr = parse_message_header(&rewritten_sig).unwrap();
        assert_eq!(new_sig_hdr.frame.flags, 0);
        assert_eq!(new_sig_hdr.sender, None);
        assert_eq!(new_sig_hdr.path.as_deref(), Some(SNI_ITEM_PATH));
    }

    #[test]
    fn sni_watcher_synthetic_replies_parse_cleanly() {
        let host_reg = build_sni_watcher_property_get_reply(
            1,
            10,
            Some(":1.5"),
            "IsStatusNotifierHostRegistered",
        )
        .unwrap()
        .unwrap();
        let hdr = parse_message_header(&host_reg).unwrap();
        assert_eq!(hdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(hdr.reply_serial, Some(10));
        assert_eq!(hdr.signature.as_deref(), Some("v"));
        let mut cur = hdr.frame.body_offset;
        assert_eq!(
            read_signature(&host_reg, &mut cur, hdr.frame.total_len).unwrap(),
            "b"
        );
        assert_eq!(
            read_u32(&host_reg, &mut cur, hdr.frame.total_len, Endianness::Little).unwrap(),
            1
        );

        let proto = build_sni_watcher_property_get_reply(2, 11, Some(":1.5"), "ProtocolVersion")
            .unwrap()
            .unwrap();
        let phdr = parse_message_header(&proto).unwrap();
        let mut pcur = phdr.frame.body_offset;
        assert_eq!(
            read_signature(&proto, &mut pcur, phdr.frame.total_len).unwrap(),
            "i"
        );
        assert_eq!(
            read_u32(&proto, &mut pcur, phdr.frame.total_len, Endianness::Little).unwrap() as i32,
            0
        );

        let items = build_sni_watcher_property_get_reply(
            3,
            12,
            Some(":1.5"),
            "RegisteredStatusNotifierItems",
        )
        .unwrap()
        .unwrap();
        let ihdr = parse_message_header(&items).unwrap();
        let mut icur = ihdr.frame.body_offset;
        assert_eq!(
            read_signature(&items, &mut icur, ihdr.frame.total_len).unwrap(),
            "as"
        );
        assert_eq!(
            read_u32(&items, &mut icur, ihdr.frame.total_len, Endianness::Little).unwrap(),
            0
        );

        assert!(
            build_sni_watcher_property_get_reply(4, 13, Some(":1.5"), "NoSuchProp")
                .unwrap()
                .is_none()
        );

        let get_all = build_sni_watcher_get_all_reply(5, 14, Some(":1.5")).unwrap();
        let ghdr = parse_message_header(&get_all).unwrap();
        assert_eq!(ghdr.signature.as_deref(), Some("a{sv}"));
        assert_eq!(ghdr.reply_serial, Some(14));

        let introspect = build_sni_watcher_introspect_reply(6, 15, Some(":1.5")).unwrap();
        let xhdr = parse_message_header(&introspect).unwrap();
        assert_eq!(xhdr.signature.as_deref(), Some("s"));
        let xml = parse_single_string_body(&introspect, &xhdr).unwrap();
        assert!(xml.contains("org.kde.StatusNotifierWatcher"));
        assert!(xml.contains("org.freedesktop.StatusNotifierWatcher"));

        let empty = build_empty_method_return(7, 16, Some(":1.5"), None).unwrap();
        let ehdr = parse_message_header(&empty).unwrap();
        assert_eq!(ehdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(ehdr.frame.body_len, 0);
        assert_eq!(ehdr.reply_serial, Some(16));
    }

    #[test]
    fn sni_host_to_bunker_and_signal_filters() {
        for iface in [
            IFACE_KDE_SNI_ITEM,
            IFACE_FDO_SNI_ITEM,
            IFACE_DBUSMENU,
            IFACE_DBUS_INTROSPECTABLE,
        ] {
            let msg = build_method_call(TestMethodCall {
                endian: Endianness::Little,
                serial: 1,
                path: Some(SNI_ITEM_PATH),
                interface: Some(iface),
                member: Some("Activate"),
                destination: Some("org.kde.StatusNotifierItem-1-1"),
                sender: Some(":1.2"),
                signature: None,
                body: &[],
            });
            let hdr = parse_message_header(&msg).unwrap();
            assert_eq!(
                classify_sni_host_to_bunker_call(&msg, &hdr),
                SniHostToBunkerDecision::Allow,
                "iface={iface}"
            );
        }

        // Properties.Get on allowed SNI interface -> Allow; on Application -> DenyAccess.
        let mut ok_prop_body = Vec::new();
        write_string_u32_le(&mut ok_prop_body, IFACE_KDE_SNI_ITEM);
        write_string_u32_le(&mut ok_prop_body, "IconPixmap");
        let ok_prop = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 2,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("Get"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("ss"),
            body: &ok_prop_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(&ok_prop, &parse_message_header(&ok_prop).unwrap()),
            SniHostToBunkerDecision::Allow
        );

        let mut bad_prop_body = Vec::new();
        write_string_u32_le(&mut bad_prop_body, "org.freedesktop.Application");
        write_string_u32_le(&mut bad_prop_body, "Busy");
        let bad_prop = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 3,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("Get"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("ss"),
            body: &bad_prop_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(&bad_prop, &parse_message_header(&bad_prop).unwrap()),
            SniHostToBunkerDecision::DenyAccess
        );

        // Properties.GetAll("") -> DenyAccess (fail-closed)
        let mut empty_get_all_body = Vec::new();
        write_string_u32_le(&mut empty_get_all_body, "");
        let empty_get_all = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 31,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("GetAll"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("s"),
            body: &empty_get_all_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(
                &empty_get_all,
                &parse_message_header(&empty_get_all).unwrap()
            ),
            SniHostToBunkerDecision::DenyAccess
        );

        // Properties.GetAll on allowed SNI interface -> Allow
        let mut ok_get_all_body = Vec::new();
        write_string_u32_le(&mut ok_get_all_body, IFACE_DBUSMENU);
        let ok_get_all = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 32,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("GetAll"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("s"),
            body: &ok_get_all_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(
                &ok_get_all,
                &parse_message_header(&ok_get_all).unwrap()
            ),
            SniHostToBunkerDecision::Allow
        );

        // Unknown Properties method -> DenyAccess
        let unknown_prop = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 33,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("ResetAll"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("s"),
            body: &ok_get_all_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(
                &unknown_prop,
                &parse_message_header(&unknown_prop).unwrap()
            ),
            SniHostToBunkerDecision::DenyAccess
        );

        // Properties.Get with wrong signature -> DenyAccess
        let bad_sig_prop = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 34,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PROPERTIES),
            member: Some("Get"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: Some("s"),
            body: &ok_get_all_body,
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(
                &bad_sig_prop,
                &parse_message_header(&bad_sig_prop).unwrap()
            ),
            SniHostToBunkerDecision::DenyAccess
        );

        // Peer.Ping -> ReplyPing
        let ping = build_method_call(TestMethodCall {
            endian: Endianness::Little,
            serial: 4,
            path: Some(SNI_ITEM_PATH),
            interface: Some(IFACE_DBUS_PEER),
            member: Some("Ping"),
            destination: Some(":1.3"),
            sender: Some(":1.2"),
            signature: None,
            body: &[],
        });
        assert_eq!(
            classify_sni_host_to_bunker_call(&ping, &parse_message_header(&ping).unwrap()),
            SniHostToBunkerDecision::ReplyPing
        );

        // Blocked interfaces: Application, portal, systemd1
        for bad_iface in [
            "org.freedesktop.Application",
            "org.freedesktop.portal.OpenURI",
            "org.freedesktop.systemd1.Manager",
        ] {
            let msg = build_method_call(TestMethodCall {
                endian: Endianness::Little,
                serial: 5,
                path: Some("/"),
                interface: Some(bad_iface),
                member: Some("Open"),
                destination: Some(":1.3"),
                sender: Some(":1.2"),
                signature: None,
                body: &[],
            });
            assert_eq!(
                classify_sni_host_to_bunker_call(&msg, &parse_message_header(&msg).unwrap()),
                SniHostToBunkerDecision::DenyAccess,
                "bad_iface={bad_iface}"
            );
        }

        // unix_fds > 0 -> DenyAccess even on allowed interface
        let mut fd_fields = Vec::new();
        write_header_string_le(&mut fd_fields, HEADER_FIELD_PATH, "o", SNI_ITEM_PATH);
        write_header_string_le(
            &mut fd_fields,
            HEADER_FIELD_INTERFACE,
            "s",
            IFACE_KDE_SNI_ITEM,
        );
        write_header_string_le(&mut fd_fields, HEADER_FIELD_MEMBER, "s", "Activate");
        write_header_u32_le(&mut fd_fields, HEADER_FIELD_UNIX_FDS, 1);
        let fd_call = assemble_le_message(MSG_TYPE_METHOD_CALL, 0, 6, &fd_fields, &[]).unwrap();
        assert_eq!(
            classify_sni_host_to_bunker_call(&fd_call, &parse_message_header(&fd_call).unwrap()),
            SniHostToBunkerDecision::DenyAccess
        );

        // Signals: SNI, dbusmenu, PropertiesChanged(SNI) allowed; PropertiesChanged(App) & unix_fds > 0 denied.
        let mut sni_sig_fields = Vec::new();
        write_header_string_le(&mut sni_sig_fields, HEADER_FIELD_PATH, "o", SNI_ITEM_PATH);
        write_header_string_le(
            &mut sni_sig_fields,
            HEADER_FIELD_INTERFACE,
            "s",
            IFACE_KDE_SNI_ITEM,
        );
        write_header_string_le(&mut sni_sig_fields, HEADER_FIELD_MEMBER, "s", "NewIcon");
        let sni_sig = assemble_le_message(MSG_TYPE_SIGNAL, 0, 7, &sni_sig_fields, &[]).unwrap();
        assert!(is_allowed_sni_bunker_to_host_signal(
            &sni_sig,
            &parse_message_header(&sni_sig).unwrap()
        ));

        let mut pc_ok_body = Vec::new();
        write_string_u32_le(&mut pc_ok_body, IFACE_DBUSMENU);
        pad_to_4(&mut pc_ok_body);
        pc_ok_body.extend_from_slice(&0u32.to_le_bytes()); // a{sv}
        pc_ok_body.extend_from_slice(&0u32.to_le_bytes()); // as
        let mut pc_fields = Vec::new();
        write_header_string_le(&mut pc_fields, HEADER_FIELD_PATH, "o", "/MenuBar");
        write_header_string_le(
            &mut pc_fields,
            HEADER_FIELD_INTERFACE,
            "s",
            IFACE_DBUS_PROPERTIES,
        );
        write_header_string_le(
            &mut pc_fields,
            HEADER_FIELD_MEMBER,
            "s",
            "PropertiesChanged",
        );
        write_header_signature_le(&mut pc_fields, HEADER_FIELD_SIGNATURE, "sa{sv}as");
        let pc_ok = assemble_le_message(MSG_TYPE_SIGNAL, 0, 8, &pc_fields, &pc_ok_body).unwrap();
        assert!(is_allowed_sni_bunker_to_host_signal(
            &pc_ok,
            &parse_message_header(&pc_ok).unwrap()
        ));

        let mut pc_bad_body = Vec::new();
        write_string_u32_le(&mut pc_bad_body, "org.freedesktop.Application");
        pad_to_4(&mut pc_bad_body);
        pc_bad_body.extend_from_slice(&0u32.to_le_bytes());
        pc_bad_body.extend_from_slice(&0u32.to_le_bytes());
        let pc_bad = assemble_le_message(MSG_TYPE_SIGNAL, 0, 9, &pc_fields, &pc_bad_body).unwrap();
        assert!(!is_allowed_sni_bunker_to_host_signal(
            &pc_bad,
            &parse_message_header(&pc_bad).unwrap()
        ));

        let mut sig_fd_fields = sni_sig_fields.clone();
        write_header_u32_le(&mut sig_fd_fields, HEADER_FIELD_UNIX_FDS, 1);
        let sig_fd = assemble_le_message(MSG_TYPE_SIGNAL, 0, 10, &sig_fd_fields, &[]).unwrap();
        assert!(!is_allowed_sni_bunker_to_host_signal(
            &sig_fd,
            &parse_message_header(&sig_fd).unwrap()
        ));
    }
}
