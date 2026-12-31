use chrono::{DateTime, Utc};
use mail2rust_core::models::{EmailAddress, EmailMessage, Importance, MessageFlags};
use mail2rust_sync::SyncCheckpoint;
use native_tls::TlsConnector;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use tracing::info;

pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Represents errors encountered during JMAP protocol interactions.
#[derive(Debug)]
pub enum JmapError {
    HttpError(u16, String),
    SessionError(String),
    ProtocolError(String),
    NetworkError(String),
}

impl fmt::Display for JmapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JmapError::HttpError(code, body) => write!(f, "JMAP HTTP Error {}: {}", code, body),
            JmapError::SessionError(msg) => write!(f, "JMAP Session Error: {}", msg),
            JmapError::ProtocolError(msg) => write!(f, "JMAP Protocol Error: {}", msg),
            JmapError::NetworkError(msg) => write!(f, "JMAP Network Error: {}", msg),
        }
    }
}

impl std::error::Error for JmapError {}

/// JMAP Session Resource (RFC 8620 Section 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapSession {
    #[serde(rename = "apiUrl")]
    pub api_url: String,
    #[serde(rename = "downloadUrl")]
    pub download_url: Option<String>,
    #[serde(rename = "uploadUrl")]
    pub upload_url: Option<String>,
    #[serde(rename = "primaryAccounts", default)]
    pub primary_accounts: HashMap<String, String>,
    #[serde(default)]
    pub accounts: HashMap<String, JmapAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapAccount {
    pub name: String,
    #[serde(rename = "isPersonal", default)]
    pub is_personal: bool,
}

/// JMAP Mailbox representation (RFC 8621 Section 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapMailbox {
    pub id: String,
    pub name: String,
    #[serde(rename = "parentId")]
    pub parent_id: Option<String>,
    pub role: Option<String>,
    #[serde(rename = "totalEmails", default)]
    pub total_emails: usize,
    #[serde(rename = "unreadEmails", default)]
    pub unread_emails: usize,
}

/// JMAP Email item (RFC 8621 Section 4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapEmailItem {
    pub id: String,
    #[serde(rename = "blobId")]
    pub blob_id: Option<String>,
    #[serde(rename = "threadId")]
    pub thread_id: Option<String>,
    #[serde(rename = "mailboxIds", default)]
    pub mailbox_ids: HashMap<String, bool>,
    #[serde(default)]
    pub keywords: HashMap<String, bool>,
    pub size: Option<usize>,
    #[serde(rename = "receivedAt")]
    pub received_at: Option<String>,
    #[serde(rename = "messageId")]
    pub message_id: Option<Vec<String>>,
    pub subject: Option<String>,
    pub from: Option<Vec<JmapEmailAddress>>,
    pub to: Option<Vec<JmapEmailAddress>>,
    pub cc: Option<Vec<JmapEmailAddress>>,
    #[serde(rename = "textBody")]
    pub text_body: Option<Vec<JmapBodyPart>>,
    #[serde(rename = "htmlBody")]
    pub html_body: Option<Vec<JmapBodyPart>>,
    #[serde(rename = "bodyValues", default)]
    pub body_values: HashMap<String, JmapBodyValue>,
    pub attachments: Option<Vec<JmapAttachmentPart>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapEmailAddress {
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapBodyPart {
    #[serde(rename = "partId")]
    pub part_id: Option<String>,
    #[serde(rename = "blobId")]
    pub blob_id: Option<String>,
    pub size: Option<usize>,
    #[serde(rename = "type")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapBodyValue {
    pub value: String,
    #[serde(rename = "isEncodingProblem", default)]
    pub is_encoding_problem: bool,
    #[serde(rename = "isTruncated", default)]
    pub is_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JmapAttachmentPart {
    #[serde(rename = "partId")]
    pub part_id: Option<String>,
    #[serde(rename = "blobId")]
    pub blob_id: Option<String>,
    pub size: Option<usize>,
    #[serde(rename = "type")]
    pub mime_type: Option<String>,
    pub name: Option<String>,
}

/// Maximum HTTP response payload accepted by the JMAP client (64 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Pure-Rust client for the modern IETF JSON Meta Application Protocol (JMAP, RFC 8620 / 8621).
pub struct JmapClient {
    pub session_url: String,
    pub token: String,
    session: Option<JmapSession>,
    account_id: Option<String>,
}

impl fmt::Debug for JmapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapClient")
            .field("session_url", &self.session_url)
            .field("token", &"<REDACTED>")
            .field("session", &self.session)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl JmapClient {
    /// Create a new JMAP client with a target session URL and Bearer API token.
    pub fn new(session_url: &str, token: &str) -> Self {
        Self {
            session_url: session_url.to_string(),
            token: token.to_string(),
            session: None,
            account_id: None,
        }
    }

    /// Fastmail standard session entry point.
    pub fn fastmail(token: &str) -> Self {
        Self::new("https://api.fastmail.com/jmap/session", token)
    }

    /// Connect and discover the JMAP session object and primary mail account.
    pub fn connect(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        info!(session_url = %self.session_url, "Discovering JMAP Session");
        let session_target = parse_and_validate_http_request("GET", &self.session_url, Some(&self.token))
            .map_err(|e| JmapError::SessionError(format!("Invalid JMAP session URL: {}", e)))?;

        let (status, body) = http_request("GET", &self.session_url, Some(&self.token), None)
            .map_err(|e| JmapError::NetworkError(e.to_string()))?;

        if status != 200 {
            return Err(JmapError::HttpError(status, body).into());
        }

        let session: JmapSession = serde_json::from_str(&body)
            .map_err(|e| JmapError::SessionError(format!("Failed to parse session JSON: {} (Body: {})", e, body)))?;

        // Validate discovered apiUrl against the session URL (forbid https->http downgrade & cross-origin redirects).
        let api_target = parse_and_validate_http_request("POST", &session.api_url, Some(&self.token))
            .map_err(|e| JmapError::SessionError(format!("Invalid apiUrl in JMAP session: {}", e)))?;
        validate_session_api_target(&session_target, &api_target).map_err(JmapError::SessionError)?;

        // Resolve primary mail account id
        let primary_id = session
            .primary_accounts
            .get("urn:ietf:params:jmap:mail")
            .cloned()
            .or_else(|| session.accounts.keys().next().cloned())
            .ok_or_else(|| JmapError::SessionError("No mail-capable JMAP account found in session".to_string()))?;

        info!(account_id = %primary_id, api_url = %session.api_url, "JMAP Session established");
        self.account_id = Some(primary_id);
        self.session = Some(session);
        Ok(())
    }

    /// Primary account identifier resolved from the session.
    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    /// Discovered session metadata.
    pub fn session(&self) -> Option<&JmapSession> {
        self.session.as_ref()
    }

    /// Retrieve all accessible mailboxes for the primary account.
    pub fn list_mailboxes(&self) -> Result<Vec<JmapMailbox>, Box<dyn std::error::Error>> {
        let session = self.session.as_ref().ok_or("JMAP session not connected")?;
        let account_id = self.account_id.as_deref().ok_or("No account ID selected")?;

        let request_payload = serde_json::json!({
            "using": [
                "urn:ietf:params:jmap:core",
                "urn:ietf:params:jmap:mail"
            ],
            "methodCalls": [
                [
                    "Mailbox/get",
                    {
                        "accountId": account_id,
                        "ids": null
                    },
                    "m0"
                ]
            ]
        });

        let (status, body) = http_request(
            "POST",
            &session.api_url,
            Some(&self.token),
            Some(&request_payload.to_string()),
        )
        .map_err(|e| JmapError::NetworkError(e.to_string()))?;

        if status != 200 {
            return Err(JmapError::HttpError(status, body).into());
        }

        let parsed: serde_json::Value = serde_json::from_str(&body)?;
        let mut mailboxes = Vec::new();

        if let Some(responses) = parsed.get("methodResponses").and_then(|r| r.as_array()) {
            for resp in responses {
                if let Some(arr) = resp.as_array()
                    && arr.first().and_then(|v| v.as_str()) == Some("Mailbox/get")
                    && let Some(list) = arr.get(1).and_then(|args| args.get("list")).and_then(|l| l.as_array())
                {
                    for mb_val in list {
                        if let Ok(mb) = serde_json::from_value::<JmapMailbox>(mb_val.clone()) {
                            mailboxes.push(mb);
                        }
                    }
                }
            }
        }

        Ok(mailboxes)
    }

    /// Query email IDs within a specific mailbox.
    pub fn query_emails(
        &self,
        mailbox_id: &str,
        limit: usize,
        position: usize,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let session = self.session.as_ref().ok_or("JMAP session not connected")?;
        let account_id = self.account_id.as_deref().ok_or("No account ID selected")?;

        let request_payload = serde_json::json!({
            "using": [
                "urn:ietf:params:jmap:core",
                "urn:ietf:params:jmap:mail"
            ],
            "methodCalls": [
                [
                    "Email/query",
                    {
                        "accountId": account_id,
                        "filter": {
                            "inMailbox": mailbox_id
                        },
                        "sort": [
                            { "property": "receivedAt", "isAscending": true }
                        ],
                        "limit": limit,
                        "position": position
                    },
                    "q0"
                ]
            ]
        });

        let (status, body) = http_request(
            "POST",
            &session.api_url,
            Some(&self.token),
            Some(&request_payload.to_string()),
        )
        .map_err(|e| JmapError::NetworkError(e.to_string()))?;

        if status != 200 {
            return Err(JmapError::HttpError(status, body).into());
        }

        let parsed: serde_json::Value = serde_json::from_str(&body)?;
        let mut ids = Vec::new();

        if let Some(responses) = parsed.get("methodResponses").and_then(|r| r.as_array()) {
            for resp in responses {
                if let Some(arr) = resp.as_array()
                    && arr.first().and_then(|v| v.as_str()) == Some("Email/query")
                    && let Some(id_list) = arr.get(1).and_then(|args| args.get("ids")).and_then(|l| l.as_array())
                {
                    for id_val in id_list {
                        if let Some(id_str) = id_val.as_str() {
                            ids.push(id_str.to_string());
                        }
                    }
                }
            }
        }

        Ok(ids)
    }

    /// Retrieve full email representations for a set of email IDs.
    pub fn get_emails(&self, email_ids: &[String]) -> Result<Vec<JmapEmailItem>, Box<dyn std::error::Error>> {
        if email_ids.is_empty() {
            return Ok(Vec::new());
        }

        let session = self.session.as_ref().ok_or("JMAP session not connected")?;
        let account_id = self.account_id.as_deref().ok_or("No account ID selected")?;

        let request_payload = serde_json::json!({
            "using": [
                "urn:ietf:params:jmap:core",
                "urn:ietf:params:jmap:mail"
            ],
            "methodCalls": [
                [
                    "Email/get",
                    {
                        "accountId": account_id,
                        "ids": email_ids,
                        "properties": [
                            "id", "blobId", "threadId", "mailboxIds", "keywords", "size",
                            "receivedAt", "messageId", "subject", "from", "to", "cc",
                            "textBody", "htmlBody", "bodyValues", "attachments"
                        ],
                        "bodyProperties": ["partId", "blobId", "size", "type"],
                        "fetchTextBodyValues": true,
                        "fetchHTMLBodyValues": true
                    },
                    "e0"
                ]
            ]
        });

        let (status, body) = http_request(
            "POST",
            &session.api_url,
            Some(&self.token),
            Some(&request_payload.to_string()),
        )
        .map_err(|e| JmapError::NetworkError(e.to_string()))?;

        if status != 200 {
            return Err(JmapError::HttpError(status, body).into());
        }

        let parsed: serde_json::Value = serde_json::from_str(&body)?;
        let mut emails = Vec::new();

        if let Some(responses) = parsed.get("methodResponses").and_then(|r| r.as_array()) {
            for resp in responses {
                if let Some(arr) = resp.as_array()
                    && arr.first().and_then(|v| v.as_str()) == Some("Email/get")
                    && let Some(list) = arr.get(1).and_then(|args| args.get("list")).and_then(|l| l.as_array())
                {
                    for item_val in list {
                        if let Ok(item) = serde_json::from_value::<JmapEmailItem>(item_val.clone()) {
                            emails.push(item);
                        }
                    }
                }
            }
        }

        Ok(emails)
    }

    /// Stream all emails across mailboxes into unified EmailMessage models with delta checkpointing.
    pub fn sync_all<F>(
        &self,
        folder_filter: Option<&[String]>,
        checkpoint: &mut SyncCheckpoint,
        on_message: F,
    ) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(EmailMessage),
    {
        self.sync_all_with_checkpoint_path(folder_filter, checkpoint, None, 250, None, on_message)
    }

    /// Stream all emails across mailboxes into unified EmailMessage models with delta checkpointing
    /// and periodic atomic state flushes.
    pub fn sync_all_with_checkpoint_path<F>(
        &self,
        folder_filter: Option<&[String]>,
        checkpoint: &mut SyncCheckpoint,
        checkpoint_path: Option<&std::path::Path>,
        checkpoint_interval: usize,
        cancellation_flag: Option<&std::sync::atomic::AtomicBool>,
        mut on_message: F,
    ) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(EmailMessage),
    {
        let mailboxes = self.list_mailboxes()?;
        let mut mailbox_name_map = HashMap::new();
        for mb in &mailboxes {
            mailbox_name_map.insert(mb.id.clone(), mb.name.clone());
        }

        let mut total_ingested = 0;
        let mut msgs_since_last_flush = 0;

        for mb in mailboxes {
            if cancellation_flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
                mail2rust_sync::CheckpointManager::mark_interrupted(
                    checkpoint,
                    "Interrupted by user signal (SIGINT/Ctrl+C)",
                );
                if let Some(p) = checkpoint_path {
                    let _ = mail2rust_sync::CheckpointManager::save_atomic(checkpoint, p);
                }
                break;
            }

            if let Some(filter) = folder_filter
                && !filter.iter().any(|f| f.eq_ignore_ascii_case(&mb.name))
            {
                continue;
            }

            info!(mailbox = %mb.name, total = mb.total_emails, "Syncing JMAP mailbox");

            let mut position = 0;
            let page_size = 200;

            loop {
                if cancellation_flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
                    break;
                }

                let ids = self.query_emails(&mb.id, page_size, position)?;
                if ids.is_empty() {
                    break;
                }

                let items = self.get_emails(&ids)?;
                for item in items {
                    if cancellation_flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
                        break;
                    }

                    // Check deduplication / checkpointing
                    if checkpoint.migrated_message_ids.contains(&item.id) {
                        continue;
                    }

                    let msg = jmap_item_to_email_message(item, &mailbox_name_map);
                    checkpoint.migrated_message_ids.insert(msg.id.clone());
                    checkpoint.total_messages_migrated += 1;
                    checkpoint.total_bytes_migrated = checkpoint.total_bytes_migrated.saturating_add(msg.size_bytes);
                    total_ingested += 1;
                    msgs_since_last_flush += 1;

                    if let Some(p) = checkpoint_path
                        && msgs_since_last_flush >= checkpoint_interval
                    {
                        msgs_since_last_flush = 0;
                        let _ = mail2rust_sync::CheckpointManager::save_atomic(checkpoint, p);
                    }

                    on_message(msg);
                }

                position += ids.len();
                if ids.len() < page_size {
                    break;
                }
            }

            if let Some(p) = checkpoint_path {
                let _ = mail2rust_sync::CheckpointManager::save_atomic(checkpoint, p);
            }
        }

        checkpoint.timestamp = Utc::now();
        Ok(total_ingested)
    }
}

/// Transforms a JMAP Email entity into a Mail2Rust standard EmailMessage container.
pub fn jmap_item_to_email_message(item: JmapEmailItem, mailbox_map: &HashMap<String, String>) -> EmailMessage {
    let folder_path = item
        .mailbox_ids
        .keys()
        .filter_map(|mid| mailbox_map.get(mid).cloned())
        .collect::<Vec<String>>();

    let folder = if folder_path.is_empty() {
        vec!["Inbox".to_string()]
    } else {
        folder_path
    };

    let message_id = item
        .message_id
        .and_then(|v| v.first().cloned())
        .unwrap_or_else(|| format!("<{}@jmap.local>", item.id));

    let conversation_id = item.thread_id.unwrap_or_else(|| item.id.clone());
    let subject = item.subject.unwrap_or_else(|| "(No Subject)".to_string());

    let from = item
        .from
        .and_then(|v| v.into_iter().next())
        .map(|a| EmailAddress::new(a.name.as_deref().unwrap_or(&a.email), &a.email))
        .unwrap_or_else(|| EmailAddress::new("Unknown", "unknown@jmap.local"));

    let to = item
        .to
        .unwrap_or_default()
        .into_iter()
        .map(|a| EmailAddress::new(a.name.as_deref().unwrap_or(&a.email), &a.email))
        .collect();

    let cc = item
        .cc
        .unwrap_or_default()
        .into_iter()
        .map(|a| EmailAddress::new(a.name.as_deref().unwrap_or(&a.email), &a.email))
        .collect();

    let date = item
        .received_at
        .and_then(|s| DateTime::parse_from_rfc3339(&s).ok().map(|dt| dt.with_timezone(&Utc)))
        .unwrap_or_else(Utc::now);

    const MAX_JMAP_ASSEMBLED_BODY_BYTES: usize = 32 * 1024 * 1024;
    let mut assembled_bytes: usize = 0;

    let mut body_text = String::new();
    if let Some(ref text_parts) = item.text_body {
        let mut seen_text_parts = std::collections::HashSet::new();
        for part in text_parts {
            if let Some(ref pid) = part.part_id
                && seen_text_parts.insert(pid.as_str())
                && let Some(val) = item.body_values.get(pid)
            {
                let next = assembled_bytes.saturating_add(val.value.len());
                if next > MAX_JMAP_ASSEMBLED_BODY_BYTES {
                    tracing::warn!(
                        limit = MAX_JMAP_ASSEMBLED_BODY_BYTES,
                        "JMAP assembled text body exceeded safety budget; truncating remaining parts"
                    );
                    break;
                }
                body_text.push_str(&val.value);
                assembled_bytes = next;
            }
        }
    }

    let mut body_html = None;
    if let Some(ref html_parts) = item.html_body {
        let mut seen_html_parts = std::collections::HashSet::new();
        let mut html_str = String::new();
        for part in html_parts {
            if let Some(ref pid) = part.part_id
                && seen_html_parts.insert(pid.as_str())
                && let Some(val) = item.body_values.get(pid)
            {
                let next = assembled_bytes.saturating_add(val.value.len());
                if next > MAX_JMAP_ASSEMBLED_BODY_BYTES {
                    tracing::warn!(
                        limit = MAX_JMAP_ASSEMBLED_BODY_BYTES,
                        "JMAP assembled HTML body exceeded safety budget; truncating remaining parts"
                    );
                    break;
                }
                html_str.push_str(&val.value);
                assembled_bytes = next;
            }
        }
        if !html_str.is_empty() {
            body_html = Some(html_str);
        }
    }

    let mut flags = MessageFlags::default();
    if item.keywords.contains_key("$seen") {
        flags.read = true;
    }
    if item.keywords.contains_key("$flagged") {
        flags.flagged = true;
    }
    if item.keywords.contains_key("$answered") {
        flags.replied = true;
    }
    if item.keywords.contains_key("$draft") {
        flags.draft = true;
    }

    let size_bytes = item.size.unwrap_or_else(|| body_text.len() + 100);
    let (sha256, md5) = EmailMessage::compute_hashes(body_text.as_bytes());

    EmailMessage {
        id: item.id,
        message_id,
        conversation_id,
        folder_path: folder,
        subject,
        from,
        to,
        cc,
        bcc: Vec::new(),
        date,
        size_bytes,
        body_text,
        body_html,
        raw_mime: Vec::new(),
        attachments: Vec::new(),
        mapi_properties: Vec::new(),
        flags,
        importance: Importance::Normal,
        sha256,
        md5,
        bates_number: None,
        legal_hold: false,
        source_format: "JMAP".to_string(),
    }
}

struct ValidatedHttpTarget<'a> {
    is_https: bool,
    host: &'a str,
    port: u16,
    path: &'a str,
    host_header: String,
    connect_addr: String,
}

fn parse_and_validate_http_request<'a>(
    method: &str,
    url_str: &'a str,
    auth_bearer: Option<&str>,
) -> Result<ValidatedHttpTarget<'a>, Box<dyn std::error::Error>> {
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid HTTP method: must be a non-empty ASCII token without whitespace or control chars".into());
    }
    if url_str.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("Invalid URL: must not contain control characters, CR/LF, or whitespace".into());
    }
    if let Some(token) = auth_bearer
        && crate::contains_control_chars(token)
    {
        return Err("Invalid Bearer token: must not contain control characters or CR/LF".into());
    }

    let (is_https, without_proto) = if let Some(p) = url_str.strip_prefix("https://") {
        (true, p)
    } else if let Some(p) = url_str.strip_prefix("http://") {
        (false, p)
    } else {
        return Err(format!("Unsupported URL scheme (expected http:// or https://): {}", url_str).into());
    };

    let (host_port, path) = match without_proto.find('/') {
        Some(pos) => (&without_proto[..pos], &without_proto[pos..]),
        None => (without_proto, "/"),
    };

    let (host, port, is_ipv6_bracketed) = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "Invalid IPv6 host in URL: missing closing ']'".to_string())?;
        let h = &rest[..end];
        let after = &rest[end + 1..];
        let p: u16 = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse().map_err(|e| format!("Invalid port in URL: {}", e))?
        } else if after.is_empty() {
            if is_https { 443 } else { 80 }
        } else {
            return Err("Invalid host/port syntax in URL".into());
        };
        (h, p, true)
    } else if let Some(colon) = host_port.find(':') {
        let h = &host_port[..colon];
        let p: u16 = host_port[colon + 1..]
            .parse()
            .map_err(|e| format!("Invalid port in URL: {}", e))?;
        (h, p, false)
    } else {
        (host_port, if is_https { 443 } else { 80 }, false)
    };

    if host.is_empty() {
        return Err("Invalid URL: empty host".into());
    }

    if !is_https && !crate::is_loopback_host(host) {
        return Err(format!(
            "Refusing plaintext http:// JMAP request (with Bearer auth) to non-loopback host '{}'; use https://",
            host
        )
        .into());
    }

    let default_port = if is_https { 443 } else { 80 };
    let is_ipv6 = is_ipv6_bracketed || host.contains(':');
    let host_only = if is_ipv6 {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let host_header = if port == default_port {
        host_only.clone()
    } else {
        format!("{}:{}", host_only, port)
    };
    let connect_addr = format!("{}:{}", host_only, port);

    Ok(ValidatedHttpTarget {
        is_https,
        host,
        port,
        path,
        host_header,
        connect_addr,
    })
}

fn validate_session_api_target(session: &ValidatedHttpTarget<'_>, api: &ValidatedHttpTarget<'_>) -> Result<(), String> {
    if session.is_https && !api.is_https {
        return Err(format!(
            "Refusing JMAP session apiUrl downgrade from https:// to http:// (host '{}')",
            api.host
        ));
    }
    if !session.host.eq_ignore_ascii_case(api.host) {
        return Err(format!(
            "Refusing cross-origin JMAP apiUrl host '{}' (expected session host '{}')",
            api.host, session.host
        ));
    }
    let port_allowed = if session.is_https == api.is_https {
        session.port == api.port
    } else {
        // Allow http:// -> https:// upgrade on same port or standard 80 -> 443.
        session.port == api.port || (session.port == 80 && api.port == 443)
    };
    if !port_allowed {
        return Err(format!(
            "Refusing cross-origin JMAP apiUrl port {} (expected session port {})",
            api.port, session.port
        ));
    }
    Ok(())
}

pub(crate) fn connect_tcp_with_timeout(
    connect_addr: &str,
    total_timeout: std::time::Duration,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    connect_tcp_with_timeout_policy(connect_addr, total_timeout, false)
}

fn connect_tcp_with_timeout_policy(
    connect_addr: &str,
    total_timeout: std::time::Duration,
    require_loopback: bool,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    use std::net::ToSocketAddrs;
    use std::time::{Duration, Instant};

    let mut addrs: Vec<_> = connect_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(format!("No IP addresses resolved for {}", connect_addr).into());
    }
    if require_loopback && let Some(non_lb) = addrs.iter().find(|a| !a.ip().is_loopback()) {
        return Err(format!(
            "Refusing plaintext HTTP connection to '{}' because it resolved to non-loopback address {}",
            connect_addr,
            non_lb.ip()
        )
        .into());
    }
    // Prefer IPv4 before IPv6 so dual-stack localhost doesn't stall on an unbound [::1] listener.
    addrs.sort_by_key(|a| !a.is_ipv4());
    addrs.dedup();

    let deadline = Instant::now() + total_timeout;
    let mut last_err = None;
    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let remaining_addrs = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let per_try = (remaining / remaining_addrs)
            .max(Duration::from_millis(250))
            .min(remaining);
        match TcpStream::connect_timeout(addr, per_try) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    Err(match last_err {
        Some(e) => Box::new(e),
        None => format!("Timed out connecting to {}", connect_addr).into(),
    })
}

pub(crate) fn parse_http_status_line(header_part: &str) -> Result<u16, String> {
    let status_line = header_part
        .lines()
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "Malformed HTTP response: empty status line".to_string())?;

    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line: '{}'", status_line))?;
    if !version.starts_with("HTTP/") || version.len() <= 5 {
        return Err(format!("Malformed HTTP version in status line: '{}'", status_line));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| format!("Malformed HTTP status line (missing status code): '{}'", status_line))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Malformed HTTP status code in status line: '{}'", status_line));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("Invalid HTTP status code: '{}'", code_str))?;
    if !(100..=599).contains(&code) {
        return Err(format!("Out-of-range HTTP status code: {}", code));
    }
    Ok(code)
}

enum ChunkState {
    SizeLine,
    Data(usize),
    DataCrlf,
    Trailer,
    Complete,
}

struct ChunkedBodyTracker {
    cursor: usize,
    state: ChunkState,
}

impl ChunkedBodyTracker {
    fn new(body_start: usize) -> Self {
        Self {
            cursor: body_start,
            state: ChunkState::SizeLine,
        }
    }

    fn advance(&mut self, buf: &[u8]) -> Result<bool, String> {
        loop {
            match self.state {
                ChunkState::Complete => return Ok(true),
                ChunkState::SizeLine => {
                    let rest = &buf[self.cursor..];
                    let Some(nl) = find_subsequence(rest, b"\r\n") else {
                        return Ok(false);
                    };
                    let size_line = std::str::from_utf8(&rest[..nl])
                        .map_err(|_| "Malformed HTTP chunk size line (non-UTF-8)".to_string())?;
                    let hex_str = size_line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(hex_str, 16)
                        .map_err(|_| format!("Malformed HTTP chunk size '{hex_str}'"))?;
                    self.cursor = self
                        .cursor
                        .checked_add(nl + 2)
                        .ok_or_else(|| "HTTP chunk cursor overflow".to_string())?;
                    self.state = if size == 0 {
                        ChunkState::Trailer
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(rem) => {
                    let avail = buf.len().saturating_sub(self.cursor);
                    if avail < rem {
                        self.cursor += avail;
                        self.state = ChunkState::Data(rem - avail);
                        return Ok(false);
                    }
                    self.cursor += rem;
                    self.state = ChunkState::DataCrlf;
                }
                ChunkState::DataCrlf => {
                    if buf.len().saturating_sub(self.cursor) < 2 {
                        return Ok(false);
                    }
                    if &buf[self.cursor..self.cursor + 2] != b"\r\n" {
                        return Err("Malformed HTTP chunk terminator (expected CRLF)".to_string());
                    }
                    self.cursor += 2;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::Trailer => {
                    let trailer = &buf[self.cursor..];
                    if trailer.starts_with(b"\r\n") || find_subsequence(trailer, b"\r\n\r\n").is_some() {
                        self.state = ChunkState::Complete;
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
    }
}

pub(crate) fn read_http_response<R: Read>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut raw_response = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_info: Option<(usize, usize)> = None;
    let mut expected_total_len = None;
    let mut chunk_tracker: Option<ChunkedBodyTracker> = None;

    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if raw_response.len().saturating_add(n) > max_bytes {
            return Err(format!("HTTP response exceeded maximum allowed size of {} bytes", max_bytes).into());
        }
        raw_response.extend_from_slice(&buf[..n]);

        if header_info.is_none() {
            let header_split = find_subsequence(&raw_response, b"\r\n\r\n")
                .map(|idx| (idx, 4usize))
                .or_else(|| find_subsequence(&raw_response, b"\n\n").map(|idx| (idx, 2usize)));

            if let Some((header_end, sep_len)) = header_split {
                header_info = Some((header_end, sep_len));
                let header_part = String::from_utf8_lossy(&raw_response[..header_end]);
                let mut is_chunked = false;
                let mut parsed_cl: Option<usize> = None;
                for line in header_part.lines() {
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("transfer-encoding:") {
                        if lower.contains("chunked") {
                            is_chunked = true;
                        }
                    } else if lower.starts_with("content-length:") {
                        let val_str = line
                            .split_once(':')
                            .map(|(_, v)| v.trim())
                            .ok_or_else(|| "Malformed HTTP Content-Length header".to_string())?;
                        if val_str.is_empty() || !val_str.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(format!("Malformed HTTP Content-Length header value '{val_str}'").into());
                        }
                        let cl = val_str
                            .parse::<usize>()
                            .map_err(|_| format!("Invalid HTTP Content-Length value '{val_str}'"))?;
                        let total = header_end
                            .checked_add(sep_len)
                            .and_then(|v| v.checked_add(cl))
                            .ok_or_else(|| "HTTP Content-Length overflow".to_string())?;
                        if total > max_bytes {
                            return Err(format!(
                                "HTTP response Content-Length ({} bytes total) exceeds maximum allowed size of {} bytes",
                                total, max_bytes
                            )
                            .into());
                        }
                        if let Some(prev) = parsed_cl
                            && prev != total
                        {
                            return Err("Conflicting HTTP Content-Length headers rejected (RFC 9112 §6.3)".into());
                        }
                        parsed_cl = Some(total);
                    }
                }
                if is_chunked && parsed_cl.is_some() {
                    return Err(
                        "HTTP response contains both Transfer-Encoding and Content-Length (RFC 9112 §6.3)".into(),
                    );
                }
                if is_chunked {
                    chunk_tracker = Some(ChunkedBodyTracker::new(header_end + sep_len));
                } else {
                    expected_total_len = parsed_cl;
                }
            }
        }

        if let Some(expected) = expected_total_len
            && raw_response.len() >= expected
        {
            break;
        }

        if let Some(ref mut tracker) = chunk_tracker
            && tracker.advance(&raw_response)?
        {
            break;
        }
    }

    Ok(raw_response)
}

/// Minimal, zero-external-dependency HTTP/HTTPS client supporting JSON payloads and basic chunking.
fn http_request(
    method: &str,
    url_str: &str,
    auth_bearer: Option<&str>,
    json_body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let target = parse_and_validate_http_request(method, url_str, auth_bearer)?;

    let tcp_stream = connect_tcp_with_timeout_policy(
        &target.connect_addr,
        std::time::Duration::from_secs(15),
        !target.is_https,
    )?;
    tcp_stream.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
    tcp_stream.set_write_timeout(Some(std::time::Duration::from_secs(20)))?;

    let mut stream: Box<dyn ReadWrite> = if target.is_https {
        let connector = TlsConnector::builder().build()?;
        let sni_host = crate::strip_ipv6_brackets(target.host);
        let tls_stream = connector.connect(sni_host, tcp_stream)?;
        Box::new(tls_stream)
    } else {
        Box::new(tcp_stream)
    };

    let auth_header = match auth_bearer {
        Some(t) => format!("Authorization: Bearer {}\r\n", t),
        None => String::new(),
    };

    let body_str = json_body.unwrap_or("");
    let req = format!(
        "{} {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: mail2rust/{}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         {}Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {}",
        method,
        target.path,
        target.host_header,
        env!("CARGO_PKG_VERSION"),
        auth_header,
        body_str.len(),
        body_str
    );

    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let raw_response = read_http_response(&mut stream, MAX_HTTP_RESPONSE_BYTES)?;

    let (header_end, sep_len) = find_subsequence(&raw_response, b"\r\n\r\n")
        .map(|idx| (idx, 4usize))
        .or_else(|| find_subsequence(&raw_response, b"\n\n").map(|idx| (idx, 2usize)))
        .ok_or_else(|| "Malformed HTTP response: missing header terminator".to_string())?;

    let header_part = String::from_utf8_lossy(&raw_response[..header_end]);
    let body_bytes = &raw_response[header_end + sep_len..];

    let status_code = parse_http_status_line(&header_part)?;

    let is_chunked = header_part.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let final_body = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };

    Ok((status_code, final_body))
}

pub(crate) fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

pub(crate) fn decode_chunked_body(body: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    let mut rest = body;
    let mut saw_terminator = false;

    while !rest.is_empty() {
        let nl = find_subsequence(rest, b"\r\n")
            .ok_or_else(|| "Malformed HTTP chunked body: missing CRLF after chunk size".to_string())?;
        let size_line = std::str::from_utf8(&rest[..nl])
            .map_err(|_| "Malformed HTTP chunked body: non-UTF8 chunk size line".to_string())?;
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        if hex_str.is_empty() {
            return Err("Malformed HTTP chunked body: empty chunk size".to_string());
        }
        let size = usize::from_str_radix(hex_str, 16)
            .map_err(|_| format!("Malformed HTTP chunked body: invalid hex chunk size '{}'", hex_str))?;

        let data_start = nl
            .checked_add(2)
            .ok_or_else(|| "HTTP chunked body offset overflow".to_string())?;

        if size == 0 {
            saw_terminator = true;
            break;
        }

        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| "HTTP chunked body size overflow".to_string())?;
        if data_end > rest.len() {
            return Err("Malformed HTTP chunked body: truncated chunk payload".to_string());
        }
        let next_total = out
            .len()
            .checked_add(size)
            .ok_or_else(|| "HTTP chunked body decoded size overflow".to_string())?;
        if next_total > MAX_HTTP_RESPONSE_BYTES {
            return Err(format!(
                "HTTP chunked body exceeded maximum allowed size of {} bytes",
                MAX_HTTP_RESPONSE_BYTES
            ));
        }

        out.extend_from_slice(&rest[data_start..data_end]);

        let next = data_end
            .checked_add(2)
            .ok_or_else(|| "HTTP chunked body trailer offset overflow".to_string())?;
        if next > rest.len() || &rest[data_end..next] != b"\r\n" {
            return Err("Malformed HTTP chunked body: missing CRLF after chunk payload".to_string());
        }
        rest = &rest[next..];
    }

    if !saw_terminator {
        return Err("Malformed HTTP chunked body: missing terminating 0-length chunk".to_string());
    }

    Ok(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_jmap_mock_sync_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().unwrap().port();

        thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(socket.try_clone().unwrap());

            // 1. Session request
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }

            let session_json = serde_json::json!({
                "apiUrl": format!("http://127.0.0.1:{}/jmap/api", port),
                "downloadUrl": format!("http://127.0.0.1:{}/jmap/download/{{accountId}}/{{blobId}}/{{name}}", port),
                "primaryAccounts": {
                    "urn:ietf:params:jmap:mail": "acc_fastmail_01"
                },
                "accounts": {
                    "acc_fastmail_01": {
                        "name": "tester@fastmail.com",
                        "isPersonal": true
                    }
                }
            });

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                session_json.to_string().len(),
                session_json
            );
            socket.write_all(resp.as_bytes()).unwrap();
            socket.flush().unwrap();
            drop(socket);

            // 2. Mailbox/get request
            let (mut socket2, _) = listener.accept().unwrap();
            let mut reader2 = std::io::BufReader::new(socket2.try_clone().unwrap());
            line.clear();
            let mut content_len = 0;
            while reader2.read_line(&mut line).unwrap() > 0 {
                if line.to_lowercase().starts_with("content-length:") {
                    content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }
            let mut body_bytes = vec![0u8; content_len];
            reader2.read_exact(&mut body_bytes).unwrap();

            let mailbox_resp = serde_json::json!({
                "methodResponses": [
                    [
                        "Mailbox/get",
                        {
                            "accountId": "acc_fastmail_01",
                            "state": "state_1",
                            "list": [
                                {
                                    "id": "mb_inbox",
                                    "name": "Inbox",
                                    "totalEmails": 1,
                                    "unreadEmails": 1
                                }
                            ]
                        },
                        "m0"
                    ]
                ]
            });
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                mailbox_resp.to_string().len(),
                mailbox_resp
            );
            socket2.write_all(resp2.as_bytes()).unwrap();
            socket2.flush().unwrap();
            drop(socket2);

            // 2b. Second Mailbox/get request (invoked inside client.sync_all)
            let (mut socket2b, _) = listener.accept().unwrap();
            let mut reader2b = std::io::BufReader::new(socket2b.try_clone().unwrap());
            line.clear();
            content_len = 0;
            while reader2b.read_line(&mut line).unwrap() > 0 {
                if line.to_lowercase().starts_with("content-length:") {
                    content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }
            let mut body_bytes2b = vec![0u8; content_len];
            reader2b.read_exact(&mut body_bytes2b).unwrap();
            socket2b.write_all(resp2.as_bytes()).unwrap();
            socket2b.flush().unwrap();
            drop(socket2b);

            // 3. Email/query request
            let (mut socket3, _) = listener.accept().unwrap();
            let mut reader3 = std::io::BufReader::new(socket3.try_clone().unwrap());
            line.clear();
            content_len = 0;
            while reader3.read_line(&mut line).unwrap() > 0 {
                if line.to_lowercase().starts_with("content-length:") {
                    content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }
            let mut body_bytes3 = vec![0u8; content_len];
            reader3.read_exact(&mut body_bytes3).unwrap();

            let query_resp = serde_json::json!({
                "methodResponses": [
                    [
                        "Email/query",
                        {
                            "accountId": "acc_fastmail_01",
                            "ids": ["jmap_msg_001"],
                            "total": 1
                        },
                        "q0"
                    ]
                ]
            });
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                query_resp.to_string().len(),
                query_resp
            );
            socket3.write_all(resp3.as_bytes()).unwrap();
            socket3.flush().unwrap();
            drop(socket3);

            // 4. Email/get request
            let (mut socket4, _) = listener.accept().unwrap();
            let mut reader4 = std::io::BufReader::new(socket4.try_clone().unwrap());
            line.clear();
            content_len = 0;
            while reader4.read_line(&mut line).unwrap() > 0 {
                if line.to_lowercase().starts_with("content-length:") {
                    content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }
            let mut body_bytes4 = vec![0u8; content_len];
            reader4.read_exact(&mut body_bytes4).unwrap();

            let get_resp = serde_json::json!({
                "methodResponses": [
                    [
                        "Email/get",
                        {
                            "accountId": "acc_fastmail_01",
                            "list": [
                                {
                                    "id": "jmap_msg_001",
                                    "blobId": "blob_001",
                                    "threadId": "thread_fastmail_01",
                                    "mailboxIds": {
                                        "mb_inbox": true
                                    },
                                    "keywords": {
                                        "$seen": true,
                                        "$flagged": true
                                    },
                                    "size": 512,
                                    "receivedAt": "2026-11-07T14:30:00Z",
                                    "messageId": ["<jmap-test-01@fastmail.com>"],
                                    "subject": "Fastmail JMAP Native Stream Test",
                                    "from": [
                                        {
                                             "name": "Rob Mueller",
                                             "email": "rob@fastmail.com"
                                        }
                                    ],
                                    "to": [
                                        {
                                             "name": "Fastmail Tester",
                                             "email": "tester@fastmail.com"
                                        }
                                    ],
                                    "textBody": [
                                        {
                                             "partId": "text_0",
                                             "size": 45,
                                             "type": "text/plain"
                                        }
                                    ],
                                    "bodyValues": {
                                        "text_0": {
                                             "value": "Ingested directly via JMAP RFC 8620/8621!"
                                        }
                                    }
                                }
                            ]
                        },
                        "e0"
                    ]
                ]
            });
            let resp4 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                get_resp.to_string().len(),
                get_resp
            );
            socket4.write_all(resp4.as_bytes()).unwrap();
            socket4.flush().unwrap();
            drop(socket4);
        });

        let session_url = format!("http://127.0.0.1:{}/jmap/session", port);
        let mut client = JmapClient::new(&session_url, "fmu1-sample-fastmail-token");
        client.connect().expect("connect JMAP");

        let mailboxes = client.list_mailboxes().expect("list mailboxes");
        assert_eq!(mailboxes.len(), 1);
        assert_eq!(mailboxes[0].name, "Inbox");

        let mut checkpoint = mail2rust_sync::CheckpointManager::new_checkpoint("jmap_test", "local");
        let mut ingested = Vec::new();

        let count = client
            .sync_all(None, &mut checkpoint, |msg| {
                ingested.push(msg);
            })
            .expect("sync all");

        assert_eq!(count, 1);
        assert_eq!(ingested.len(), 1);

        let msg = &ingested[0];
        assert_eq!(msg.id, "jmap_msg_001");
        assert_eq!(msg.subject, "Fastmail JMAP Native Stream Test");
        assert_eq!(msg.from.name, "Rob Mueller");
        assert_eq!(msg.from.email, "rob@fastmail.com");
        assert_eq!(msg.body_text, "Ingested directly via JMAP RFC 8620/8621!");
        assert!(msg.flags.read);
        assert!(msg.flags.flagged);
        assert_eq!(msg.source_format, "JMAP");
    }

    #[test]
    fn test_jmap_refuses_plaintext_http_off_loopback() {
        let mut client = JmapClient::new("http://api.fastmail.com/jmap/session", "fmu1-secret-token");
        let err = client
            .connect()
            .expect_err("plaintext http:// off-loopback must be rejected");
        assert!(err.to_string().contains("non-loopback"), "unexpected error: {}", err);

        // Verify loopback hosts are accepted by URL validator while spoofing is rejected.
        assert!(parse_and_validate_http_request("GET", "http://127.0.0.1:8080/jmap/session", Some("tok")).is_ok());
        assert!(parse_and_validate_http_request("GET", "http://localhost:8080/jmap/session", Some("tok")).is_ok());
        assert!(parse_and_validate_http_request("GET", "http://[::1]:8080/jmap/session", Some("tok")).is_ok());
        assert!(parse_and_validate_http_request("GET", "https://api.fastmail.com/jmap/session", Some("tok")).is_ok());
        assert!(parse_and_validate_http_request("GET", "http://localhost.evil.com/jmap", Some("tok")).is_err());
        assert!(parse_and_validate_http_request("GET", "http://127.0.0.1.evil.com/jmap", Some("tok")).is_err());
    }

    #[test]
    fn test_jmap_rejects_crlf_and_control_chars() {
        assert!(
            http_request(
                "GET",
                "https://api.fastmail.com/jmap/session\r\nX-Injected: 1",
                Some("tok"),
                None
            )
            .is_err()
        );
        assert!(
            http_request(
                "GET",
                "https://api.fastmail.com/jmap/session",
                Some("tok\r\nX-Evil: yes"),
                None
            )
            .is_err()
        );
        assert!(
            http_request(
                "GET\r\nX: 1",
                "https://api.fastmail.com/jmap/session",
                Some("tok"),
                None
            )
            .is_err()
        );
        assert!(http_request("GET", "https://api.fastmail.com/jmap\x00/session", Some("tok"), None).is_err());
    }

    #[test]
    fn test_jmap_bounds_http_response_size() {
        // 1. Streaming payload exceeding cap without Content-Length
        let mut oversized = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        oversized.extend(std::iter::repeat_n(b'A', 2048));
        let mut cursor = std::io::Cursor::new(oversized);
        let err = read_http_response(&mut cursor, 1024).expect_err("oversized response must be rejected");
        assert!(err.to_string().contains("exceeded maximum allowed size"));

        // 2. Hostile Content-Length header exceeding cap
        let huge_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\nhi";
        let mut cursor2 = std::io::Cursor::new(huge_cl.as_slice());
        let err2 = read_http_response(&mut cursor2, 1024).expect_err("huge Content-Length must be rejected");
        assert!(err2.to_string().contains("exceeds maximum allowed size"));
    }

    #[test]
    fn test_jmap_client_debug_redacts_token() {
        let client = JmapClient::new("https://api.fastmail.com/jmap/session", "fmu1-top-secret-jmap-token");
        let rendered = format!("{client:?}");
        assert!(!rendered.contains("fmu1-top-secret-jmap-token"));
        assert!(rendered.contains("<REDACTED>"));
        assert!(rendered.contains("https://api.fastmail.com/jmap/session"));
    }

    #[test]
    fn test_decode_chunked_body_multibyte_utf8_and_overflow_safety() {
        // Split 4-byte emoji '🚀' (F0 9F 9A 80) and 2-byte 'é' (C3 A9) mid-codepoint across chunks
        let mut raw = Vec::new();
        raw.extend_from_slice(b"3\r\n");
        raw.extend_from_slice(&[b'{', b'"', 0xC3]); // first byte of 'é'
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(b"3\r\n");
        raw.extend_from_slice(&[0xA9, 0xF0, 0x9F]); // second byte of 'é' + first 2 bytes of '🚀'
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(b"4;ext=val\r\n");
        raw.extend_from_slice(&[0x9A, 0x80, b'"', b'}']); // remaining 2 bytes of '🚀'
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded = decode_chunked_body(&raw).expect("split multibyte UTF-8 must decode cleanly");
        assert_eq!(decoded, "{\"é🚀\"}");

        // Overflowing chunk size must return Err without panicking
        let overflow = b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n";
        assert!(decode_chunked_body(overflow).is_err());

        // Truncated / unterminated / malformed chunked bodies must return Err
        assert!(decode_chunked_body(b"10\r\nshort").is_err());
        assert!(decode_chunked_body(b"zzzz\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"3\r\nabc\r\n").is_err());
    }

    #[test]
    fn test_jmap_session_forbids_downgrade_and_cross_origin_api_url() {
        let https_sess = parse_and_validate_http_request("GET", "https://api.fastmail.com/jmap/session", Some("tok"))
            .expect("valid session url");

        // 1. https -> http downgrade to loopback SSRF must be rejected
        let http_loopback =
            parse_and_validate_http_request("POST", "http://127.0.0.1:8080/steal", Some("tok")).expect("loopback ok");
        let err = validate_session_api_target(&https_sess, &http_loopback)
            .expect_err("https -> http downgrade must be rejected");
        assert!(err.contains("downgrade"), "unexpected error: {err}");

        // 2. Cross-origin HTTPS host must be rejected
        let evil_https =
            parse_and_validate_http_request("POST", "https://evil.example.com/jmap/api", Some("tok")).unwrap();
        let err2 =
            validate_session_api_target(&https_sess, &evil_https).expect_err("cross-origin host must be rejected");
        assert!(err2.contains("cross-origin"), "unexpected error: {err2}");

        // 3. Cross-origin port must be rejected
        let wrong_port =
            parse_and_validate_http_request("POST", "https://api.fastmail.com:8443/jmap/api", Some("tok")).unwrap();
        let err3 =
            validate_session_api_target(&https_sess, &wrong_port).expect_err("cross-origin port must be rejected");
        assert!(err3.contains("port"), "unexpected error: {err3}");

        // 4. Same origin succeeds
        let good_api =
            parse_and_validate_http_request("POST", "https://api.fastmail.com/jmap/api/", Some("tok")).unwrap();
        assert!(validate_session_api_target(&https_sess, &good_api).is_ok());

        // 5. End-to-end mock server returning cross-origin apiUrl is rejected during connect()
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(socket.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                line.clear();
            }
            let evil_session = serde_json::json!({
                "apiUrl": format!("http://127.0.0.1:{}/jmap/api", port.wrapping_add(1)),
                "primaryAccounts": { "urn:ietf:params:jmap:mail": "acc_1" },
                "accounts": { "acc_1": { "name": "a@b.com", "isPersonal": true } }
            });
            let body = evil_session.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).unwrap();
            socket.flush().unwrap();
        });

        let mut client = JmapClient::new(&format!("http://127.0.0.1:{}/jmap/session", port), "tok");
        let conn_err = client
            .connect()
            .expect_err("cross-origin apiUrl port must fail connect()");
        assert!(conn_err.to_string().contains("port"), "unexpected error: {conn_err}");
        handle.join().unwrap();
    }

    #[test]
    fn test_jmap_host_header_port_ipv6_and_malformed_status_rejection() {
        let t_default_https =
            parse_and_validate_http_request("GET", "https://api.fastmail.com/jmap/session", Some("tok")).unwrap();
        assert_eq!(t_default_https.host_header, "api.fastmail.com");

        let t_custom_port =
            parse_and_validate_http_request("GET", "https://api.fastmail.com:8443/jmap/session", Some("tok")).unwrap();
        assert_eq!(t_custom_port.host_header, "api.fastmail.com:8443");

        let t_ipv6_port =
            parse_and_validate_http_request("GET", "http://[::1]:8080/jmap/session", Some("tok")).unwrap();
        assert_eq!(t_ipv6_port.host_header, "[::1]:8080");
        assert_eq!(t_ipv6_port.connect_addr, "[::1]:8080");

        let t_ipv6_default = parse_and_validate_http_request("GET", "http://[::1]/jmap/session", Some("tok")).unwrap();
        assert_eq!(t_ipv6_default.host_header, "[::1]");
        assert_eq!(t_ipv6_default.connect_addr, "[::1]:80");

        // Malformed HTTP status lines must be rejected (never default to 200)
        assert_eq!(parse_http_status_line("HTTP/1.1 200 OK").unwrap(), 200);
        assert_eq!(parse_http_status_line("HTTP/1.0 401 Unauthorized").unwrap(), 401);
        assert!(parse_http_status_line("").is_err());
        assert!(parse_http_status_line("GARBAGE").is_err());
        assert!(parse_http_status_line("NOTHTTP 200 OK").is_err());
        assert!(parse_http_status_line("HTTP/1.1 abc OK").is_err());
        assert!(parse_http_status_line("HTTP/1.1 999 Weird").is_err());
    }

    #[test]
    fn test_read_http_response_rejects_malformed_and_conflicting_content_length() {
        let mut malformed = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 10, 20\r\n\r\nhello");
        assert!(read_http_response(&mut malformed, 1024).is_err());

        let mut conflicting =
            std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello");
        assert!(read_http_response(&mut conflicting, 1024).is_err());

        let mut smuggle = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        );
        assert!(read_http_response(&mut smuggle, 1024).is_err());

        let mut chunked_ok =
            std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
        let resp = read_http_response(&mut chunked_ok, 1024).unwrap();
        assert!(resp.ends_with(b"0\r\n\r\n"));
    }

    #[test]
    fn test_jmap_deduplicates_shared_part_id() {
        let mut body_values = HashMap::new();
        body_values.insert(
            "1".to_string(),
            JmapBodyValue {
                value: "A".repeat(1024),
                is_encoding_problem: false,
                is_truncated: false,
            },
        );
        let item = JmapEmailItem {
            id: "m1".to_string(),
            blob_id: None,
            thread_id: None,
            mailbox_ids: HashMap::new(),
            keywords: HashMap::new(),
            size: None,
            received_at: None,
            message_id: None,
            subject: Some("test".to_string()),
            from: None,
            to: None,
            cc: None,
            text_body: Some(
                (0..1000)
                    .map(|_| JmapBodyPart {
                        part_id: Some("1".to_string()),
                        blob_id: None,
                        size: None,
                        mime_type: None,
                    })
                    .collect(),
            ),
            html_body: None,
            body_values,
            attachments: None,
        };
        let mailbox_map = HashMap::new();
        let msg = jmap_item_to_email_message(item, &mailbox_map);
        assert_eq!(msg.body_text.len(), 1024);
    }
}
