use native_tls::TlsConnector;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Write;
use std::path::Path;

/// Supported authentication mechanisms for IMAP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ImapAuthMethod {
    /// Standard password or provider App Password (IMAP LOGIN command).
    #[default]
    Password,
    /// SASL XOAUTH2 token-based authentication (Google Gmail, Yahoo, Microsoft 365).
    XOAuth2,
    /// SASL OAUTHBEARER token-based authentication (RFC 7628).
    OAuthBearer,
}

impl fmt::Display for ImapAuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImapAuthMethod::Password => write!(f, "Password / App Password"),
            ImapAuthMethod::XOAuth2 => write!(f, "OAuth 2.0 (XOAUTH2)"),
            ImapAuthMethod::OAuthBearer => write!(f, "OAuth 2.0 (OAUTHBEARER)"),
        }
    }
}

impl std::str::FromStr for ImapAuthMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().replace(['-', '_'], "").as_str() {
            "password" | "login" | "plain" | "apppassword" => Ok(ImapAuthMethod::Password),
            "xoauth2" | "xoauth" | "oauth2" | "oauth" => Ok(ImapAuthMethod::XOAuth2),
            "oauthbearer" | "bearer" => Ok(ImapAuthMethod::OAuthBearer),
            other => Err(format!(
                "Unknown auth method '{}'. Valid values: password, xoauth2, oauthbearer",
                other
            )),
        }
    }
}

/// SASL XOAUTH2 Authenticator conforming to Google, Yahoo, and Microsoft specifications.
pub struct XOAuth2Authenticator {
    pub username: String,
    pub access_token: String,
}

impl fmt::Debug for XOAuth2Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XOAuth2Authenticator")
            .field("username", &self.username)
            .field("access_token", &"<REDACTED>")
            .finish()
    }
}

impl imap::Authenticator for XOAuth2Authenticator {
    type Response = Vec<u8>;

    fn process(&self, _challenge: &[u8]) -> Self::Response {
        // Format: user={user}\x01auth=Bearer {access_token}\x01\x01
        format!("user={}\x01auth=Bearer {}\x01\x01", self.username, self.access_token).into_bytes()
    }
}

/// SASL OAUTHBEARER Authenticator conforming to RFC 7628 specifications.
pub struct OAuthBearerAuthenticator {
    pub username: String,
    pub host: String,
    pub port: u16,
    pub access_token: String,
}

impl fmt::Debug for OAuthBearerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthBearerAuthenticator")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("access_token", &"<REDACTED>")
            .finish()
    }
}

impl imap::Authenticator for OAuthBearerAuthenticator {
    type Response = Vec<u8>;

    fn process(&self, _challenge: &[u8]) -> Self::Response {
        // RFC 7628 format: n,a={username},\x01host={host}\x01port={port}\x01auth=Bearer {token}\x01\x01
        format!(
            "n,a={},\x01host={}\x01port={}\x01auth=Bearer {}\x01\x01",
            self.username, self.host, self.port, self.access_token
        )
        .into_bytes()
    }
}

/// Major email providers with pre-configured OAuth 2.0 endpoints and default IMAP settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OAuthProvider {
    Google,
    Microsoft,
    Yahoo,
    Proton,
    Apple,
    Fastmail,
    Zoho,
}

impl OAuthProvider {
    /// Detects the probable OAuth provider from an IMAP host name.
    pub fn from_host(host: &str) -> Option<Self> {
        let h = host.to_lowercase();
        if h.contains("gmail") || h.contains("google") {
            Some(OAuthProvider::Google)
        } else if h.contains("outlook") || h.contains("office365") || h.contains("live.com") || h.contains("hotmail") {
            Some(OAuthProvider::Microsoft)
        } else if h.contains("yahoo") || h.contains("aol") {
            Some(OAuthProvider::Yahoo)
        } else if h.contains("proton") {
            Some(OAuthProvider::Proton)
        } else if h.contains("mail.me.com") || h.contains("icloud.com") || h.contains("apple") {
            Some(OAuthProvider::Apple)
        } else if h.contains("fastmail") {
            Some(OAuthProvider::Fastmail)
        } else if h.contains("zoho") {
            Some(OAuthProvider::Zoho)
        } else {
            None
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            OAuthProvider::Google => "Google (Gmail / Google Workspace)",
            OAuthProvider::Microsoft => "Microsoft (Outlook.com / Office 365 / M365)",
            OAuthProvider::Yahoo => "Yahoo Mail (Yahoo / AOL)",
            OAuthProvider::Proton => "Proton Mail (via Proton Mail Bridge)",
            OAuthProvider::Apple => "Apple iCloud Mail",
            OAuthProvider::Fastmail => "Fastmail",
            OAuthProvider::Zoho => "Zoho Mail",
        }
    }

    pub fn default_imap_host(&self) -> &'static str {
        match self {
            OAuthProvider::Google => "imap.gmail.com",
            OAuthProvider::Microsoft => "outlook.office365.com",
            OAuthProvider::Yahoo => "imap.mail.yahoo.com",
            OAuthProvider::Proton => "127.0.0.1",
            OAuthProvider::Apple => "imap.mail.me.com",
            OAuthProvider::Fastmail => "imap.fastmail.com",
            OAuthProvider::Zoho => "imap.zoho.com",
        }
    }

    pub fn default_imap_port(&self) -> u16 {
        match self {
            OAuthProvider::Proton => 1143,
            _ => 993,
        }
    }

    pub fn auth_url(&self) -> &'static str {
        match self {
            OAuthProvider::Google => "https://accounts.google.com/o/oauth2/v2/auth",
            OAuthProvider::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            OAuthProvider::Yahoo => "https://api.login.yahoo.com/oauth2/request_auth",
            OAuthProvider::Proton => "https://account.proton.me",
            OAuthProvider::Apple => "https://appleid.apple.com",
            OAuthProvider::Fastmail => "https://api.fastmail.com/oauth/authorize",
            OAuthProvider::Zoho => "https://accounts.zoho.com/oauth/v2/auth",
        }
    }

    pub fn token_url(&self) -> &'static str {
        match self {
            OAuthProvider::Google => "https://oauth2.googleapis.com/token",
            OAuthProvider::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            OAuthProvider::Yahoo => "https://api.login.yahoo.com/oauth2/get_token",
            OAuthProvider::Proton => "https://account.proton.me/token",
            OAuthProvider::Apple => "https://appleid.apple.com/auth/token",
            OAuthProvider::Fastmail => "https://api.fastmail.com/oauth/token",
            OAuthProvider::Zoho => "https://accounts.zoho.com/oauth/v2/token",
        }
    }

    pub fn default_scope(&self) -> &'static str {
        match self {
            OAuthProvider::Google => "https://mail.google.com/",
            OAuthProvider::Microsoft => "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
            OAuthProvider::Yahoo => "mail-r mail-w",
            OAuthProvider::Proton => "email",
            OAuthProvider::Apple => "email",
            OAuthProvider::Fastmail => "https://www.fastmail.com/dev/scope/mail",
            OAuthProvider::Zoho => "ZohoMail.messages.ALL",
        }
    }

    /// Provides clear instructions for using App Passwords as an alternative to OAuth2 developer apps.
    pub fn setup_instructions(&self) -> &'static str {
        match self {
            OAuthProvider::Google => {
                "Google Gmail App Passwords:\n\
                 1. Go to your Google Account at https://myaccount.google.com/apppasswords (or https://myaccount.google.com/security)\n\
                 2. Under 'How you sign in to Google', ensure 2-Step Verification is enabled.\n\
                 3. Select 'App passwords' (or visit https://myaccount.google.com/apppasswords directly).\n\
                 4. Enter an app name (e.g., 'Mail2Rust') and click 'Create'.\n\
                 5. Copy the 16-character generated password and use it with '--password' in Mail2Rust."
            }
            OAuthProvider::Microsoft => {
                "Microsoft / Outlook.com App Passwords:\n\
                 1. Go to https://account.live.com/proofs/manage/additional\n\
                 2. Under 'App passwords', click 'Create a new app password'.\n\
                 3. Copy the generated password and use it with '--password' in Mail2Rust.\n\
                 (Note: Office 365 corporate accounts may require admin consent for IMAP or modern OAuth2)."
            }
            OAuthProvider::Yahoo => {
                "Yahoo Mail App Passwords:\n\
                 1. Go to Yahoo Account Security at https://login.yahoo.com/account/security\n\
                 2. Scroll down and click 'Generate app password'.\n\
                 3. Enter 'Mail2Rust' and click 'Generate password'.\n\
                 4. Copy the 16-character code and use it with '--password' in Mail2Rust."
            }
            OAuthProvider::Proton => {
                "Proton Mail (via Proton Mail Bridge):\n\
                 Because Proton Mail uses client-side zero-access encryption (PGP),\n\
                 direct external IMAP access to Proton cloud servers is not available.\n\
                 Instead, use the official 'Proton Mail Bridge' desktop application:\n\
                 1. Install & launch 'Proton Mail Bridge' (https://proton.me/mail/bridge).\n\
                 2. Add your account inside Bridge and copy the local bridge credentials:\n\
                    - Host:     127.0.0.1 (or localhost)\n\
                    - Port:     1143\n\
                    - Username: your Proton email (e.g. user@proton.me)\n\
                    - Password: 16-character Bridge password generated in the app\n\
                 3. Connect to Proton Mail Bridge over local loopback (strict TLS verification is enforced):\n\
                    - With Bridge's local TLS certificate installed in your OS trust store:\n\
                      mail2rust imap --host 127.0.0.1 --port 1143 --username user@proton.me --password \"xxxx xxxx xxxx xxxx\" -o proton.pst\n\
                    - Or for loopback-only local plaintext Bridge mode (127.0.0.1/localhost only):\n\
                      mail2rust imap --host 127.0.0.1 --port 1143 --no-tls --username user@proton.me --password \"xxxx xxxx xxxx xxxx\" -o proton.pst\n\
                 4. In the GUI: Click the 'Proton (Bridge)' preset in the IMAP dialog."
            }
            OAuthProvider::Apple => {
                "Apple iCloud Mail App-Specific Passwords:\n\
                 Apple IDs require two-factor authentication and an App-Specific Password for IMAP access:\n\
                 1. Sign in to your Apple Account at https://appleid.apple.com\n\
                 2. Under 'Sign-In and Security', select 'App-Specific Passwords'.\n\
                 3. Click 'Generate an app-specific password', enter 'Mail2Rust', and click 'Continue'.\n\
                 4. Copy the generated 16-character password (e.g., abcd-efgh-ijkl-mnop).\n\
                 5. Use it with '--password \"abcd-efgh-ijkl-mnop\"' in Mail2Rust."
            }
            OAuthProvider::Fastmail => {
                "Fastmail App Passwords:\n\
                 Fastmail accounts with 2FA require a dedicated App Password for IMAP access:\n\
                 1. Log in to Fastmail at https://www.fastmail.com\n\
                 2. Navigate to Settings > Password & Security > Manage App Passwords.\n\
                 3. Click 'New App Password'.\n\
                 4. Name it 'Mail2Rust' and ensure 'Mail (IMAP/POP/SMTP)' is selected.\n\
                 5. Copy the generated password and use it with '--password' in Mail2Rust."
            }
            OAuthProvider::Zoho => {
                "Zoho Mail Application-Specific Passwords:\n\
                 Zoho accounts with Two-Factor Authentication require an Application-Specific Password:\n\
                 1. Log in to your Zoho Account at https://accounts.zoho.com\n\
                 2. In the left menu, click 'Security' > 'Application-Specific Passwords'.\n\
                 3. Click 'Generate New Password'.\n\
                 4. Enter 'Mail2Rust' as the Device/App name and click 'Generate'.\n\
                 5. Copy the generated code and use it with '--password' in Mail2Rust."
            }
        }
    }
}

/// Represents the response returned by an OAuth 2.0 token endpoint.
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
}

impl fmt::Debug for OAuthTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenResponse")
            .field("access_token", &"<REDACTED>")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "<REDACTED>"))
            .field("scope", &self.scope)
            .finish()
    }
}

impl OAuthTokenResponse {
    /// Saves the token data atomically without following symlinks (`0600` permissions on Unix).
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self)?;
        let path = path.as_ref();
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !meta.file_type().is_file()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to overwrite symlink or non-regular token file '{}'",
                    path.display()
                ),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to overwrite reparse-point token file '{}'", path.display()),
                ));
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("oauth.json");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                #[cfg(all(
                    any(target_os = "linux", target_os = "android"),
                    any(target_arch = "aarch64", target_arch = "arm")
                ))]
                opts.custom_flags(0x8000);
                #[cfg(all(
                    any(target_os = "linux", target_os = "android"),
                    not(any(target_arch = "aarch64", target_arch = "arm"))
                ))]
                opts.custom_flags(0x20000);
                #[cfg(any(
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                opts.custom_flags(0x0100);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to overwrite symlink token file '{}'", path.display()),
            ));
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    /// Loads token data from a previously saved JSON file.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let token: Self = serde_json::from_str(&content)?;
        Ok(token)
    }
}

/// Summarizes an OAuth error response without echoing raw response bodies or token secrets.
fn redact_oauth_error_summary(resp_body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(resp_body)
        && let Some(obj) = val.as_object()
    {
        let err_code = obj.get("error").and_then(|v| v.as_str()).map(str::trim);
        let err_desc = obj.get("error_description").and_then(|v| v.as_str()).map(str::trim);
        if let Some(code) = err_code
            && !code.is_empty()
        {
            let short_code: String = code.chars().take(64).collect();
            if let Some(desc) = err_desc
                && !desc.is_empty()
            {
                let short_desc: String = desc.chars().take(120).collect();
                return format!("oauth_error='{}', description='{}'", short_code, short_desc);
            }
            return format!("oauth_error='{}'", short_code);
        }
    }
    format!("raw response body redacted ({} bytes)", resp_body.len())
}

fn parse_oauth_token_response(
    resp_body: &str,
    context: &str,
) -> Result<OAuthTokenResponse, Box<dyn std::error::Error>> {
    serde_json::from_str(resp_body)
        .map_err(|e| format!("{}: {} ({})", context, e, redact_oauth_error_summary(resp_body)).into())
}

/// Generates an authorization URL for user browser login.
pub fn build_authorization_url(provider: OAuthProvider, client_id: &str, redirect_uri: &str, state: &str) -> String {
    format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&access_type=offline&prompt=consent",
        provider.auth_url(),
        urlencoding_simple(client_id),
        urlencoding_simple(redirect_uri),
        urlencoding_simple(provider.default_scope()),
        urlencoding_simple(state)
    )
}

/// Exchanges an authorization code for access and refresh tokens via HTTPS POST.
pub fn exchange_code_for_token(
    provider: OAuthProvider,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
) -> Result<OAuthTokenResponse, Box<dyn std::error::Error>> {
    let params = vec![
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("code", code),
        ("grant_type", "authorization_code"),
        ("redirect_uri", redirect_uri),
    ];

    let resp_body = https_post_form(provider.token_url(), &params)?;
    parse_oauth_token_response(&resp_body, "Failed to parse OAuth token response")
}

/// Refreshes an expired access token using a refresh token via HTTPS POST.
pub fn refresh_access_token(
    provider: OAuthProvider,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<OAuthTokenResponse, Box<dyn std::error::Error>> {
    let params = vec![
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ];

    let resp_body = https_post_form(provider.token_url(), &params)?;
    parse_oauth_token_response(&resp_body, "Failed to parse refreshed OAuth token")
}

/// Lightweight, zero-external-dependency HTTPS POST form-urlencoded client using `native-tls`.
fn https_post_form(url_str: &str, params: &[(&str, &str)]) -> Result<String, Box<dyn std::error::Error>> {
    if url_str.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("Invalid OAuth URL: must not contain control characters or whitespace".into());
    }

    // Parse URL (e.g. "https://oauth2.googleapis.com/token")
    let without_proto = url_str
        .strip_prefix("https://")
        .ok_or_else(|| format!("Only https:// URLs are supported: {}", url_str))?;

    let (host, path) = match without_proto.find('/') {
        Some(pos) => (&without_proto[..pos], &without_proto[pos..]),
        None => (without_proto, "/"),
    };

    // Construct form body
    let mut form_body = String::new();
    for (i, (k, v)) in params.iter().enumerate() {
        if i > 0 {
            form_body.push('&');
        }
        form_body.push_str(&urlencoding_simple(k));
        form_body.push('=');
        form_body.push_str(&urlencoding_simple(v));
    }

    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:443", host)
    } else {
        format!("{}:443", host)
    };
    let sni_host = crate::strip_ipv6_brackets(host);
    let tcp_stream = crate::jmap::connect_tcp_with_timeout(&addr, std::time::Duration::from_secs(15))?;
    tcp_stream.set_read_timeout(Some(std::time::Duration::from_secs(15)))?;
    tcp_stream.set_write_timeout(Some(std::time::Duration::from_secs(15)))?;

    let connector = TlsConnector::builder().build()?;
    let mut tls_stream = connector.connect(sni_host, tcp_stream)?;

    let request = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: mail2rust/{}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {}",
        path,
        host,
        env!("CARGO_PKG_VERSION"),
        form_body.len(),
        form_body
    );

    tls_stream.write_all(request.as_bytes())?;
    tls_stream.flush()?;

    const MAX_OAUTH_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
    let raw_response = crate::jmap::read_http_response(&mut tls_stream, MAX_OAUTH_RESPONSE_BYTES)?;
    parse_oauth_http_response(&raw_response)
}

/// Extracts and decodes the HTTP/1.1 response body (including `Transfer-Encoding: chunked`).
fn parse_oauth_http_response(raw_response: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let (header_end, sep_len) = crate::jmap::find_subsequence(raw_response, b"\r\n\r\n")
        .map(|idx| (idx, 4usize))
        .or_else(|| crate::jmap::find_subsequence(raw_response, b"\n\n").map(|idx| (idx, 2usize)))
        .ok_or_else(|| "Malformed OAuth HTTP response: missing header terminator".to_string())?;

    let header_part = String::from_utf8_lossy(&raw_response[..header_end]);
    let _status_code = crate::jmap::parse_http_status_line(&header_part)?;
    let body_bytes = &raw_response[header_end + sep_len..];

    let is_chunked = header_part.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if is_chunked {
        Ok(crate::jmap::decode_chunked_body(body_bytes)?)
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

/// Simple RFC 3986 percent-encoding for form parameters.
fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Evaluates IMAP error responses and provides actionable diagnostic advice when connecting to
/// modern providers that require OAuth2 or App Passwords (e.g. Google, Yahoo, Microsoft).
pub fn diagnose_auth_failure(host: &str, error_msg: &str) -> String {
    let mut diag = format!("IMAP Authentication Failed for host '{}':\n{}\n", host, error_msg);

    if let Some(provider) = OAuthProvider::from_host(host) {
        diag.push_str("\n----------------------------------------------------------------------\n");
        diag.push_str(&format!(
            "  DIAGNOSTIC ADVICE FOR {}:\n",
            provider.display_name().to_uppercase()
        ));
        diag.push_str("----------------------------------------------------------------------\n");
        if provider == OAuthProvider::Proton {
            diag.push_str(provider.setup_instructions());
        } else {
            diag.push_str(
                "Modern email providers no longer allow your primary account password over IMAP.\n\
                 You can connect using either of two supported methods:\n\n\
                 METHOD 1: Generate a Provider 'App Password' (Quickest & Recommended):\n",
            );
            diag.push_str(provider.setup_instructions());
            diag.push_str(
                "\n\nMETHOD 2: Authenticate using OAuth 2.0 (XOAUTH2 / OAUTHBEARER):\n\
                 - Pass your access token via: --oauth-token <TOKEN> --auth-method xoauth2\n\
                 - Or use the built-in token helper: mail2rust oauth-login\n",
            );
        }
        diag.push_str("----------------------------------------------------------------------\n");
    }

    diag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xoauth2_authenticator_format() {
        use imap::Authenticator;

        let auth = XOAuth2Authenticator {
            username: "john.doe@gmail.com".to_string(),
            access_token: "ya29.a0ARrdaM-SAMPLE-TOKEN".to_string(),
        };

        let processed = auth.process(b"");
        let expected = b"user=john.doe@gmail.com\x01auth=Bearer ya29.a0ARrdaM-SAMPLE-TOKEN\x01\x01";
        assert_eq!(processed, expected);
    }

    #[test]
    fn test_oauthbearer_authenticator_format() {
        use imap::Authenticator;

        let auth = OAuthBearerAuthenticator {
            username: "user@office365.com".to_string(),
            host: "outlook.office365.com".to_string(),
            port: 993,
            access_token: "eyJhbGciOi...".to_string(),
        };

        let processed = auth.process(b"");
        let expected =
            b"n,a=user@office365.com,\x01host=outlook.office365.com\x01port=993\x01auth=Bearer eyJhbGciOi...\x01\x01";
        assert_eq!(processed, expected);
    }

    #[test]
    fn test_provider_detection_from_host() {
        assert_eq!(OAuthProvider::from_host("imap.gmail.com"), Some(OAuthProvider::Google));
        assert_eq!(
            OAuthProvider::from_host("outlook.office365.com"),
            Some(OAuthProvider::Microsoft)
        );
        assert_eq!(
            OAuthProvider::from_host("imap.mail.yahoo.com"),
            Some(OAuthProvider::Yahoo)
        );
        assert_eq!(OAuthProvider::from_host("imap.proton.me"), Some(OAuthProvider::Proton));
        assert_eq!(OAuthProvider::from_host("imap.mail.me.com"), Some(OAuthProvider::Apple));
        assert_eq!(
            OAuthProvider::from_host("imap.fastmail.com"),
            Some(OAuthProvider::Fastmail)
        );
        assert_eq!(OAuthProvider::from_host("imap.zoho.com"), Some(OAuthProvider::Zoho));
        assert_eq!(OAuthProvider::from_host("mail.custom-domain.net"), None);
    }

    #[test]
    fn test_auth_method_parsing() {
        assert_eq!("xoauth2".parse::<ImapAuthMethod>().unwrap(), ImapAuthMethod::XOAuth2);
        assert_eq!("oauth".parse::<ImapAuthMethod>().unwrap(), ImapAuthMethod::XOAuth2);
        assert_eq!("bearer".parse::<ImapAuthMethod>().unwrap(), ImapAuthMethod::OAuthBearer);
        assert_eq!("password".parse::<ImapAuthMethod>().unwrap(), ImapAuthMethod::Password);
    }

    #[test]
    fn test_diagnose_auth_failure() {
        let msg = diagnose_auth_failure("imap.gmail.com", "[AUTHENTICATIONFAILED] Invalid credentials");
        assert!(msg.contains("DIAGNOSTIC ADVICE FOR GOOGLE"));
        assert!(msg.contains("App Passwords"));
        assert!(msg.contains("XOAUTH2"));
    }

    #[test]
    fn test_oauth_debug_redacts_secrets() {
        let resp = OAuthTokenResponse {
            access_token: "secret-access-token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("secret-refresh-token".to_string()),
            scope: Some("mail".to_string()),
        };
        let rendered = format!("{resp:?}");
        assert!(!rendered.contains("secret-access-token"));
        assert!(!rendered.contains("secret-refresh-token"));
        assert!(rendered.contains("<REDACTED>"));

        let xoauth = XOAuth2Authenticator {
            username: "u@example.com".to_string(),
            access_token: "secret-xoauth-tok".to_string(),
        };
        assert!(!format!("{xoauth:?}").contains("secret-xoauth-tok"));
        assert!(format!("{xoauth:?}").contains("<REDACTED>"));

        let bearer = OAuthBearerAuthenticator {
            username: "u@example.com".to_string(),
            host: "imap.example.com".to_string(),
            port: 993,
            access_token: "secret-bearer-tok".to_string(),
        };
        assert!(!format!("{bearer:?}").contains("secret-bearer-tok"));
        assert!(format!("{bearer:?}").contains("<REDACTED>"));
    }

    #[test]
    fn test_oauth_parse_error_redacts_raw_response_body_and_secrets() {
        let partial_secret_json = r#"{"access_token":"ya29.super-secret-leak","refresh_token":"1//secret-refresh"}"#;
        let err = parse_oauth_token_response(partial_secret_json, "Failed to parse OAuth token response")
            .expect_err("missing token_type must fail");
        let rendered = err.to_string();
        assert!(!rendered.contains("ya29.super-secret-leak"));
        assert!(!rendered.contains("1//secret-refresh"));
        assert!(rendered.contains("redacted"));

        let oauth_err_json =
            r#"{"error":"invalid_grant","error_description":"Token expired","access_token":"never-leak-this"}"#;
        let err2 = parse_oauth_token_response(oauth_err_json, "Failed to parse refreshed OAuth token")
            .expect_err("error payload must fail");
        let rendered2 = err2.to_string();
        assert!(rendered2.contains("invalid_grant"));
        assert!(!rendered2.contains("never-leak-this"));
    }

    #[test]
    fn test_proton_setup_instructions_omit_stale_insecure_flag() {
        let instructions = OAuthProvider::Proton.setup_instructions();
        assert!(!instructions.contains("--insecure"));
    }

    #[cfg(unix)]
    #[test]
    fn test_oauth_save_to_file_uses_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mail2rust_oauth_perm_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tokens.json");

        let resp = OAuthTokenResponse {
            access_token: "secret-access".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("secret-refresh".to_string()),
            scope: Some("mail".to_string()),
        };
        resp.save_to_file(&path).expect("save_to_file");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token file must have 0600 permissions, got {:o}", mode);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oauth_http_response_decodes_chunked_transfer_encoding() {
        let part1 = r#"{"access_token":"tok_chunked_123","#;
        let part2 = r#""token_type":"Bearer","expires_in":3600}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            part1.len(),
            part1,
            part2.len(),
            part2
        );
        let body = parse_oauth_http_response(raw.as_bytes()).expect("chunked OAuth HTTP response");
        let parsed = parse_oauth_token_response(&body, "test").expect("parse chunked token JSON");
        assert_eq!(parsed.access_token, "tok_chunked_123");
        assert_eq!(parsed.token_type, "Bearer");
        assert_eq!(parsed.expires_in, Some(3600));
    }

    #[test]
    fn test_oauth_http_response_rejects_malformed_headers() {
        let err = parse_oauth_http_response(b"NOT_AN_HTTP_RESPONSE").expect_err("missing headers");
        assert!(err.to_string().contains("missing header terminator"));

        let err2 = parse_oauth_http_response(b"GARBAGE_STATUS\r\n\r\n{}").expect_err("bad status line");
        assert!(err2.to_string().contains("Malformed HTTP"));
    }
}
