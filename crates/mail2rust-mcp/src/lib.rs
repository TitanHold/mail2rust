#![forbid(unsafe_code)]

pub use guap_mcp::PolicyMode;
use guap_mcp::{JsonRpcError, McpServerRegistry, McpToolError, RollbackSnapshot, validate_against_schema};
use mail2rust_core::{
    DedupEngine, DedupStrategy, EmailMessage, FormatSniffer, MailboxFormat, MailboxMerger, MergeFolderStrategy,
    MergeOptions, MergeSourceConfig, ingest_path,
};
use mail2rust_eml::{EmlExporter, EmlLayout, EmlNaming};
use mail2rust_filter::{SplitConfig, SplitMode, VolumeSplitter};
use mail2rust_forensics::{BatesRange, ForensicEngine};
use mail2rust_mbox::MboxFileExporter;
use mail2rust_pst::{PstReader, PstValidator, PstWriter};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "mail2rust-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_ISSUED_SNAPSHOTS: usize = 1024;
const MAX_SNAPSHOT_ID_LEN: usize = 128;
const MAX_ROLLBACK_RECEIPT_BYTES: usize = 10 * 1024 * 1024;
const ROLLBACK_FILE_SUFFIX: &str = ".rollback.json";
static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn apply_open_no_symlink(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

fn write_bytes_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating parent directory for '{}': {e}", path.display()))?;
    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("restore");
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_open_no_symlink(&mut opts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed staging restore file for '{}': {e}", path.display()));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed restoring '{}': {e}", path.display()));
    }
    Ok(())
}

fn check_protected_roots(path_str: &str, protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    let candidate = Path::new(path_str);
    for root in protected_roots {
        if guap_table::try_is_inside_root(candidate, root).unwrap_or(true) {
            return Err(json!({
                "code": -32003,
                "message": format!(
                    "SAFETY REFUSAL: path '{path_str}' falls inside protected root '{}' (or could not be safely validated)",
                    root.display()
                )
            }));
        }
    }
    Ok(())
}

fn validate_write_targets_against_roots(args: &Value, keys: &[&str], protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    for key in keys {
        if let Some(p) = args
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            check_protected_roots(p, protected_roots)?;
        }
    }
    Ok(())
}

fn validate_snapshot_id(snapshot_id: &str) -> bool {
    !snapshot_id.is_empty()
        && snapshot_id.len() <= MAX_SNAPSHOT_ID_LEN
        && !snapshot_id.starts_with('.')
        && !snapshot_id.contains("..")
        && snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn ensure_rollback_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rollback directory path must not be empty",
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must not be a symlink", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback path '{}' is not a directory", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must be a real directory", dir.display()),
                ));
            }
        }
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

fn verify_existing_rollback_dir(dir: &Path) -> Result<(), JsonRpcError> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' is unavailable",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' must be a non-symlink directory",
            dir.display()
        )));
    }
    Ok(())
}

fn rollback_snapshot_path(dir: &Path, snapshot_id: &str) -> Result<PathBuf, JsonRpcError> {
    if !validate_snapshot_id(snapshot_id) {
        return Err(JsonRpcError::policy_denied(
            "SAFETY REFUSAL: invalid rollback snapshot_id",
        ));
    }
    Ok(dir.join(format!("{snapshot_id}{ROLLBACK_FILE_SUFFIX}")))
}

fn persist_snapshot_atomic(dir: &Path, snapshot: &RollbackSnapshot) -> std::io::Result<()> {
    if !validate_snapshot_id(&snapshot.snapshot_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid rollback snapshot_id",
        ));
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("rollback directory '{}' must be a non-symlink directory", dir.display()),
        ));
    }

    let bytes =
        serde_json::to_vec_pretty(snapshot).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "rollback snapshot '{}' exceeds {} byte limit",
                snapshot.snapshot_id, MAX_ROLLBACK_RECEIPT_BYTES
            ),
        ));
    }

    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!(
        ".{}.{}.{nanos}.{seq}.tmp",
        snapshot.snapshot_id,
        std::process::id()
    ));
    let dst_path = dir.join(format!("{}{ROLLBACK_FILE_SUFFIX}", snapshot.snapshot_id));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn read_verified_snapshot_file(
    dir: &Path,
    snapshot: &RollbackSnapshot,
) -> Result<(PathBuf, RollbackSnapshot), JsonRpcError> {
    verify_existing_rollback_dir(dir)?;
    let path = rollback_snapshot_path(dir, &snapshot.snapshot_id)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was already consumed",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a regular file",
            snapshot.snapshot_id
        )));
    }
    if meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64 {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    apply_open_no_symlink(&mut open_opts);
    let file = open_opts.open(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' could not be opened",
            snapshot.snapshot_id
        ))
    })?;
    let open_meta = file.metadata().map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' metadata unavailable",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&open_meta)
        || !open_meta.file_type().is_file()
        || !same_file_identity(&meta, &open_meta)
        || open_meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64
    {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a valid bounded regular file",
            snapshot.snapshot_id
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' could not be read",
                snapshot.snapshot_id
            ))
        })?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let recorded: RollbackSnapshot = serde_json::from_slice(&bytes).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is malformed",
            snapshot.snapshot_id
        ))
    })?;
    if recorded.snapshot_id != snapshot.snapshot_id || recorded != *snapshot {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
            snapshot.snapshot_id
        )));
    }
    Ok((path, recorded))
}

#[derive(Debug, Default)]
struct IssuedSnapshotRegistry {
    entries: HashMap<String, (RollbackSnapshot, bool)>,
    order: VecDeque<String>,
    storage_dir: Option<PathBuf>,
}

impl IssuedSnapshotRegistry {
    fn with_dir(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        ensure_rollback_dir(&dir)?;
        Ok(Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            storage_dir: Some(dir),
        })
    }

    fn record(&mut self, snapshot: RollbackSnapshot, is_live_issued: bool) {
        if is_live_issued
            && snapshot.restorable
            && let Some(ref dir) = self.storage_dir
            && let Err(e) = persist_snapshot_atomic(dir, &snapshot)
        {
            error!(
                snapshot_id = %snapshot.snapshot_id,
                error = %e,
                "Failed persisting live rollback snapshot"
            );
            return;
        }
        if self.entries.contains_key(&snapshot.snapshot_id) {
            self.order.retain(|id| id != &snapshot.snapshot_id);
        }
        while self.entries.len() >= MAX_ISSUED_SNAPSHOTS {
            if let Some(oldest_id) = self.order.pop_front() {
                self.entries.remove(&oldest_id);
            } else {
                break;
            }
        }
        self.order.push_back(snapshot.snapshot_id.clone());
        self.entries
            .insert(snapshot.snapshot_id.clone(), (snapshot, is_live_issued));
    }

    fn get(&self, snapshot_id: &str) -> Option<(RollbackSnapshot, bool)> {
        self.entries.get(snapshot_id).cloned()
    }

    fn remove(&mut self, snapshot_id: &str) -> Option<(RollbackSnapshot, bool)> {
        let removed = self.entries.remove(snapshot_id);
        if removed.is_some() {
            self.order.retain(|id| id != snapshot_id);
        }
        removed
    }

    fn verify_and_checkout(
        &mut self,
        client_snap: &RollbackSnapshot,
        client_snap_val: &Value,
        dry_run: bool,
    ) -> Result<RollbackSnapshot, JsonRpcError> {
        if let Some(ref dir) = self.storage_dir {
            if dry_run
                && let Some((stored, is_live_issued)) = self.entries.get(&client_snap.snapshot_id)
                && !*is_live_issued
            {
                let stored_val = serde_json::to_value(stored)
                    .map_err(|e| JsonRpcError::internal_error(format!("failed serializing stored snapshot: {e}")))?;
                if snapshots_canonically_equal(client_snap, stored)
                    && canonicalize_json(client_snap_val) == canonicalize_json(&stored_val)
                {
                    return Ok(stored.clone());
                }
                return Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
                    client_snap.snapshot_id
                )));
            }

            let (path, recorded) = read_verified_snapshot_file(dir, client_snap)?;
            let stored_val = serde_json::to_value(&recorded)
                .map_err(|e| JsonRpcError::internal_error(format!("failed serializing stored snapshot: {e}")))?;
            if !snapshots_canonically_equal(client_snap, &recorded)
                || canonicalize_json(client_snap_val) != canonicalize_json(&stored_val)
            {
                return Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
                    client_snap.snapshot_id
                )));
            }
            if !dry_run {
                fs::remove_file(&path).map_err(|_| {
                    JsonRpcError::policy_denied(format!(
                        "SAFETY REFUSAL: rollback snapshot '{}' could not be consumed or was already used",
                        client_snap.snapshot_id
                    ))
                })?;
                self.remove(&client_snap.snapshot_id);
            }
            return Ok(recorded);
        }

        let Some((stored, is_live_issued)) = self.get(&client_snap.snapshot_id) else {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server session",
                client_snap.snapshot_id
            )));
        };
        if !dry_run && !is_live_issued {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: dry-run preview snapshot '{}' cannot be used for a live rollback",
                client_snap.snapshot_id
            )));
        }
        let stored_val = serde_json::to_value(&stored)
            .map_err(|e| JsonRpcError::internal_error(format!("failed serializing stored snapshot: {e}")))?;
        if !snapshots_canonically_equal(client_snap, &stored)
            || canonicalize_json(client_snap_val) != canonicalize_json(&stored_val)
        {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
                client_snap.snapshot_id
            )));
        }
        if !dry_run {
            self.remove(&client_snap.snapshot_id);
        }
        Ok(stored)
    }
}

static ISSUED_SNAPSHOTS: OnceLock<Mutex<IssuedSnapshotRegistry>> = OnceLock::new();

fn issued_snapshots() -> &'static Mutex<IssuedSnapshotRegistry> {
    ISSUED_SNAPSHOTS.get_or_init(|| Mutex::new(IssuedSnapshotRegistry::default()))
}

fn record_issued_snapshot(registry: &Mutex<IssuedSnapshotRegistry>, snapshot: RollbackSnapshot, is_live_issued: bool) {
    let mut guard = registry.lock().unwrap_or_else(|e| e.into_inner());
    guard.record(snapshot, is_live_issued);
}

fn record_snapshot_from_payload(registry: &Mutex<IssuedSnapshotRegistry>, payload: &Value, is_live_issued: bool) {
    if let Some(snap_val) = payload.get("rollback_snapshot")
        && let Ok(snap) = serde_json::from_value::<RollbackSnapshot>(snap_val.clone())
    {
        record_issued_snapshot(registry, snap, is_live_issued);
    }
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn snapshots_canonically_equal(client: &RollbackSnapshot, stored: &RollbackSnapshot) -> bool {
    client.snapshot_id == stored.snapshot_id
        && client.action == stored.action
        && client.target == stored.target
        && client.captured_at_utc == stored.captured_at_utc
        && client.restore_hint == stored.restore_hint
        && client.restorable == stored.restorable
        && canonicalize_json(&client.before_state) == canonicalize_json(&stored.before_state)
}

fn is_legacy_rollback_action(name: &str) -> bool {
    matches!(
        name,
        "mail2rust_convert" | "mail2rust_audit" | "mail2rust_split" | "mail2rust_merge"
    )
}

fn is_outlook_tool(name: &str) -> bool {
    let reg = build_outlook_registry(PolicyMode::ReadOnlyOnly);
    reg.list_tools()
        .as_array()
        .is_some_and(|arr| arr.iter().any(|t| t.get("name").and_then(Value::as_str) == Some(name)))
}

fn verify_and_checkout_snapshot(
    registry: &Mutex<IssuedSnapshotRegistry>,
    client_snap: &RollbackSnapshot,
    client_snap_val: &Value,
    dry_run: bool,
) -> Result<RollbackSnapshot, JsonRpcError> {
    let mut guard = registry.lock().unwrap_or_else(|e| e.into_inner());
    guard.verify_and_checkout(client_snap, client_snap_val, dry_run)
}

/// Universal reader helper that supports both PST/OST and other formats
pub fn read_mailbox_messages(source: &Path) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
    let fmt = FormatSniffer::sniff_path(source);
    if fmt == MailboxFormat::Pst || fmt == MailboxFormat::Ost {
        return Ok(PstReader::read_path(source)?);
    }
    ingest_path(source)
}

/// Helper to write messages into a 64-bit Unicode MS-PST file
pub fn export_pst_file(messages: &[EmailMessage], dest_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = File::create(dest_path)?;
    let mut writer = PstWriter::new(file, true)?;

    for msg in messages {
        let nid = writer.ensure_folder_path(&msg.folder_path, None)?;
        writer.add_message(msg, nid)?;
    }

    writer.finalize()?;
    Ok(())
}

/// Helper to export messages into a directory tree of standard .eml files
pub fn export_eml_tree(messages: &[EmailMessage], dest_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dest_dir)?;
    let mut exporter = EmlExporter::new(dest_dir, EmlLayout::Folder).with_naming(EmlNaming::Subject);
    for msg in messages {
        exporter.export_message(msg)?;
    }
    Ok(())
}

/// Helper to export messages into an MBOX archive
pub fn export_mbox_file(
    messages: &[EmailMessage],
    dest_path: &Path,
    compress: bool,
) -> Result<usize, Box<dyn std::error::Error>> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(MboxFileExporter::export_to_file(messages, dest_path, compress)?)
}

/// Builds a `guap_mcp::McpServerRegistry` containing all Outlook & Office tools under `policy`.
pub fn build_outlook_registry(policy: PolicyMode) -> McpServerRegistry {
    let mut reg = McpServerRegistry::new(policy).with_server_info(SERVER_NAME, SERVER_VERSION);
    mail2rust_outlook::register_outlook_mcp_commands(&mut reg);
    reg
}

/// Returns the 6 legacy tool definitions with their JSON schemas.
fn get_legacy_tools_manifest() -> Vec<Value> {
    vec![
        json!({
            "name": "mail2rust_sniff",
            "description": "Inspect magic bytes and identify mailbox format (PST, OST, MBOX, EML, EMLX, MSG, OLM, Maildir).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to mailbox file or directory"
                    }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "mail2rust_validate_pst",
            "description": "Validate 64-bit Unicode MS-PST binary integrity, CRC-32 header, and B-Trees without Outlook.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to .pst file to validate"
                    }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "mail2rust_convert",
            "description": "Convert mailbox between formats (e.g. MBOX to PST, PST to EML tree, EML to PST, Maildir to PST).",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "description": "Source mailbox file or folder"
                    },
                    "destination": {
                        "type": "string",
                        "description": "Target destination file (.pst/.mbox) or directory (for EML tree)"
                    },
                    "target_format": {
                        "type": "string",
                        "enum": ["pst", "eml", "mbox"],
                        "description": "Optional explicit target format ('pst', 'eml', 'mbox'). If omitted, inferred from destination extension."
                    },
                    "dedup": {
                        "type": "boolean",
                        "description": "Deduplicate messages by SHA-256 hash (default: false)"
                    },
                    "checkpoint_file": {
                        "type": "string",
                        "description": "Optional path to JSON or JSONL state file to track progress and enable incremental restarts"
                    },
                    "resume": {
                        "type": "boolean",
                        "description": "Resume from checkpoint_file, skipping already migrated messages (default: false)"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview conversion plan without writing files"
                    },
                    "confirm_destructive": {
                        "type": "boolean",
                        "description": "Must be true to write converted archives under AllowMutating policy"
                    }
                },
                "required": ["source", "destination"]
            }
        }),
        json!({
            "name": "mail2rust_audit",
            "description": "Perform forensic audit on mailbox: compute SHA-256 hashes, Bates stamping, and chain of custody.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Mailbox file or folder to audit"
                    },
                    "case_number": {
                        "type": "string",
                        "description": "Case or investigation reference number (e.g. CASE-2026-001)"
                    },
                    "examiner": {
                        "type": "string",
                        "description": "Forensic examiner name or agent handle"
                    },
                    "bates_prefix": {
                        "type": "string",
                        "description": "Bates stamp prefix (e.g. EVIDENCE)"
                    },
                    "output_csv": {
                        "type": "string",
                        "description": "Optional CSV output file path for forensic manifest (writing to disk requires AllowMutating + confirm_destructive=true)"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview CSV export without writing files"
                    },
                    "confirm_destructive": {
                        "type": "boolean",
                        "description": "Must be true when output_csv is specified under AllowMutating policy"
                    }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "mail2rust_split",
            "description": "Split oversized mailbox (e.g. >20GB or >50GB) into chunked volume archives preserving folder hierarchies.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "description": "Source mailbox file or folder"
                    },
                    "destination_dir": {
                        "type": "string",
                        "description": "Directory where split volumes will be saved"
                    },
                    "max_volume_mb": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum size per volume in megabytes (default: 20000 = 20GB)"
                    },
                    "strategy": {
                        "type": "string",
                        "enum": ["size", "year"],
                        "description": "Split strategy: 'size' (default) or 'year'"
                    },
                    "target_format": {
                        "type": "string",
                        "enum": ["pst", "mbox", "eml"],
                        "description": "Output format for split volumes (default: pst)"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview split plan without writing volumes"
                    },
                    "confirm_destructive": {
                        "type": "boolean",
                        "description": "Must be true to write split volumes under AllowMutating policy"
                    }
                },
                "required": ["source", "destination_dir"]
            }
        }),
        json!({
            "name": "mail2rust_merge",
            "description": "Merge multiple disparate mailbox archives into a unified container with cross-archive deduplication.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sources": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "List of source mailbox file/directory paths"
                    },
                    "destination": {
                        "type": "string",
                        "description": "Destination file path (.pst/.mbox) or folder (.eml)"
                    },
                    "dedup": {
                        "type": "boolean",
                        "description": "Deduplicate identical messages across archives (default: true)"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview merge plan without writing destination archive"
                    },
                    "confirm_destructive": {
                        "type": "boolean",
                        "description": "Must be true to write merged archive under AllowMutating policy"
                    }
                },
                "required": ["sources", "destination"]
            }
        }),
    ]
}

/// Returns list of available tools with their JSON schema (6 legacy + 9 Outlook/Office = 15 tools)
pub fn get_tools_manifest() -> Value {
    let mut tools = get_legacy_tools_manifest();

    let outlook_reg = build_outlook_registry(PolicyMode::ReadOnlyOnly);
    if let Value::Array(extra) = outlook_reg.list_tools() {
        tools.extend(extra);
    }
    Value::Array(tools)
}

/// Executes a tool call and returns the JSON result
pub fn call_tool(name: &str, arguments: &Value) -> Result<Value, String> {
    match name {
        "mail2rust_sniff" => {
            let path_str = arguments
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'path'".to_string())?;
            let path = Path::new(path_str);
            if !path.exists() {
                return Err(format!("File or directory does not exist: {}", path_str));
            }
            let format = FormatSniffer::sniff_path(path);
            let metadata = std::fs::metadata(path).ok();
            let size = metadata.as_ref().map(|m| m.len()).unwrap_or(0);
            let is_dir = path.is_dir();

            let recommended = match format {
                MailboxFormat::Pst => "mail2rust_validate_pst or mail2rust_convert",
                MailboxFormat::Ost => "mail2rust_convert (OST to PST/EML)",
                _ => "mail2rust_convert or mail2rust_audit",
            };

            Ok(json!({
                "path": path_str,
                "format": format.name(),
                "enum_variant": format!("{:?}", format),
                "size_bytes": size,
                "size_human": format!("{:.2} MB", size as f64 / (1024.0 * 1024.0)),
                "is_directory": is_dir,
                "recommended_action": recommended
            }))
        }

        "mail2rust_validate_pst" => {
            let path_str = arguments
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'path'".to_string())?;
            let path = Path::new(path_str);
            if !path.exists() {
                return Err(format!("PST file does not exist: {}", path_str));
            }
            let file = File::open(path).map_err(|e| format!("Failed to open file: {}", e))?;
            let report = PstValidator::validate(file).map_err(|e| format!("Validation error: {}", e))?;

            Ok(json!({
                "path": path_str,
                "is_valid": report.is_valid,
                "magic": report.magic,
                "client_magic": report.client_magic,
                "format": report.format,
                "version": report.version,
                "encryption_method": report.encryption_method,
                "declared_crc": format!("0x{:08X}", report.declared_crc),
                "calculated_crc": format!("0x{:08X}", report.calculated_crc),
                "crc_match": report.crc_match,
                "nbt_root_bid": format!("0x{:X}", report.nbt_root_bid),
                "bbt_root_bid": format!("0x{:X}", report.bbt_root_bid),
                "summary": if report.is_valid {
                    "MS-PST 64-bit Unicode file passes all header, CRC-32, and B-Tree specification checks."
                } else {
                    "File failed MS-PST specification validation."
                }
            }))
        }

        "mail2rust_convert" => {
            let src_str = arguments
                .get("source")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'source'".to_string())?;
            let dest_str = arguments
                .get("destination")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'destination'".to_string())?;
            let target_format = arguments.get("target_format").and_then(|v| v.as_str());
            let dedup = arguments.get("dedup").and_then(|v| v.as_bool()).unwrap_or(false);
            let checkpoint_file = arguments.get("checkpoint_file").and_then(|v| v.as_str());
            let resume = arguments.get("resume").and_then(|v| v.as_bool()).unwrap_or(false);

            let src_path = Path::new(src_str);
            let dest_path = Path::new(dest_str);

            if !src_path.exists() {
                return Err(format!("Source path does not exist: {}", src_str));
            }

            // Cap combined raw inline backup at 4 MiB (<= 8 MiB hex) so persisted receipts always
            // stay under MAX_ROLLBACK_RECEIPT_BYTES (10 MiB) and MAX_RPC_LINE_BYTES (16 MiB).
            const MAX_INLINE_BACKUP_BYTES: u64 = 4 * 1024 * 1024;
            let dest_existed = dest_path.exists();
            let dest_parent_existed = dest_path
                .parent()
                .is_none_or(|p| p.as_os_str().is_empty() || p.exists());
            let checkpoint_existed = checkpoint_file.map(|p| Path::new(p).exists()).unwrap_or(false);
            let checkpoint_parent_existed = checkpoint_file.map(|p| {
                Path::new(p)
                    .parent()
                    .is_none_or(|par| par.as_os_str().is_empty() || par.exists())
            });
            let dest_file_len = if dest_existed {
                std::fs::metadata(dest_path)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
            } else {
                None
            };
            let chk_file_len = if checkpoint_existed {
                checkpoint_file.and_then(|chk| {
                    std::fs::metadata(Path::new(chk))
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                })
            } else {
                None
            };
            let combined_inline_ok =
                dest_file_len.unwrap_or(0).saturating_add(chk_file_len.unwrap_or(0)) <= MAX_INLINE_BACKUP_BYTES;
            let previous_dest_hex = if dest_existed && combined_inline_ok && dest_file_len.is_some() {
                std::fs::read(dest_path).ok().map(|bytes| encode_hex(&bytes))
            } else {
                None
            };
            let previous_checkpoint_hex = if checkpoint_existed && combined_inline_ok && chk_file_len.is_some() {
                checkpoint_file.and_then(|chk| std::fs::read(Path::new(chk)).ok().map(|bytes| encode_hex(&bytes)))
            } else {
                None
            };

            let start_time = std::time::Instant::now();
            let mut messages = read_mailbox_messages(src_path).map_err(|e| format!("Ingestion failed: {}", e))?;
            let total_ingested = messages.len();
            let mut duplicates_skipped = 0;
            let mut already_migrated = 0;

            let mut checkpoint = if let Some(chk_path) = checkpoint_file {
                let p = Path::new(chk_path);
                if p.exists() && (resume || p.extension().is_some_and(|e| e.eq_ignore_ascii_case("jsonl"))) {
                    match mail2rust_sync::CheckpointManager::load(p) {
                        Ok(loaded) => {
                            let (delta, skipped) =
                                mail2rust_sync::CheckpointManager::calculate_delta(&messages, &loaded);
                            already_migrated = skipped;
                            messages = delta;
                            loaded
                        }
                        Err(_) => mail2rust_sync::CheckpointManager::new_checkpoint(src_str, dest_str),
                    }
                } else {
                    mail2rust_sync::CheckpointManager::new_checkpoint(src_str, dest_str)
                }
            } else {
                mail2rust_sync::CheckpointManager::new_checkpoint(src_str, dest_str)
            };

            if dedup {
                let (unique, dups) = DedupEngine::deduplicate(messages, DedupStrategy::Sha256);
                duplicates_skipped = dups.len();
                messages = unique;
            }

            let ext = dest_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();
            let target = target_format.unwrap_or(if ext == "pst" {
                "pst"
            } else if ext == "mbox" {
                "mbox"
            } else {
                "eml"
            });

            match target {
                "pst" => {
                    export_pst_file(&messages, dest_path).map_err(|e| format!("PST write failed: {}", e))?;
                }
                "mbox" => {
                    export_mbox_file(&messages, dest_path, false).map_err(|e| format!("MBOX write failed: {}", e))?;
                }
                "eml" => {
                    export_eml_tree(&messages, dest_path).map_err(|e| format!("EML export failed: {}", e))?;
                }
                other => return Err(format!("Unsupported target format: {}", other)),
            }

            if let Some(chk_path) = checkpoint_file {
                let p = Path::new(chk_path);
                if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("jsonl")) {
                    for m in &messages {
                        let _ = mail2rust_sync::CheckpointManager::append_jsonl_message(p, m, None);
                    }
                } else {
                    mail2rust_sync::CheckpointManager::commit_run(&mut checkpoint, &messages);
                    let _ = mail2rust_sync::CheckpointManager::save_atomic(&checkpoint, p);
                }
            }

            let elapsed_ms = start_time.elapsed().as_millis();
            let restorable = (!dest_existed || previous_dest_hex.is_some())
                && (!checkpoint_existed || previous_checkpoint_hex.is_some());
            let restore_hint = if !restorable {
                format!(
                    "Pre-existing destination '{}' cannot be auto-restored; restore manually",
                    dest_str
                )
            } else if dest_existed {
                format!("Restore pre-existing destination '{}'", dest_str)
            } else {
                format!("Remove converted output '{}'", dest_str)
            };
            let rollback_snapshot = RollbackSnapshot::new(
                "mail2rust_convert",
                dest_str,
                json!({
                    "destination": dest_str,
                    "dest_existed": dest_existed,
                    "dest_parent_existed": dest_parent_existed,
                    "previous_dest_hex": previous_dest_hex,
                    "target_format": target,
                    "checkpoint_file": checkpoint_file,
                    "checkpoint_existed": checkpoint_existed,
                    "checkpoint_parent_existed": checkpoint_parent_existed,
                    "previous_checkpoint_hex": previous_checkpoint_hex,
                }),
                restore_hint,
                restorable,
            );

            Ok(json!({
                "status": "success",
                "source": src_str,
                "destination": dest_str,
                "target_format": target,
                "messages_ingested": total_ingested,
                "already_migrated": already_migrated,
                "messages_written": messages.len(),
                "duplicates_skipped": duplicates_skipped,
                "checkpoint_file": checkpoint_file,
                "elapsed_ms": elapsed_ms,
                "rollback_snapshot": rollback_snapshot
            }))
        }

        "mail2rust_audit" => {
            let path_str = arguments
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'path'".to_string())?;
            let case_number = arguments
                .get("case_number")
                .and_then(|v| v.as_str())
                .unwrap_or("CASE-2026-M2R");
            let examiner = arguments
                .get("examiner")
                .and_then(|v| v.as_str())
                .unwrap_or("Autonomous Agent");
            let bates_prefix = arguments.get("bates_prefix").and_then(|v| v.as_str());
            let output_csv = arguments
                .get("output_csv")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let path = Path::new(path_str);
            if !path.exists() {
                return Err(format!("Mailbox path does not exist: {}", path_str));
            }

            let mut messages = read_mailbox_messages(path).map_err(|e| format!("Ingestion failed: {}", e))?;

            let bates_range = if let Some(pfx) = bates_prefix {
                ForensicEngine::apply_bates_stamping(&mut messages, pfx, 1000, 7)
            } else {
                BatesRange {
                    start: "N/A".to_string(),
                    end: "N/A".to_string(),
                }
            };

            let manifest = ForensicEngine::generate_manifest(
                &messages,
                case_number,
                examiner,
                path_str,
                output_csv.unwrap_or("audit_manifest.csv"),
                bates_range.clone(),
            );

            let rollback_snapshot = if let Some(csv_path) = output_csv {
                const MAX_INLINE_CSV_BYTES: u64 = 4 * 1024 * 1024;
                let p = Path::new(csv_path);
                let csv_existed = p.exists();
                let parent_existed = p.parent().is_none_or(|par| par.as_os_str().is_empty() || par.exists());
                let previous_csv = if csv_existed {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file() && m.len() <= MAX_INLINE_CSV_BYTES)
                        .and_then(|_| std::fs::read_to_string(p).ok())
                } else {
                    None
                };
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent).ok();
                }
                ForensicEngine::export_manifest_csv(&messages, p)
                    .map_err(|e| format!("Failed to export CSV: {}", e))?;
                let restorable = !csv_existed || previous_csv.is_some();
                let restore_hint = if !restorable {
                    format!(
                        "Pre-existing CSV '{}' exceeds inline backup limit; restore manually",
                        csv_path
                    )
                } else if csv_existed {
                    format!("Restore previous CSV contents at '{}'", csv_path)
                } else {
                    format!("Remove exported audit CSV '{}'", csv_path)
                };
                Some(RollbackSnapshot::new(
                    "mail2rust_audit",
                    csv_path,
                    json!({
                        "output_csv": csv_path,
                        "csv_existed": csv_existed,
                        "parent_existed": parent_existed,
                        "previous_csv": previous_csv,
                    }),
                    restore_hint,
                    restorable,
                ))
            } else {
                None
            };

            let mut out = json!({
                "status": "success",
                "case_number": manifest.case_number,
                "examiner": manifest.examiner,
                "source": manifest.source_container,
                "total_items": manifest.total_items,
                "total_size_bytes": manifest.total_size_bytes,
                "root_sha256": manifest.root_sha256,
                "bates_start": manifest.bates_range.start,
                "bates_end": manifest.bates_range.end,
                "output_csv": output_csv
            });
            if let (Some(snap), Some(obj)) = (rollback_snapshot, out.as_object_mut()) {
                obj.insert("rollback_snapshot".to_string(), json!(snap));
            }
            Ok(out)
        }

        "mail2rust_split" => {
            let src_str = arguments
                .get("source")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'source'".to_string())?;
            let dest_dir_str = arguments
                .get("destination_dir")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'destination_dir'".to_string())?;
            let max_volume_bytes = parse_max_volume_bytes(arguments)?;
            let strategy_str = arguments.get("strategy").and_then(|v| v.as_str()).unwrap_or("size");
            let target_ext = arguments
                .get("target_format")
                .and_then(|v| v.as_str())
                .unwrap_or("pst")
                .to_string();

            let src_path = Path::new(src_str);
            let dest_dir = Path::new(dest_dir_str);

            if !src_path.exists() {
                return Err(format!("Source does not exist: {}", src_str));
            }
            let dir_existed = dest_dir.exists();
            let preexisting_entries: std::collections::BTreeSet<String> = if dest_dir.is_dir() {
                std::fs::read_dir(dest_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.ok().and_then(|de| de.file_name().into_string().ok()))
                    .collect()
            } else {
                std::collections::BTreeSet::new()
            };
            std::fs::create_dir_all(dest_dir).map_err(|e| format!("Cannot create dir: {}", e))?;

            let messages = read_mailbox_messages(src_path).map_err(|e| format!("Ingestion failed: {}", e))?;

            let config = SplitConfig {
                max_volume_bytes,
                cluster_threads: true,
                file_prefix: "part".to_string(),
                target_ext: target_ext.clone(),
            };

            let mode = if strategy_str.eq_ignore_ascii_case("year") {
                SplitMode::Year
            } else {
                SplitMode::Size
            };

            let volumes = VolumeSplitter::split_with_mode(&messages, &config, &mode);
            let mut created = Vec::new();
            let mut created_paths = Vec::new();
            let mut overwrote_existing = false;

            for vol in &volumes {
                let vol_path = dest_dir.join(&vol.file_name);
                if preexisting_entries.contains(&vol.file_name) || vol_path.exists() {
                    overwrote_existing = true;
                }
                if target_ext == "pst" {
                    export_pst_file(&vol.messages, &vol_path).map_err(|e| format!("Failed writing volume: {}", e))?;
                } else if target_ext == "mbox" {
                    export_mbox_file(&vol.messages, &vol_path, false)
                        .map_err(|e| format!("Failed writing volume: {}", e))?;
                } else {
                    export_eml_tree(&vol.messages, &vol_path).map_err(|e| format!("Failed writing volume: {}", e))?;
                }
                created_paths.push(vol_path.display().to_string());
                created.push(json!({
                    "volume_index": vol.volume_index,
                    "file_name": vol.file_name,
                    "path": vol_path.to_string_lossy(),
                    "messages_count": vol.messages.len(),
                    "size_bytes": vol.total_size_bytes
                }));
            }

            let restorable = !overwrote_existing;
            let restore_hint = if restorable {
                format!("Remove {} split volume(s) from '{}'", created_paths.len(), dest_dir_str)
            } else {
                format!(
                    "One or more split volumes overwrote pre-existing entries in '{dest_dir_str}'; restore manually"
                )
            };
            let rollback_snapshot = RollbackSnapshot::new(
                "mail2rust_split",
                dest_dir_str,
                json!({
                    "destination_dir": dest_dir_str,
                    "dir_existed": dir_existed,
                    "overwrote_existing": overwrote_existing,
                    "created_paths": created_paths,
                }),
                restore_hint,
                restorable,
            );

            Ok(json!({
                "status": "success",
                "source": src_str,
                "destination_dir": dest_dir_str,
                "strategy": strategy_str,
                "volumes_count": volumes.len(),
                "volumes": created,
                "rollback_snapshot": rollback_snapshot
            }))
        }

        "mail2rust_merge" => {
            let sources_val = arguments
                .get("sources")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Missing array parameter 'sources'".to_string())?;
            let dest_str = arguments
                .get("destination")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing parameter 'destination'".to_string())?;
            let dedup = arguments.get("dedup").and_then(|v| v.as_bool()).unwrap_or(true);

            let mut source_configs = Vec::new();
            for item in sources_val {
                if let Some(s) = item.as_str() {
                    let p = PathBuf::from(s);
                    if !p.exists() {
                        return Err(format!("Source file does not exist: {}", s));
                    }
                    source_configs.push(MergeSourceConfig::new(p));
                }
            }

            if source_configs.is_empty() {
                return Err("At least one valid source is required for merge".to_string());
            }

            let options = MergeOptions {
                folder_strategy: MergeFolderStrategy::Combine,
                dedup_strategy: if dedup {
                    DedupStrategy::Sha256
                } else {
                    DedupStrategy::MessageId
                },
                sort_by_date: true,
                dry_run: false,
            };

            // Cap raw inline backup at 4 MiB (<= 8 MiB hex) so persisted receipts stay under
            // MAX_ROLLBACK_RECEIPT_BYTES (10 MiB) and MAX_RPC_LINE_BYTES (16 MiB).
            const MAX_INLINE_BACKUP_BYTES: u64 = 4 * 1024 * 1024;
            let dest_path = Path::new(dest_str);
            let dest_existed = dest_path.exists();
            let parent_existed = dest_path
                .parent()
                .is_none_or(|p| p.as_os_str().is_empty() || p.exists());
            let previous_dest_hex = if dest_existed {
                std::fs::metadata(dest_path)
                    .ok()
                    .filter(|m| m.is_file() && m.len() <= MAX_INLINE_BACKUP_BYTES)
                    .and_then(|_| std::fs::read(dest_path).ok())
                    .map(|bytes| encode_hex(&bytes))
            } else {
                None
            };
            if let Some(parent) = dest_path.parent() {
                std::fs::create_dir_all(parent).ok();
            }

            let (merged_messages, report) =
                MailboxMerger::merge_sources(&source_configs, &options, read_mailbox_messages)
                    .map_err(|e| format!("Merge failed: {}", e))?;

            let ext = dest_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();

            if ext == "pst" {
                export_pst_file(&merged_messages, dest_path)
                    .map_err(|e| format!("Failed writing merged PST: {}", e))?;
            } else if ext == "mbox" {
                export_mbox_file(&merged_messages, dest_path, false)
                    .map_err(|e| format!("Failed writing merged MBOX: {}", e))?;
            } else {
                export_eml_tree(&merged_messages, dest_path)
                    .map_err(|e| format!("Failed writing merged EML: {}", e))?;
            }

            let restorable = !dest_existed || previous_dest_hex.is_some();
            let restore_hint = if !restorable {
                format!(
                    "Pre-existing destination '{}' cannot be auto-restored; restore manually",
                    dest_str
                )
            } else if dest_existed {
                format!("Restore pre-existing destination '{}'", dest_str)
            } else {
                format!("Remove merged archive '{}'", dest_str)
            };
            let rollback_snapshot = RollbackSnapshot::new(
                "mail2rust_merge",
                dest_str,
                json!({
                    "destination": dest_str,
                    "dest_existed": dest_existed,
                    "parent_existed": parent_existed,
                    "previous_dest_hex": previous_dest_hex,
                }),
                restore_hint,
                restorable,
            );

            Ok(json!({
                "status": "success",
                "sources_merged": source_configs.len(),
                "destination": dest_str,
                "total_input_messages": report.total_input_messages,
                "total_unique_messages": report.total_unique_messages,
                "total_duplicates_removed": report.total_duplicates_removed,
                "total_bytes": report.total_bytes,
                "rollback_snapshot": rollback_snapshot
            }))
        }

        unknown => {
            let reg = build_outlook_registry(PolicyMode::ReadOnlyOnly);
            reg.dispatch(unknown, arguments)
                .map_err(|e| format!("{} ({})", e.message, e.code))
        }
    }
}

fn parse_max_volume_bytes(arguments: &Value) -> Result<usize, String> {
    let mb_u64 = match arguments.get("max_volume_mb") {
        None | Some(Value::Null) => 20000u64,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "Invalid parameter 'max_volume_mb': must be a positive integer".to_string())?,
    };
    if mb_u64 == 0 {
        return Err("Invalid parameter 'max_volume_mb': must be greater than 0".to_string());
    }
    let mb = usize::try_from(mb_u64)
        .map_err(|_| "Invalid parameter 'max_volume_mb': value overflows platform size".to_string())?;
    mb.checked_mul(1024 * 1024)
        .ok_or_else(|| "Invalid parameter 'max_volume_mb': byte size overflow".to_string())
}

fn is_legacy_tool(name: &str) -> bool {
    matches!(
        name,
        "mail2rust_sniff"
            | "mail2rust_validate_pst"
            | "mail2rust_convert"
            | "mail2rust_audit"
            | "mail2rust_split"
            | "mail2rust_merge"
    )
}

fn is_legacy_mutating_call(tool_name: &str, arguments: &Value) -> bool {
    match tool_name {
        "mail2rust_convert" | "mail2rust_split" | "mail2rust_merge" => true,
        "mail2rust_audit" => arguments
            .get("output_csv")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty()),
        _ => false,
    }
}

fn ensure_legacy_schema_properties(schema: &mut Value, is_mutating_schema: bool) {
    if !schema.is_object() {
        *schema = json!({ "type": "object", "properties": {} });
    }
    let obj = schema.as_object_mut().expect("object checked above");
    obj.entry("type").or_insert_with(|| json!("object"));
    let props = obj.entry("properties").or_insert_with(|| json!({}));
    if !props.is_object() {
        *props = json!({});
    }
    let props_map = props.as_object_mut().expect("object checked above");
    props_map.entry("dry_run").or_insert_with(|| {
        json!({
            "type": "boolean",
            "description": "Preview action without applying changes",
            "default": false
        })
    });
    if is_mutating_schema {
        props_map.entry("confirm_destructive").or_insert_with(|| {
            json!({
                "type": "boolean",
                "description": "Must be true to permit mutating or destructive execution",
                "default": false
            })
        });
    }
}

fn legacy_tool_schema(tool_name: &str) -> Option<Value> {
    let mut schema = get_legacy_tools_manifest()
        .into_iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
        .and_then(|t| t.get("inputSchema").cloned())?;
    let is_mutating_schema = matches!(
        tool_name,
        "mail2rust_convert" | "mail2rust_audit" | "mail2rust_split" | "mail2rust_merge"
    );
    ensure_legacy_schema_properties(&mut schema, is_mutating_schema);
    Some(schema)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, McpToolError> {
    if !hex.len().is_multiple_of(2) {
        return Err(McpToolError::InvalidParams(
            "invalid hex payload length in rollback snapshot".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = match bytes[i] {
            b'0'..=b'9' => bytes[i] - b'0',
            b'a'..=b'f' => bytes[i] - b'a' + 10,
            b'A'..=b'F' => bytes[i] - b'A' + 10,
            _ => {
                return Err(McpToolError::InvalidParams(
                    "invalid hex character in rollback snapshot".to_string(),
                ));
            }
        };
        let lo = match bytes[i + 1] {
            b'0'..=b'9' => bytes[i + 1] - b'0',
            b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i + 1] - b'A' + 10,
            _ => {
                return Err(McpToolError::InvalidParams(
                    "invalid hex character in rollback snapshot".to_string(),
                ));
            }
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn build_legacy_dry_run_snapshot(tool_name: &str, arguments: &Value) -> RollbackSnapshot {
    match tool_name {
        "mail2rust_convert" => {
            let dest_str = arguments.get("destination").and_then(Value::as_str).unwrap_or("");
            let dest_path = Path::new(dest_str);
            let dest_existed = !dest_str.is_empty() && dest_path.exists();
            let dest_parent_existed = dest_path
                .parent()
                .is_none_or(|p| p.as_os_str().is_empty() || p.exists());
            let checkpoint_file = arguments.get("checkpoint_file").and_then(Value::as_str);
            let checkpoint_existed = checkpoint_file.is_some_and(|p| Path::new(p).exists());
            let checkpoint_parent_existed = checkpoint_file.map(|p| {
                Path::new(p)
                    .parent()
                    .is_none_or(|par| par.as_os_str().is_empty() || par.exists())
            });
            RollbackSnapshot::new(
                tool_name,
                dest_str,
                json!({
                    "destination": dest_str,
                    "dest_existed": dest_existed,
                    "dest_parent_existed": dest_parent_existed,
                    "target_format": arguments.get("target_format").and_then(Value::as_str),
                    "checkpoint_file": checkpoint_file,
                    "checkpoint_existed": checkpoint_existed,
                    "checkpoint_parent_existed": checkpoint_parent_existed,
                }),
                format!("Remove converted output '{dest_str}'"),
                !dest_existed && !checkpoint_existed,
            )
        }
        "mail2rust_audit" => {
            let csv_str = arguments
                .get("output_csv")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let csv_path = Path::new(csv_str);
            let csv_existed = !csv_str.is_empty() && csv_path.exists();
            let parent_existed = csv_path.parent().is_none_or(|p| p.as_os_str().is_empty() || p.exists());
            // Never read arbitrary local file contents into a dry-run preview snapshot.
            let restorable = !csv_existed;
            RollbackSnapshot::new(
                tool_name,
                csv_str,
                json!({
                    "output_csv": csv_str,
                    "csv_existed": csv_existed,
                    "parent_existed": parent_existed,
                    "previous_csv": Value::Null,
                }),
                format!("Restore or remove audit CSV '{csv_str}'"),
                restorable,
            )
        }
        "mail2rust_split" => {
            let dest_dir_str = arguments.get("destination_dir").and_then(Value::as_str).unwrap_or("");
            let dir_existed = !dest_dir_str.is_empty() && Path::new(dest_dir_str).exists();
            RollbackSnapshot::new(
                tool_name,
                dest_dir_str,
                json!({
                    "destination_dir": dest_dir_str,
                    "dir_existed": dir_existed,
                    "overwrote_existing": false,
                    "created_paths": [],
                }),
                format!("Remove split volumes created in '{dest_dir_str}'"),
                true,
            )
        }
        "mail2rust_merge" => {
            let dest_str = arguments.get("destination").and_then(Value::as_str).unwrap_or("");
            let dest_path = Path::new(dest_str);
            let dest_existed = !dest_str.is_empty() && dest_path.exists();
            let parent_existed = dest_path
                .parent()
                .is_none_or(|p| p.as_os_str().is_empty() || p.exists());
            RollbackSnapshot::new(
                tool_name,
                dest_str,
                json!({
                    "destination": dest_str,
                    "dest_existed": dest_existed,
                    "parent_existed": parent_existed,
                }),
                format!("Remove merged archive '{dest_str}'"),
                !dest_existed,
            )
        }
        _ => RollbackSnapshot::non_restorable(tool_name, "", json!({}), "Read-only tool does not mutate disk"),
    }
}

fn remove_path_if_exists(path: &Path) -> Result<(), McpToolError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(McpToolError::ExecutionFailed(format!(
                "failed inspecting '{}': {e}",
                path.display()
            )));
        }
    };
    if is_symlink_or_reparse(&meta) || meta.file_type().is_file() {
        // Never recurse into symlinks or Windows directory junctions; unlink the link itself.
        fs::remove_file(path)
            .map_err(|e| McpToolError::ExecutionFailed(format!("failed removing '{}': {e}", path.display())))?;
    } else if meta.file_type().is_dir() {
        fs::remove_dir_all(path).map_err(|e| {
            McpToolError::ExecutionFailed(format!("failed removing directory '{}': {e}", path.display()))
        })?;
    } else {
        fs::remove_file(path)
            .map_err(|e| McpToolError::ExecutionFailed(format!("failed removing file '{}': {e}", path.display())))?;
    }
    Ok(())
}

fn prune_empty_parent_if_new(path: &Path, parent_existed: bool) {
    if !parent_existed
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && parent.is_dir()
        && std::fs::read_dir(parent).is_ok_and(|mut it| it.next().is_none())
    {
        let _ = std::fs::remove_dir(parent);
    }
}

fn rollback_legacy_tool(snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, JsonRpcError> {
    match snapshot.action.as_str() {
        "mail2rust_convert" => {
            let dest_str = snapshot
                .before_state
                .get("destination")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&snapshot.target);
            if dest_str.trim().is_empty() {
                return Err(JsonRpcError::invalid_params(
                    "missing 'destination' in rollback snapshot",
                ));
            }
            let dest_existed = snapshot
                .before_state
                .get("dest_existed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dest_parent_existed = snapshot
                .before_state
                .get("dest_parent_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prev_dest_bytes = if dest_existed {
                let hex = snapshot
                    .before_state
                    .get("previous_dest_hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsonRpcError::invalid_params("missing 'previous_dest_hex' in rollback snapshot"))?;
                Some(decode_hex(hex).map_err(JsonRpcError::from)?)
            } else {
                None
            };
            let chk_str = snapshot.before_state.get("checkpoint_file").and_then(Value::as_str);
            let chk_existed = snapshot
                .before_state
                .get("checkpoint_existed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let checkpoint_parent_existed = snapshot
                .before_state
                .get("checkpoint_parent_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prev_chk_bytes = if chk_str.is_some() && chk_existed {
                let hex = snapshot
                    .before_state
                    .get("previous_checkpoint_hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        JsonRpcError::invalid_params("missing 'previous_checkpoint_hex' in rollback snapshot")
                    })?;
                Some(decode_hex(hex).map_err(JsonRpcError::from)?)
            } else {
                None
            };

            if !dry_run {
                let dest_path = Path::new(dest_str);
                let mut removed_dest = false;
                if let Some(bytes) = prev_dest_bytes {
                    write_bytes_atomic_no_symlink(dest_path, &bytes).map_err(|e| {
                        JsonRpcError::internal_error(format!("failed restoring destination '{}': {e}", dest_str))
                    })?;
                } else {
                    remove_path_if_exists(dest_path).map_err(JsonRpcError::from)?;
                    removed_dest = true;
                }

                let mut removed_chk: Option<&Path> = None;
                if let Some(chk) = chk_str {
                    let chk_path = Path::new(chk);
                    if let Some(bytes) = prev_chk_bytes {
                        write_bytes_atomic_no_symlink(chk_path, &bytes).map_err(|e| {
                            JsonRpcError::internal_error(format!("failed restoring checkpoint '{}': {e}", chk))
                        })?;
                    } else {
                        remove_path_if_exists(chk_path).map_err(JsonRpcError::from)?;
                        removed_chk = Some(chk_path);
                    }
                }

                if removed_dest {
                    prune_empty_parent_if_new(dest_path, dest_parent_existed);
                }
                if let Some(chk_path) = removed_chk {
                    prune_empty_parent_if_new(chk_path, checkpoint_parent_existed);
                }
            }

            Ok(json!({
                "status": if dry_run { "dry_run" } else { "rolled_back" },
                "action": snapshot.action,
                "snapshot_id": snapshot.snapshot_id,
                "destination": dest_str,
                "dry_run": dry_run,
            }))
        }

        "mail2rust_audit" => {
            let csv_str = snapshot
                .before_state
                .get("output_csv")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&snapshot.target);
            if csv_str.trim().is_empty() {
                return Err(JsonRpcError::invalid_params(
                    "missing 'output_csv' in rollback snapshot",
                ));
            }
            let csv_existed = snapshot
                .before_state
                .get("csv_existed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let parent_existed = snapshot
                .before_state
                .get("parent_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prev_csv = if csv_existed {
                let text = snapshot
                    .before_state
                    .get("previous_csv")
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsonRpcError::invalid_params("missing 'previous_csv' in rollback snapshot"))?;
                Some(text.to_string())
            } else {
                None
            };

            if !dry_run {
                let csv_path = Path::new(csv_str);
                if let Some(text) = prev_csv {
                    write_bytes_atomic_no_symlink(csv_path, text.as_bytes()).map_err(|e| {
                        JsonRpcError::internal_error(format!("failed restoring audit CSV '{}': {e}", csv_str))
                    })?;
                } else {
                    remove_path_if_exists(csv_path).map_err(JsonRpcError::from)?;
                    prune_empty_parent_if_new(csv_path, parent_existed);
                }
            }

            Ok(json!({
                "status": if dry_run { "dry_run" } else { "rolled_back" },
                "action": snapshot.action,
                "snapshot_id": snapshot.snapshot_id,
                "output_csv": csv_str,
                "dry_run": dry_run,
            }))
        }

        "mail2rust_split" => {
            let dest_dir_str = snapshot
                .before_state
                .get("destination_dir")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&snapshot.target);
            if dest_dir_str.trim().is_empty() {
                return Err(JsonRpcError::invalid_params(
                    "missing 'destination_dir' in rollback snapshot",
                ));
            }
            let dir_existed = snapshot
                .before_state
                .get("dir_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let created_paths: Vec<&str> = snapshot
                .before_state
                .get("created_paths")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            if !dry_run {
                for p in &created_paths {
                    remove_path_if_exists(Path::new(p)).map_err(JsonRpcError::from)?;
                }
                let dest_dir = Path::new(dest_dir_str);
                if !dir_existed
                    && dest_dir.is_dir()
                    && std::fs::read_dir(dest_dir).is_ok_and(|mut it| it.next().is_none())
                {
                    let _ = std::fs::remove_dir(dest_dir);
                }
            }

            Ok(json!({
                "status": if dry_run { "dry_run" } else { "rolled_back" },
                "action": snapshot.action,
                "snapshot_id": snapshot.snapshot_id,
                "destination_dir": dest_dir_str,
                "removed_volumes": created_paths.len(),
                "dry_run": dry_run,
            }))
        }

        "mail2rust_merge" => {
            let dest_str = snapshot
                .before_state
                .get("destination")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&snapshot.target);
            if dest_str.trim().is_empty() {
                return Err(JsonRpcError::invalid_params(
                    "missing 'destination' in rollback snapshot",
                ));
            }
            let dest_existed = snapshot
                .before_state
                .get("dest_existed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let parent_existed = snapshot
                .before_state
                .get("parent_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prev_dest_bytes = if dest_existed {
                let hex = snapshot
                    .before_state
                    .get("previous_dest_hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| JsonRpcError::invalid_params("missing 'previous_dest_hex' in rollback snapshot"))?;
                Some(decode_hex(hex).map_err(JsonRpcError::from)?)
            } else {
                None
            };

            if !dry_run {
                let dest_path = Path::new(dest_str);
                if let Some(bytes) = prev_dest_bytes {
                    write_bytes_atomic_no_symlink(dest_path, &bytes).map_err(|e| {
                        JsonRpcError::internal_error(format!("failed restoring destination '{}': {e}", dest_str))
                    })?;
                } else {
                    remove_path_if_exists(dest_path).map_err(JsonRpcError::from)?;
                    prune_empty_parent_if_new(dest_path, parent_existed);
                }
            }

            Ok(json!({
                "status": if dry_run { "dry_run" } else { "rolled_back" },
                "action": snapshot.action,
                "snapshot_id": snapshot.snapshot_id,
                "destination": dest_str,
                "dry_run": dry_run,
            }))
        }

        other => Err(JsonRpcError::method_not_found(format!(
            "unknown rollback action '{other}'"
        ))),
    }
}

fn parse_optional_bool_param(params: &serde_json::Map<String, Value>, key: &str) -> Result<bool, JsonRpcError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(JsonRpcError::invalid_params(format!(
            "parameter '{key}' must be a boolean"
        ))),
    }
}

fn enforce_legacy_rollback_gate(
    action: &str,
    params: &serde_json::Map<String, Value>,
    policy: PolicyMode,
    dry_run: bool,
) -> Result<(), JsonRpcError> {
    match policy {
        PolicyMode::ReadOnlyOnly => Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: guap/rollback for '{action}' is blocked under ReadOnlyOnly policy"
        ))),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: guap/rollback for '{action}' requires dry_run=true under DryRunOnly policy"
                )))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if parse_optional_bool_param(params, "confirm_destructive")? {
                Ok(())
            } else {
                Err(JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: guap/rollback for '{action}' requires confirm_destructive=true under AllowMutating policy"
                )))
            }
        }
    }
}

fn enforce_legacy_policy(tool_name: &str, arguments: &Value, policy: PolicyMode) -> Result<(), Value> {
    if !is_legacy_mutating_call(tool_name, arguments) {
        return Ok(());
    }
    let dry_run = arguments.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    match policy {
        PolicyMode::ReadOnlyOnly => Err(json!({
            "code": -32003,
            "message": format!("SAFETY REFUSAL: tool '{tool_name}' writes files to disk and is blocked under ReadOnlyOnly policy")
        })),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires dry_run=true under DryRunOnly policy")
                }))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if arguments
                .get("confirm_destructive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires confirm_destructive=true under AllowMutating policy")
                }))
            }
        }
    }
}

/// Handles a single incoming JSON-RPC request under the default `PolicyMode::ReadOnlyOnly` policy.
pub fn handle_jsonrpc_request(req: &Value) -> Option<Value> {
    handle_jsonrpc_request_with_policy(req, PolicyMode::ReadOnlyOnly)
}

/// Handles a single incoming JSON-RPC request under an explicit `guap_mcp::PolicyMode`.
pub fn handle_jsonrpc_request_with_policy(req: &Value, policy: PolicyMode) -> Option<Value> {
    handle_jsonrpc_request_with_registry(req, policy, issued_snapshots())
}

fn handle_jsonrpc_request_with_registry(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
) -> Option<Value> {
    handle_jsonrpc_request_with_registry_and_roots(req, policy, registry, &[])
}

fn handle_jsonrpc_request_with_registry_and_roots(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
    protected_roots: &[PathBuf],
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = match req.get("method").and_then(|m| m.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|req_id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "Invalid Request: missing method" }
                })
            });
        }
    };

    match method {
        "initialize" => {
            debug!("Received initialize request");
            id.map(|req_id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {},
                            "experimental": {
                                "guapRollback": true
                            }
                        },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        }
                    }
                })
            })
        }

        m if m.starts_with("notifications/") => {
            info!(method = m, "Handled MCP notification");
            None
        }

        "ping" => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            })
        }),

        "tools/list" => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": get_tools_manifest()
                }
            })
        }),

        "tools/call" => {
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "Invalid params: params must be a JSON object" }
                    })
                });
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "Invalid params: missing tool 'name'" }
                    })
                });
            };

            if is_legacy_tool(tool_name) {
                let raw_args = params.get("arguments");
                if let Some(a) = raw_args
                    && !a.is_object()
                    && !a.is_null()
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": "Invalid params: arguments must be a JSON object" }
                        })
                    });
                }
                let default_args = json!({});
                let arguments = raw_args.filter(|a| a.is_object()).unwrap_or(&default_args);
                if let Err(err_obj) = enforce_legacy_policy(tool_name, arguments, policy) {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                if !protected_roots.is_empty()
                    && arguments.get("dry_run").and_then(Value::as_bool) != Some(true)
                    && let Err(err_obj) = validate_write_targets_against_roots(
                        arguments,
                        &[
                            "destination",
                            "destination_dir",
                            "output",
                            "output_dir",
                            "output_csv",
                            "output_manifest",
                            "checkpoint_file",
                            "export_path",
                        ],
                        protected_roots,
                    )
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                if let Some(schema) = legacy_tool_schema(tool_name)
                    && let Err(err) = validate_against_schema(&schema, arguments)
                {
                    let rpc_err = JsonRpcError::from(err);
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": rpc_err
                        })
                    });
                }
                if tool_name == "mail2rust_split"
                    && let Err(msg) = parse_max_volume_bytes(arguments)
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": msg }
                        })
                    });
                }
                let dry_run = arguments.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
                let res = if dry_run && is_legacy_mutating_call(tool_name, arguments) {
                    let mut preview_args = arguments.clone();
                    if let Some(obj) = preview_args.as_object_mut() {
                        obj.remove("confirm_destructive");
                    }
                    let rollback_snapshot = build_legacy_dry_run_snapshot(tool_name, arguments);
                    record_issued_snapshot(registry, rollback_snapshot.clone(), false);
                    Ok(json!({
                        "dry_run": true,
                        "tool": tool_name,
                        "applied": false,
                        "arguments": preview_args,
                        "rollback_snapshot": rollback_snapshot
                    }))
                } else {
                    let tool_res = call_tool(tool_name, arguments);
                    if let Ok(ref val) = tool_res {
                        record_snapshot_from_payload(registry, val, true);
                    }
                    tool_res
                };
                id.map(|req_id| match res {
                    Ok(val) => {
                        let formatted = serde_json::to_string_pretty(&val).unwrap_or_default();
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": formatted
                                    }
                                ],
                                "isError": false
                            }
                        })
                    }
                    Err(err_msg) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("Tool execution error: {}", err_msg)
                                }
                            ],
                            "isError": true
                        }
                    }),
                })
            } else {
                let reg = build_outlook_registry(policy).with_protected_roots(protected_roots.to_vec());
                let resp = reg.handle_jsonrpc_request(req);
                if let Some(ref resp_val) = resp
                    && resp_val.get("error").is_none()
                    && resp_val.pointer("/result/isError").and_then(Value::as_bool) == Some(false)
                    && let Some(text) = resp_val.pointer("/result/content/0/text").and_then(Value::as_str)
                    && let Ok(payload) = serde_json::from_str::<Value>(text)
                {
                    let arg_dry_run = params
                        .get("arguments")
                        .and_then(|a| a.get("dry_run"))
                        .and_then(Value::as_bool)
                        == Some(true);
                    let status_dry_run = payload.get("status").and_then(Value::as_str) == Some("dry_run");
                    record_snapshot_from_payload(registry, &payload, !(arg_dry_run || status_dry_run));
                }
                resp
            }
        }

        "guap/rollback" => {
            let req_id = id?;
            if policy == PolicyMode::ReadOnlyOnly {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::policy_denied(
                        "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly policy"
                    )
                }));
            }
            if policy == PolicyMode::DryRunOnly
                && req
                    .get("params")
                    .and_then(|p| p.get("dry_run"))
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::policy_denied(
                        "SAFETY REFUSAL: guap/rollback requires dry_run=true under DryRunOnly policy"
                    )
                }));
            }
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::invalid_params("guap/rollback requires a 'params' object")
                }));
            };
            let Some(snapshot_val) = params.get("snapshot") else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::invalid_params("guap/rollback requires 'params.snapshot'")
                }));
            };
            let snapshot: RollbackSnapshot = match serde_json::from_value(snapshot_val.clone()) {
                Ok(s) => s,
                Err(e) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": JsonRpcError::invalid_params(format!("invalid rollback snapshot: {e}"))
                    }));
                }
            };
            if snapshot.action.trim().is_empty() {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::invalid_params("rollback snapshot 'action' must not be empty")
                }));
            }
            if !snapshot.restorable {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::invalid_params(format!(
                        "rollback snapshot '{}' for action '{}' is marked non-restorable",
                        snapshot.snapshot_id, snapshot.action
                    ))
                }));
            }
            let dry_run = match parse_optional_bool_param(params, "dry_run") {
                Ok(v) => v,
                Err(e) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": e
                    }));
                }
            };
            if let Err(e) = enforce_legacy_rollback_gate(&snapshot.action, params, policy, dry_run) {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": e
                }));
            }

            let is_legacy_rb = is_legacy_rollback_action(&snapshot.action);
            let is_outlook_rb = !is_legacy_rb && is_outlook_tool(&snapshot.action);
            if !is_legacy_rb && !is_outlook_rb {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": JsonRpcError::method_not_found(format!(
                        "unknown rollback action '{}'",
                        snapshot.action
                    ))
                }));
            }

            let stored_snapshot = match verify_and_checkout_snapshot(registry, &snapshot, snapshot_val, dry_run) {
                Ok(s) => s,
                Err(e) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": e
                    }));
                }
            };

            if is_legacy_rb {
                match rollback_legacy_tool(&stored_snapshot, dry_run) {
                    Ok(val) => {
                        let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": text
                                    }
                                ],
                                "structuredContent": val,
                                "isError": false
                            }
                        }))
                    }
                    Err(rpc_err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": rpc_err
                    })),
                }
            } else {
                let mut verified_params = params.clone();
                verified_params.insert(
                    "snapshot".to_string(),
                    serde_json::to_value(&stored_snapshot).expect("RollbackSnapshot serialization"),
                );
                let verified_req = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "guap/rollback",
                    "params": Value::Object(verified_params)
                });
                let reg = build_outlook_registry(policy).with_protected_roots(protected_roots.to_vec());
                reg.register_issued_snapshot(stored_snapshot);
                reg.handle_jsonrpc_request(&verified_req)
            }
        }

        unknown_method => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", unknown_method)
                }
            })
        }),
    }
}

/// Runs the standard stdio JSON-RPC server loop under `PolicyMode::ReadOnlyOnly` (safe default).
pub fn run_stdio_server() -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy(PolicyMode::ReadOnlyOnly)
}

/// Maximum allowed JSON-RPC request line length over stdio (16 MiB) to prevent OOM DoS.
const MAX_RPC_LINE_BYTES: usize = 16 * 1024 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R, out: &mut String, max_bytes: usize) -> std::io::Result<Option<bool>> {
    out.clear();
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes && !buf.ends_with(b"\n") {
        // Drain the rest of the oversized line without retaining it in memory.
        let mut discard = Vec::new();
        loop {
            discard.clear();
            let drained = reader.by_ref().take(65_536).read_until(b'\n', &mut discard)?;
            if drained == 0 || discard.ends_with(b"\n") {
                break;
            }
        }
        return Ok(Some(true));
    }
    if buf.len() > max_bytes {
        return Ok(Some(true));
    }
    *out = String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(false))
}

/// Runs the stdio JSON-RPC server loop with explicit `PolicyMode` (`ReadOnlyOnly`, `DryRunOnly`, or `AllowMutating`).
pub fn run_stdio_server_with_policy(policy: PolicyMode) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_rollback_dir(policy, None)
}

/// Runs the stdio JSON-RPC server loop with explicit `PolicyMode` and an optional persistent `--rollback-dir`.
pub fn run_stdio_server_with_policy_and_rollback_dir(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_options(policy, rollback_dir, &[])
}

/// Runs the stdio JSON-RPC server loop with explicit `PolicyMode`, optional `--rollback-dir`, and `--protected-root` entries.
pub fn run_stdio_server_with_policy_and_options(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
    protected_roots: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    let registry = match rollback_dir {
        Some(dir) => Mutex::new(IssuedSnapshotRegistry::with_dir(dir)?),
        None => Mutex::new(IssuedSnapshotRegistry::default()),
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let mut line = String::new();
    while let Some(oversized) = read_bounded_line(&mut reader, &mut line, MAX_RPC_LINE_BYTES)? {
        if oversized {
            error!(
                max_bytes = MAX_RPC_LINE_BYTES,
                "Rejected oversized JSON-RPC request line"
            );
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": format!("Invalid Request: line exceeds {MAX_RPC_LINE_BYTES} byte limit")
                }
            });
            writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
            writer.flush()?;
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => {
                    if let Some(resp) =
                        handle_jsonrpc_request_with_registry_and_roots(&req, policy, &registry, protected_roots)
                    {
                        let out_str = serde_json::to_string(&resp)?;
                        writeln!(writer, "{}", out_str)?;
                        writer.flush()?;
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to parse JSON-RPC line");
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32700,
                            "message": format!("Parse error: {}", e)
                        }
                    });
                    writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                    writer.flush()?;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
