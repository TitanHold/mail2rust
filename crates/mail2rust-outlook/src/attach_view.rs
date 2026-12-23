use crate::cfb_ole2::{CfbContainer, strip_msg_cfb_bytes};
use crate::error::{OutlookError, OutlookResult};
use crate::nk2::query_provider_to_json;
use crate::pst_ext::{load_messages_from_source, strip_pst_to_file};
use chrono::{DateTime, Utc};
use guap_export::{CustodyLeaf, CustodyManifest, build_custody_manifest, sha256_hex, write_custody_manifest_json};
use guap_mcp::{ActionCommand, ActionRiskLevel, McpToolError, RollbackSnapshot};
use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, TableData, TableError, TableProvider, TableQuery, TableSchema, apply_query,
};
use mail2rust_core::{FormatSniffer, MailboxFormat, sanitize_filename};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttachmentFilter {
    pub extensions: Vec<String>,
    pub exclude_extensions: Vec<String>,
    pub mime_pattern: Option<String>,
    pub min_size: Option<usize>,
    pub max_size: Option<usize>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub sender_pattern: Option<String>,
    pub filename_pattern: Option<String>,
    pub include_inline: bool,
}

impl AttachmentFilter {
    pub fn matches(&self, rec: &AttachmentRecord) -> bool {
        if !self.include_inline && rec.is_inline {
            return false;
        }
        if !self.extensions.is_empty() {
            let ext = rec.extension.to_ascii_lowercase();
            if !self
                .extensions
                .iter()
                .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&ext))
            {
                return false;
            }
        }
        if self
            .exclude_extensions
            .iter()
            .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&rec.extension))
        {
            return false;
        }
        if let Some(ref mp) = self.mime_pattern
            && !rec.mime_type.to_ascii_lowercase().contains(&mp.to_ascii_lowercase())
        {
            return false;
        }
        if let Some(min) = self.min_size
            && rec.size_bytes < min
        {
            return false;
        }
        if let Some(max) = self.max_size
            && rec.size_bytes > max
        {
            return false;
        }
        if let Some(since) = self.since
            && rec.received_time < since
        {
            return false;
        }
        if let Some(until) = self.until
            && rec.received_time > until
        {
            return false;
        }
        if let Some(ref sp) = self.sender_pattern {
            let needle = sp.to_ascii_lowercase();
            if !rec.from.to_ascii_lowercase().contains(&needle) {
                return false;
            }
        }
        if let Some(ref fp) = self.filename_pattern {
            if let Ok(re) = Regex::new(fp) {
                if !re.is_match(&rec.attachment_name) {
                    return false;
                }
            } else if !rec
                .attachment_name
                .to_ascii_lowercase()
                .contains(&fp.to_ascii_lowercase())
            {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub row_id: u64,
    pub message_id: String,
    pub message_subject: String,
    pub from: String,
    pub received_time: DateTime<Utc>,
    pub folder: String,
    pub attachment_name: String,
    pub extension: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub content_id: Option<String>,
    pub is_inline: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub extracted_files: Vec<PathBuf>,
    pub total_bytes: u64,
    pub manifest: CustodyManifest,
    pub manifest_path: PathBuf,
}

pub fn collect_attachments(source: &Path, filter: &AttachmentFilter) -> OutlookResult<Vec<AttachmentRecord>> {
    let messages = load_messages_from_source(source)?;
    let mut records = Vec::new();
    let mut row_id = 0u64;

    for msg in messages {
        let folder = if msg.folder_path.is_empty() {
            "Inbox".to_string()
        } else {
            msg.folder_path.join("/")
        };
        let from_display = msg.from.to_string();

        for att in msg.attachments {
            let ext = Path::new(&att.filename)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let sha256 = if !att.sha256.is_empty() {
                att.sha256.clone()
            } else {
                sha256_hex(&att.data)
            };
            let is_inline = att.content_id.is_some();

            let rec = AttachmentRecord {
                row_id,
                message_id: msg.message_id.clone(),
                message_subject: msg.subject.clone(),
                from: from_display.clone(),
                received_time: msg.date,
                folder: folder.clone(),
                attachment_name: att.filename,
                extension: ext,
                mime_type: att.mime_type,
                size_bytes: att.data.len().max(att.size_bytes),
                sha256,
                content_id: att.content_id,
                is_inline,
                data: att.data,
            };
            if filter.matches(&rec) {
                records.push(rec);
                row_id += 1;
            }
        }
    }

    Ok(records)
}

pub fn extract_attachments_to_dir(records: &[AttachmentRecord], dest_dir: &Path) -> OutlookResult<ExtractionResult> {
    fs::create_dir_all(dest_dir)?;
    let mut used_names: HashSet<String> = HashSet::new();
    let mut extracted_files = Vec::with_capacity(records.len());
    let mut leaves = Vec::with_capacity(records.len());
    let mut total_bytes = 0u64;

    for (idx, rec) in records.iter().enumerate() {
        use std::io::Write;
        let safe = sanitize_filename(&rec.attachment_name, 180);
        let sha256 = guap_export::sha256_hex(&rec.data);
        let sha512 = guap_export::sha512_hex(&rec.data);
        let hash_pfx = &sha256[..sha256.len().min(8)];

        let p = Path::new(&safe);
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("attachment");
        let ext_suffix = p
            .extension()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(|ext| format!(".{ext}"))
            .unwrap_or_default();

        // Atomically create a brand-new file with `create_new(true)` so pre-existing files
        // or dangling symlinks inside `dest_dir` are never followed or overwritten.
        let mut attempt = 0usize;
        let (out_path, mut file) = loop {
            let candidate_name = match attempt {
                0 => safe.clone(),
                1 => format!("{stem}_{hash_pfx}{ext_suffix}"),
                n => format!("{stem}_{hash_pfx}_{n}{ext_suffix}"),
            };
            attempt += 1;
            if !used_names.insert(candidate_name.to_ascii_lowercase()) {
                continue;
            }
            let candidate_path = dest_dir.join(&candidate_name);
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate_path)
            {
                Ok(f) => break (candidate_path, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(OutlookError::Io(e)),
            }
        };
        file.write_all(&rec.data)?;
        let sz = rec.data.len() as u64;
        total_bytes += sz;

        leaves.push(CustodyLeaf {
            index: idx,
            path: out_path.display().to_string(),
            size_bytes: sz,
            sha256,
            sha512,
        });
        extracted_files.push(out_path);
    }

    let manifest = build_custody_manifest("mail2rust_outlook_attach", env!("CARGO_PKG_VERSION"), leaves);
    let manifest_path = dest_dir.join("custody_manifest.json");
    write_custody_manifest_json(&manifest, &manifest_path).map_err(|e| OutlookError::Io(std::io::Error::other(e)))?;

    Ok(ExtractionResult {
        extracted_files,
        total_bytes,
        manifest,
        manifest_path,
    })
}

pub fn strip_attachments_from_source(
    source: &Path,
    output: Option<&Path>,
    filter: &AttachmentFilter,
    in_place: bool,
    dry_run: bool,
) -> OutlookResult<(PathBuf, usize)> {
    let records = collect_attachments(source, filter)?;
    let dest = match output {
        Some(p) => p.to_path_buf(),
        None if in_place => source.to_path_buf(),
        None => {
            let stem = source.file_stem().and_then(|s| s.to_str()).unwrap_or("mailbox");
            let ext = source.extension().and_then(|s| s.to_str()).unwrap_or("pst");
            source.with_file_name(format!("{stem}_stripped.{ext}"))
        }
    };

    if dry_run {
        return Ok((dest, records.len()));
    }

    let names: HashSet<String> = records.iter().map(|r| r.attachment_name.to_ascii_lowercase()).collect();
    if names.is_empty() {
        // When a filter matches 0 attachments, never pass an empty set into strip_* helpers
        // (which treat empty as "strip all"). Copy source unchanged if dest differs.
        if source != dest {
            let raw = fs::read(source)?;
            crate::write_file_atomic(&dest, &raw)?;
        }
        return Ok((dest, 0));
    }

    let fmt = FormatSniffer::sniff_path(source);
    match fmt {
        MailboxFormat::Pst | MailboxFormat::Ost => {
            let removed = strip_pst_to_file(source, &dest, &names)?;
            Ok((dest, removed))
        }
        MailboxFormat::Msg => {
            let raw = fs::read(source)?;
            let (stripped_bytes, removed) = strip_msg_cfb_bytes(&raw, &names)?;
            CfbContainer::parse(&stripped_bytes)?; // validate rewritten CFB
            if source == dest && dest.exists() {
                crate::write_file_atomic(&dest.with_extension("msg.bak"), &raw)?;
            }
            crate::write_file_atomic(&dest, &stripped_bytes)?;
            Ok((dest, removed))
        }
        other => Err(OutlookError::UnsupportedFeature(format!(
            "Attachment stripping is supported for PST/OST/MSG containers, not {other:?}"
        ))),
    }
}

/// `guap-table::TableProvider` for Outlook attachment inventory (`mail2rust_outlook_attach`).
pub struct AttachTableProvider {
    schema: TableSchema,
    rows: Vec<Row>,
}

impl AttachTableProvider {
    pub fn from_records(records: &[AttachmentRecord]) -> Self {
        let schema = TableSchema::new(
            "mail2rust_outlook_attach",
            "Outlook Attachment Inventory",
            vec![
                ColumnDef::new("message_subject", "Subject", ColumnType::Text).with_width_hint(220),
                ColumnDef::new("from", "From", ColumnType::Text).with_width_hint(180),
                ColumnDef::new("received_time", "Received", ColumnType::Timestamp).with_width_hint(160),
                ColumnDef::new("folder", "Folder", ColumnType::Text).with_width_hint(120),
                ColumnDef::new("attachment_name", "Attachment", ColumnType::Text).with_width_hint(180),
                ColumnDef::new("extension", "Ext", ColumnType::Text).with_width_hint(65),
                ColumnDef::new("mime_type", "MIME Type", ColumnType::Text).with_width_hint(130),
                ColumnDef::new("size_bytes", "Size", ColumnType::BytesSize).with_width_hint(90),
                ColumnDef::new("sha256", "SHA-256", ColumnType::Text).with_width_hint(200),
            ],
        )
        .with_default_sort(2, guap_table::SortDirection::Desc);

        let rows = records
            .iter()
            .map(|r| {
                let preview = r.data.iter().take(4096).copied().collect::<Vec<u8>>();
                let detail = json!({
                    "message_id": r.message_id,
                    "content_id": r.content_id,
                    "is_inline": r.is_inline,
                    "size_bytes": r.size_bytes,
                    "sha256": r.sha256,
                });
                Row::new(
                    r.row_id,
                    vec![
                        CellValue::Text(r.message_subject.clone()),
                        CellValue::Text(r.from.clone()),
                        CellValue::Timestamp(r.received_time),
                        CellValue::Text(r.folder.clone()),
                        CellValue::Text(r.attachment_name.clone()),
                        CellValue::Text(r.extension.clone()),
                        CellValue::Text(r.mime_type.clone()),
                        CellValue::Bytes(r.size_bytes as u64),
                        CellValue::Text(r.sha256.clone()),
                    ],
                )
                .with_detail_json(detail)
                .with_raw_bytes(preview)
            })
            .collect();

        Self { schema, rows }
    }

    pub fn from_source(source: &Path, filter: &AttachmentFilter) -> OutlookResult<Self> {
        let recs = collect_attachments(source, filter)?;
        Ok(Self::from_records(&recs))
    }
}

impl TableProvider for AttachTableProvider {
    fn tool_id(&self) -> &'static str {
        "mail2rust_outlook_attach"
    }

    fn description(&self) -> &'static str {
        "Enumerate attachments inside PST/OST/MSG/EML/MBOX mailboxes with MIME, size, and SHA-256 digests"
    }

    fn schema(&self) -> TableSchema {
        self.schema.clone()
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        apply_query(&self.schema, &self.rows, req)
    }
}

/// Read-only MCP `ActionCommand` for `mail2rust_outlook_attach`.
pub struct OutlookAttachCommand;

impl ActionCommand for OutlookAttachCommand {
    fn command_id(&self) -> &'static str {
        "mail2rust_outlook_attach"
    }

    fn description(&self) -> &'static str {
        "List attachments in a PST, OST, MSG, MBOX, or EML source (read-only)."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "source": { "type": "string", "description": "Path to PST/OST/MSG/MBOX/EML file or directory" },
                "extensions": { "type": "array", "items": { "type": "string" } },
                "include_inline": { "type": "boolean", "default": true },
                "filter": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1 },
                "offset": { "type": "integer", "minimum": 0 }
            },
            "required": ["source"]
        })
    }

    fn execute(&self, args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        let src = args
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("Missing required 'source' argument".to_string()))?;
        let mut att_filter = AttachmentFilter {
            include_inline: args.get("include_inline").and_then(Value::as_bool).unwrap_or(true),
            ..Default::default()
        };
        if let Some(arr) = args.get("extensions").and_then(Value::as_array) {
            att_filter.extensions = arr.iter().filter_map(Value::as_str).map(str::to_string).collect();
        }
        let provider = AttachTableProvider::from_source(Path::new(src), &att_filter)
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;
        query_provider_to_json(&provider, args)
    }
}

/// Mutating MCP `ActionCommand` for bulk extracting attachments to disk (`mail2rust_outlook_attach_extract`).
pub struct OutlookAttachExtractCommand;

impl ActionCommand for OutlookAttachExtractCommand {
    fn command_id(&self) -> &'static str {
        "mail2rust_outlook_attach_extract"
    }

    fn description(&self) -> &'static str {
        "Bulk extract filtered attachments from PST/OST/MSG/MBOX/EML into a destination directory with SHA-256 custody manifest (writes files to disk; requires AllowMutating + confirm_destructive=true)."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "source": { "type": "string" },
                "extract_dir": { "type": "string" },
                "extensions": { "type": "array", "items": { "type": "string" } },
                "include_inline": { "type": "boolean", "default": true }
            },
            "required": ["source", "extract_dir"]
        })
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let src = args
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("Missing 'source'".to_string()))?;
        let dest = args
            .get("extract_dir")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("Missing 'extract_dir'".to_string()))?;
        let mut att_filter = AttachmentFilter {
            include_inline: args.get("include_inline").and_then(Value::as_bool).unwrap_or(true),
            ..Default::default()
        };
        if let Some(arr) = args.get("extensions").and_then(Value::as_array) {
            att_filter.extensions = arr.iter().filter_map(Value::as_str).map(str::to_string).collect();
        }
        let recs = collect_attachments(Path::new(src), &att_filter)
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;

        const MAX_INLINE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
        let dest_path = Path::new(dest);
        let dir_existed = dest_path.exists();
        let manifest_path = dest_path.join("custody_manifest.json");
        let manifest_existed = manifest_path.exists();
        let previous_manifest = if !dry_run && manifest_existed {
            fs::metadata(&manifest_path)
                .ok()
                .filter(|m| m.is_file() && m.len() <= MAX_INLINE_MANIFEST_BYTES)
                .and_then(|_| fs::read_to_string(&manifest_path).ok())
        } else {
            None
        };
        // Never read arbitrary pre-existing file contents into a dry-run preview snapshot.
        let restorable = !manifest_existed || previous_manifest.is_some();

        if dry_run {
            let snapshot = RollbackSnapshot::new(
                self.command_id(),
                dest,
                json!({
                    "extract_dir": dest,
                    "dir_existed": dir_existed,
                    "manifest_existed": manifest_existed,
                    "manifest_path": manifest_path.display().to_string(),
                    "previous_manifest": previous_manifest,
                    "created_files": [],
                }),
                format!("Remove extracted attachments and custody_manifest.json in '{dest}'"),
                restorable,
            );
            return Ok(json!({
                "status": "dry_run",
                "matched_attachments": recs.len(),
                "total_bytes": recs.iter().map(|r| r.size_bytes as u64).sum::<u64>(),
                "extract_dir": dest,
                "rollback_snapshot": snapshot,
            }));
        }
        let result =
            extract_attachments_to_dir(&recs, dest_path).map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;
        let created_files: Vec<String> = result.extracted_files.iter().map(|p| p.display().to_string()).collect();
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            dest,
            json!({
                "extract_dir": dest,
                "dir_existed": dir_existed,
                "manifest_existed": manifest_existed,
                "manifest_path": result.manifest_path.display().to_string(),
                "previous_manifest": previous_manifest,
                "created_files": created_files,
            }),
            format!(
                "Delete {} extracted file(s) and restore/remove custody_manifest.json in '{dest}'",
                result.extracted_files.len()
            ),
            restorable,
        );
        Ok(json!({
            "status": "extracted",
            "extracted_count": result.extracted_files.len(),
            "total_bytes": result.total_bytes,
            "merkle_root_sha256": result.manifest.merkle_root_sha256,
            "manifest_path": result.manifest_path.display().to_string(),
            "rollback_snapshot": snapshot,
        }))
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        if !snapshot.restorable {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot '{}' is not restorable",
                snapshot.snapshot_id
            )));
        }
        let extract_dir_str = snapshot
            .before_state
            .get("extract_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&snapshot.target);
        if extract_dir_str.trim().is_empty() {
            return Err(McpToolError::InvalidParams(
                "missing 'extract_dir' in attach_extract rollback snapshot".to_string(),
            ));
        }
        let extract_dir = Path::new(extract_dir_str);
        let dir_existed = snapshot
            .before_state
            .get("dir_existed")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let manifest_existed = snapshot
            .before_state
            .get("manifest_existed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let manifest_path_str = snapshot
            .before_state
            .get("manifest_path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| extract_dir.join("custody_manifest.json"));
        let previous_manifest = snapshot.before_state.get("previous_manifest").and_then(Value::as_str);
        if manifest_existed && previous_manifest.is_none() {
            return Err(McpToolError::InvalidParams(
                "missing 'previous_manifest' for pre-existing custody_manifest.json".to_string(),
            ));
        }
        let created_files: Vec<&str> = snapshot
            .before_state
            .get("created_files")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let mut removed_count = 0usize;
        if !dry_run {
            for file_str in &created_files {
                let p = Path::new(file_str);
                if p.exists() {
                    fs::remove_file(p).map_err(|e| {
                        McpToolError::ExecutionFailed(format!("failed removing extracted file '{}': {e}", p.display()))
                    })?;
                    removed_count += 1;
                }
            }
            if manifest_existed {
                if let Some(prev) = previous_manifest {
                    crate::write_file_atomic(&manifest_path_str, prev.as_bytes()).map_err(|e| {
                        McpToolError::ExecutionFailed(format!("failed restoring custody_manifest.json: {e}"))
                    })?;
                }
            } else if manifest_path_str.exists() {
                fs::remove_file(&manifest_path_str).map_err(|e| {
                    McpToolError::ExecutionFailed(format!("failed removing custody_manifest.json: {e}"))
                })?;
            }
            if !dir_existed && extract_dir.is_dir() && fs::read_dir(extract_dir).is_ok_and(|mut it| it.next().is_none())
            {
                let _ = fs::remove_dir(extract_dir);
            }
        }

        Ok(json!({
            "status": if dry_run { "dry_run" } else { "rolled_back" },
            "action": self.command_id(),
            "snapshot_id": snapshot.snapshot_id,
            "extract_dir": extract_dir_str,
            "removed_files": if dry_run { created_files.len() } else { removed_count },
            "dry_run": dry_run,
        }))
    }
}

/// Mutating MCP `ActionCommand` for stripping attachments (`mail2rust_outlook_attach_strip`).
pub struct OutlookAttachStripCommand;

impl ActionCommand for OutlookAttachStripCommand {
    fn command_id(&self) -> &'static str {
        "mail2rust_outlook_attach_strip"
    }

    fn description(&self) -> &'static str {
        "Strip matching attachments from a PST/OST/MSG container (mutating; requires AllowMutating + confirm_destructive=true)."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "source": { "type": "string" },
                "output": { "type": "string" },
                "in_place": { "type": "boolean", "default": false },
                "extensions": { "type": "array", "items": { "type": "string" } },
                "include_inline": { "type": "boolean", "default": true }
            },
            "required": ["source"]
        })
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        // 4 MiB raw -> 8 MiB hex, staying under the 10 MiB rollback receipt cap & 16 MiB stdio line cap.
        const MAX_INLINE_BACKUP_BYTES: u64 = 4 * 1024 * 1024;

        let src = args
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("Missing 'source'".to_string()))?;
        let output = args.get("output").and_then(Value::as_str).map(Path::new);
        let in_place = args.get("in_place").and_then(Value::as_bool).unwrap_or(false);
        let mut att_filter = AttachmentFilter {
            include_inline: args.get("include_inline").and_then(Value::as_bool).unwrap_or(true),
            ..Default::default()
        };
        if let Some(arr) = args.get("extensions").and_then(Value::as_array) {
            att_filter.extensions = arr.iter().filter_map(Value::as_str).map(str::to_string).collect();
        }

        let src_path = Path::new(src);
        let resolved_dest = match output {
            Some(p) => p.to_path_buf(),
            None if in_place => src_path.to_path_buf(),
            None => {
                let stem = src_path.file_stem().and_then(|s| s.to_str()).unwrap_or("mailbox");
                let ext = src_path.extension().and_then(|s| s.to_str()).unwrap_or("pst");
                src_path.with_file_name(format!("{stem}_stripped.{ext}"))
            }
        };
        let in_place_active = src_path == resolved_dest;
        let dest_existed = resolved_dest.exists();
        let parent_existed = resolved_dest
            .parent()
            .is_none_or(|p| p.as_os_str().is_empty() || p.exists());
        let fmt = FormatSniffer::sniff_path(src_path);
        let backup_path = if in_place_active {
            match fmt {
                MailboxFormat::Msg => Some(resolved_dest.with_extension("msg.bak")),
                MailboxFormat::Pst | MailboxFormat::Ost => Some(resolved_dest.with_extension("pst.bak")),
                _ => None,
            }
        } else {
            None
        };
        // Never read arbitrary pre-existing destination file contents into a dry-run preview snapshot.
        let previous_hex = if !dry_run && !in_place_active && dest_existed {
            fs::metadata(&resolved_dest)
                .ok()
                .filter(|m| m.is_file() && m.len() <= MAX_INLINE_BACKUP_BYTES)
                .and_then(|_| fs::read(&resolved_dest).ok())
                .map(|bytes| crate::encode_hex(&bytes))
        } else {
            None
        };

        let (dest, count) = strip_attachments_from_source(src_path, output, &att_filter, in_place, dry_run)
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;

        let no_op = in_place_active
            && if dry_run {
                count == 0
            } else {
                !backup_path.as_ref().is_some_and(|p| p.exists())
            };

        let restorable = if no_op {
            true
        } else if in_place_active {
            backup_path.is_some()
        } else {
            !dest_existed || previous_hex.is_some()
        };

        let restore_hint = if no_op {
            format!("No-op: '{}' was unchanged (0 attachments stripped)", dest.display())
        } else if in_place_active {
            format!(
                "Restore '{}' from '{}'",
                dest.display(),
                backup_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            )
        } else if dest_existed {
            format!("Restore pre-existing destination '{}'", dest.display())
        } else {
            format!("Delete stripped copy '{}'", dest.display())
        };

        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            dest.display().to_string(),
            json!({
                "destination": dest.display().to_string(),
                "in_place": in_place_active,
                "no_op": no_op,
                "dest_existed": dest_existed,
                "parent_existed": parent_existed,
                "backup_path": backup_path.as_ref().map(|p| p.display().to_string()),
                "previous_hex": previous_hex,
            }),
            restore_hint,
            restorable,
        );

        Ok(json!({
            "status": if dry_run { "dry_run" } else { "stripped" },
            "source": src,
            "destination": dest.display().to_string(),
            "stripped_attachments": count,
            "rollback_snapshot": snapshot,
        }))
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        if !snapshot.restorable {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot '{}' is not restorable",
                snapshot.snapshot_id
            )));
        }
        let dest_str = snapshot
            .before_state
            .get("destination")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&snapshot.target);
        if dest_str.trim().is_empty() {
            return Err(McpToolError::InvalidParams(
                "missing 'destination' in attach_strip rollback snapshot".to_string(),
            ));
        }
        let dest_path = Path::new(dest_str);
        let no_op = snapshot
            .before_state
            .get("no_op")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let in_place = snapshot
            .before_state
            .get("in_place")
            .and_then(Value::as_bool)
            .unwrap_or(false);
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

        if no_op {
            return Ok(json!({
                "status": if dry_run { "dry_run" } else { "rolled_back" },
                "action": self.command_id(),
                "snapshot_id": snapshot.snapshot_id,
                "destination": dest_str,
                "no_op": true,
                "dry_run": dry_run,
            }));
        }

        if in_place {
            let bak_str = snapshot
                .before_state
                .get("backup_path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    McpToolError::InvalidParams("missing 'backup_path' in attach_strip rollback snapshot".to_string())
                })?;
            let bak_path = Path::new(bak_str);
            if !dry_run {
                if !bak_path.is_file() {
                    return Err(McpToolError::ExecutionFailed(format!(
                        "strip backup file not found: {}",
                        bak_path.display()
                    )));
                }
                crate::copy_file_atomic(bak_path, dest_path)
                    .map_err(|e| McpToolError::ExecutionFailed(format!("failed restoring strip backup: {e}")))?;
                fs::remove_file(bak_path)
                    .map_err(|e| McpToolError::ExecutionFailed(format!("failed removing strip backup: {e}")))?;
            }
        } else if dest_existed {
            let prev_hex = snapshot
                .before_state
                .get("previous_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    McpToolError::InvalidParams("missing 'previous_hex' in attach_strip rollback snapshot".to_string())
                })?;
            let prev_bytes = crate::decode_hex(prev_hex)?;
            if !dry_run {
                crate::write_file_atomic(dest_path, &prev_bytes)
                    .map_err(|e| McpToolError::ExecutionFailed(format!("failed restoring destination: {e}")))?;
            }
        } else if !dry_run {
            if dest_path.exists() {
                fs::remove_file(dest_path)
                    .map_err(|e| McpToolError::ExecutionFailed(format!("failed removing stripped copy: {e}")))?;
            }
            if !parent_existed
                && let Some(parent) = dest_path.parent()
                && !parent.as_os_str().is_empty()
                && parent.is_dir()
                && fs::read_dir(parent).is_ok_and(|mut it| it.next().is_none())
            {
                let _ = fs::remove_dir(parent);
            }
        }

        Ok(json!({
            "status": if dry_run { "dry_run" } else { "rolled_back" },
            "action": self.command_id(),
            "snapshot_id": snapshot.snapshot_id,
            "destination": dest_str,
            "in_place": in_place,
            "dry_run": dry_run,
        }))
    }
}
