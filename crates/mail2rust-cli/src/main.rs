#![forbid(unsafe_code)]

use chrono::Datelike;
use clap::{Parser, Subcommand, ValueEnum};
use mail2rust_core::{
    EmailMessage, FormatSniffer, MailboxMerger, MergeFolderStrategy, MergeOptions, MergeSourceConfig, init_logging,
};
use mail2rust_eml::{EmlExporter, EmlLayout, EmlNaming, ManifestRecord, ManifestWriter};
use mail2rust_filter::{
    DateFilter, DedupEngine, DedupStrategy, FolderFilter, MultiPatternMatcher, SplitConfig, SplitMode, VolumeSplitter,
    parse_cli_datetime, parse_size_bytes,
};
use mail2rust_forensics::{BatesRange, ForensicEngine};
use mail2rust_imap::{ImapAuthMethod, OAuthProvider};
use mail2rust_mbox::{MboxFileExporter, MboxWriter};
use mail2rust_pst::{PstEncryption, PstReader, PstValidator, PstWriter};
use mail2rust_sync::CheckpointManager;
use std::fs::File;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::info;

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_FLAG.load(Ordering::Relaxed)
}

pub fn init_signal_handler() {
    let _ = ctrlc::set_handler(move || {
        if SHUTDOWN_FLAG.swap(true, Ordering::SeqCst) {
            eprintln!("\n[!] Force terminating on second interrupt.");
            std::process::exit(130);
        } else {
            eprintln!("\n[!] Interrupt received (SIGINT/Ctrl+C). Gracefully saving progress checkpoint before exit...");
        }
    });
}

mod samples;

#[derive(Parser, Debug)]
#[command(
    name = "mail2rust",
    author = "Mail2Rust Contributors",
    version,
    about = "Universal high-performance offline email & mailbox converter in 100% pure Rust"
)]
struct Cli {
    #[arg(short, long, global = true, default_value = "info")]
    log_level: String,

    #[arg(long, global = true)]
    log_file: Option<PathBuf>,

    #[arg(long, global = true, alias = "audit-manifest")]
    audit_log: Option<PathBuf>,

    #[arg(long, global = true)]
    error_log: Option<PathBuf>,

    #[arg(long, global = true)]
    bates_prefix: Option<String>,

    #[arg(long, global = true, default_value = "1000")]
    bates_start: usize,

    #[arg(long, global = true)]
    resume: Option<PathBuf>,

    #[arg(long, global = true, alias = "checkpoint-out")]
    state_file: Option<PathBuf>,

    /// Checkpoint interval in number of messages before writing incremental progress
    #[arg(long, global = true, default_value = "250")]
    checkpoint_interval: usize,

    #[arg(long, global = true)]
    dedup: Option<CliDedupStrategy>,

    #[arg(long, global = true)]
    dry_run: bool,

    // Date filtering flags
    #[arg(long, global = true, alias = "after")]
    since: Option<String>,

    #[arg(long, global = true, alias = "before")]
    until: Option<String>,

    #[arg(long, global = true)]
    start_year: Option<i32>,

    #[arg(long, global = true)]
    end_year: Option<i32>,

    // Folder filtering flags
    #[arg(long, global = true)]
    include_folder: Vec<String>,

    #[arg(long, global = true)]
    exclude_folder: Vec<String>,

    #[arg(long, global = true)]
    include_deleted: bool,

    /// Launch native host OS file/folder picker dialog if paths are omitted
    #[arg(long, global = true, alias = "browse")]
    pick: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CliDedupStrategy {
    Sha256,
    MessageId,
    Content,
    None,
}

impl From<CliDedupStrategy> for DedupStrategy {
    fn from(val: CliDedupStrategy) -> Self {
        match val {
            CliDedupStrategy::Sha256 => DedupStrategy::Sha256,
            CliDedupStrategy::MessageId => DedupStrategy::MessageId,
            CliDedupStrategy::Content => DedupStrategy::NormalizedContent,
            CliDedupStrategy::None => DedupStrategy::None,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum CliPstEncryption {
    None,
    #[default]
    Permute,
    Cyclic,
}

impl From<CliPstEncryption> for PstEncryption {
    fn from(val: CliPstEncryption) -> Self {
        match val {
            CliPstEncryption::None => PstEncryption::None,
            CliPstEncryption::Permute => PstEncryption::Permute,
            CliPstEncryption::Cyclic => PstEncryption::Cyclic,
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Convert any email/mailbox format to another (auto-detects source & destination)
    Convert {
        #[arg(value_name = "SOURCE")]
        source: Option<PathBuf>,
        #[arg(value_name = "DESTINATION")]
        destination: Option<PathBuf>,
        #[arg(long, alias = "split-pst")]
        max_pst_size: Option<String>,
        #[arg(long)]
        split_by: Option<String>,
        #[arg(long)]
        splits: Option<usize>,
        #[arg(long)]
        pst_root: Option<String>,
        #[arg(long)]
        flatten: bool,
        #[arg(long, default_value = "permute")]
        encryption: CliPstEncryption,
        #[arg(long)]
        password: Option<String>,
        /// Filter by search rules file (.toml, .json, or .rules text)
        #[arg(long)]
        search_rules: Option<PathBuf>,
        /// Filter by regex pattern
        #[arg(long)]
        search_pattern: Option<String>,
        /// Automatically generate clickable, sortable index.html in output directory
        #[arg(long)]
        html_index: bool,
        /// Path for chain-of-custody CSV manifest export
        #[arg(long)]
        manifest_csv: Option<PathBuf>,
    },
    /// Convert any source into Microsoft Outlook PST (pure Rust, zero Outlook required)
    Pst {
        #[arg(value_name = "SOURCE")]
        source: Option<PathBuf>,
        #[arg(value_name = "DESTINATION")]
        destination: Option<PathBuf>,
        #[arg(long, default_value = "20")]
        max_pst_gb: usize,
        #[arg(long, alias = "split-pst")]
        max_pst_size: Option<String>,
        #[arg(long)]
        split_by: Option<String>,
        #[arg(long)]
        splits: Option<usize>,
        #[arg(long)]
        pst_root: Option<String>,
        #[arg(long)]
        flatten: bool,
        #[arg(long)]
        overwrite_pst: bool,
        #[arg(long, default_value = "true")]
        cluster_threads: bool,
        #[arg(long, default_value = "true")]
        compress: bool,
        #[arg(long, default_value = "permute")]
        encryption: CliPstEncryption,
        #[arg(long)]
        password: Option<String>,
    },
    /// Convert any source into clean EML files with customizable directory layout
    Eml {
        #[arg(value_name = "SOURCE")]
        source: Option<PathBuf>,
        #[arg(value_name = "DESTINATION")]
        destination: Option<PathBuf>,
        #[arg(long, default_value = "folder")]
        layout: String,
        #[arg(long, default_value = "subject")]
        naming: String,
        #[arg(long, default_value = "0")]
        max_per_dir: usize,
        /// Automatically generate clickable, sortable index.html in output directory
        #[arg(long)]
        html_index: bool,
        /// Path for chain-of-custody CSV manifest export
        #[arg(long)]
        manifest_csv: Option<PathBuf>,
    },
    /// High-throughput zero-copy regex e-Discovery search and extraction
    Search {
        /// Source directory, Thunderbird profile, MBOX, or PST
        #[arg(value_name = "SOURCE")]
        source: Option<PathBuf>,
        /// Destination directory for matched messages and deliverables
        #[arg(value_name = "DESTINATION")]
        destination: Option<PathBuf>,
        /// Path to search rules file (.toml, .json, or .rules text)
        #[arg(long, short = 'r')]
        rules: Option<PathBuf>,
        /// Inline regex pattern(s) to match
        #[arg(long, short = 'p')]
        pattern: Vec<String>,
        /// Target output format: 'eml', 'pst', 'mbox', or 'manifest-only'
        #[arg(long, default_value = "eml")]
        format: String,
        /// Automatically generate clickable, sortable index.html in output directory
        #[arg(long)]
        html_index: bool,
        /// Path for chain-of-custody CSV manifest export
        #[arg(long)]
        manifest_csv: Option<PathBuf>,
        /// PST container encryption ('none', 'permute', 'cyclic')
        #[arg(long, default_value = "permute")]
        encryption: CliPstEncryption,
        /// Optional password for PST container
        #[arg(long)]
        password: Option<String>,
    },
    /// Convert any source into standard mboxrd MBOX file
    Mbox {
        #[arg(value_name = "SOURCE")]
        source: Option<PathBuf>,
        #[arg(value_name = "DESTINATION")]
        destination: Option<PathBuf>,
        #[arg(long)]
        compress: bool,
        #[arg(long)]
        append: bool,
        #[arg(long)]
        split_size: Option<String>,
    },
    /// Split a mailbox into multi-volume parts while preserving email threads
    Split {
        source: PathBuf,
        destination_dir: PathBuf,
        #[arg(long, default_value = "20000")]
        max_volume_mb: usize,
        #[arg(long, alias = "split-size")]
        split_size: Option<String>,
        #[arg(long)]
        split_by: Option<String>,
        #[arg(long)]
        splits: Option<usize>,
        #[arg(long, default_value = "true")]
        cluster_threads: bool,
        #[arg(long, default_value = "pst")]
        target_ext: String,
    },
    /// Generate forensic chain-of-custody audit manifest and verify container integrity
    Audit {
        source: PathBuf,
        #[arg(short, long)]
        output_csv: PathBuf,
        #[arg(long)]
        output_json: Option<PathBuf>,
        #[arg(long, default_value = "CASE-2026-M2R")]
        case_number: String,
        #[arg(long, default_value = "Examiner")]
        examiner: String,
    },
    /// Validate MS-PST container header magic, version, CRC-32 checksum, and B-Trees
    ValidatePst {
        #[arg(value_name = "PST_FILE")]
        pst_file: Option<PathBuf>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Ingest mail directly from an IMAP server over TLS/SSL into PST, MBOX, or EML
    Imap {
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "993")]
        port: u16,
        #[arg(short, long)]
        username: String,
        #[arg(short, long)]
        password: Option<String>,
        /// Authentication method: 'password', 'xoauth2', 'oauthbearer'
        #[arg(long, default_value = "password")]
        auth_method: String,
        /// OAuth2 Bearer token (for Google, Yahoo, Microsoft)
        #[arg(long)]
        oauth_token: Option<String>,
        #[arg(long, alias = "disable-tls")]
        no_tls: bool,
        /// Deprecated compatibility flag (strict TLS certificate validation is always enforced)
        #[arg(long)]
        insecure: bool,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        folders: Vec<String>,
        #[arg(long)]
        max_per_folder: Option<usize>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Sniff file or folder to identify mailbox format and magic byte signature
    Sniff {
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
    },
    /// Launch native host OS file/folder picker dialog and output the selected path
    Pick {
        /// Dialog type to launch: 'file', 'files', 'folder', or 'save'
        #[arg(short, long, default_value = "file")]
        kind: String,
        /// Dialog window title
        #[arg(long)]
        title: Option<String>,
        /// Default file extension for save dialog (e.g. "pst", "mbox", "csv")
        #[arg(long, default_value = "pst")]
        ext: String,
        /// Initial folder to browse
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Generate a comprehensive multi-format sample and demo suite
    GenerateSamples {
        #[arg(short, long, alias = "output", default_value = "samples")]
        output_dir: PathBuf,
    },
    /// Launch the pure-Rust native GUI studio (Win32 default on Windows; Iced on Linux or with --iced)
    Gui {
        /// Optional mailbox file or folder path to open on launch
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
        /// Launch the cross-platform Iced GUI instead of the native Win32 GUI on Windows
        #[arg(long)]
        iced: bool,
        /// Load built-in sample mailbox dataset on startup
        #[arg(long)]
        sample: bool,
    },
    /// Direct server-to-server IMAP migration between accounts with zero local disk storage
    ImapSync {
        /// Source IMAP server hostname
        #[arg(long)]
        src_host: String,
        /// Source IMAP port
        #[arg(long, default_value = "993")]
        src_port: u16,
        /// Source IMAP username
        #[arg(long)]
        src_user: String,
        /// Source IMAP password
        #[arg(long)]
        src_pass: Option<String>,
        /// Source authentication method: 'password', 'xoauth2', 'oauthbearer'
        #[arg(long, default_value = "password")]
        src_auth_method: String,
        /// Source OAuth2 Bearer token
        #[arg(long)]
        src_oauth_token: Option<String>,
        /// Disable TLS on source connection
        #[arg(long)]
        no_src_tls: bool,

        /// Destination IMAP server hostname
        #[arg(long)]
        dst_host: String,
        /// Destination IMAP port
        #[arg(long, default_value = "993")]
        dst_port: u16,
        /// Destination IMAP username
        #[arg(long)]
        dst_user: String,
        /// Destination IMAP password
        #[arg(long)]
        dst_pass: Option<String>,
        /// Destination authentication method: 'password', 'xoauth2', 'oauthbearer'
        #[arg(long, default_value = "password")]
        dst_auth_method: String,
        /// Destination OAuth2 Bearer token
        #[arg(long)]
        dst_oauth_token: Option<String>,
        /// Disable TLS on destination connection
        #[arg(long)]
        no_dst_tls: bool,

        /// Deprecated compatibility flag (strict TLS certificate validation is always enforced)
        #[arg(long)]
        insecure: bool,
        /// Specific folders to migrate (comma-separated or repeated)
        #[arg(long)]
        folders: Vec<String>,
        /// Prefix for created destination folders (e.g., 'Migrated/')
        #[arg(long)]
        folder_prefix: Option<String>,
        /// Maximum messages to migrate per folder
        #[arg(long)]
        max_per_folder: Option<usize>,
        /// Do not preserve original IMAP flags (\Seen, \Flagged, etc.)
        #[arg(long)]
        no_flags: bool,
        /// Do not preserve original message internal delivery dates
        #[arg(long)]
        no_dates: bool,
        /// Dry-run mode: scan and verify connections without uploading messages
        #[arg(long)]
        dry_run: bool,
    },
    /// Merge disparate mailbox files, directories, and formats into a unified container
    Merge {
        /// Source mailbox paths to merge (files, directories, or archives)
        #[arg(required = true, num_args = 2..)]
        sources: Vec<PathBuf>,

        /// Destination output path (.pst, .mbox, directory for .eml)
        #[arg(short, long, alias = "destination", required = true)]
        output: PathBuf,

        /// Folder organization strategy: 'combine' (merge matching folders), 'prefix' (prefix with source alias), 'flatten'
        #[arg(long, default_value = "combine")]
        folder_strategy: String,

        /// Custom source aliases / prefixes (comma-separated, matched by position to sources)
        #[arg(long)]
        source_prefixes: Option<String>,

        /// Sort messages chronologically by date
        #[arg(long, default_value = "true")]
        sort_by_date: bool,

        /// Target format override ('pst', 'mbox', 'eml')
        #[arg(long)]
        format: Option<String>,

        /// PST split size if target is PST (e.g. '20GB', '500MB')
        #[arg(long, alias = "split-pst")]
        max_pst_size: Option<String>,

        /// PST encryption mode: 'none', 'permute', 'cyclic'
        #[arg(long, default_value = "permute")]
        encryption: CliPstEncryption,

        /// Optional password for PST output
        #[arg(long)]
        password: Option<String>,

        /// EML layout if destination is EML: 'folder', 'year', 'month', 'flat'
        #[arg(long, default_value = "folder")]
        eml_layout: String,

        /// Dry-run mode: analyze sources and display merge summary without writing
        #[arg(long)]
        dry_run: bool,
    },
    /// Acquire OAuth2 access and refresh tokens for Google, Microsoft, or Yahoo
    #[command(name = "oauth-login")]
    OAuthLogin {
        /// Provider: 'google', 'microsoft', 'yahoo'
        #[arg(long, default_value = "google")]
        provider: String,
        /// OAuth2 Application Client ID
        #[arg(long)]
        client_id: String,
        /// OAuth2 Application Client Secret
        #[arg(long)]
        client_secret: String,
        /// Local redirect loopback port (default: 8089)
        #[arg(long, default_value = "8089")]
        port: u16,
        /// Save tokens to local JSON file
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Ingest mail directly from Fastmail or any RFC 8620/8621 JMAP server into PST, MBOX, or EML
    Jmap {
        /// JMAP session URL (default: Fastmail https://api.fastmail.com/jmap/session)
        #[arg(long, default_value = "https://api.fastmail.com/jmap/session")]
        session_url: String,

        /// JMAP API Bearer token (e.g. Fastmail API token)
        #[arg(short, long, default_value = "")]
        token: String,

        /// Destination output path (.pst, .mbox, directory for .eml)
        #[arg(short, long)]
        output: PathBuf,

        /// Specific folders/mailboxes to migrate (case-insensitive name match)
        #[arg(long)]
        folders: Vec<String>,

        /// Path to checkpoint file for resume and incremental delta synchronization
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Print instructions for generating App Passwords for Google, Microsoft, Yahoo, or Proton Mail
    AppPasswords {
        /// Specific provider to query: 'google', 'microsoft', 'yahoo', 'proton', or 'all'
        #[arg(default_value = "all")]
        provider: String,
    },
    /// Run Model Context Protocol (MCP) server over standard I/O (JSON-RPC)
    Mcp {
        /// Print tools manifest in JSON schema format and exit
        #[arg(long)]
        tools: bool,
        /// Allow mutating and disk-writing MCP actions (convert, split, merge, audit CSV, nk2 edit, office addins toggle, attach extract/strip) when confirm_destructive=true
        #[arg(long)]
        allow_mutating: bool,
        /// Allow read-only tools and dry_run=true previews of mutating tools, while rejecting all live writes (-32003)
        #[arg(long)]
        dry_run_only: bool,
        /// Directory for persistent cross-process rollback snapshot authentication (optional)
        #[arg(long, value_name = "PATH")]
        rollback_dir: Option<PathBuf>,
        /// Forbid writes inside this directory (repeatable)
        #[arg(long = "protected-root", value_name = "PATH")]
        protected_roots: Vec<PathBuf>,
    },
    /// Inspect or safely edit Outlook AutoComplete (.NK2 / Stream_Autocomplete_*.dat)
    Nk2 {
        #[command(subcommand)]
        action: Nk2Subcommand,
    },
    /// Outlook forensic & diagnostic views (attachments, communication stats, contacts)
    Outlook {
        #[command(subcommand)]
        action: OutlookSubcommand,
    },
    /// Microsoft Office / Outlook add-ins inspector & toggle (live Registry or offline regf hives)
    Office {
        #[command(subcommand)]
        action: OfficeSubcommand,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum Nk2Subcommand {
    /// Inspect .NK2 or Stream_Autocomplete_*.dat entries (read-only)
    Inspect {
        path: PathBuf,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        export: Option<PathBuf>,
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Edit .NK2 / Stream_Autocomplete_*.dat entries (mutating; requires -y/--allow-mutating or --dry-run)
    Edit {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        remove_email: Vec<String>,
        #[arg(long)]
        add_name: Option<String>,
        #[arg(long)]
        add_email: Option<String>,
        #[arg(long)]
        set_weight_email: Option<String>,
        #[arg(long)]
        set_weight: Option<i32>,
        #[arg(long)]
        dedup_entries: bool,
        #[arg(long)]
        merge: Option<PathBuf>,
        #[arg(short = 'y', long, alias = "allow-mutating")]
        allow_mutating: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum OutlookSubcommand {
    /// Enumerate, extract, or policy-gated strip attachments from PST/OST/MSG/MBOX/EML
    Attach {
        source: PathBuf,
        #[arg(long)]
        extract_dir: Option<PathBuf>,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        ext: Vec<String>,
        #[arg(long)]
        include_inline: bool,
        #[arg(long)]
        strip: bool,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        in_place: bool,
        #[arg(short = 'y', long, alias = "allow-mutating")]
        allow_mutating: bool,
        #[arg(long)]
        export: Option<PathBuf>,
        #[arg(long, default_value = "csv")]
        format: String,
    },
    /// Aggregate sent/received statistics by correspondent, domain, folder, or month (read-only)
    Stats {
        source: PathBuf,
        #[arg(long, default_value = "correspondent")]
        group_by: String,
        #[arg(long)]
        self_email: Vec<String>,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        export: Option<PathBuf>,
        #[arg(long, default_value = "csv")]
        format: String,
    },
    /// Decode contacts and distribution lists from PST/OST, OAB, NK2, or vCard (read-only)
    Contacts {
        source: PathBuf,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        vcard_out: Option<PathBuf>,
        #[arg(long)]
        export: Option<PathBuf>,
        #[arg(long, default_value = "csv")]
        format: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum OfficeSubcommand {
    /// List or toggle Microsoft Office / Outlook add-ins (COM/VSTO/XLL/WLL/DOTM/OTM)
    Addins(OfficeAddinsArgs),
}

#[derive(clap::Args, Debug, Clone)]
struct OfficeAddinsArgs {
    #[command(subcommand)]
    action: Option<OfficeAddinsSubcommand>,
    /// Offline NTUSER.DAT / SOFTWARE regf hive path(s)
    #[arg(long)]
    hive: Vec<PathBuf>,
    /// Optional AppData\Microsoft directory override
    #[arg(long)]
    appdata: Option<PathBuf>,
    #[arg(long)]
    filter: Option<String>,
    #[arg(long)]
    export: Option<PathBuf>,
    #[arg(long, default_value = "csv")]
    format: String,
}

#[derive(Subcommand, Debug, Clone)]
enum OfficeAddinsSubcommand {
    /// List Office/Outlook add-ins (read-only)
    List {
        #[arg(long)]
        hive: Vec<PathBuf>,
        #[arg(long)]
        appdata: Option<PathBuf>,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        export: Option<PathBuf>,
        #[arg(long, default_value = "csv")]
        format: String,
    },
    /// Enable or disable an Office add-in's LoadBehavior in live Registry (mutating; requires -y/--allow-mutating or --dry-run)
    Toggle {
        prog_id: String,
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[arg(short = 'y', long, alias = "allow-mutating")]
        allow_mutating: bool,
    },
}

fn pick_source_dialog(title_opt: Option<&str>) -> Option<PathBuf> {
    if std::io::stdin().is_terminal() {
        eprintln!("\nSelect source mail container type:");
        eprintln!("  [1] Mailbox Archive File (.pst, .mbox, .eml, .msg, .olm, .zip, etc.)");
        eprintln!("  [2] Directory (Thunderbird profile, Maildir, EML folder tree)");
        eprint!("Choice [1/2] (default: 1): ");
        let mut choice = String::new();
        let _ = std::io::stdin().read_line(&mut choice);
        let trimmed = choice.trim().to_lowercase();
        if trimmed == "2" || trimmed == "d" || trimmed == "dir" || trimmed == "folder" {
            return rfd::FileDialog::new()
                .set_title(title_opt.unwrap_or("Select Mailbox Directory"))
                .pick_folder();
        }
    }
    rfd::FileDialog::new()
        .set_title(title_opt.unwrap_or("Select Mailbox Archive File"))
        .add_filter(
            "All Supported Mail Files (*.pst, *.ost, *.mbox, *.eml, *.emlx, *.msg, *.olm, *.zip, *.gz)",
            &[
                "pst", "ost", "mbox", "mbx", "eml", "emlx", "msg", "olm", "zip", "gz", "bz2", "xz", "tar", "tgz",
            ],
        )
        .add_filter("Outlook PST / OST (*.pst, *.ost)", &["pst", "ost"])
        .add_filter("MBOX Mailbox (*.mbox, *.mbx)", &["mbox", "mbx"])
        .add_filter("Email Files (*.eml, *.emlx, *.msg)", &["eml", "emlx", "msg"])
        .add_filter("All Files (*.*)", &["*"])
        .pick_file()
}

fn pick_save_dialog(default_ext: &str, title_opt: Option<&str>) -> Option<PathBuf> {
    let clean_ext = default_ext.trim_start_matches('.');
    let mut dlg = rfd::FileDialog::new()
        .set_title(title_opt.unwrap_or("Select Destination Output File"))
        .set_file_name(format!(
            "output.{}",
            if clean_ext.is_empty() { "pst" } else { clean_ext }
        ));
    if clean_ext.eq_ignore_ascii_case("pst") {
        dlg = dlg.add_filter("Outlook PST (*.pst)", &["pst"]);
    } else if clean_ext.eq_ignore_ascii_case("mbox") {
        dlg = dlg.add_filter("MBOX Mailbox (*.mbox)", &["mbox"]);
    } else if clean_ext.eq_ignore_ascii_case("csv") {
        dlg = dlg.add_filter("CSV Spreadsheet (*.csv)", &["csv"]);
    }
    dlg = dlg.add_filter("All Files (*.*)", &["*"]);
    dlg.save_file()
}

fn resolve_source(source: Option<&PathBuf>, pick: bool, title: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(s) = source {
        return Ok(s.clone());
    }
    if pick || std::io::stdin().is_terminal() {
        println!("Opening native host OS picker for source mail file or directory...");
        if let Some(picked) = pick_source_dialog(Some(title)) {
            return Ok(picked);
        }
        return Err("Operation cancelled: No source selected.".into());
    }
    Err("A source path is required. (Hint: pass --pick to select via native file dialog)".into())
}

fn resolve_destination(
    destination: Option<&PathBuf>,
    pick: bool,
    default_ext: &str,
    is_dir: bool,
    title: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(d) = destination {
        return Ok(d.clone());
    }
    if pick || std::io::stdin().is_terminal() {
        println!("Opening native host OS picker for destination...");
        if is_dir {
            if let Some(folder) = rfd::FileDialog::new().set_title(title).pick_folder() {
                return Ok(folder);
            }
        } else if let Some(file) = pick_save_dialog(default_ext, Some(title)) {
            return Ok(file);
        }
        return Err("Operation cancelled: No destination selected.".into());
    }
    Err("A destination path is required. (Hint: pass --pick to select via native file dialog)".into())
}

fn resolve_file(
    file_opt: Option<&PathBuf>,
    pick: bool,
    ext: &str,
    title: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(f) = file_opt {
        return Ok(f.clone());
    }
    if pick || std::io::stdin().is_terminal() {
        println!("Opening native host OS file picker...");
        let mut dlg = rfd::FileDialog::new().set_title(title);
        let clean_ext = ext.trim_start_matches('.');
        if !clean_ext.is_empty() {
            dlg = dlg.add_filter(format!("*.{} Files", clean_ext), &[clean_ext]);
        }
        dlg = dlg.add_filter("All Files (*.*)", &["*"]);
        if let Some(picked) = dlg.pick_file() {
            return Ok(picked);
        }
        return Err("Operation cancelled: No file selected.".into());
    }
    Err("A file path is required. (Hint: pass --pick to select via native file dialog)".into())
}

fn append_error_log(path: &Path, message: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "error": message,
    });
    writeln!(file, "{line}")
}

fn percent_decode_query_param(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_signal_handler();
    let cli = Cli::parse();
    let error_log_path = cli.error_log.clone();
    if let Err(err) = run_cli(cli) {
        if let Some(ref err_path) = error_log_path {
            let _ = append_error_log(err_path, &err.to_string());
        }
        return Err(err);
    }
    Ok(())
}

mod dispatch;
use dispatch::run_cli;

fn require_mutating_cli(allow_mutating: bool, dry_run: bool, op: &str) -> Result<(), Box<dyn std::error::Error>> {
    if allow_mutating || dry_run {
        Ok(())
    } else {
        Err(format!("SAFETY REFUSAL: '{op}' modifies state and requires -y / --allow-mutating (or --dry-run).").into())
    }
}

fn render_and_export_table(
    provider: &dyn guap_table::TableProvider,
    filter_expr: Option<&str>,
    export_path: Option<&Path>,
    format_str: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let filter = match filter_expr {
        Some(f) if !f.trim().is_empty() => Some(guap_table::GuapQuery::parse_filter(f)?),
        _ => None,
    };
    let data = provider.query(&guap_table::TableQuery {
        filter,
        ..Default::default()
    })?;

    if let Some(path) = export_path {
        let fmt = guap_export::ExportFormat::parse(format_str)?;
        let opts = guap_export::ExportOptions {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            ..Default::default()
        };
        let manifest = guap_export::write_table_export(&data, path, fmt, &opts)?;
        let custody_path = PathBuf::from(format!("{}.custody.json", path.display()));
        guap_export::write_custody_manifest_json(&manifest, &custody_path)?;
        println!(
            "Exported {} row(s) as {} to {} (SHA-256 Merkle: {})",
            data.rows.len(),
            fmt,
            path.display(),
            manifest.merkle_root_sha256
        );
    } else {
        let opts = guap_export::ExportOptions {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            ..Default::default()
        };
        let fmt = guap_export::ExportFormat::parse(format_str).unwrap_or(guap_export::ExportFormat::Json);
        let bytes = guap_export::export_table(&data, fmt, &opts)?;
        println!("{}", String::from_utf8_lossy(&bytes));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_merge_conversion(
    cli: &Cli,
    sources: &[PathBuf],
    destination: &Path,
    folder_strategy_str: &str,
    source_prefixes: Option<&str>,
    sort_by_date: bool,
    format_override: Option<&str>,
    max_pst_size: Option<&str>,
    encryption: PstEncryption,
    password: Option<&str>,
    eml_layout_str: &str,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let folder_strategy: MergeFolderStrategy = folder_strategy_str
        .parse()
        .map_err(|e: String| format!("Invalid --folder-strategy: {}", e))?;

    let dedup_strategy = cli.dedup.map(Into::into).unwrap_or(DedupStrategy::MessageId);

    let prefix_list: Vec<&str> = if let Some(prefixes) = source_prefixes {
        prefixes.split(',').map(|s| s.trim()).collect()
    } else {
        Vec::new()
    };

    let mut configs = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let mut cfg = MergeSourceConfig::new(src);
        if let Some(&p) = prefix_list.get(i)
            && !p.is_empty()
        {
            cfg.alias = Some(p.to_string());
            cfg.custom_prefix = Some(p.to_string());
        }
        configs.push(cfg);
    }

    let options = MergeOptions {
        folder_strategy,
        dedup_strategy,
        sort_by_date,
        dry_run: dry_run || cli.dry_run,
    };

    println!(
        "\nStarting Multi-Format Mailbox Merge across {} sources...",
        configs.len()
    );
    let (mut merged_messages, report) = MailboxMerger::merge_sources(&configs, &options, ingest_source)?;

    println!("{}", report.format_summary());

    if options.dry_run {
        println!("Dry-run mode active: no target files written.\n");
        return Ok(());
    }

    // Apply global CLI date filters if specified
    apply_preprocessing(cli, &mut merged_messages)?;

    let dest_ext = destination
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let is_pst = if let Some(fmt) = format_override {
        fmt.eq_ignore_ascii_case("pst")
    } else {
        dest_ext == "pst"
    };

    let is_mbox = if let Some(fmt) = format_override {
        fmt.eq_ignore_ascii_case("mbox")
    } else {
        dest_ext == "mbox" || dest_ext == "gz"
    };

    if is_pst {
        let max_bytes = if let Some(sz) = max_pst_size {
            parse_size_bytes(sz).unwrap_or(20 * 1024 * 1024 * 1024)
        } else {
            20 * 1024 * 1024 * 1024
        };

        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let total_bytes: usize = merged_messages.iter().map(|m| m.size_bytes).sum();
        if total_bytes > max_bytes && max_bytes > 0 {
            let prefix = destination
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("MergedArchive");
            let parent_dir = destination.parent().unwrap_or_else(|| Path::new("."));
            let cfg = SplitConfig {
                max_volume_bytes: max_bytes,
                cluster_threads: true,
                file_prefix: prefix.to_string(),
                target_ext: "pst".to_string(),
            };
            let volumes = VolumeSplitter::split_with_mode(&merged_messages, &cfg, &SplitMode::Size);
            for vol in &volumes {
                let out_file = parent_dir.join(&vol.file_name);
                write_single_pst(&vol.messages, &out_file, encryption, password, None, false)?;
            }
            println!("Exported {} merged PST volumes successfully", volumes.len());
        } else {
            write_single_pst(&merged_messages, destination, encryption, password, None, false)?;
            println!("Merged output successfully saved to: {}", destination.display());
        }
    } else if is_mbox {
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let compress = dest_ext == "gz" || destination.to_string_lossy().ends_with(".mbox.gz");
        MboxFileExporter::export_to_file_options(&merged_messages, destination, compress, false)?;
        println!("Merged output successfully saved to: {}", destination.display());
    } else {
        // EML directory tree
        let layout = match eml_layout_str.to_lowercase().as_str() {
            "year" => EmlLayout::Year,
            "month" => EmlLayout::Month,
            "flat" => EmlLayout::Flat,
            _ => EmlLayout::Folder,
        };
        let mut exporter = EmlExporter::new(destination, layout);
        for m in &merged_messages {
            exporter.export_message(m)?;
        }
        println!("Merged output successfully saved to: {}", destination.display());
    }

    println!("======================================================================\n");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_pst_conversion(
    cli: &Cli,
    source: &Path,
    destination: &Path,
    max_pst_bytes: usize,
    split_by: Option<&str>,
    splits: Option<usize>,
    pst_root: Option<&str>,
    flatten: bool,
    cluster_threads: bool,
    encryption: PstEncryption,
    password: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(
        source = ?source,
        dest = ?destination,
        encryption = ?encryption,
        has_password = password.is_some(),
        "Starting PST conversion (zero Outlook dependency)"
    );
    let mut messages = ingest_source(source)?;
    apply_preprocessing(cli, &mut messages)?;

    if cli.dry_run {
        perform_dry_run(&messages, source);
        return Ok(());
    }

    let max_bytes = max_pst_bytes;
    let total_bytes: usize = messages.iter().map(|m| m.size_bytes).sum();

    let split_mode = if let Some("year") = split_by {
        Some(SplitMode::Year)
    } else if let Some(n) = splits {
        Some(SplitMode::Even(n))
    } else if total_bytes > max_bytes {
        Some(SplitMode::Size)
    } else {
        None
    };

    if let Some(mode) = split_mode {
        info!("Splitting PST export using mode: {:?}", mode);
        let prefix = destination.file_stem().and_then(|s| s.to_str()).unwrap_or("Archive");
        let parent_dir = destination.parent().unwrap_or_else(|| Path::new("."));
        let cfg = SplitConfig {
            max_volume_bytes: max_bytes,
            cluster_threads,
            file_prefix: prefix.to_string(),
            target_ext: "pst".to_string(),
        };
        let volumes = VolumeSplitter::split_with_mode(&messages, &cfg, &mode);
        for vol in &volumes {
            let out_file = parent_dir.join(&vol.file_name);
            write_single_pst(&vol.messages, &out_file, encryption, password, pst_root, flatten)?;
        }
        println!("Exported {} PST volumes successfully", volumes.len());
    } else {
        write_single_pst(&messages, destination, encryption, password, pst_root, flatten)?;
        println!("Exported 1 PST archive successfully ({} messages)", messages.len());
    }

    post_process(cli, &messages, source, destination)?;
    Ok(())
}

fn write_single_pst(
    messages: &[EmailMessage],
    destination: &Path,
    encryption: PstEncryption,
    password: Option<&str>,
    pst_root: Option<&str>,
    flatten: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(meta) = std::fs::symlink_metadata(destination)
        && meta.file_type().is_symlink()
    {
        return Err(format!("Refusing to overwrite symlink '{}'", destination.display()).into());
    }
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let fname = destination
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.pst");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path)?;
        let mut writer = PstWriter::with_encryption(file, encryption, password.map(|s| s.to_string()))?;

        let root_nid = match pst_root {
            Some(root_name) if !root_name.trim().is_empty() => writer.add_folder(root_name.trim(), None)?,
            _ => writer.add_folder("Inbox", None)?,
        };

        let parent_folder_name = match pst_root {
            Some(root_name) if !root_name.trim().is_empty() => Some(root_name.trim()),
            _ => None,
        };

        for m in messages {
            let fnid = if flatten {
                root_nid
            } else {
                writer.ensure_folder_path(&m.folder_path, parent_folder_name)?
            };
            writer.add_message(m, fnid)?;
        }

        writer.finalize()?;
        if let Ok(sync_f) = std::fs::OpenOptions::new().write(true).open(&tmp_path) {
            sync_f.sync_all()?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(meta) = std::fs::symlink_metadata(destination)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Refusing to overwrite symlink '{}'", destination.display()).into());
    }
    if let Err(err) = std::fs::rename(&tmp_path, destination) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    info!(dest = ?destination, count = messages.len(), "PST generated successfully");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_eml_conversion(
    cli: &Cli,
    source: &Path,
    destination: &Path,
    layout_str: &str,
    naming_str: &str,
    max_per_dir: usize,
    html_index: bool,
    manifest_csv: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(source = ?source, dest = ?destination, layout = layout_str, "Starting EML export");
    let mut messages = ingest_source(source)?;
    apply_preprocessing(cli, &mut messages)?;

    if cli.dry_run {
        perform_dry_run(&messages, source);
        return Ok(());
    }

    let layout = match layout_str.to_lowercase().as_str() {
        "year" => EmlLayout::Year,
        "month" => EmlLayout::Month,
        "flat" => EmlLayout::Flat,
        _ => EmlLayout::Folder,
    };

    let naming = match naming_str.to_lowercase().as_str() {
        "index" => EmlNaming::Index,
        _ => EmlNaming::Subject,
    };

    let mut exporter = EmlExporter::new(destination, layout)
        .with_naming(naming)
        .with_max_per_dir(max_per_dir);

    if html_index {
        let title = format!(
            "e-Discovery Production Index - {}",
            source.file_name().and_then(|s| s.to_str()).unwrap_or("Mailbox")
        );
        exporter = exporter.with_html_index(title);
    }

    if let Some(man_path) = manifest_csv {
        exporter = exporter.with_manifest_csv(man_path)?;
    }

    for (idx, m) in messages.iter().enumerate() {
        if is_shutdown_requested() {
            eprintln!(
                "\n[!] Gracefully halting EML export on user interrupt (message {}/{})...",
                idx,
                messages.len()
            );
            let state_dest = cli.state_file.as_ref().or(cli.resume.as_ref());
            if let Some(state_path) = state_dest {
                let mut chk = if state_path.exists() {
                    CheckpointManager::load(state_path).unwrap_or_else(|_| {
                        CheckpointManager::new_checkpoint(
                            &source.display().to_string(),
                            &destination.display().to_string(),
                        )
                    })
                } else {
                    CheckpointManager::new_checkpoint(&source.display().to_string(), &destination.display().to_string())
                };
                CheckpointManager::commit_run(&mut chk, &messages[..idx]);
                CheckpointManager::mark_interrupted(&mut chk, "Halted by user signal (SIGINT/Ctrl+C)");
                let _ = CheckpointManager::save_atomic(&chk, state_path);
                eprintln!("[*] Interrupted migration state saved to: {}", state_path.display());
                eprintln!("[*] To resume this migration from where it was paused, run:");
                eprintln!("    mail2rust convert ... --resume \"{}\"", state_path.display());
            }
            std::process::exit(130);
        }
        exporter.export_message(m)?;
    }

    exporter.finalize()?;

    println!("Exported {} EML messages to {}", messages.len(), destination.display());
    if html_index {
        println!("Interactive HTML Index: {}", destination.join("index.html").display());
    }
    if let Some(man_path) = manifest_csv {
        println!("Master Manifest CSV:    {}", man_path.display());
    }
    post_process(cli, &messages, source, destination)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_search_discovery(
    cli: &Cli,
    source: &Path,
    destination: &Path,
    rules_file: Option<&Path>,
    patterns: &[String],
    format_str: &str,
    html_index: bool,
    manifest_csv: Option<&Path>,
    encryption: PstEncryption,
    password: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let since_dt = if let Some(ref s) = cli.since {
        Some(parse_cli_datetime(s, false).map_err(|e| format!("Invalid --since: {}", e))?)
    } else {
        None
    };
    let until_dt = if let Some(ref u) = cli.until {
        Some(parse_cli_datetime(u, true).map_err(|e| format!("Invalid --until: {}", e))?)
    } else {
        None
    };
    let date_filter = DateFilter {
        since: since_dt,
        until: until_dt,
        start_year: cli.start_year,
        end_year: cli.end_year,
    };
    let folder_filter = FolderFilter::new(cli.include_folder.clone(), cli.exclude_folder.clone());
    let t_start = std::time::Instant::now();
    println!("================================================================================");
    println!("   mail2rust High-Throughput e-Discovery Regex Search & Extraction Engine       ");
    println!("================================================================================");
    println!("[*] Source:       {}", source.display());
    println!("[*] Destination:  {}", destination.display());

    // 1. Compile Matcher
    let matcher = if let Some(rf) = rules_file {
        println!("[*] Loading search rules from: {}", rf.display());
        MultiPatternMatcher::from_file(rf)?
    } else if !patterns.is_empty() {
        println!("[*] Compiling {} inline regex pattern(s)...", patterns.len());
        MultiPatternMatcher::from_patterns(patterns.iter().map(|s| s.as_str()))?
    } else {
        return Err("No search rules or patterns provided. Use --rules <FILE> or -p <REGEX>.".into());
    };

    println!(
        "[+] Compiled {} search rule(s) into zero-copy DFA RegexSet successfully",
        matcher.len()
    );
    for r in matcher.rules() {
        println!("    [{:<10}] {:<40} -> {}", r.tag, r.description, r.pattern);
    }

    // 2. Setup outputs based on format
    let fmt = format_str.to_lowercase();
    let is_pst = fmt == "pst" || destination.extension().and_then(|e| e.to_str()) == Some("pst");
    let is_mbox = fmt == "mbox" || destination.extension().and_then(|e| e.to_str()) == Some("mbox");
    let is_manifest_only = fmt == "manifest-only";

    if (is_pst || is_mbox) && destination.extension().is_some() {
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
    } else {
        std::fs::create_dir_all(destination)?;
    }

    let manifest_path = if let Some(man) = manifest_csv {
        man.to_path_buf()
    } else if (is_pst || is_mbox) && destination.extension().is_some() {
        destination.with_extension("csv")
    } else {
        destination.join("search_manifest.csv")
    };
    let mut manifest_writer = ManifestWriter::create_file(&manifest_path)?;

    // Output containers
    let mut pst_writer = if is_pst {
        let pst_file_path = if destination.extension().and_then(|e| e.to_str()) == Some("pst") {
            destination.to_path_buf()
        } else {
            destination.join("search_results.pst")
        };
        let file = File::create(&pst_file_path)?;
        let mut pw = PstWriter::with_encryption(file, encryption, password.map(|s| s.to_string()))?;
        let folder_nid = pw.add_folder("Search Results", None)?;
        Some((pw, folder_nid, pst_file_path))
    } else {
        None
    };

    let mut mbox_writer = if is_mbox {
        let mbox_file_path = if destination.extension().and_then(|e| e.to_str()) == Some("mbox") {
            destination.to_path_buf()
        } else {
            destination.join("search_results.mbox")
        };
        let file = File::create(&mbox_file_path)?;
        Some((MboxWriter::new(file), mbox_file_path))
    } else {
        None
    };

    let mut eml_exporter = if !is_pst && !is_mbox && !is_manifest_only {
        let mut exp = EmlExporter::new(destination, EmlLayout::Flat).with_naming(EmlNaming::Subject);
        if html_index {
            let title = format!(
                "e-Discovery Search Results - {}",
                source.file_name().and_then(|s| s.to_str()).unwrap_or("Production")
            );
            exp = exp.with_html_index(title);
        }
        Some(exp)
    } else {
        None
    };

    // 3. Streaming Ingestion & Evaluation
    let mut total_evaluated = 0usize;
    let mut total_matched = 0usize;
    let mut rule_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    println!("\n[*] Streaming mailbox source and evaluating rules in real time...");

    ingest_source_streaming(source, |msg| {
        total_evaluated += 1;
        if total_evaluated.is_multiple_of(5000) {
            eprint!(
                "\r[*] Evaluated {} messages | {} matched...",
                total_evaluated, total_matched
            );
        }

        if is_shutdown_requested() {
            return Err("User interrupted search operation".into());
        }

        if (!cli.include_deleted && msg.flags.deleted)
            || (date_filter.is_active() && !date_filter.matches(&msg.date))
            || (folder_filter.is_active() && !folder_filter.matches(&msg.folder_path))
        {
            return Ok(());
        }

        // Evaluate against search rules
        if let Some(matches) = matcher.matches_message(&msg) {
            total_matched += 1;
            let mut matched_tags = Vec::new();
            for m in matches {
                *rule_counts.entry(m.tag.clone()).or_insert(0) += 1;
                matched_tags.push(m.tag);
            }
            let tags_str = matched_tags.join(";");

            let mut eml_rel = String::new();

            if let Some(ref mut exp) = eml_exporter {
                if let Ok(p) = exp.export_message_annotated(&msg, &tags_str, &msg.source_format) {
                    eml_rel = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
                }
            } else if let Some((ref mut pw, folder_nid, _)) = pst_writer {
                pw.add_message(&msg, folder_nid)?;
            } else if let Some((ref mut mb, _)) = mbox_writer {
                mb.write_message(&msg)?;
            }

            let to_str = msg.to.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("; ");
            manifest_writer.write_record(&ManifestRecord {
                message_id: msg.message_id.clone(),
                date: msg.date.to_rfc3339(),
                from: msg.from.to_string(),
                to: to_str,
                subject: mail2rust_core::decode_rfc2047(&msg.subject),
                size_bytes: msg.size_bytes.max(msg.raw_mime.len()),
                matched_keywords: tags_str,
                source_container: msg.source_format.clone(),
                sha256_hash: msg.sha256.clone(),
                eml_filename: eml_rel,
            })?;
        }

        Ok(())
    })?;

    // 4. Finalize outputs
    manifest_writer.flush()?;

    if let Some(ref mut exp) = eml_exporter {
        exp.finalize()?;
    }
    if let Some((mut pw, _, ref pst_path)) = pst_writer {
        pw.finalize()?;
        println!(
            "[+] Successfully assembled verified PST: {} ({:.2} MB)",
            pst_path.display(),
            std::fs::metadata(pst_path)?.len() as f64 / (1024.0 * 1024.0)
        );
    }
    if let Some((mut mb, ref mbox_path)) = mbox_writer {
        mb.flush()?;
        println!(
            "[+] Successfully assembled MBOX: {} ({:.2} MB)",
            mbox_path.display(),
            std::fs::metadata(mbox_path)?.len() as f64 / (1024.0 * 1024.0)
        );
    }

    let elapsed = t_start.elapsed().as_secs_f64();
    println!("\n================================================================================");
    println!("                     SEARCH & EXTRACTION COMPLETED                              ");
    println!("================================================================================");
    println!("Total Messages Evaluated:     {}", total_evaluated);
    println!("Total Relevant Messages Found: {}", total_matched);
    println!(
        "Total Elapsed Time:           {:.2}s ({:.1} msgs/sec)",
        elapsed,
        if elapsed > 0.0 {
            total_evaluated as f64 / elapsed
        } else {
            0.0
        }
    );
    println!("Master Manifest CSV:          {}", manifest_path.display());
    if html_index {
        println!(
            "Interactive HTML Index:       {}",
            destination.join("index.html").display()
        );
    }
    println!("--------------------------------------------------------------------------------");
    println!("Matches per Rule:");
    for r in matcher.rules() {
        let cnt = rule_counts.get(&r.tag).copied().unwrap_or(0);
        println!("  [{:<10}] {:<40} : {:>6} matches", r.tag, r.description, cnt);
    }
    println!("================================================================================");

    Ok(())
}

fn run_mbox_conversion(
    cli: &Cli,
    source: &Path,
    destination: &Path,
    compress: bool,
    append: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(source = ?source, dest = ?destination, compress = compress, append = append, "Starting MBOX export");
    let mut messages = ingest_source(source)?;
    apply_preprocessing(cli, &mut messages)?;

    if cli.dry_run {
        perform_dry_run(&messages, source);
        return Ok(());
    }

    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }

    MboxFileExporter::export_to_file_options(&messages, destination, compress, append)?;
    println!(
        "Exported {} messages into mboxrd container: {}",
        messages.len(),
        destination.display()
    );
    post_process(cli, &messages, source, destination)?;
    Ok(())
}

fn perform_dry_run(messages: &[EmailMessage], source: &Path) {
    println!("\n======================================================================");
    println!("                   PRE-FLIGHT DRY-RUN AUDIT REPORT");
    println!("======================================================================");
    println!("Source Store:          {}", source.display());

    let total_count = messages.len();
    let total_bytes: usize = messages.iter().map(|m| m.size_bytes).sum();
    let total_mb = total_bytes as f64 / (1024.0 * 1024.0);
    let total_gb = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);

    let read_count = messages.iter().filter(|m| m.flags.read).count();
    let unread_count = total_count.saturating_sub(read_count);
    let flagged_count = messages.iter().filter(|m| m.flags.flagged).count();
    let deleted_count = messages.iter().filter(|m| m.flags.deleted).count();

    println!("Total Messages:        {}", total_count);
    println!(
        "Total Payload Size:    {} bytes ({:.2} MB / {:.3} GB)",
        total_bytes, total_mb, total_gb
    );
    println!(
        "Message Flags:         {} Read | {} Unread | {} Flagged | {} Deleted",
        read_count, unread_count, flagged_count, deleted_count
    );

    if let (Some(earliest), Some(latest)) = (
        messages.iter().map(|m| m.date).min(),
        messages.iter().map(|m| m.date).max(),
    ) {
        println!(
            "Date Span:             {} -> {}",
            earliest.format("%Y-%m-%d %H:%M:%S UTC"),
            latest.format("%Y-%m-%d %H:%M:%S UTC")
        );
    }

    // Breakdown by year
    let mut year_counts: std::collections::BTreeMap<i32, (usize, usize)> = std::collections::BTreeMap::new();
    for m in messages {
        let entry = year_counts.entry(m.date.year()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += m.size_bytes;
    }

    println!("\nYear Breakdown:");
    for (year, (count, bytes)) in &year_counts {
        println!(
            "  - {}: {:>6} msgs ({:.2} MB)",
            year,
            count,
            *bytes as f64 / (1024.0 * 1024.0)
        );
    }

    // Folder Breakdown
    let mut folder_counts: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
    for m in messages {
        let folder = if m.folder_path.is_empty() {
            "Inbox".to_string()
        } else {
            m.folder_path.join("/")
        };
        let entry = folder_counts.entry(folder).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += m.size_bytes;
    }

    println!("\nFolder Hierarchy Distribution:");
    for (folder, (count, bytes)) in &folder_counts {
        println!(
            "  - {:<30} {:>6} msgs ({:.2} MB)",
            folder,
            count,
            *bytes as f64 / (1024.0 * 1024.0)
        );
    }

    // Oversized Attachments Warning (> 20 MB / > 25 MB)
    let threshold_20mb = 20 * 1024 * 1024;
    let mut oversized = Vec::new();
    for m in messages {
        for att in &m.attachments {
            if att.size_bytes >= threshold_20mb {
                oversized.push((
                    att.filename.clone(),
                    att.size_bytes,
                    m.subject.clone(),
                    m.folder_path.join("/"),
                ));
            }
        }
    }

    if !oversized.is_empty() {
        println!(
            "\n[!] WARNING: Detected {} Oversized Attachment(s) (>= 20 MB):",
            oversized.len()
        );
        println!("    These files may exceed Outlook MAPI server attachment limits (20-25 MB).");
        for (name, sz, subj, fld) in oversized {
            println!(
                "    * Filename: {} ({:.2} MB) | Subject: {} | Folder: {}",
                name,
                sz as f64 / (1024.0 * 1024.0),
                subj,
                fld
            );
        }
    } else {
        println!("\nAttachment Check:      PASSED (No attachments >= 20 MB found)");
    }

    println!("======================================================================\n");
}

fn ingest_source(source: &Path) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
    let fmt = FormatSniffer::sniff_path(source);
    if fmt == mail2rust_core::MailboxFormat::Pst || fmt == mail2rust_core::MailboxFormat::Ost {
        return Ok(mail2rust_pst::PstReader::read_path(source)?);
    }
    mail2rust_core::ingest_path(source)
}

fn ingest_source_streaming<F>(source: &Path, mut on_message: F) -> Result<usize, Box<dyn std::error::Error>>
where
    F: FnMut(EmailMessage) -> Result<(), Box<dyn std::error::Error>>,
{
    let fmt = FormatSniffer::sniff_path(source);
    if fmt == mail2rust_core::MailboxFormat::Pst || fmt == mail2rust_core::MailboxFormat::Ost {
        let messages = mail2rust_pst::PstReader::read_path(source)?;
        let count = messages.len();
        for msg in messages {
            on_message(msg)?;
        }
        return Ok(count);
    }
    mail2rust_core::ingest_path_streaming(source, on_message)
}

fn apply_preprocessing(cli: &Cli, messages: &mut Vec<EmailMessage>) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Resume / Checkpoint delta
    if let Some(ref chk_path) = cli.resume
        && chk_path.exists()
    {
        let chk = CheckpointManager::load(chk_path)?;
        let (delta, already_done) = CheckpointManager::calculate_delta(messages, &chk);
        info!(
            already_done = already_done,
            remaining = delta.len(),
            "Resuming migration"
        );
        *messages = delta;
    }

    // 2. Date Filtering
    let since_dt = if let Some(ref s) = cli.since {
        Some(parse_cli_datetime(s, false).map_err(|e| format!("Invalid --since: {}", e))?)
    } else {
        None
    };
    let until_dt = if let Some(ref u) = cli.until {
        Some(parse_cli_datetime(u, true).map_err(|e| format!("Invalid --until: {}", e))?)
    } else {
        None
    };

    let date_filter = DateFilter {
        since: since_dt,
        until: until_dt,
        start_year: cli.start_year,
        end_year: cli.end_year,
    };

    if date_filter.is_active() {
        let before_count = messages.len();
        messages.retain(|m| date_filter.matches(&m.date));
        info!(
            retained = messages.len(),
            skipped = before_count - messages.len(),
            "Applied date filtering"
        );
    }

    // 3. Folder Filtering
    let folder_filter = FolderFilter::new(cli.include_folder.clone(), cli.exclude_folder.clone());
    if folder_filter.is_active() {
        let before_count = messages.len();
        messages.retain(|m| folder_filter.matches(&m.folder_path));
        info!(
            retained = messages.len(),
            skipped = before_count - messages.len(),
            "Applied folder filtering"
        );
    }

    // 4. Deleted Message Filtering
    if !cli.include_deleted {
        let before_count = messages.len();
        messages.retain(|m| !m.flags.deleted);
        let skipped = before_count - messages.len();
        if skipped > 0 {
            info!(
                skipped = skipped,
                "Skipped deleted/expunged messages (--include-deleted not set)"
            );
        }
    }

    // 5. Deduplication
    if let Some(strat) = cli.dedup {
        let rs_strat: DedupStrategy = strat.into();
        let (unique, dups) = DedupEngine::deduplicate(std::mem::take(messages), rs_strat);
        info!(
            unique = unique.len(),
            duplicates = dups.len(),
            "Deduplicated input messages"
        );
        *messages = unique;
    }

    // 6. Bates Stamping
    if let Some(ref pfx) = cli.bates_prefix {
        ForensicEngine::apply_bates_stamping(messages, pfx, cli.bates_start, 7);
    }

    Ok(())
}

fn post_process(
    cli: &Cli,
    messages: &[EmailMessage],
    source: &Path,
    dest: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(ref manifest_path) = cli.audit_log {
        ForensicEngine::export_manifest_csv(messages, manifest_path)?;
        info!(manifest = ?manifest_path, "Saved audit manifest");
    }

    let state_dest = cli.state_file.as_ref().or(cli.resume.as_ref());
    if let Some(state_path) = state_dest {
        let mut chk = if state_path.exists() {
            CheckpointManager::load(state_path).unwrap_or_else(|_| {
                CheckpointManager::new_checkpoint(&source.display().to_string(), &dest.display().to_string())
            })
        } else {
            CheckpointManager::new_checkpoint(&source.display().to_string(), &dest.display().to_string())
        };
        CheckpointManager::commit_run(&mut chk, messages);
        CheckpointManager::save_atomic(&chk, state_path)?;
        info!(state = ?state_path, "Saved migration state atomically");
    }

    Ok(())
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    if s.chars().count() > max_chars {
        let keep = max_chars.saturating_sub(3);
        let prefix: String = s.chars().take(keep).collect();
        format!("{prefix}...")
    } else {
        s.to_string()
    }
}

fn redact_token_preview(token: &str) -> String {
    let char_count = token.chars().count();
    if char_count <= 8 {
        return "<REDACTED>".to_string();
    }
    let prefix: String = token.chars().take(4).collect();
    format!("{prefix}...<REDACTED> ({char_count} chars)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_gui_iced_sample_and_path_flags() {
        let cli = Cli::try_parse_from(["mail2rust", "gui", "--iced", "--sample", "archive.pst"]).unwrap();
        match cli.command {
            Some(Commands::Gui { path, iced, sample }) => {
                assert!(iced);
                assert!(sample);
                assert_eq!(path, Some(PathBuf::from("archive.pst")));
            }
            _ => panic!("expected Some(Commands::Gui)"),
        }
    }

    #[test]
    fn cli_defaults_to_none_command_for_gui_launch() {
        let cli = Cli::try_parse_from(["mail2rust"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn truncate_utf8_handles_multibyte_boundaries_without_panic() {
        let subj = "Re: Q4 Report — 🚨 Urgent Compliance Review Needed";
        let truncated = truncate_utf8(subj, 40);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.chars().count(), 40);

        let cjk = "重要なお知らせ：".repeat(10);
        let truncated_cjk = truncate_utf8(&cjk, 40);
        assert_eq!(truncated_cjk.chars().count(), 40);
        assert!(truncated_cjk.ends_with("..."));

        let short = "Short Café — 👍";
        assert_eq!(truncate_utf8(short, 40), short);
    }

    #[test]
    fn cli_parses_outlook_nk2_and_office_subcommands() {
        assert!(Cli::try_parse_from(["mail2rust", "nk2", "inspect", "out.nk2"]).is_ok());
        assert!(Cli::try_parse_from(["mail2rust", "nk2", "edit", "out.nk2", "--dedup-entries", "-y"]).is_ok());
        assert!(Cli::try_parse_from(["mail2rust", "outlook", "attach", "mail.pst", "--ext", "pdf"]).is_ok());
        assert!(Cli::try_parse_from(["mail2rust", "outlook", "stats", "mail.pst", "--group-by", "month"]).is_ok());
        assert!(Cli::try_parse_from(["mail2rust", "outlook", "contacts", "mail.pst"]).is_ok());
        assert!(Cli::try_parse_from(["mail2rust", "office", "addins", "--hive", "NTUSER.DAT"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "mail2rust",
                "office",
                "addins",
                "toggle",
                "Titan.OutlookAddin",
                "--disable",
                "-y"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["mail2rust", "mcp", "--tools", "--allow-mutating"]).is_ok());
    }

    #[test]
    fn mutating_cli_gate_refuses_without_allow_mutating_or_dry_run() {
        assert!(require_mutating_cli(false, false, "nk2 edit").is_err());
        assert!(require_mutating_cli(true, false, "nk2 edit").is_ok());
        assert!(require_mutating_cli(false, true, "nk2 edit").is_ok());
    }

    #[test]
    fn cli_mcp_dry_run_only_flag_and_precedence() {
        let cli_dry = Cli::try_parse_from(["mail2rust", "mcp", "--dry-run-only"]).unwrap();
        match cli_dry.command {
            Some(Commands::Mcp {
                tools,
                allow_mutating,
                dry_run_only,
                rollback_dir,
                protected_roots,
            }) => {
                assert!(!tools);
                assert!(!allow_mutating);
                assert!(dry_run_only);
                assert!(rollback_dir.is_none());
                assert!(protected_roots.is_empty());
                assert_eq!(
                    mail2rust_mcp::PolicyMode::from_flags(allow_mutating, dry_run_only),
                    mail2rust_mcp::PolicyMode::DryRunOnly
                );
            }
            _ => panic!("expected Commands::Mcp"),
        }

        let cli_both = Cli::try_parse_from([
            "mail2rust",
            "mcp",
            "--allow-mutating",
            "--dry-run-only",
            "--rollback-dir",
            "/tmp/m2r-rb",
        ])
        .unwrap();
        match cli_both.command {
            Some(Commands::Mcp {
                allow_mutating,
                dry_run_only,
                rollback_dir,
                ..
            }) => {
                assert_eq!(
                    mail2rust_mcp::PolicyMode::from_flags(allow_mutating, dry_run_only),
                    mail2rust_mcp::PolicyMode::DryRunOnly
                );
                assert_eq!(rollback_dir, Some(PathBuf::from("/tmp/m2r-rb")));
            }
            _ => panic!("expected Commands::Mcp"),
        }
    }

    #[test]
    fn redact_token_preview_never_exposes_secret() {
        let secret = "ya29.super-secret-oauth-token-1234567890";
        let preview = redact_token_preview(secret);
        assert!(!preview.contains("super-secret"));
        assert!(preview.contains("<REDACTED>"));
        assert_eq!(redact_token_preview("short"), "<REDACTED>");
        assert!(redact_token_preview("🔐🔑🔒🚀extra-secret-value").contains("<REDACTED>"));
    }
}
