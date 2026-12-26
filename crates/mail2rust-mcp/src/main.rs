#![forbid(unsafe_code)]

use clap::Parser;
use mail2rust_mcp::{
    PolicyMode, SERVER_NAME, SERVER_VERSION, get_tools_manifest, run_stdio_server_with_policy_and_options,
};
use std::path::PathBuf;
use std::process;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = SERVER_NAME,
    version = SERVER_VERSION,
    about = "Model Context Protocol (MCP) server for mail2rust email migration and analysis"
)]
struct Args {
    /// Print available tools in JSON schema format and exit
    #[arg(long)]
    tools: bool,

    /// Permit mutating and disk-writing MCP tools (convert, split, merge, audit CSV, nk2 edit, office addins toggle, attach extract/strip) when confirm_destructive=true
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

    /// Log level filter (sent to stderr)
    #[arg(long, default_value = "warn")]
    log_level: String,
}

fn main() {
    let args = Args::parse();

    if args.tools {
        let manifest = get_tools_manifest();
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
        process::exit(0);
    }

    // Direct all structured tracing output to stderr so stdout is strictly preserved for JSON-RPC
    let filter = EnvFilter::try_new(&args.log_level).unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);

    if let Err(e) =
        run_stdio_server_with_policy_and_options(policy, args.rollback_dir.as_deref(), &args.protected_roots)
    {
        eprintln!("[mail2rust-mcp error] Server exited: {}", e);
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_bin_parses_policy_flags_with_dry_run_only_precedence() {
        let default_args = Args::try_parse_from(["mail2rust-mcp"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(default_args.allow_mutating, default_args.dry_run_only),
            PolicyMode::ReadOnlyOnly
        );
        assert!(default_args.rollback_dir.is_none());

        let dry_args = Args::try_parse_from(["mail2rust-mcp", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(dry_args.allow_mutating, dry_args.dry_run_only),
            PolicyMode::DryRunOnly
        );

        let both_args = Args::try_parse_from(["mail2rust-mcp", "--allow-mutating", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(both_args.allow_mutating, both_args.dry_run_only),
            PolicyMode::DryRunOnly
        );

        let allow_args =
            Args::try_parse_from(["mail2rust-mcp", "--allow-mutating", "--rollback-dir", "/tmp/m2r-rb"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(allow_args.allow_mutating, allow_args.dry_run_only),
            PolicyMode::AllowMutating
        );
        assert_eq!(allow_args.rollback_dir, Some(PathBuf::from("/tmp/m2r-rb")));
    }
}
