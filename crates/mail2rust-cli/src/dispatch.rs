use super::*;

pub(super) fn run_cli(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let default_gui = Commands::Gui {
        path: None,
        iced: false,
        sample: false,
    };
    let command = cli.command.as_ref().unwrap_or(&default_gui);

    if let Commands::Mcp {
        tools,
        allow_mutating,
        dry_run_only,
        rollback_dir,
        protected_roots,
    } = command
    {
        if *tools {
            println!(
                "{}",
                serde_json::to_string_pretty(&mail2rust_mcp::get_tools_manifest())?
            );
            return Ok(());
        }
        let filter = tracing_subscriber::EnvFilter::try_new(&cli.log_level)
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .init();

        let policy = mail2rust_mcp::PolicyMode::from_flags(*allow_mutating, *dry_run_only);
        mail2rust_mcp::run_stdio_server_with_policy_and_options(policy, rollback_dir.as_deref(), protected_roots)?;
        return Ok(());
    }

    init_logging(&cli.log_level, cli.log_file.as_deref())?;

    info!(version = env!("CARGO_PKG_VERSION"), "Mail2Rust Engine Initialized");

    match command {
        Commands::Gui { path, iced, sample } => {
            println!("Launching Mail2Rust Studio (Pure-Rust native GUI)...");
            let current_exe = std::env::current_exe().unwrap_or_default();
            let parent_dir = current_exe.parent().unwrap_or(Path::new(""));

            let win32_name = "mail2rust-win32.exe";
            let iced_name = if cfg!(windows) {
                "mail2rust-iced.exe"
            } else {
                "mail2rust-iced"
            };

            let target_path = if cfg!(windows) && !*iced {
                let win32_candidate = parent_dir.join(win32_name);
                let iced_candidate = parent_dir.join(iced_name);
                if win32_candidate.exists() || !iced_candidate.exists() {
                    if win32_candidate.exists() {
                        win32_candidate
                    } else {
                        PathBuf::from(win32_name)
                    }
                } else {
                    iced_candidate
                }
            } else {
                let iced_candidate = parent_dir.join(iced_name);
                if iced_candidate.exists() {
                    iced_candidate
                } else {
                    PathBuf::from(iced_name)
                }
            };

            let mut cmd = std::process::Command::new(&target_path);
            if let Some(p) = path {
                cmd.arg(p);
            } else if cli.pick {
                cmd.arg("--pick");
            }
            if *sample {
                cmd.arg("--sample");
            }

            let status = cmd.status()?;
            if !status.success() {
                eprintln!(
                    "Mail2Rust GUI ({}) exited with code: {:?}",
                    target_path.display(),
                    status.code()
                );
            }
        }

        Commands::Sniff { path } => {
            let p = resolve_source(path.as_ref(), cli.pick, "Select Mail File or Directory to Sniff")?;
            let format = FormatSniffer::sniff_path(&p);
            println!("Target Path: {}", p.display());
            println!("Identified Format: {}", format.name());
            println!("Format Type: {:?}", format);
        }

        Commands::GenerateSamples { output_dir } => {
            println!(
                "Generating comprehensive multi-format sample suite into: {}",
                output_dir.display()
            );
            samples::generate_all_samples(output_dir)?;
            println!(
                "Successfully generated all sample datasets in: {}",
                output_dir.display()
            );
        }

        Commands::ValidatePst { pst_file, password } => {
            let pst = resolve_file(
                pst_file.as_ref(),
                cli.pick,
                "pst",
                "Select PST / OST Container to Validate",
            )?;
            info!(path = ?pst, "Running MS-PST specification validation");
            let file = File::open(&pst)?;
            let report = PstValidator::validate(file)?;
            println!("\n=== MS-PST Validation Report ===");
            println!("File: {}", pst.display());
            println!("Specification Valid: {}", report.is_valid);
            println!("Magic: {}", report.magic);
            println!("Format: {}", report.format);
            println!("Client Magic: {}", report.client_magic);
            println!("Version: {}", report.version);
            println!("Encryption: {}", report.encryption_method);
            println!("Declared CRC32: 0x{:08X}", report.declared_crc);
            println!("Calculated CRC32: 0x{:08X}", report.calculated_crc);
            println!("CRC Match: {}", report.crc_match);
            println!(
                "NBT Root BID: 0x{:X} (Offset 0x{:X})",
                report.nbt_root_bid, report.nbt_root_offset
            );
            println!(
                "BBT Root BID: 0x{:X} (Offset 0x{:X})",
                report.bbt_root_bid, report.bbt_root_offset
            );

            if let Ok(file_for_reader) = File::open(&pst)
                && let Ok(mut reader) = PstReader::open(file_for_reader)
            {
                let has_pwd = reader.is_password_protected();
                println!("Password Protected: {}", has_pwd);
                if has_pwd {
                    if let Some(pwd) = password {
                        let verified = reader.verify_password(pwd);
                        println!(
                            "Password Verification: {}",
                            if verified {
                                "SUCCESS (MATCH)"
                            } else {
                                "FAILED (INCORRECT)"
                            }
                        );
                    } else {
                        println!("Password Verification: (No password provided; pass --password <str> to verify)");
                    }
                }
            }
            if !report.errors.is_empty() {
                println!("\nErrors Encountered:");
                for e in &report.errors {
                    println!("  - {}", e);
                }
            }
        }

        Commands::Convert {
            source,
            destination,
            max_pst_size,
            split_by,
            splits,
            pst_root,
            flatten,
            encryption,
            password,
            search_rules,
            search_pattern,
            html_index,
            manifest_csv,
        } => {
            let src = resolve_source(source.as_ref(), cli.pick, "Select Mail Source File or Directory")?;
            let dst = resolve_destination(
                destination.as_ref(),
                cli.pick,
                "pst",
                false,
                "Select Output Destination",
            )?;

            if search_rules.is_some() || search_pattern.is_some() {
                let patterns: Vec<String> = search_pattern.iter().cloned().collect();
                let fmt = dst.extension().and_then(|e| e.to_str()).unwrap_or("eml");
                return run_search_discovery(
                    &cli,
                    &src,
                    &dst,
                    search_rules.as_deref(),
                    &patterns,
                    fmt,
                    *html_index,
                    manifest_csv.as_deref(),
                    (*encryption).into(),
                    password.as_deref(),
                );
            }

            let dest_ext = dst.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
            let dest_is_pst = dest_ext == "pst";
            let dest_is_mbox = dest_ext == "mbox" || dest_ext == "gz";

            if dest_is_pst {
                let max_pst_bytes = match max_pst_size.as_deref() {
                    Some(sz) => parse_size_bytes(sz).map_err(|e| format!("Invalid --max-pst-size '{sz}': {e}"))?,
                    None => 20 * 1024 * 1024 * 1024,
                };
                run_pst_conversion(
                    &cli,
                    &src,
                    &dst,
                    max_pst_bytes,
                    split_by.as_deref(),
                    *splits,
                    pst_root.as_deref(),
                    *flatten,
                    true,
                    (*encryption).into(),
                    password.as_deref(),
                )?;
            } else if dest_is_mbox {
                let compress = dest_ext == "gz";
                run_mbox_conversion(&cli, &src, &dst, compress, false)?;
            } else {
                run_eml_conversion(
                    &cli,
                    &src,
                    &dst,
                    "folder",
                    "subject",
                    0,
                    *html_index,
                    manifest_csv.as_deref(),
                )?;
            }
        }

        Commands::Pst {
            source,
            destination,
            max_pst_gb,
            max_pst_size,
            split_by,
            splits,
            pst_root,
            flatten,
            overwrite_pst,
            cluster_threads,
            compress,
            encryption,
            password,
        } => {
            let src = resolve_source(source.as_ref(), cli.pick, "Select Mail Source File or Directory")?;
            let dst = resolve_destination(destination.as_ref(), cli.pick, "pst", false, "Select Output PST File")?;
            let effective_bytes = match max_pst_size.as_deref() {
                Some(sz) => parse_size_bytes(sz).map_err(|e| format!("Invalid --max-pst-size '{sz}': {e}"))?,
                None => max_pst_gb.saturating_mul(1024 * 1024 * 1024),
            };
            let enc: PstEncryption = if !*compress && *encryption == CliPstEncryption::Permute {
                PstEncryption::None
            } else {
                (*encryption).into()
            };
            if *overwrite_pst && dst.exists() && !cli.dry_run && split_by.is_none() && splits.is_none() {
                if let Ok(meta) = std::fs::symlink_metadata(&dst)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!("Refusing to overwrite symlink '{}'", dst.display()).into());
                }
                let parent = dst
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let fname = dst.file_name().and_then(|s| s.to_str()).unwrap_or("output.pst");
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let tmp_dst = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));
                let res = run_pst_conversion(
                    &cli,
                    &src,
                    &tmp_dst,
                    effective_bytes,
                    split_by.as_deref(),
                    *splits,
                    pst_root.as_deref(),
                    *flatten,
                    *cluster_threads,
                    enc,
                    password.as_deref(),
                );
                if let Err(err) = res {
                    let _ = std::fs::remove_file(&tmp_dst);
                    return Err(err);
                }
                if tmp_dst.exists() {
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&tmp_dst) {
                        let _ = f.sync_all();
                    }
                    if let Err(err) = std::fs::rename(&tmp_dst, &dst) {
                        let _ = std::fs::remove_file(&tmp_dst);
                        return Err(format!(
                            "Failed atomically replacing '{}' with converted PST: {err}",
                            dst.display()
                        )
                        .into());
                    }
                }
                return Ok(());
            }
            run_pst_conversion(
                &cli,
                &src,
                &dst,
                effective_bytes,
                split_by.as_deref(),
                *splits,
                pst_root.as_deref(),
                *flatten,
                *cluster_threads,
                enc,
                password.as_deref(),
            )?;
        }

        Commands::Eml {
            source,
            destination,
            layout,
            naming,
            max_per_dir,
            html_index,
            manifest_csv,
        } => {
            let src = resolve_source(source.as_ref(), cli.pick, "Select Mail Source File or Directory")?;
            let dst = resolve_destination(destination.as_ref(), cli.pick, "", true, "Select Output EML Directory")?;
            run_eml_conversion(
                &cli,
                &src,
                &dst,
                layout,
                naming,
                *max_per_dir,
                *html_index,
                manifest_csv.as_deref(),
            )?;
        }

        Commands::Search {
            source,
            destination,
            rules,
            pattern,
            format,
            html_index,
            manifest_csv,
            encryption,
            password,
        } => {
            let src = resolve_source(
                source.as_ref(),
                cli.pick,
                "Select Mail Source File or Directory to Search",
            )?;
            let dst = resolve_destination(
                destination.as_ref(),
                cli.pick,
                "",
                true,
                "Select Output Deliverables Directory",
            )?;
            run_search_discovery(
                &cli,
                &src,
                &dst,
                rules.as_deref(),
                pattern,
                format,
                *html_index,
                manifest_csv.as_deref(),
                (*encryption).into(),
                password.as_deref(),
            )?;
        }

        Commands::Mbox {
            source,
            destination,
            compress,
            append,
            split_size,
        } => {
            let src = resolve_source(source.as_ref(), cli.pick, "Select Mail Source File or Directory")?;
            let dst = resolve_destination(destination.as_ref(), cli.pick, "mbox", false, "Select Output MBOX File")?;
            if let Some(sz_str) = split_size {
                let max_bytes = parse_size_bytes(sz_str).map_err(|e| format!("Invalid --split-size: {e}"))?;
                info!(source = ?src, dest = ?dst, split_size = sz_str, "Starting split MBOX export");
                let mut messages = ingest_source(&src)?;
                apply_preprocessing(&cli, &mut messages)?;
                if cli.dry_run {
                    perform_dry_run(&messages, &src);
                    return Ok(());
                }
                let prefix = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|name| {
                        name.strip_suffix(".mbox.gz")
                            .or_else(|| name.strip_suffix(".mbox"))
                            .unwrap_or_else(|| dst.file_stem().and_then(|s| s.to_str()).unwrap_or("Volume"))
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Volume")
                    .to_string();
                let target_ext = if *compress { "mbox.gz" } else { "mbox" }.to_string();
                let cfg = SplitConfig {
                    max_volume_bytes: max_bytes,
                    cluster_threads: true,
                    file_prefix: prefix,
                    target_ext,
                };
                let volumes = VolumeSplitter::split_with_mode(&messages, &cfg, &SplitMode::Size);
                let parent_dir = dst
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                std::fs::create_dir_all(parent_dir)?;
                for vol in &volumes {
                    let out_file = parent_dir.join(&vol.file_name);
                    MboxFileExporter::export_to_file_options(&vol.messages, &out_file, *compress, *append)?;
                }
                println!(
                    "Exported {} split MBOX volumes into {}",
                    volumes.len(),
                    parent_dir.display()
                );
                post_process(&cli, &messages, &src, &dst)?;
            } else {
                run_mbox_conversion(&cli, &src, &dst, *compress, *append)?;
            }
        }

        Commands::Pick { kind, title, ext, dir } => {
            let mut dlg = rfd::FileDialog::new();
            if let Some(t) = title {
                dlg = dlg.set_title(t);
            }
            if let Some(d) = dir {
                dlg = dlg.set_directory(d);
            }
            match kind.to_lowercase().as_str() {
                "folder" | "dir" | "directory" => {
                    if let Some(folder) = dlg.pick_folder() {
                        println!("{}", folder.display());
                    } else {
                        std::process::exit(1);
                    }
                }
                "save" => {
                    let clean_ext = ext.trim_start_matches('.');
                    let filter_label = format!("*.{} Files", clean_ext);
                    dlg = dlg
                        .add_filter(&filter_label, &[clean_ext])
                        .add_filter("All Files (*.*)", &["*"])
                        .set_file_name(format!("output.{}", clean_ext));
                    if let Some(file) = dlg.save_file() {
                        println!("{}", file.display());
                    } else {
                        std::process::exit(1);
                    }
                }
                "files" | "multi" => {
                    dlg = dlg
                        .add_filter(
                            "All Supported Mail Files (*.pst, *.ost, *.mbox, *.eml, *.emlx, *.msg, *.olm, *.zip, *.gz)",
                            &[
                                "pst", "ost", "mbox", "mbx", "eml", "emlx", "msg", "olm", "zip", "gz", "bz2", "xz",
                                "tar", "tgz",
                            ],
                        )
                        .add_filter("All Files (*.*)", &["*"]);
                    if let Some(files) = dlg.pick_files() {
                        for f in files {
                            println!("{}", f.display());
                        }
                    } else {
                        std::process::exit(1);
                    }
                }
                _ => {
                    dlg = dlg
                        .add_filter(
                            "All Supported Mail Files (*.pst, *.ost, *.mbox, *.eml, *.emlx, *.msg, *.olm, *.zip, *.gz)",
                            &[
                                "pst", "ost", "mbox", "mbx", "eml", "emlx", "msg", "olm", "zip", "gz", "bz2", "xz",
                                "tar", "tgz",
                            ],
                        )
                        .add_filter("Outlook PST / OST (*.pst, *.ost)", &["pst", "ost"])
                        .add_filter("MBOX Mailbox (*.mbox, *.mbx)", &["mbox", "mbx"])
                        .add_filter("All Files (*.*)", &["*"]);
                    if let Some(file) = dlg.pick_file() {
                        println!("{}", file.display());
                    } else {
                        std::process::exit(1);
                    }
                }
            }
        }

        Commands::Split {
            source,
            destination_dir,
            max_volume_mb,
            split_size,
            split_by,
            splits,
            cluster_threads,
            target_ext,
        } => {
            info!(source = ?source, dest = ?destination_dir, "Starting volume auto-split");
            let mut messages = ingest_source(source)?;
            apply_preprocessing(&cli, &mut messages)?;

            if cli.dry_run {
                perform_dry_run(&messages, source);
                return Ok(());
            }

            let max_bytes = if let Some(sz) = split_size {
                parse_size_bytes(sz).unwrap_or_else(|_| max_volume_mb.saturating_mul(1024 * 1024))
            } else {
                max_volume_mb.saturating_mul(1024 * 1024)
            };

            let split_mode = if let Some("year") = split_by.as_deref() {
                SplitMode::Year
            } else if let Some(n) = splits {
                SplitMode::Even(*n)
            } else {
                SplitMode::Size
            };

            let cfg = SplitConfig {
                max_volume_bytes: max_bytes,
                cluster_threads: *cluster_threads,
                file_prefix: "Volume".to_string(),
                target_ext: target_ext.clone(),
            };

            let volumes = VolumeSplitter::split_with_mode(&messages, &cfg, &split_mode);
            std::fs::create_dir_all(destination_dir)?;

            for vol in &volumes {
                let out_file = destination_dir.join(&vol.file_name);
                info!(volume = vol.volume_index, file = ?vol.file_name, count = vol.messages.len(), "Writing volume");
                match target_ext.to_lowercase().as_str() {
                    "pst" => {
                        let file = File::create(&out_file)?;
                        let mut writer = PstWriter::new(file, true)?;
                        for m in &vol.messages {
                            let fnid = writer.ensure_folder_path(&m.folder_path, None)?;
                            writer.add_message(m, fnid)?;
                        }
                        writer.finalize()?;
                    }
                    "eml" => {
                        let vol_dir = destination_dir.join(format!("vol_{:03}", vol.volume_index));
                        std::fs::create_dir_all(&vol_dir)?;
                        let mut exporter =
                            EmlExporter::new(&vol_dir, EmlLayout::Folder).with_naming(EmlNaming::Subject);
                        for m in &vol.messages {
                            exporter.export_message(m)?;
                        }
                        exporter.finalize()?;
                    }
                    _ => {
                        MboxFileExporter::export_to_file(&vol.messages, &out_file, false)?;
                    }
                }
            }
            println!("Successfully split mailbox into {} volumes", volumes.len());
        }

        Commands::Audit {
            source,
            output_csv,
            output_json,
            case_number,
            examiner,
        } => {
            info!(source = ?source, "Running forensic audit");
            let mut messages = ingest_source(source)?;
            apply_preprocessing(&cli, &mut messages)?;

            let bates_range = if let Some(ref pfx) = cli.bates_prefix {
                ForensicEngine::apply_bates_stamping(&mut messages, pfx, cli.bates_start, 7)
            } else {
                BatesRange {
                    start: "N/A".to_string(),
                    end: "N/A".to_string(),
                }
            };

            ForensicEngine::export_manifest_csv(&messages, output_csv)?;
            let manifest = ForensicEngine::generate_manifest(
                &messages,
                case_number,
                examiner,
                &source.display().to_string(),
                &output_csv.display().to_string(),
                bates_range,
            );

            if let Some(json_path) = output_json {
                ForensicEngine::export_manifest_json(&manifest, json_path)?;
            }

            println!("\n=== Forensic Audit Manifest Generated ===");
            println!("Case: {}", manifest.case_number);
            println!("Examiner: {}", manifest.examiner);
            println!("Total Items: {}", manifest.total_items);
            println!(
                "Total Size: {} bytes ({:.2} MB)",
                manifest.total_size_bytes,
                manifest.total_size_bytes as f64 / (1024.0 * 1024.0)
            );
            println!("Root SHA-256 Digest: {}", manifest.root_sha256);
            println!(
                "Bates Range: {} -> {}",
                manifest.bates_range.start, manifest.bates_range.end
            );
            println!("CSV Report: {}", output_csv.display());
        }

        Commands::Imap {
            host,
            port,
            username,
            password,
            auth_method,
            oauth_token,
            no_tls,
            insecure,
            output,
            folders,
            max_per_folder,
            since,
            checkpoint,
        } => {
            let auth: ImapAuthMethod = auth_method
                .parse()
                .map_err(|e: String| format!("Invalid --auth-method: {}", e))?;
            let oauth_tok = oauth_token
                .clone()
                .or_else(|| std::env::var("MAIL2RUST_OAUTH_TOKEN").ok());

            let pass = if auth != ImapAuthMethod::Password {
                oauth_tok.clone().unwrap_or_default()
            } else {
                match password {
                    Some(p) => p.clone(),
                    None => match std::env::var("MAIL2RUST_IMAP_PASSWORD") {
                        Ok(p) => p,
                        Err(_) => {
                            eprint!("Enter IMAP authentication password: ");
                            let mut line = String::new();
                            std::io::stdin().read_line(&mut line)?;
                            line.trim().to_string()
                        }
                    },
                }
            };

            let since_date = if let Some(s) = since {
                Some(parse_cli_datetime(s, false)?.date_naive())
            } else {
                None
            };

            let folder_filter = if folders.is_empty() {
                None
            } else {
                Some(folders.clone())
            };

            let use_tls = !no_tls;
            let config = mail2rust_imap::ImapConfig {
                host: host.clone(),
                port: *port,
                username: username.clone(),
                password: pass,
                use_tls,
                insecure_certs: *insecure,
                folder_filter,
                max_messages_per_folder: *max_per_folder,
                since_date,
                auth_method: auth,
                oauth_token: oauth_tok,
            };

            println!("Connecting to IMAP {}:{} (TLS: {})...", host, port, use_tls);
            let mut client = mail2rust_imap::ImapClient::new(config);
            client.connect()?;
            println!("Authenticated successfully to IMAP server.");

            let chk_path = checkpoint
                .as_ref()
                .or(cli.state_file.as_ref())
                .or(cli.resume.as_ref())
                .map(|p| p.as_path());
            let mut chk = if let Some(p) = chk_path {
                if p.exists() {
                    println!("Resuming migration from checkpoint: {}", p.display());
                    CheckpointManager::load(p)?
                } else {
                    CheckpointManager::new_checkpoint(
                        &format!("imap://{}/{}", host, username),
                        &output.display().to_string(),
                    )
                }
            } else {
                CheckpointManager::new_checkpoint(
                    &format!("imap://{}/{}", host, username),
                    &output.display().to_string(),
                )
            };

            println!("Streaming mail directly to {}...", output.display());
            let mut messages = Vec::new();
            client.sync_all_with_checkpoint_path(
                &mut chk,
                chk_path,
                cli.checkpoint_interval,
                Some(&SHUTDOWN_FLAG),
                |prog, msg| {
                    use std::io::Write;
                    print!(
                        "\r[IMAP Sync] Folder: {:<20} | Msg #{:<5} | Item ID: {:<8}",
                        prog.current_folder, prog.current_message_index, prog.message_seq_id
                    );
                    let _ = std::io::stdout().flush();
                    messages.push(msg);
                },
            )?;
            println!("\nFetched {} messages from IMAP server.", messages.len());

            if is_shutdown_requested() {
                eprintln!("\n[!] Gracefully halted on user interrupt.");
                if let Some(p) = chk_path {
                    eprintln!("[*] Interrupted migration state saved to: {}", p.display());
                    eprintln!("[*] To resume this migration from where it was paused, run:");
                    eprintln!("    mail2rust imap ... --resume \"{}\"", p.display());
                }
                std::process::exit(130);
            }

            apply_preprocessing(&cli, &mut messages)?;

            let ext = output
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("pst")
                .to_lowercase();
            match ext.as_str() {
                "mbox" => {
                    MboxFileExporter::export_to_file(&messages, output, false)?;
                    println!("Exported {} messages to MBOX: {}", messages.len(), output.display());
                }
                "eml" | "" if output.is_dir() => {
                    let mut exporter = EmlExporter::new(output, EmlLayout::Folder).with_naming(EmlNaming::Subject);
                    for m in &messages {
                        exporter.export_message(m)?;
                    }
                    println!(
                        "Exported {} messages to EML directory: {}",
                        messages.len(),
                        output.display()
                    );
                }
                _ => {
                    let file = File::create(output)?;
                    let mut writer = PstWriter::new(file, true)?;

                    for msg in &messages {
                        let nid = writer.ensure_folder_path(&msg.folder_path, None)?;
                        writer.add_message(msg, nid)?;
                    }
                    writer.finalize()?;
                    println!(
                        "Exported {} messages to PST container: {}",
                        messages.len(),
                        output.display()
                    );
                }
            }

            if let Some(p) = chk_path {
                chk.status = "completed".to_string();
                CheckpointManager::save(&chk, p)?;
                println!("Saved final migration checkpoint to: {}", p.display());
            }
        }

        Commands::ImapSync {
            src_host,
            src_port,
            src_user,
            src_pass,
            src_auth_method,
            src_oauth_token,
            no_src_tls,
            dst_host,
            dst_port,
            dst_user,
            dst_pass,
            dst_auth_method,
            dst_oauth_token,
            no_dst_tls,
            insecure,
            folders,
            folder_prefix,
            max_per_folder,
            no_flags,
            no_dates,
            dry_run,
        } => {
            let src_auth: ImapAuthMethod = src_auth_method
                .parse()
                .map_err(|e: String| format!("Invalid --src-auth-method: {}", e))?;
            let src_oauth = src_oauth_token
                .clone()
                .or_else(|| std::env::var("MAIL2RUST_SRC_OAUTH_TOKEN").ok());

            let s_pass = if src_auth != ImapAuthMethod::Password {
                src_oauth.clone().unwrap_or_default()
            } else {
                match src_pass {
                    Some(p) => p.clone(),
                    None => match std::env::var("MAIL2RUST_SRC_IMAP_PASSWORD") {
                        Ok(p) => p,
                        Err(_) => {
                            eprint!("Enter Source IMAP Password / App Password for {}: ", src_user);
                            let mut line = String::new();
                            std::io::stdin().read_line(&mut line)?;
                            line.trim().to_string()
                        }
                    },
                }
            };

            let dst_auth: ImapAuthMethod = dst_auth_method
                .parse()
                .map_err(|e: String| format!("Invalid --dst-auth-method: {}", e))?;
            let dst_oauth = dst_oauth_token
                .clone()
                .or_else(|| std::env::var("MAIL2RUST_DST_OAUTH_TOKEN").ok());

            let d_pass = if dst_auth != ImapAuthMethod::Password {
                dst_oauth.clone().unwrap_or_default()
            } else {
                match dst_pass {
                    Some(p) => p.clone(),
                    None => match std::env::var("MAIL2RUST_DST_IMAP_PASSWORD") {
                        Ok(p) => p,
                        Err(_) => {
                            eprint!("Enter Destination IMAP Password / App Password for {}: ", dst_user);
                            let mut line = String::new();
                            std::io::stdin().read_line(&mut line)?;
                            line.trim().to_string()
                        }
                    },
                }
            };

            let folder_filter = if folders.is_empty() {
                None
            } else {
                Some(folders.clone())
            };

            let config = mail2rust_imap::ImapMigrationConfig {
                source: mail2rust_imap::ImapConfig {
                    host: src_host.clone(),
                    port: *src_port,
                    username: src_user.clone(),
                    password: s_pass,
                    use_tls: !no_src_tls,
                    insecure_certs: *insecure,
                    folder_filter: folder_filter.clone(),
                    max_messages_per_folder: *max_per_folder,
                    since_date: None,
                    auth_method: src_auth,
                    oauth_token: src_oauth,
                },
                destination: mail2rust_imap::ImapConfig {
                    host: dst_host.clone(),
                    port: *dst_port,
                    username: dst_user.clone(),
                    password: d_pass,
                    use_tls: !no_dst_tls,
                    insecure_certs: *insecure,
                    folder_filter: None,
                    max_messages_per_folder: None,
                    since_date: None,
                    auth_method: dst_auth,
                    oauth_token: dst_oauth,
                },
                folder_filter,
                folder_prefix: folder_prefix.clone(),
                folder_mapping: None,
                preserve_flags: !no_flags,
                preserve_dates: !no_dates,
                create_missing_folders: true,
                dry_run: *dry_run,
            };

            println!("\n======================================================================");
            println!("             IMAP SERVER-TO-SERVER DIRECT MIGRATION");
            println!("======================================================================");
            println!(
                "Source:        {}@{}:{} (TLS: {})",
                src_user, src_host, src_port, !no_src_tls
            );
            println!(
                "Destination:   {}@{}:{} (TLS: {})",
                dst_user, dst_host, dst_port, !no_dst_tls
            );
            println!("Storage Mode:  Direct Socket-to-Socket Streaming (Zero Local Disk Saving)");
            println!(
                "Preserve:      Flags: {} | Dates: {} | Auto-Create Folders: Yes",
                !no_flags, !no_dates
            );
            if *dry_run {
                println!("Run Mode:      DRY RUN (Scan only, no messages will be uploaded)");
            }
            println!("======================================================================\n");

            let summary = mail2rust_imap::ImapMigrator::migrate(&config, |prog| {
                let subj = prog.current_subject.as_deref().unwrap_or("(No Subject)");
                let subj_truncated = truncate_utf8(subj, 40);
                let mb = (prog.total_bytes_transferred as f64) / (1024.0 * 1024.0);
                println!(
                    "[{}/{}] [{}] Msg #{} (Item ID {}) \"{}\" | Total: {} msgs ({:.2} MB)",
                    prog.folder_index,
                    prog.total_folders,
                    prog.current_target_folder,
                    prog.message_index_in_folder,
                    prog.message_seq_id,
                    subj_truncated,
                    prog.total_messages_migrated,
                    mb
                );
            })?;

            let total_mb = (summary.total_bytes_transferred as f64) / (1024.0 * 1024.0);
            let speed_msg = if summary.duration_seconds > 0.0 {
                (summary.total_messages_migrated as f64) / summary.duration_seconds
            } else {
                0.0
            };
            let speed_mb = if summary.duration_seconds > 0.0 {
                total_mb / summary.duration_seconds
            } else {
                0.0
            };

            println!("\n======================================================================");
            println!("                     IMAP MIGRATION SUMMARY");
            println!("======================================================================");
            println!("Status:                SUCCESS");
            println!("Folders Processed:     {}", summary.total_folders_migrated);
            println!("Messages Transferred:  {}", summary.total_messages_migrated);
            println!(
                "Data Transferred:      {:.2} MB ({} bytes)",
                total_mb, summary.total_bytes_transferred
            );
            println!(
                "Duration:              {:.2}s | Speed: {:.1} msg/s ({:.2} MB/s)",
                summary.duration_seconds, speed_msg, speed_mb
            );
            println!("Disk Footprint:        0 bytes (No local files saved)");
            if !summary.errors.is_empty() {
                println!("Warnings / Errors:     {}", summary.errors.len());
                for err in &summary.errors {
                    println!("  - {}", err);
                }
            }
            println!("======================================================================\n");
        }

        Commands::Merge {
            sources,
            output,
            folder_strategy,
            source_prefixes,
            sort_by_date,
            format,
            max_pst_size,
            encryption,
            password,
            eml_layout,
            dry_run,
        } => {
            run_merge_conversion(
                &cli,
                sources,
                output,
                folder_strategy,
                source_prefixes.as_deref(),
                *sort_by_date,
                format.as_deref(),
                max_pst_size.as_deref(),
                (*encryption).into(),
                password.as_deref(),
                eml_layout,
                *dry_run,
            )?;
        }

        Commands::OAuthLogin {
            provider,
            client_id,
            client_secret,
            port,
            output,
        } => {
            let prov = match provider.to_lowercase().as_str() {
                "google" | "gmail" => OAuthProvider::Google,
                "microsoft" | "outlook" | "office365" | "m365" => OAuthProvider::Microsoft,
                "yahoo" | "aol" => OAuthProvider::Yahoo,
                other => {
                    return Err(format!("Unknown provider '{}'. Supported: google, microsoft, yahoo", other).into());
                }
            };

            let redirect_uri = format!("http://127.0.0.1:{}/callback", port);
            let state = uuid::Uuid::new_v4().to_string();
            let auth_url = mail2rust_imap::build_authorization_url(prov, client_id, &redirect_uri, &state);

            println!("\n======================================================================");
            println!("               OAUTH 2.0 BROWSER AUTHORIZATION HELPER                  ");
            println!("======================================================================");
            println!("Provider:     {}", prov.display_name());
            println!("Redirect URI: {}", redirect_uri);
            println!("\nPlease open the following authorization URL in your browser to sign in:\n");
            println!("  {}\n", auth_url);

            println!("Listening for authorization redirect on port {}...", port);
            println!("(Press Ctrl+C to cancel)\n");

            // Bind the loopback listener BEFORE launching the browser to avoid redirect races.
            let listener = std::net::TcpListener::bind(format!("127.0.0.1:{}", port))?;

            if cfg!(windows) {
                // Invoke System32 rundll32.exe directly without cmd.exe so '&' query separators in auth_url
                // cannot split the command and untrusted PATH/app-dir binaries cannot shadow System32.
                let rundll32 = std::env::var_os("SystemRoot")
                    .or_else(|| std::env::var_os("WINDIR"))
                    .map(|r| PathBuf::from(r).join("System32").join("rundll32.exe"))
                    .filter(|p| p.is_file())
                    .unwrap_or_else(|| PathBuf::from("rundll32.exe"));
                let _ = std::process::Command::new(rundll32)
                    .args(["url.dll,FileProtocolHandler", &auth_url])
                    .spawn();
            } else if cfg!(target_os = "macos") {
                let _ = std::process::Command::new("open").arg(&auth_url).spawn();
            } else {
                let _ = std::process::Command::new("xdg-open").arg(&auth_url).spawn();
            }

            listener.set_nonblocking(true)?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
            let mut rejected_probes = 0usize;
            const MAX_REJECTED_PROBES: usize = 32;
            const MAX_OAUTH_REQ_BYTES: usize = 16 * 1024;

            let code = loop {
                if std::time::Instant::now() >= deadline {
                    return Err("Timed out waiting for OAuth callback on loopback listener (300s)".into());
                }
                let mut socket = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let _ = socket.set_nonblocking(false);
                let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(15)));

                let mut req_buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    match std::io::Read::read(&mut socket, &mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let remaining = MAX_OAUTH_REQ_BYTES.saturating_sub(req_buf.len());
                            let take = n.min(remaining);
                            req_buf.extend_from_slice(&chunk[..take]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                                || req_buf.windows(2).any(|w| w == b"\n\n")
                                || req_buf.len() >= MAX_OAUTH_REQ_BYTES
                            {
                                break;
                            }
                        }
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&req_buf);

                match parse_oauth_callback_request(&req, &state) {
                    Ok(code) => {
                        let html_response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
                            <html><body style='font-family:sans-serif;text-align:center;padding:50px;'>\
                            <h2>Authentication Successful!</h2>\
                            <p>Mail2Rust has received your authorization code. You may close this tab.</p>\
                            </body></html>";
                        let _ = std::io::Write::write_all(&mut socket, html_response.as_bytes());
                        break code;
                    }
                    Err(OAuthCallbackError::IgnorePath) => {
                        let _ = std::io::Write::write_all(
                            &mut socket,
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                        );
                        continue;
                    }
                    Err(OAuthCallbackError::Fatal(msg)) => {
                        rejected_probes += 1;
                        let _ = std::io::Write::write_all(
                            &mut socket,
                            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\r\nOAuth callback rejected.",
                        );
                        tracing::warn!(reason = %msg, attempt = rejected_probes, "Rejected invalid OAuth callback probe; continuing to wait");
                        if rejected_probes >= MAX_REJECTED_PROBES {
                            return Err(format!(
                                "Too many rejected OAuth callback requests ({rejected_probes}): {msg}"
                            )
                            .into());
                        }
                        continue;
                    }
                }
            };

            println!("Authorization code received! Exchanging code for tokens over TLS...");
            let tokens = mail2rust_imap::exchange_code_for_token(prov, client_id, client_secret, &code, &redirect_uri)?;

            println!("\nTokens Acquired Successfully!");
            println!("Access Token:  {}", redact_token_preview(&tokens.access_token));
            if let Some(ref rt) = tokens.refresh_token {
                println!("Refresh Token: {}", redact_token_preview(rt));
            }

            let cache_file = output.clone().unwrap_or_else(|| PathBuf::from("mail2rust-oauth.json"));
            tokens.save_to_file(&cache_file)?;
            println!("\nSaved token cache (0600) to: {}", cache_file.display());
            println!(
                "\nTo ingest emails using the saved token, read `access_token` from {} and run:",
                cache_file.display()
            );
            println!(
                "  mail2rust imap --host {} --username <YOUR_EMAIL> --auth-method xoauth2 --oauth-token \"<ACCESS_TOKEN>\" -o mailbox.pst\n",
                prov.default_imap_host()
            );
            println!("======================================================================\n");
        }

        Commands::Jmap {
            session_url,
            token,
            output,
            folders,
            checkpoint,
        } => {
            let tok = if !token.is_empty() {
                token.clone()
            } else {
                match std::env::var("MAIL2RUST_JMAP_TOKEN") {
                    Ok(t) => t,
                    Err(_) => {
                        eprint!("Enter JMAP API Bearer Token: ");
                        let mut line = String::new();
                        std::io::stdin().read_line(&mut line)?;
                        line.trim().to_string()
                    }
                }
            };

            println!("Connecting to JMAP session: {}...", session_url);
            let mut client = mail2rust_imap::jmap::JmapClient::new(session_url, &tok);
            client.connect()?;
            println!("Authenticated to JMAP session successfully.");

            let chk_path = checkpoint
                .as_ref()
                .or(cli.state_file.as_ref())
                .or(cli.resume.as_ref())
                .map(|p| p.as_path());
            let mut chk = if let Some(p) = chk_path {
                if p.exists() {
                    println!("Resuming migration from checkpoint: {}", p.display());
                    CheckpointManager::load(p)?
                } else {
                    CheckpointManager::new_checkpoint(session_url, &output.display().to_string())
                }
            } else {
                CheckpointManager::new_checkpoint(session_url, &output.display().to_string())
            };

            let folder_filter = if folders.is_empty() {
                None
            } else {
                Some(folders.as_slice())
            };

            println!("Streaming JMAP messages to {}...", output.display());
            let mut messages = Vec::new();
            let count = client.sync_all_with_checkpoint_path(
                folder_filter,
                &mut chk,
                chk_path,
                cli.checkpoint_interval,
                Some(&SHUTDOWN_FLAG),
                |msg| {
                    use std::io::Write;
                    print!(
                        "\r[JMAP Ingestion] Msg #{:<5} | Subject: {:<40}",
                        messages.len() + 1,
                        msg.subject.chars().take(38).collect::<String>()
                    );
                    let _ = std::io::stdout().flush();
                    messages.push(msg);
                },
            )?;
            println!(
                "\nFetched {} messages from JMAP server ({} newly synced).",
                messages.len(),
                count
            );

            if is_shutdown_requested() {
                eprintln!("\n[!] Gracefully halted on user interrupt.");
                if let Some(p) = chk_path {
                    eprintln!("[*] Interrupted migration state saved to: {}", p.display());
                    eprintln!("[*] To resume this migration from where it was paused, run:");
                    eprintln!("    mail2rust jmap ... --resume \"{}\"", p.display());
                }
                std::process::exit(130);
            }

            apply_preprocessing(&cli, &mut messages)?;

            let ext = output
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("pst")
                .to_lowercase();
            match ext.as_str() {
                "mbox" => {
                    MboxFileExporter::export_to_file(&messages, output, false)?;
                    println!("Exported {} messages to MBOX: {}", messages.len(), output.display());
                }
                "eml" | "" if output.is_dir() => {
                    let mut exporter = EmlExporter::new(output, EmlLayout::Folder).with_naming(EmlNaming::Subject);
                    for m in &messages {
                        exporter.export_message(m)?;
                    }
                    println!(
                        "Exported {} messages to EML directory: {}",
                        messages.len(),
                        output.display()
                    );
                }
                _ => {
                    let file = File::create(output)?;
                    let mut writer = PstWriter::new(file, true)?;

                    for msg in &messages {
                        let nid = writer.ensure_folder_path(&msg.folder_path, None)?;
                        writer.add_message(msg, nid)?;
                    }
                    writer.finalize()?;
                    println!(
                        "Exported {} messages to PST container: {}",
                        messages.len(),
                        output.display()
                    );
                }
            }

            if let Some(p) = chk_path {
                chk.status = "completed".to_string();
                CheckpointManager::save(&chk, p)?;
                println!("Saved final migration checkpoint to: {}", p.display());
            }
        }

        Commands::AppPasswords { provider } => {
            println!("\n======================================================================");
            println!("         PROVIDER APP PASSWORDS SETUP GUIDE (RECOMMENDED)");
            println!("======================================================================");
            println!(
                "Modern email services require an 'App Password' for IMAP access\n\
                     unless using an enterprise OAuth2 registered client. App passwords\n\
                     are 16-character codes that bypass 2-Factor Authentication prompts\n\
                     specifically for desktop email utilities like Mail2Rust.\n"
            );

            let p_lower = provider.to_lowercase();
            let show_google = p_lower == "all" || p_lower == "google" || p_lower == "gmail";
            let show_ms = p_lower == "all" || p_lower == "microsoft" || p_lower == "outlook" || p_lower == "office365";
            let show_yahoo = p_lower == "all" || p_lower == "yahoo" || p_lower == "aol";
            let show_proton = p_lower == "all"
                || p_lower == "proton"
                || p_lower == "protonmail"
                || p_lower == "bridge"
                || p_lower == "pm";
            let show_apple = p_lower == "all" || p_lower == "apple" || p_lower == "icloud" || p_lower == "me";
            let show_fastmail = p_lower == "all" || p_lower == "fastmail";
            let show_zoho = p_lower == "all" || p_lower == "zoho";

            if show_google {
                println!("--- GOOGLE GMAIL & GOOGLE WORKSPACE ---");
                println!("{}", OAuthProvider::Google.setup_instructions());
                println!();
            }
            if show_ms {
                println!("--- MICROSOFT OUTLOOK.COM & OFFICE 365 ---");
                println!("{}", OAuthProvider::Microsoft.setup_instructions());
                println!();
            }
            if show_yahoo {
                println!("--- YAHOO MAIL & AOL ---");
                println!("{}", OAuthProvider::Yahoo.setup_instructions());
                println!();
            }
            if show_proton {
                println!("--- PROTON MAIL & PROTON MAIL BRIDGE ---");
                println!("{}", OAuthProvider::Proton.setup_instructions());
                println!();
            }
            if show_apple {
                println!("--- APPLE ICLOUD MAIL ---");
                println!("{}", OAuthProvider::Apple.setup_instructions());
                println!();
            }
            if show_fastmail {
                println!("--- FASTMAIL ---");
                println!("{}", OAuthProvider::Fastmail.setup_instructions());
                println!();
            }
            if show_zoho {
                println!("--- ZOHO MAIL ---");
                println!("{}", OAuthProvider::Zoho.setup_instructions());
                println!();
            }
            println!("Once generated, supply it to Mail2Rust with:\n  --password \"xxxx xxxx xxxx xxxx\"");
            println!("======================================================================\n");
        }
        Commands::Mcp { .. } => unreachable!(),

        Commands::Nk2 { action } => match action {
            Nk2Subcommand::Inspect {
                path,
                filter,
                export,
                format,
            } => {
                let provider = mail2rust_outlook::Nk2TableProvider::from_path(path)?;
                render_and_export_table(&provider, filter.as_deref(), export.as_deref(), format)?;
            }
            Nk2Subcommand::Edit {
                path,
                output,
                remove_email,
                add_name,
                add_email,
                set_weight_email,
                set_weight,
                dedup_entries,
                merge,
                allow_mutating,
            } => {
                require_mutating_cli(*allow_mutating, cli.dry_run, "nk2 edit")?;
                let mut arc = mail2rust_outlook::Nk2Archive::from_file(path)?;
                let before = arc.entries.len();
                let mut added = 0usize;
                if let Some(em) = add_email {
                    let nm = add_name.as_deref().unwrap_or(em);
                    let w = set_weight.unwrap_or(100);
                    arc.add_entry(mail2rust_outlook::Nk2Entry::new_smtp(nm, em, w));
                    added += 1;
                }
                let mut removed = 0usize;
                for rem in remove_email {
                    removed += arc.remove_by_email(rem);
                }
                let mut updated = 0usize;
                if let (Some(em), Some(w)) = (set_weight_email, set_weight) {
                    updated = arc.update_weight(em, *w);
                }
                if let Some(mp) = merge {
                    let other = mail2rust_outlook::Nk2Archive::from_file(mp)?;
                    added += arc.merge(&other);
                }
                let deduped = if *dedup_entries { arc.dedup() } else { 0 };
                let dest = output.as_deref().unwrap_or(path.as_path());
                if !cli.dry_run {
                    arc.save_atomic(dest, output.is_none())?;
                }
                println!(
                    "NK2 Edit [{}]: {} -> {} | rows: {} -> {} (added={}, removed={}, updated={}, deduped={})",
                    if cli.dry_run { "DRY-RUN" } else { "SAVED" },
                    path.display(),
                    dest.display(),
                    before,
                    arc.entries.len(),
                    added,
                    removed,
                    updated,
                    deduped
                );
            }
        },

        Commands::Outlook { action } => match action {
            OutlookSubcommand::Attach {
                source,
                extract_dir,
                filter,
                ext,
                include_inline,
                strip,
                output,
                in_place,
                allow_mutating,
                export,
                format,
            } => {
                let att_filter = mail2rust_outlook::AttachmentFilter {
                    extensions: ext.clone(),
                    include_inline: *include_inline,
                    ..Default::default()
                };
                if *strip {
                    require_mutating_cli(*allow_mutating, cli.dry_run, "outlook attach --strip")?;
                    let (dest, stripped) = mail2rust_outlook::strip_attachments_from_source(
                        source,
                        output.as_deref(),
                        &att_filter,
                        *in_place,
                        cli.dry_run,
                    )?;
                    println!(
                        "Attachment Strip [{}]: {} -> {} (stripped={})",
                        if cli.dry_run { "DRY-RUN" } else { "DONE" },
                        source.display(),
                        dest.display(),
                        stripped
                    );
                } else {
                    let records = mail2rust_outlook::collect_attachments(source, &att_filter)?;
                    let provider = mail2rust_outlook::AttachTableProvider::from_records(&records);
                    render_and_export_table(&provider, filter.as_deref(), export.as_deref(), format)?;
                    if let Some(dir) = extract_dir {
                        if cli.dry_run {
                            println!(
                                "[DRY-RUN] Would extract {} attachment(s) to {}",
                                records.len(),
                                dir.display()
                            );
                        } else {
                            let res = mail2rust_outlook::extract_attachments_to_dir(&records, dir)?;
                            println!(
                                "Extracted {} attachment(s) ({} bytes) to {} | Custody Merkle SHA-256: {}",
                                res.extracted_files.len(),
                                res.total_bytes,
                                dir.display(),
                                res.manifest.merkle_root_sha256
                            );
                        }
                    }
                }
            }
            OutlookSubcommand::Stats {
                source,
                group_by,
                self_email,
                filter,
                export,
                format,
            } => {
                let gb = mail2rust_outlook::StatsGroupBy::parse(group_by).ok_or_else(|| {
                    format!("Invalid --group-by '{group_by}' (expected correspondent|domain|folder|month)")
                })?;
                let opts = mail2rust_outlook::StatsOptions {
                    group_by: gb,
                    self_emails: self_email.clone(),
                    ..Default::default()
                };
                let provider = mail2rust_outlook::StatsTableProvider::from_source(source, &opts)?;
                render_and_export_table(&provider, filter.as_deref(), export.as_deref(), format)?;
            }
            OutlookSubcommand::Contacts {
                source,
                filter,
                vcard_out,
                export,
                format,
            } => {
                let contacts = mail2rust_outlook::collect_contacts(source)?;
                let provider = mail2rust_outlook::ContactsTableProvider::from_records(&contacts);
                render_and_export_table(&provider, filter.as_deref(), export.as_deref(), format)?;
                if let Some(vcf_path) = vcard_out {
                    let vcf = mail2rust_outlook::export_contacts_vcf(&contacts);
                    if let Some(parent) = vcf_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(vcf_path, vcf)?;
                    println!(
                        "Exported {} contact(s) as vCard 3.0 to {}",
                        contacts.len(),
                        vcf_path.display()
                    );
                }
            }
        },

        Commands::Office { action } => match action {
            OfficeSubcommand::Addins(args) => match &args.action {
                Some(OfficeAddinsSubcommand::Toggle {
                    prog_id,
                    app,
                    enable,
                    disable,
                    allow_mutating,
                }) => {
                    require_mutating_cli(*allow_mutating, cli.dry_run, "office addins toggle")?;
                    let target_enable = if *disable {
                        false
                    } else if *enable {
                        true
                    } else {
                        return Err("Specify either --enable or --disable".into());
                    };
                    #[cfg(windows)]
                    {
                        let backend = mail2rust_outlook::LiveWindowsRegistry;
                        let (reg_path, old_v, new_v) = mail2rust_outlook::toggle_office_addin(
                            &backend,
                            prog_id,
                            app.as_deref(),
                            target_enable,
                            cli.dry_run,
                        )?;
                        println!(
                            "Office Add-in Toggle [{}]: {} ({}) LoadBehavior {} -> {}",
                            if cli.dry_run { "DRY-RUN" } else { "UPDATED" },
                            prog_id,
                            reg_path,
                            old_v,
                            new_v
                        );
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (prog_id, app, target_enable);
                        return Err("Live Windows Registry toggle requires Windows".into());
                    }
                }
                Some(OfficeAddinsSubcommand::List {
                    hive,
                    appdata,
                    filter,
                    export,
                    format,
                }) => {
                    let provider =
                        mail2rust_outlook::OfficeAddinsTableProvider::scan_from_hives(hive, appdata.as_deref())?;
                    for w in &provider.warnings {
                        eprintln!("[warning] {}: {}", w.scope, w.message);
                    }
                    render_and_export_table(&provider, filter.as_deref(), export.as_deref(), format)?;
                }
                None => {
                    let provider = mail2rust_outlook::OfficeAddinsTableProvider::scan_from_hives(
                        &args.hive,
                        args.appdata.as_deref(),
                    )?;
                    for w in &provider.warnings {
                        eprintln!("[warning] {}: {}", w.scope, w.message);
                    }
                    render_and_export_table(&provider, args.filter.as_deref(), args.export.as_deref(), &args.format)?;
                }
            },
        },
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum OAuthCallbackError {
    IgnorePath,
    Fatal(String),
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_oauth_callback_request(req: &str, expected_state: &str) -> Result<String, OAuthCallbackError> {
    let request_line = req
        .lines()
        .next()
        .ok_or_else(|| OAuthCallbackError::Fatal("Empty OAuth redirect request".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        return Err(OAuthCallbackError::IgnorePath);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if path != "/callback" {
        return Err(OAuthCallbackError::IgnorePath);
    }

    let mut code = None;
    let mut state = None;
    let mut oauth_error = None;
    for pair in query.split('&') {
        if let Some(c) = pair.strip_prefix("code=") {
            code = Some(percent_decode_query_param(c));
        } else if let Some(s) = pair.strip_prefix("state=") {
            state = Some(percent_decode_query_param(s));
        } else if let Some(e) = pair.strip_prefix("error=") {
            oauth_error = Some(percent_decode_query_param(e));
        }
    }

    if let Some(err) = oauth_error {
        return Err(OAuthCallbackError::Fatal(format!(
            "OAuth provider returned error: {err}"
        )));
    }

    let got_state = state.ok_or_else(|| {
        OAuthCallbackError::Fatal("OAuth callback rejected: missing state parameter (possible CSRF)".to_string())
    })?;
    if !constant_time_eq(got_state.as_bytes(), expected_state.as_bytes()) {
        return Err(OAuthCallbackError::Fatal(
            "OAuth callback rejected: state parameter mismatch (possible CSRF)".to_string(),
        ));
    }

    code.filter(|c| !c.is_empty()).ok_or_else(|| {
        OAuthCallbackError::Fatal("Failed to extract authorization code from redirect request".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_callback_verifies_state_and_ignores_favicon() {
        assert_eq!(
            parse_oauth_callback_request("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "nonce-123"),
            Err(OAuthCallbackError::IgnorePath)
        );
        assert!(matches!(
            parse_oauth_callback_request("GET /callback?code=abc HTTP/1.1\r\n\r\n", "nonce-123"),
            Err(OAuthCallbackError::Fatal(msg)) if msg.contains("missing state")
        ));
        assert!(matches!(
            parse_oauth_callback_request("GET /callback?code=abc&state=wrong HTTP/1.1\r\n\r\n", "nonce-123"),
            Err(OAuthCallbackError::Fatal(msg)) if msg.contains("state parameter mismatch")
        ));
        assert_eq!(
            parse_oauth_callback_request(
                "GET /callback?code=auth%2B123&state=nonce-123 HTTP/1.1\r\n\r\n",
                "nonce-123"
            ),
            Ok("auth+123".to_string())
        );
    }
}
