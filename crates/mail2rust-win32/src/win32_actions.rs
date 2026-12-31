use super::*;

impl Win32App {
    fn select_tab_index(&self, idx: u32) {
        // SAFETY: `self.tab.hwnd()` is a live `SysTabControl32` window handle; `TCM_SETCURSEL` takes an integer index.
        unsafe {
            self.tab.hwnd().SendMessage(msg::TcmSetCurSel { index: idx });
        }
        self.layout_active_tab_page(idx);
    }

    fn layout_active_tab_page(&self, active_idx: u32) {
        for (i, pg) in self.tab_pages.iter().enumerate() {
            if i != active_idx as usize {
                let _ = pg.hwnd().ShowWindow(co::SW::HIDE);
            }
        }
        if let Some(pg) = self.tab_pages.get(active_idx as usize)
            && let Ok(tab_rc) = self.tab.hwnd().GetWindowRect()
            && let Ok(mut rc) = self.wnd.hwnd().ScreenToClientRc(tab_rc)
        {
            // SAFETY: `self.tab.hwnd()` is a live `SysTabControl32` control and `&mut rc` references a valid stack `RECT`.
            unsafe {
                self.tab.hwnd().SendMessage(msg::TcmAdjustRect {
                    display_rect: false,
                    rect: &mut rc,
                });
            }
            let _ = pg.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(rc.left, rc.top),
                w::SIZE::with((rc.right - rc.left).max(10), (rc.bottom - rc.top).max(10)),
                co::SWP::NOZORDER | co::SWP::SHOWWINDOW,
            );
        }
    }

    fn sync_controls_to_state(&self) {
        if self.suppress_sync.load(Ordering::SeqCst) {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.open_mailbox_path = self.path_edit.text().unwrap_or_default();
        st.search_query = self.wb_pg.search_edit.text().unwrap_or_default();

        // Export & Split
        st.export_scope = ExportScope::from_index(self.export_pg.scope_combo.items().selected_index());
        st.export_format = ExportFormat::from_index(self.export_pg.format_combo.items().selected_index());
        st.pst_dest_path = self.export_pg.dest_edit.text().unwrap_or_default();
        st.pst_root = self.export_pg.root_edit.text().unwrap_or_default();
        if let Ok(gb) = self
            .export_pg
            .max_gb_edit
            .text()
            .unwrap_or_default()
            .trim()
            .parse::<usize>()
        {
            st.pst_max_gb = gb.clamp(1, 50);
        }
        st.pst_cluster_threads = self.export_pg.chk_cluster_threads.is_checked();
        st.pst_encryption = match self.export_pg.enc_combo.items().selected_index() {
            Some(1) => PstEncryption::Cyclic,
            Some(2) => PstEncryption::None,
            _ => PstEncryption::Permute,
        };
        st.pst_password = self.export_pg.pwd_edit.text().unwrap_or_default();

        // IMAP Connect
        st.imap_host = self.imap_pg.host_edit.text().unwrap_or_default();
        st.imap_port = self.imap_pg.port_edit.text().unwrap_or_default();
        st.imap_auth_method = match self.imap_pg.auth_combo.items().selected_index() {
            Some(1) => "xoauth2".to_string(),
            Some(2) => "oauthbearer".to_string(),
            _ => "password".to_string(),
        };
        st.imap_username = self.imap_pg.user_edit.text().unwrap_or_default();
        st.imap_password = self.imap_pg.pass_edit.text().unwrap_or_default();
        st.imap_oauth_token = self.imap_pg.oauth_edit.text().unwrap_or_default();
        st.imap_use_tls = self.imap_pg.chk_tls.is_checked();
        st.imap_insecure_certs = self.imap_pg.chk_insecure.is_checked();
        st.imap_folder_filter = self.imap_pg.folders_edit.text().unwrap_or_default();
        st.imap_max_per_folder = self.imap_pg.max_edit.text().unwrap_or_default();

        // IMAP Sync
        st.imap_sync_src_host = self.imap_pg.sync_src_host.text().unwrap_or_default();
        st.imap_sync_src_port = self.imap_pg.sync_src_port.text().unwrap_or_default();
        st.imap_sync_src_user = self.imap_pg.sync_src_user.text().unwrap_or_default();
        st.imap_sync_src_auth_method = match self.imap_pg.sync_src_auth_combo.items().selected_index() {
            Some(1) => "xoauth2".to_string(),
            Some(2) => "oauthbearer".to_string(),
            _ => "password".to_string(),
        };
        st.imap_sync_src_pass = self.imap_pg.sync_src_pass.text().unwrap_or_default();
        st.imap_sync_src_oauth_token = self.imap_pg.sync_src_oauth.text().unwrap_or_default();
        st.imap_sync_src_tls = self.imap_pg.sync_src_chk_tls.is_checked();
        st.imap_sync_dst_host = self.imap_pg.sync_dst_host.text().unwrap_or_default();
        st.imap_sync_dst_port = self.imap_pg.sync_dst_port.text().unwrap_or_default();
        st.imap_sync_dst_user = self.imap_pg.sync_dst_user.text().unwrap_or_default();
        st.imap_sync_dst_auth_method = match self.imap_pg.sync_dst_auth_combo.items().selected_index() {
            Some(1) => "xoauth2".to_string(),
            Some(2) => "oauthbearer".to_string(),
            _ => "password".to_string(),
        };
        st.imap_sync_dst_pass = self.imap_pg.sync_dst_pass.text().unwrap_or_default();
        st.imap_sync_dst_oauth_token = self.imap_pg.sync_dst_oauth.text().unwrap_or_default();
        st.imap_sync_dst_tls = self.imap_pg.sync_dst_chk_tls.is_checked();
        st.imap_sync_insecure = self.imap_pg.sync_chk_insecure.is_checked();
        st.imap_sync_folders = self.imap_pg.sync_folders.text().unwrap_or_default();
        st.imap_sync_folder_prefix = self.imap_pg.sync_prefix.text().unwrap_or_default();
        st.imap_sync_preserve_flags = self.imap_pg.sync_chk_flags.is_checked();
        st.imap_sync_preserve_dates = self.imap_pg.sync_chk_dates.is_checked();
        st.imap_sync_dry_run = self.imap_pg.sync_chk_dry_run.is_checked();

        // Merger
        st.merge_folder_strategy = match self.merge_pg.folder_strat_combo.items().selected_index() {
            Some(1) => "prefix".to_string(),
            Some(2) => "flatten".to_string(),
            _ => "combine".to_string(),
        };
        st.merge_dedup_strategy = match self.merge_pg.dedup_combo.items().selected_index() {
            Some(1) => "sha256".to_string(),
            Some(2) => "content".to_string(),
            Some(3) => "none".to_string(),
            _ => "message-id".to_string(),
        };
        st.merge_export_format = ExportFormat::from_index(self.merge_pg.format_combo.items().selected_index());
        st.merge_sort_by_date = self.merge_pg.chk_sort.is_checked();
        st.merge_dest_path = self.merge_pg.dest_edit.text().unwrap_or_default();

        // Forensics & Filters
        st.filter_since = self.forensics_pg.since_edit.text().unwrap_or_default();
        st.filter_until = self.forensics_pg.until_edit.text().unwrap_or_default();
        st.filter_include_folder = self.forensics_pg.inc_folder_edit.text().unwrap_or_default();
        st.filter_exclude_folder = self.forensics_pg.exc_folder_edit.text().unwrap_or_default();
        st.filter_include_deleted = self.forensics_pg.chk_deleted.is_checked();
        st.case_number = self.forensics_pg.case_edit.text().unwrap_or_default();
        st.examiner = self.forensics_pg.examiner_edit.text().unwrap_or_default();
        st.bates_prefix = self.forensics_pg.bates_prefix_edit.text().unwrap_or_default();
        if let Ok(start) = self
            .forensics_pg
            .bates_start_edit
            .text()
            .unwrap_or_default()
            .trim()
            .parse::<usize>()
        {
            st.bates_start = start;
        }
        st.manifest_csv_path = self.forensics_pg.manifest_edit.text().unwrap_or_default();

        // Validator
        st.validate_pst_path = self.val_pg.path_edit.text().unwrap_or_default();
        st.validate_pst_password = self.val_pg.pwd_edit.text().unwrap_or_default();
    }

    fn populate_controls_from_state(&self) {
        self.suppress_sync.store(true, Ordering::SeqCst);
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.path_edit.set_text(&st.open_mailbox_path);
        let _ = self.wb_pg.search_edit.set_text(&st.search_query);

        let _ = self.export_pg.dest_edit.set_text(&st.pst_dest_path);
        let _ = self.export_pg.root_edit.set_text(&st.pst_root);
        let _ = self.export_pg.max_gb_edit.set_text(&st.pst_max_gb.to_string());
        self.export_pg.chk_cluster_threads.set_check(st.pst_cluster_threads);

        let _ = self.imap_pg.host_edit.set_text(&st.imap_host);
        let _ = self.imap_pg.port_edit.set_text(&st.imap_port);
        self.imap_pg
            .auth_combo
            .items()
            .select(Some(match st.imap_auth_method.to_ascii_lowercase().as_str() {
                "xoauth2" => 1,
                "oauthbearer" => 2,
                _ => 0,
            }));
        let _ = self.imap_pg.user_edit.set_text(&st.imap_username);
        let _ = self.imap_pg.oauth_edit.set_text(&st.imap_oauth_token);
        self.imap_pg.chk_tls.set_check(st.imap_use_tls);
        self.imap_pg.chk_insecure.set_check(st.imap_insecure_certs);
        let _ = self.imap_pg.sync_src_host.set_text(&st.imap_sync_src_host);
        let _ = self.imap_pg.sync_src_port.set_text(&st.imap_sync_src_port);
        self.imap_pg.sync_src_auth_combo.items().select(Some(
            match st.imap_sync_src_auth_method.to_ascii_lowercase().as_str() {
                "xoauth2" => 1,
                "oauthbearer" => 2,
                _ => 0,
            },
        ));
        let _ = self.imap_pg.sync_src_oauth.set_text(&st.imap_sync_src_oauth_token);
        self.imap_pg.sync_src_chk_tls.set_check(st.imap_sync_src_tls);
        let _ = self.imap_pg.sync_dst_host.set_text(&st.imap_sync_dst_host);
        let _ = self.imap_pg.sync_dst_port.set_text(&st.imap_sync_dst_port);
        self.imap_pg.sync_dst_auth_combo.items().select(Some(
            match st.imap_sync_dst_auth_method.to_ascii_lowercase().as_str() {
                "xoauth2" => 1,
                "oauthbearer" => 2,
                _ => 0,
            },
        ));
        let _ = self.imap_pg.sync_dst_oauth.set_text(&st.imap_sync_dst_oauth_token);
        self.imap_pg.sync_dst_chk_tls.set_check(st.imap_sync_dst_tls);
        self.imap_pg.sync_chk_insecure.set_check(st.imap_sync_insecure);
        self.imap_pg.sync_chk_flags.set_check(st.imap_sync_preserve_flags);
        self.imap_pg.sync_chk_dates.set_check(st.imap_sync_preserve_dates);
        self.imap_pg.sync_chk_dry_run.set_check(st.imap_sync_dry_run);

        self.merge_pg.chk_sort.set_check(st.merge_sort_by_date);
        let _ = self.merge_pg.dest_edit.set_text(&st.merge_dest_path);

        let _ = self.forensics_pg.since_edit.set_text(&st.filter_since);
        let _ = self.forensics_pg.until_edit.set_text(&st.filter_until);
        let _ = self.forensics_pg.inc_folder_edit.set_text(&st.filter_include_folder);
        let _ = self.forensics_pg.exc_folder_edit.set_text(&st.filter_exclude_folder);
        self.forensics_pg.chk_deleted.set_check(st.filter_include_deleted);
        let _ = self.forensics_pg.bates_prefix_edit.set_text(&st.bates_prefix);
        let _ = self.forensics_pg.bates_start_edit.set_text(&st.bates_start.to_string());
        self.suppress_sync.store(false, Ordering::SeqCst);
    }

    fn refresh_status_bar(&self, st: &Win32State) {
        let filtered_count = st.filtered_messages().len();
        let _ = self.status_bar.parts().get(0).set_text(&st.status_message);
        let _ = self
            .status_bar
            .parts()
            .get(1)
            .set_text(&format!("Folder: {}", st.active_folder));
        let _ = self.status_bar.parts().get(2).set_text(&format!(
            "Shown: {filtered_count}/{} (Sel: {})",
            st.messages.len(),
            st.selected_message_ids.len()
        ));
        let _ = self
            .status_bar
            .parts()
            .get(3)
            .set_text("100% Pure Rust - Zero Outlook COM");
    }

    fn refresh_folders_combo(&self) {
        let mut names = vec!["All Mail".to_string()];
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for f in &st.folders {
            let label = if f.unread_count > 0 {
                format!("{} ({}/{})", f.name, f.unread_count, f.message_count)
            } else {
                format!("{} ({})", f.name, f.message_count)
            };
            names.push(label);
        }
        let sel_idx = if st.active_folder == "All Mail" {
            0
        } else {
            st.folders
                .iter()
                .position(|f| f.name == st.active_folder)
                .and_then(|i| u32::try_from(i + 1).ok())
                .unwrap_or(0)
        };
        drop(st);

        self.suppress_sync.store(true, Ordering::SeqCst);
        self.wb_pg.folder_combo.items().delete_all();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let _ = self.wb_pg.folder_combo.items().add(&refs);
        self.wb_pg.folder_combo.items().select(Some(sel_idx));
        self.suppress_sync.store(false, Ordering::SeqCst);
    }

    fn format_message_preview(msg: &EmailMessage, tab: PreviewTab) -> String {
        let raw = match tab {
            PreviewTab::Body => {
                let to_str = msg
                    .to
                    .iter()
                    .map(|r| format!("{} <{}>", r.name, r.email))
                    .collect::<Vec<_>>()
                    .join("; ");
                let mut out = format!(
                    "Subject: {}\nFrom: {} <{}>\nDate: {}\n",
                    msg.subject,
                    msg.from.name,
                    msg.from.email,
                    msg.date.format("%Y-%m-%d %H:%M:%S UTC"),
                );
                if !to_str.is_empty() {
                    out.push_str(&format!("To: {to_str}\n"));
                }
                if !msg.attachments.is_empty() {
                    out.push_str("Attachments:\n");
                    for att in &msg.attachments {
                        out.push_str(&format!("  - {} ({})\n", att.filename, format_size(att.size_bytes)));
                    }
                }
                out.push_str("\n------------------------------------------------------------\n\n");
                out.push_str(&msg.body_text);
                out
            }
            PreviewTab::Headers => format!(
                "Message-ID: {}\nDate: {}\nFrom: {} <{}>\nSubject: {}\nSource-Format: {}\nConversation-ID: {}",
                msg.message_id,
                msg.date.to_rfc2822(),
                msg.from.name,
                msg.from.email,
                msg.subject,
                msg.source_format,
                msg.conversation_id
            ),
            PreviewTab::Mapi => format!(
                "Outlook [MS-OXPROPS] MAPI DASL Mapping:\n\
                 - 0x0037001F PR_SUBJECT (PT_UNICODE): {}\n\
                 - 0x0E070003 PR_MESSAGE_FLAGS (PT_LONG): {}\n\
                 - 0x30070040 PR_CREATION_TIME (PT_SYSTIME): {}\n\
                 - 0x30130102 PR_CONVERSATION_ID (PT_BINARY): {}",
                msg.subject,
                if msg.flags.read {
                    "0x0001 (MSGFLAG_READ)"
                } else {
                    "0x0000"
                },
                msg.date.format("%Y-%m-%d %H:%M:%S UTC"),
                msg.conversation_id
            ),
            PreviewTab::Forensics => format!(
                "Chain-of-Custody & Integrity Verification:\n\
                 - SHA-256: {}\n\
                 - MD5: {}\n\
                 - Bates Number: {}\n\
                 - Legal Hold: {}\n\
                 - Size: {} bytes",
                msg.sha256,
                msg.md5,
                msg.bates_number.as_deref().unwrap_or("Unassigned"),
                if msg.legal_hold {
                    "ACTIVE (Tamper-Evident)"
                } else {
                    "Inactive"
                },
                msg.size_bytes
            ),
        };
        to_crlf(&raw)
    }

    fn refresh_preview(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let text = match st.get_selected_message() {
            Some(msg) => Self::format_message_preview(msg, st.preview_tab),
            None => "Select a message from the list to inspect its body, headers, MAPI tags, and hashes.".to_string(),
        };
        let _ = self.wb_pg.preview_edit.set_text(&text);
    }

    fn refresh_message_list(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let filtered = st.filtered_messages();
        let mut ids = Vec::with_capacity(filtered.len());

        self.wb_pg.list.set_redraw(false);
        let _ = self.wb_pg.list.items().delete_all();

        for msg in filtered {
            ids.push(msg.id.clone());
            let bates_or_id = msg.bates_number.as_deref().unwrap_or(&msg.id);
            let imp = match msg.importance {
                mail2rust_core::Importance::High => "!",
                mail2rust_core::Importance::Low => "v",
                mail2rust_core::Importance::Normal => "",
            };
            let flags = format!(
                "{}{}{}{}",
                if st.selected_message_ids.contains(&msg.id) {
                    "[X] "
                } else {
                    ""
                },
                if !msg.flags.read { "U" } else { "-" },
                if !msg.attachments.is_empty() { "@" } else { "-" },
                if msg.flags.flagged { "*" } else { "-" },
            );
            let from = if msg.from.name.is_empty() {
                msg.from.email.clone()
            } else {
                format!("{} <{}>", msg.from.name, msg.from.email)
            };
            let subj = if msg.subject.is_empty() {
                "(No Subject)"
            } else {
                &msg.subject
            };
            let date_str = msg.date.format("%Y-%m-%d %H:%M").to_string();
            let size_str = format_size(msg.size_bytes);
            let _ =
                self.wb_pg
                    .list
                    .items()
                    .add(&[bates_or_id, imp, &flags, &from, subj, &date_str, &size_str], None, ());
        }
        self.wb_pg.list.set_redraw(true);
        *self.displayed_ids.lock().unwrap_or_else(|e| e.into_inner()) = ids;
        self.refresh_status_bar(&st);
        drop(st);
        self.refresh_preview();
    }

    fn refresh_outlook_grid(&self, rebuild_cols: bool) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.outlook_pg.list.set_redraw(false);
        let _ = self.outlook_pg.list.items().delete_all();

        if rebuild_cols {
            loop {
                let count = self.outlook_pg.list.cols().count().unwrap_or(0);
                if count == 0 {
                    break;
                }
                // SAFETY: `self.outlook_pg.list.hwnd()` is a live `SysListView32` handle; `LVM_DELETECOLUMN` takes an integer index.
                if unsafe {
                    self.outlook_pg
                        .list
                        .hwnd()
                        .SendMessage(msg::LvmDeleteColumn { index: 0 })
                }
                .is_err()
                {
                    break;
                }
            }
            for col in st.outlook_grid.columns() {
                let w = gui::dpi_x(i32::from(col.width_hint.max(70)));
                let _ = self.outlook_pg.list.cols().add(&col.label, w);
            }
        }

        let col_count = st.outlook_grid.columns().len();
        let row_count = st.outlook_grid.row_count();
        for r in 0..row_count {
            let cells: Vec<String> = (0..col_count).map(|c| st.outlook_grid.cell_text(r, c)).collect();
            let refs: Vec<&str> = cells.iter().map(String::as_str).collect();
            let _ = self.outlook_pg.list.items().add(&refs, None, ());
        }
        self.outlook_pg.list.set_redraw(true);
        let detail = st.outlook_grid.format_inspector_crlf();
        self.refresh_status_bar(&st);
        drop(st);
        let _ = self.outlook_pg.detail_edit.set_text(&detail);
    }

    fn refresh_all_views(&self) {
        self.refresh_folders_combo();
        self.refresh_message_list();
    }

    fn apply_imap_preset(&self, host: &str, port: &str, tls: bool, insecure: bool) {
        self.suppress_sync.store(true, Ordering::SeqCst);
        let _ = self.imap_pg.host_edit.set_text(host);
        let _ = self.imap_pg.port_edit.set_text(port);
        self.imap_pg.chk_tls.set_check(tls);
        self.imap_pg.chk_insecure.set_check(insecure);
        self.suppress_sync.store(false, Ordering::SeqCst);
        self.sync_controls_to_state();
    }

    fn open_mailbox_file_dialog(&self) {
        let initial = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open_mailbox_path
            .clone();
        if let Ok(Some(picked)) =
            pick_open_file(self.wnd.hwnd(), "Open Mailbox File", MAIL_OPEN_FILTERS, Some(&initial))
        {
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.open_mailbox_path = picked.to_string_lossy().to_string();
                st.execute_open_mailbox();
            }
            let _ = self.path_edit.set_text(&picked.to_string_lossy());
            self.refresh_all_views();
        }
    }

    fn open_mailbox_folder_dialog(&self) {
        let initial = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open_mailbox_path
            .clone();
        if let Ok(Some(picked)) = pick_folder(
            self.wnd.hwnd(),
            "Open Mailbox Directory (Maildir, Thunderbird Profile, EML Tree)",
            Some(&initial),
        ) {
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.open_mailbox_path = picked.to_string_lossy().to_string();
                st.execute_open_mailbox();
            }
            let _ = self.path_edit.set_text(&picked.to_string_lossy());
            self.refresh_all_views();
        }
    }

    pub(super) fn register_events(&self) {
        let self2 = self.clone();
        self.wnd.on().wm_create(move |_| {
            self2.populate_controls_from_state();
            self2.layout_active_tab_page(0);

            let mut should_pick = false;
            if let Some(launch) = self2.launch.lock().unwrap_or_else(|e| e.into_inner()).take() {
                if let Some(p) = launch.path {
                    let mut st = self2.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.open_mailbox_path = p.to_string_lossy().to_string();
                    st.execute_open_mailbox();
                } else if launch.sample {
                    self2.state.lock().unwrap_or_else(|e| e.into_inner()).load_sample_data();
                } else if launch.pick {
                    should_pick = true;
                }
            }
            self2.populate_controls_from_state();
            self2.refresh_all_views();
            if should_pick {
                self2.open_mailbox_file_dialog();
            }
            Ok(0)
        });

        let self2 = self.clone();
        self.wnd.on().wm_size(move |_| {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            Ok(())
        });

        let self2 = self.clone();
        self.tab.on().tcn_sel_change(move || {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            Ok(())
        });

        // Top bar actions
        {
            let app = self.clone();
            self.path_edit.on().en_change(move || {
                app.sync_controls_to_state();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_open_file.on().bn_clicked(move || {
                app.open_mailbox_file_dialog();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_open_folder.on().bn_clicked(move || {
                app.open_mailbox_folder_dialog();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_ingest.on().bn_clicked(move || {
                app.sync_controls_to_state();
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute_open_mailbox();
                app.refresh_all_views();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_sample.on().bn_clicked(move || {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).load_sample_data();
                app.refresh_all_views();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_go_export.on().bn_clicked(move || {
                app.select_tab_index(1);
                Ok(())
            });
        }

        // Workbench events
        {
            let app = self.clone();
            self.wb_pg.folder_combo.on().cbn_sel_change(move || {
                if app.suppress_sync.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let sel_idx = app.wb_pg.folder_combo.items().selected_index().unwrap_or(0) as usize;
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.active_folder = if sel_idx == 0 {
                        "All Mail".to_string()
                    } else {
                        st.folders
                            .get(sel_idx - 1)
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| "All Mail".to_string())
                    };
                }
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.search_edit.on().en_change(move || {
                if app.suppress_sync.load(Ordering::SeqCst) {
                    return Ok(());
                }
                app.sync_controls_to_state();
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.btn_clear_search.on().bn_clicked(move || {
                let _ = app.wb_pg.search_edit.set_text("");
                app.state.lock().unwrap_or_else(|e| e.into_inner()).search_query.clear();
                app.refresh_message_list();
                Ok(())
            });
        }
        for (button, ptab) in [
            (&self.wb_pg.btn_prev_body, PreviewTab::Body),
            (&self.wb_pg.btn_prev_hdr, PreviewTab::Headers),
            (&self.wb_pg.btn_prev_mapi, PreviewTab::Mapi),
            (&self.wb_pg.btn_prev_for, PreviewTab::Forensics),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).preview_tab = ptab;
                app.refresh_preview();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.btn_copy_preview.on().bn_clicked(move || {
                let txt = app.wb_pg.preview_edit.text().unwrap_or_default();
                if copy_to_clipboard(&txt) {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied preview text to clipboard.".to_string();
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.btn_toggle_sel.on().bn_clicked(move || {
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(id) = st.selected_message_id.clone()
                    && !st.selected_message_ids.remove(&id)
                {
                    st.selected_message_ids.insert(id);
                }
                drop(st);
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.list.on().lvn_item_changed(move |p| {
                if p.uNewState.has(co::LVIS::SELECTED) && p.iItem >= 0 {
                    let ids = app.displayed_ids.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(id) = ids.get(p.iItem as usize).cloned() {
                        app.state.lock().unwrap_or_else(|e| e.into_inner()).selected_message_id = Some(id);
                        drop(ids);
                        app.refresh_preview();
                    }
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.wb_pg.list.on().lvn_column_click(move |p| {
                let col = match p.iSubItem {
                    1 => SortColumn::Importance,
                    2 => SortColumn::Flags,
                    3 => SortColumn::From,
                    4 => SortColumn::Subject,
                    5 => SortColumn::Date,
                    6 => SortColumn::Size,
                    _ => SortColumn::Date,
                };
                app.state.lock().unwrap_or_else(|e| e.into_inner()).toggle_sort(col);
                app.refresh_message_list();
                Ok(())
            });
        }

        // Export & Split page
        {
            let app = self.clone();
            self.export_pg.btn_browse_dest.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let fmt = app.state.lock().unwrap_or_else(|e| e.into_inner()).export_format;
                let picked = match fmt {
                    ExportFormat::Pst => pick_save_file(
                        app.wnd.hwnd(),
                        "Select Destination Outlook PST File",
                        "Export.pst",
                        "pst",
                        &[("Outlook PST (*.pst)", "*.pst"), ("All Files", "*.*")],
                    ),
                    ExportFormat::Mbox => pick_save_file(
                        app.wnd.hwnd(),
                        "Select Destination MBOX File",
                        "Export.mbox",
                        "mbox",
                        &[("MBOX Mailbox (*.mbox)", "*.mbox"), ("All Files", "*.*")],
                    ),
                    ExportFormat::Eml => pick_folder(app.wnd.hwnd(), "Select Destination EML Directory", None),
                };
                if let Ok(Some(p)) = picked {
                    let s = p.to_string_lossy().to_string();
                    let _ = app.export_pg.dest_edit.set_text(&s);
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).pst_dest_path = s;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.export_pg.btn_export.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                st.execute_export();
                let txt = to_crlf(st.pst_status_message.as_deref().unwrap_or(""));
                app.refresh_status_bar(&st);
                drop(st);
                let _ = app.export_pg.status_edit.set_text(&txt);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.export_pg.btn_auto_split.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                st.execute_auto_split();
                let txt = to_crlf(st.pst_status_message.as_deref().unwrap_or(""));
                app.refresh_status_bar(&st);
                drop(st);
                let _ = app.export_pg.status_edit.set_text(&txt);
                Ok(())
            });
        }

        // IMAP page
        for (button, host, port, insecure) in [
            (&self.imap_pg.preset_gmail, "imap.gmail.com", "993", false),
            (&self.imap_pg.preset_outlook, "outlook.office365.com", "993", false),
            (&self.imap_pg.preset_yahoo, "imap.mail.yahoo.com", "993", false),
            (&self.imap_pg.preset_proton, "127.0.0.1", "1143", true),
            (&self.imap_pg.preset_icloud, "imap.mail.me.com", "993", false),
            (&self.imap_pg.preset_fastmail, "imap.fastmail.com", "993", false),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                app.apply_imap_preset(host, port, true, insecure);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.imap_pg.btn_connect.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let msg = {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.execute_imap_connect();
                    to_crlf(st.imap_status.as_deref().unwrap_or(""))
                };
                let _ = app.imap_pg.status_edit.set_text(&msg);
                app.refresh_all_views();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.imap_pg.btn_sync.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                st.execute_imap_sync();
                let msg = to_crlf(st.imap_sync_status.as_deref().unwrap_or(""));
                app.refresh_status_bar(&st);
                drop(st);
                let _ = app.imap_pg.status_edit.set_text(&msg);
                Ok(())
            });
        }

        // Merge page
        {
            let app = self.clone();
            self.merge_pg.btn_add_file.on().bn_clicked(move || {
                if let Ok(paths) =
                    pick_open_files(app.wnd.hwnd(), "Add Source Mailbox File(s)", MAIL_OPEN_FILTERS, None)
                    && !paths.is_empty()
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    for p in paths {
                        let s = p.to_string_lossy().to_string();
                        if !st.merge_source_paths.contains(&s) {
                            st.merge_source_paths.push(s);
                        }
                    }
                    let txt = st.merge_source_paths.join("\r\n");
                    drop(st);
                    let _ = app.merge_pg.sources_edit.set_text(&txt);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_add_folder.on().bn_clicked(move || {
                if let Ok(Some(p)) = pick_folder(app.wnd.hwnd(), "Add Source Mailbox Directory", None) {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    let s = p.to_string_lossy().to_string();
                    if !st.merge_source_paths.contains(&s) {
                        st.merge_source_paths.push(s);
                    }
                    let txt = st.merge_source_paths.join("\r\n");
                    drop(st);
                    let _ = app.merge_pg.sources_edit.set_text(&txt);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_add_samples.on().bn_clicked(move || {
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                for cand in [
                    "samples/takeout/sample_google_takeout.zip",
                    "samples/maildir",
                    "samples/emlx/sample_apple_mail.emlx",
                    "samples/contacts/sample_contacts.vcf",
                    "samples/calendar/sample_calendar.ics",
                    "samples/mbox/sample_mailbox.mbox",
                ] {
                    if Path::new(cand).exists() && !st.merge_source_paths.iter().any(|x| x == cand) {
                        st.merge_source_paths.push(cand.to_string());
                    }
                }
                let txt = if st.merge_source_paths.is_empty() {
                    "(No ./samples directory found in current working directory)".to_string()
                } else {
                    st.merge_source_paths.join("\r\n")
                };
                drop(st);
                let _ = app.merge_pg.sources_edit.set_text(&txt);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_clear.on().bn_clicked(move || {
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .merge_source_paths
                    .clear();
                let _ = app.merge_pg.sources_edit.set_text("");
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_browse_dest.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let fmt = app.state.lock().unwrap_or_else(|e| e.into_inner()).merge_export_format;
                let picked = match fmt {
                    ExportFormat::Pst => pick_save_file(
                        app.wnd.hwnd(),
                        "Select Merged PST Target",
                        "merged_archive.pst",
                        "pst",
                        &[("Outlook PST (*.pst)", "*.pst"), ("All Files", "*.*")],
                    ),
                    ExportFormat::Mbox => pick_save_file(
                        app.wnd.hwnd(),
                        "Select Merged MBOX Target",
                        "merged_archive.mbox",
                        "mbox",
                        &[("MBOX (*.mbox)", "*.mbox"), ("All Files", "*.*")],
                    ),
                    ExportFormat::Eml => pick_folder(app.wnd.hwnd(), "Select Merged EML Directory", None),
                };
                if let Ok(Some(p)) = picked {
                    let s = p.to_string_lossy().to_string();
                    let _ = app.merge_pg.dest_edit.set_text(&s);
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).merge_dest_path = s;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_merge_wb.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let report = {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.execute_merge_to_workbench();
                    to_crlf(&format!(
                        "{}\n\n{}",
                        st.merge_status.as_deref().unwrap_or(""),
                        st.merge_report_text.as_deref().unwrap_or("")
                    ))
                };
                let _ = app.merge_pg.report_edit.set_text(&report);
                app.refresh_all_views();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.merge_pg.btn_merge_file.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                st.execute_merge_to_file();
                let report = to_crlf(&format!(
                    "{}\n\n{}",
                    st.merge_status.as_deref().unwrap_or(""),
                    st.merge_report_text.as_deref().unwrap_or("")
                ));
                app.refresh_status_bar(&st);
                drop(st);
                let _ = app.merge_pg.report_edit.set_text(&report);
                Ok(())
            });
        }

        // Forensics & Filter page
        {
            let app = self.clone();
            self.forensics_pg.btn_apply_filter.on().bn_clicked(move || {
                app.sync_controls_to_state();
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.forensics_pg.btn_reset_filter.on().bn_clicked(move || {
                let _ = app.forensics_pg.since_edit.set_text("");
                let _ = app.forensics_pg.until_edit.set_text("");
                let _ = app.forensics_pg.inc_folder_edit.set_text("");
                let _ = app.forensics_pg.exc_folder_edit.set_text("*Trash*;*Spam*");
                app.forensics_pg.chk_deleted.set_check(false);
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.filter_since.clear();
                    st.filter_until.clear();
                    st.filter_include_folder.clear();
                    st.filter_exclude_folder = "*Trash*;*Spam*".to_string();
                    st.filter_include_deleted = false;
                }
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.forensics_pg.btn_browse_csv.on().bn_clicked(move || {
                if let Ok(Some(p)) = pick_save_file(
                    app.wnd.hwnd(),
                    "Select Forensic Manifest CSV",
                    "forensic_manifest.csv",
                    "csv",
                    &[("CSV (*.csv)", "*.csv"), ("All Files", "*.*")],
                ) {
                    let s = p.to_string_lossy().to_string();
                    let _ = app.forensics_pg.manifest_edit.set_text(&s);
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).manifest_csv_path = s;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.forensics_pg.btn_stamp.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let txt = {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.execute_forensics_stamping();
                    to_crlf(st.forensics_result.as_deref().unwrap_or(""))
                };
                let _ = app.forensics_pg.result_edit.set_text(&txt);
                app.refresh_message_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.forensics_pg.btn_dry_run.on().bn_clicked(move || {
                let txt = to_crlf(
                    &app.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .compute_dry_run_summary(),
                );
                let _ = app.forensics_pg.result_edit.set_text(&txt);
                Ok(())
            });
        }

        // PST Validator page
        {
            let app = self.clone();
            self.val_pg.btn_browse.on().bn_clicked(move || {
                if let Ok(Some(p)) = pick_open_file(
                    app.wnd.hwnd(),
                    "Select PST or OST File",
                    &[("Outlook Storage Files", "*.pst;*.ost"), ("All Files", "*.*")],
                    None,
                ) {
                    let s = p.to_string_lossy().to_string();
                    let _ = app.val_pg.path_edit.set_text(&s);
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).validate_pst_path = s;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.val_pg.btn_validate.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                st.execute_validate_pst();
                let rep = to_crlf(st.validation_report.as_deref().unwrap_or(""));
                drop(st);
                let _ = app.val_pg.report_edit.set_text(&rep);
                Ok(())
            });
        }

        // Outlook & Office Diagnostics page (Tab 7 - guap-gui-win32 + guap-export)
        {
            let app = self.clone();
            self.outlook_pg.btn_browse.on().bn_clicked(move || {
                if let Ok(Some(p)) = pick_open_file(
                    app.wnd.hwnd(),
                    "Select Outlook/Office Artifact (.nk2, .dat, .pst, .ost, .msg, .oab, .vcf, hive)",
                    &[
                        (
                            "Outlook & Office Files",
                            "*.nk2;*.dat;*.pst;*.ost;*.msg;*.eml;*.mbox;*.oab;*.vcf",
                        ),
                        ("All Files", "*.*"),
                    ],
                    None,
                ) {
                    let s = p.to_string_lossy().to_string();
                    let _ = app.outlook_pg.source_edit.set_text(&s);
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).outlook_source_path = s;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.btn_scan.on().bn_clicked(move || {
                let tool_idx = app.outlook_pg.tool_combo.items().selected_index().unwrap_or(0) as usize;
                let src = app.outlook_pg.source_edit.text().unwrap_or_default();
                let res = app
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .load_outlook_tool(tool_idx, &src);
                match res {
                    Ok(_) => app.refresh_outlook_grid(true),
                    Err(err) => {
                        let _ = app.outlook_pg.detail_edit.set_text(&to_crlf(&format!("Error: {err}")));
                    }
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.filter_edit.on().en_change(move || {
                let txt = app.outlook_pg.filter_edit.text().unwrap_or_default();
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .outlook_grid
                    .set_filter(txt);
                app.refresh_outlook_grid(false);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.list.on().lvn_item_changed(move |p| {
                if p.uNewState.has(co::LVIS::SELECTED) && p.iItem >= 0 {
                    let detail = {
                        let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.outlook_grid.selected_row = Some(p.iItem as usize);
                        st.outlook_grid.format_inspector_crlf()
                    };
                    let _ = app.outlook_pg.detail_edit.set_text(&detail);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.list.on().lvn_column_click(move |p| {
                if p.iSubItem >= 0 {
                    app.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .outlook_grid
                        .toggle_sort(p.iSubItem as usize);
                    app.refresh_outlook_grid(false);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.btn_export.on().bn_clicked(move || {
                if let Ok(Some(p)) = pick_save_file(
                    app.wnd.hwnd(),
                    "Export Outlook/Office Grid",
                    "outlook_export.csv",
                    "csv",
                    &[
                        ("CSV Spreadsheet (*.csv)", "*.csv"),
                        ("JSON (*.json)", "*.json"),
                        ("Markdown (*.md)", "*.md"),
                    ],
                ) {
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("csv");
                    let fmt = guap_export::ExportFormat::parse(ext).unwrap_or(guap_export::ExportFormat::Csv);
                    let res = app
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .export_outlook_grid(&p, fmt);
                    match res {
                        Ok(msg) => {
                            let _ = app
                                .wnd
                                .hwnd()
                                .MessageBox(&msg, "Export Complete", co::MB::ICONINFORMATION);
                        }
                        Err(err) => {
                            let _ = app.wnd.hwnd().MessageBox(&err, "Export Failed", co::MB::ICONERROR);
                        }
                    }
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.outlook_pg.btn_mutate.on().bn_clicked(move || {
                let (tool_idx, src, selected_prog_id, selected_enabled) = {
                    let st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    let prog_id = if st.outlook_tool_idx == 4 {
                        st.outlook_grid
                            .selected_row
                            .map(|r| st.outlook_grid.cell_text(r, 2))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let enabled = if st.outlook_tool_idx == 4 {
                        st.outlook_grid
                            .selected_row
                            .map(|r| st.outlook_grid.cell_text(r, 8).eq_ignore_ascii_case("true"))
                            .unwrap_or(true)
                    } else {
                        true
                    };
                    (st.outlook_tool_idx, st.outlook_source_path.clone(), prog_id, enabled)
                };

                if tool_idx == 0 && !src.is_empty() {
                    let Ok(co::DLGID::YES) = app.wnd.hwnd().MessageBox(
                        &format!("Deduplicate and atomically save '{src}' (creating .bak)?"),
                        "Confirm Mutating NK2 Edit",
                        co::MB::YESNO | co::MB::ICONWARNING,
                    ) else {
                        return Ok(());
                    };
                    let p = Path::new(&src);
                    if let Ok(mut arc) = mail2rust_outlook::Nk2Archive::from_file(p) {
                        let removed = arc.dedup();
                        match arc.save_atomic(p, true) {
                            Ok(()) => {
                                let _ = app
                                    .state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .load_outlook_tool(0, &src);
                                app.refresh_outlook_grid(true);
                                let _ = app.wnd.hwnd().MessageBox(
                                    &format!("Deduplicated {removed} duplicate NK2 entry(ies) and saved atomically."),
                                    "NK2 Saved",
                                    co::MB::ICONINFORMATION,
                                );
                            }
                            Err(e) => {
                                let _ = app
                                    .wnd
                                    .hwnd()
                                    .MessageBox(&e.to_string(), "NK2 Error", co::MB::ICONERROR);
                            }
                        }
                    }
                } else if tool_idx == 4 && !selected_prog_id.is_empty() {
                    let target_enable = !selected_enabled;
                    let action_lbl = if target_enable { "ENABLE" } else { "DISABLE" };
                    let Ok(co::DLGID::YES) = app.wnd.hwnd().MessageBox(
                        &format!("{action_lbl} Office add-in '{selected_prog_id}' in live Windows Registry?"),
                        "Confirm Mutating Registry Toggle",
                        co::MB::YESNO | co::MB::ICONWARNING,
                    ) else {
                        return Ok(());
                    };
                    let backend = mail2rust_outlook::LiveWindowsRegistry;
                    match mail2rust_outlook::toggle_office_addin(
                        &backend,
                        &selected_prog_id,
                        None,
                        target_enable,
                        false,
                    ) {
                        Ok((reg_path, old_v, new_v)) => {
                            let _ = app
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .load_outlook_tool(4, &src);
                            app.refresh_outlook_grid(true);
                            let _ = app.wnd.hwnd().MessageBox(
                                &format!("Updated {reg_path}: LoadBehavior {old_v} -> {new_v}"),
                                "Add-in Updated",
                                co::MB::ICONINFORMATION,
                            );
                        }
                        Err(e) => {
                            let _ =
                                app.wnd
                                    .hwnd()
                                    .MessageBox(&e.to_string(), "Registry Toggle Failed", co::MB::ICONERROR);
                        }
                    }
                } else {
                    let _ = app.wnd.hwnd().MessageBox(
                        "Load an NK2 file (Tool 0) to deduplicate or select an Office Add-in (Tool 4) to toggle.",
                        "Outlook & Office",
                        co::MB::ICONINFORMATION,
                    );
                }
                Ok(())
            });
        }

        // Menu command dispatcher
        let wire_menu = |id: u16, handler: Box<dyn Fn(&Win32App)>| {
            let app = self.clone();
            self.wnd.on().wm_command_acc_menu(id, move || {
                handler(&app);
                Ok(())
            });
        };

        wire_menu(IDM_OPEN_FILE, Box::new(|app| app.open_mailbox_file_dialog()));
        wire_menu(IDM_OPEN_FOLDER, Box::new(|app| app.open_mailbox_folder_dialog()));
        wire_menu(
            IDM_LOAD_SAMPLE,
            Box::new(|app| {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).load_sample_data();
                app.refresh_all_views();
            }),
        );
        wire_menu(
            IDM_EXPORT_ALL,
            Box::new(|app| {
                app.export_pg.scope_combo.items().select(Some(0));
                app.state.lock().unwrap_or_else(|e| e.into_inner()).export_scope = ExportScope::All;
                app.select_tab_index(1);
            }),
        );
        wire_menu(
            IDM_EXPORT_FILTERED,
            Box::new(|app| {
                app.export_pg.scope_combo.items().select(Some(1));
                app.state.lock().unwrap_or_else(|e| e.into_inner()).export_scope = ExportScope::Filtered;
                app.select_tab_index(1);
            }),
        );
        wire_menu(
            IDM_EXPORT_SELECTED,
            Box::new(|app| {
                app.export_pg.scope_combo.items().select(Some(2));
                app.state.lock().unwrap_or_else(|e| e.into_inner()).export_scope = ExportScope::Selected;
                app.select_tab_index(1);
            }),
        );
        wire_menu(
            IDM_EXIT,
            Box::new(|app| {
                let _ = app.wnd.hwnd().DestroyWindow();
            }),
        );
        wire_menu(
            IDM_TOGGLE_ROW_SEL,
            Box::new(|app| {
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(id) = st.selected_message_id.clone()
                    && !st.selected_message_ids.remove(&id)
                {
                    st.selected_message_ids.insert(id);
                }
                drop(st);
                app.refresh_message_list();
            }),
        );
        wire_menu(
            IDM_SELECT_ALL,
            Box::new(|app| {
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .select_all_filtered();
                app.refresh_message_list();
            }),
        );
        wire_menu(
            IDM_INVERT_SEL,
            Box::new(|app| {
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .invert_selection_filtered();
                app.refresh_message_list();
            }),
        );
        wire_menu(
            IDM_CLEAR_SEL,
            Box::new(|app| {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).clear_selection();
                app.refresh_message_list();
            }),
        );
        for (cmd_id, ptab) in [
            (IDM_PREV_BODY, PreviewTab::Body),
            (IDM_PREV_HEADERS, PreviewTab::Headers),
            (IDM_PREV_MAPI, PreviewTab::Mapi),
            (IDM_PREV_FORENSICS, PreviewTab::Forensics),
        ] {
            wire_menu(
                cmd_id,
                Box::new(move |app| {
                    app.state.lock().unwrap_or_else(|e| e.into_inner()).preview_tab = ptab;
                    app.refresh_preview();
                }),
            );
        }
        wire_menu(
            IDM_REFRESH,
            Box::new(|app| {
                app.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .rebuild_folders_from_messages();
                app.refresh_all_views();
            }),
        );
        wire_menu(
            IDM_CLEAR_SEARCH,
            Box::new(|app| {
                let _ = app.wb_pg.search_edit.set_text("");
                app.state.lock().unwrap_or_else(|e| e.into_inner()).search_query.clear();
                app.refresh_message_list();
            }),
        );
        for tab_idx in 0..7u16 {
            wire_menu(
                IDM_TAB_BASE + tab_idx,
                Box::new(move |app| app.select_tab_index(u32::from(tab_idx))),
            );
        }
        wire_menu(
            IDM_CLEAR_DATA,
            Box::new(|app| {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).clear_data();
                app.refresh_all_views();
            }),
        );
        wire_menu(
            IDM_ABOUT,
            Box::new(|app| {
                let _ = app.wnd.hwnd().MessageBox(
                    &format!(
                        "Mail2Rust Studio v{} (Native Win32 / WinSafe)\n\n\
                         - 100% Pure Rust offline email & [MS-PST] engine\n\
                         - Zero Outlook / COM / Electron dependencies\n\
                         - Cross-platform alternative: mail2rust gui --iced\n\
                         - Apache License, Version 2.0",
                        env!("CARGO_PKG_VERSION")
                    ),
                    "About Mail2Rust Studio",
                    co::MB::ICONINFORMATION,
                );
            }),
        );
    }
}
