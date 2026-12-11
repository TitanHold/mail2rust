use crate::LaunchArgs;
use crate::win32_dialogs::{copy_to_clipboard, pick_folder, pick_open_file, pick_open_files, pick_save_file};
use crate::win32_state::{ExportFormat, ExportScope, PreviewTab, SortColumn, Win32State, format_size};
use mail2rust_core::EmailMessage;
use mail2rust_pst::PstEncryption;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use winsafe::{self as w, co, gui, msg, prelude::*};

// Menu command IDs
const IDM_OPEN_FILE: u16 = 4001;
const IDM_OPEN_FOLDER: u16 = 4002;
const IDM_LOAD_SAMPLE: u16 = 4003;
const IDM_EXPORT_ALL: u16 = 4004;
const IDM_EXPORT_FILTERED: u16 = 4005;
const IDM_EXPORT_SELECTED: u16 = 4006;
const IDM_EXIT: u16 = 4007;

const IDM_SELECT_ALL: u16 = 4010;
const IDM_INVERT_SEL: u16 = 4011;
const IDM_CLEAR_SEL: u16 = 4012;
const IDM_TOGGLE_ROW_SEL: u16 = 4013;

const IDM_PREV_BODY: u16 = 4020;
const IDM_PREV_HEADERS: u16 = 4021;
const IDM_PREV_MAPI: u16 = 4022;
const IDM_PREV_FORENSICS: u16 = 4023;
const IDM_REFRESH: u16 = 4024;
const IDM_CLEAR_SEARCH: u16 = 4025;

const IDM_TAB_BASE: u16 = 4030;
const IDM_CLEAR_DATA: u16 = 4049;
const IDM_ABOUT: u16 = 4050;

const MAIL_OPEN_FILTERS: &[(&str, &str)] = &[
    (
        "All Supported Mail Files",
        "*.pst;*.ost;*.mbox;*.mbx;*.eml;*.emlx;*.msg;*.olm;*.zip;*.gz;*.bz2;*.xz;*.tar;*.tgz",
    ),
    ("Outlook PST / OST", "*.pst;*.ost"),
    ("MBOX Mailbox", "*.mbox;*.mbx"),
    ("Email Messages", "*.eml;*.emlx;*.msg"),
    ("All Files", "*.*"),
];

fn to_crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn lbl(parent: &(impl GuiParent + 'static), text: &str, x: i32, y: i32, w_dp: i32) -> gui::Label {
    gui::Label::new(
        parent,
        gui::LabelOpts {
            text,
            position: gui::dpi(x, y),
            size: gui::dpi(w_dp, 18),
            ..Default::default()
        },
    )
}

fn edit(
    parent: &(impl GuiParent + 'static),
    x: i32,
    y: i32,
    w_dp: i32,
    h_dp: i32,
    resize: (gui::Horz, gui::Vert),
) -> gui::Edit {
    gui::Edit::new(
        parent,
        gui::EditOpts {
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            resize_behavior: resize,
            ..Default::default()
        },
    )
}

fn edit_pass(parent: &(impl GuiParent + 'static), x: i32, y: i32, w_dp: i32, h_dp: i32) -> gui::Edit {
    gui::Edit::new(
        parent,
        gui::EditOpts {
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            control_style: co::ES::PASSWORD | co::ES::AUTOHSCROLL,
            ..Default::default()
        },
    )
}

fn chk(parent: &(impl GuiParent + 'static), text: &str, x: i32, y: i32) -> gui::CheckBox {
    gui::CheckBox::new(
        parent,
        gui::CheckBoxOpts {
            text,
            position: gui::dpi(x, y),
            ..Default::default()
        },
    )
}

fn btn(
    parent: &(impl GuiParent + 'static),
    text: &str,
    x: i32,
    y: i32,
    w_dp: i32,
    h_dp: i32,
    resize: (gui::Horz, gui::Vert),
) -> gui::Button {
    gui::Button::new(
        parent,
        gui::ButtonOpts {
            text,
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            resize_behavior: resize,
            ..Default::default()
        },
    )
}

fn combo(parent: &(impl GuiParent + 'static), x: i32, y: i32, w_dp: i32, items: &[&str]) -> gui::ComboBox {
    gui::ComboBox::new(
        parent,
        gui::ComboBoxOpts {
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            items,
            selected_item: (!items.is_empty()).then_some(0),
            ..Default::default()
        },
    )
}

fn tab_page(parent: &(impl GuiParent + 'static)) -> gui::TabPage {
    gui::TabPage::new(
        parent,
        gui::TabPageOpts {
            class_bg_brush: gui::Brush::Color(co::COLOR::BTNFACE),
            ..Default::default()
        },
    )
}

fn move_ctrl(ctrl: &impl GuiWindow, x: i32, y: i32, w: i32, h: i32) {
    if *ctrl.hwnd() != w::HWND::NULL {
        let _ = ctrl.hwnd().SetWindowPos(
            w::HwndPlace::None,
            w::POINT::with(x, y),
            w::SIZE::with(w.max(10), h.max(10)),
            co::SWP::NOZORDER,
        );
    }
}

fn make_list(
    parent: &(impl GuiParent + 'static),
    x: i32,
    y: i32,
    w_dp: i32,
    h_dp: i32,
    cols: &[(&str, i32)],
    sort_hdr: bool,
) -> gui::ListView {
    let style = if sort_hdr {
        co::LVS::REPORT | co::LVS::SHOWSELALWAYS
    } else {
        co::LVS::REPORT | co::LVS::NOSORTHEADER | co::LVS::SHOWSELALWAYS
    };
    let scaled_cols: Vec<(&str, i32)> = cols.iter().map(|(t, w)| (*t, gui::dpi_x(*w))).collect();
    gui::ListView::new(
        parent,
        gui::ListViewOpts {
            position: gui::dpi(x, y),
            size: gui::dpi(w_dp, h_dp),
            control_style: style,
            columns: &scaled_cols,
            ..Default::default()
        },
    )
}

fn readonly_multiline(parent: &(impl GuiParent + 'static), x: i32, y: i32, w_dp: i32, h_dp: i32) -> gui::Edit {
    gui::Edit::new(
        parent,
        gui::EditOpts {
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            control_style: co::ES::MULTILINE | co::ES::READONLY | co::ES::AUTOVSCROLL | co::ES::AUTOHSCROLL,
            window_style: co::WS::CHILD | co::WS::TABSTOP | co::WS::VISIBLE | co::WS::VSCROLL | co::WS::HSCROLL,
            ..Default::default()
        },
    )
}

#[derive(Clone)]
struct WorkbenchPage {
    page: gui::TabPage,
    folder_combo: gui::ComboBox,
    search_edit: gui::Edit,
    btn_clear_search: gui::Button,
    btn_prev_body: gui::Button,
    btn_prev_hdr: gui::Button,
    btn_prev_mapi: gui::Button,
    btn_prev_for: gui::Button,
    btn_copy_preview: gui::Button,
    btn_toggle_sel: gui::Button,
    list: gui::ListView,
    preview_edit: gui::Edit,
}

impl WorkbenchPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Folder:", 10, 12, 46);
        let folder_combo = combo(&page, 58, 9, 175, &["All Mail"]);
        lbl(&page, "Find:", 242, 12, 34);
        let search_edit = edit(&page, 278, 9, 180, 22, (gui::Horz::None, gui::Vert::None));
        let btn_clear_search = btn(&page, "Clear", 464, 8, 52, 24, (gui::Horz::None, gui::Vert::None));

        let btn_prev_body = btn(&page, "Body", 530, 8, 52, 24, (gui::Horz::None, gui::Vert::None));
        let btn_prev_hdr = btn(&page, "Headers", 585, 8, 64, 24, (gui::Horz::None, gui::Vert::None));
        let btn_prev_mapi = btn(&page, "MAPI", 652, 8, 52, 24, (gui::Horz::None, gui::Vert::None));
        let btn_prev_for = btn(&page, "Forensics", 707, 8, 72, 24, (gui::Horz::None, gui::Vert::None));
        let btn_toggle_sel = btn(&page, "Mark Row", 785, 8, 74, 24, (gui::Horz::None, gui::Vert::None));
        let btn_copy_preview = btn(&page, "Copy", 864, 8, 56, 24, (gui::Horz::None, gui::Vert::None));

        let list = make_list(
            &page,
            10,
            38,
            610,
            490,
            &[
                ("Bates / ID", 118),
                ("!", 28),
                ("Flags", 68),
                ("From", 150),
                ("Subject", 230),
                ("Received (UTC)", 130),
                ("Size", 70),
            ],
            true,
        );
        let preview_edit = readonly_multiline(&page, 628, 38, 430, 490);

        {
            let list = list.clone();
            let preview_edit = preview_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let gap = gui::dpi_x(8);
                let top = gui::dpi_y(38);
                let body_h = (h - top - gui::dpi_y(8)).max(gui::dpi_y(120));
                let insp_w = ((w - 2 * pad) * 38 / 100).clamp(gui::dpi_x(280), gui::dpi_x(520));
                let list_w = (w - 2 * pad - gap - insp_w).max(gui::dpi_x(280));
                move_ctrl(&list, pad, top, list_w, body_h);
                move_ctrl(&preview_edit, pad + list_w + gap, top, insp_w, body_h);
                Ok(())
            });
        }

        Self {
            page,
            folder_combo,
            search_edit,
            btn_clear_search,
            btn_prev_body,
            btn_prev_hdr,
            btn_prev_mapi,
            btn_prev_for,
            btn_copy_preview,
            btn_toggle_sel,
            list,
            preview_edit,
        }
    }
}

#[derive(Clone)]
struct ExportPage {
    page: gui::TabPage,
    scope_combo: gui::ComboBox,
    format_combo: gui::ComboBox,
    dest_edit: gui::Edit,
    btn_browse_dest: gui::Button,
    root_edit: gui::Edit,
    max_gb_edit: gui::Edit,
    chk_cluster_threads: gui::CheckBox,
    enc_combo: gui::ComboBox,
    pwd_edit: gui::Edit,
    btn_export: gui::Button,
    btn_auto_split: gui::Button,
    status_edit: gui::Edit,
}

impl ExportPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Export Scope:", 12, 16, 110);
        let scope_combo = combo(
            &page,
            130,
            12,
            230,
            &["All Messages", "Current Filtered View", "Marked / Selected Items"],
        );

        lbl(&page, "Target Format:", 385, 16, 100);
        let format_combo = combo(
            &page,
            490,
            12,
            230,
            &[
                "Microsoft Outlook (.pst)",
                "Standard MBOX (.mbox)",
                "RFC 5322 EML Tree Directory",
            ],
        );

        lbl(&page, "Destination:", 12, 48, 110);
        let dest_edit = edit(&page, 130, 44, 480, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse_dest = btn(&page, "Browse...", 618, 43, 86, 24, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "PST Root Folder:", 12, 80, 110);
        let root_edit = edit(&page, 130, 76, 220, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Volume Limit (GB):", 385, 80, 115);
        let max_gb_edit = edit(&page, 506, 76, 70, 22, (gui::Horz::None, gui::Vert::None));

        let chk_cluster_threads = chk(
            &page,
            "Preserve email conversation threads across split volumes",
            130,
            110,
        );

        lbl(&page, "PST Encryption:", 12, 142, 110);
        let enc_combo = combo(
            &page,
            130,
            138,
            220,
            &["Compressible (Permute)", "High Encryption (Cyclic)", "None"],
        );

        lbl(&page, "PST Password:", 385, 142, 100);
        let pwd_edit = edit_pass(&page, 490, 138, 210, 22);

        let btn_export = btn(
            &page,
            "Export Container",
            130,
            174,
            150,
            26,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_auto_split = btn(
            &page,
            "Compute Auto-Split Volumes",
            290,
            174,
            190,
            26,
            (gui::Horz::None, gui::Vert::None),
        );

        lbl(&page, "Export && Split Log:", 12, 212, 160);
        let status_edit = readonly_multiline(&page, 12, 234, 920, 260);

        {
            let status_edit = status_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let pad = gui::dpi_x(12);
                let w = (p.client_area.cx - 2 * pad).max(gui::dpi_x(260));
                let y = gui::dpi_y(234);
                let h = (p.client_area.cy - y - gui::dpi_y(10)).max(gui::dpi_y(100));
                move_ctrl(&status_edit, pad, y, w, h);
                Ok(())
            });
        }

        Self {
            page,
            scope_combo,
            format_combo,
            dest_edit,
            btn_browse_dest,
            root_edit,
            max_gb_edit,
            chk_cluster_threads,
            enc_combo,
            pwd_edit,
            btn_export,
            btn_auto_split,
            status_edit,
        }
    }
}

#[derive(Clone)]
struct ImapPage {
    page: gui::TabPage,
    preset_gmail: gui::Button,
    preset_outlook: gui::Button,
    preset_yahoo: gui::Button,
    preset_proton: gui::Button,
    preset_icloud: gui::Button,
    preset_fastmail: gui::Button,
    host_edit: gui::Edit,
    port_edit: gui::Edit,
    auth_combo: gui::ComboBox,
    user_edit: gui::Edit,
    pass_edit: gui::Edit,
    oauth_edit: gui::Edit,
    chk_tls: gui::CheckBox,
    chk_insecure: gui::CheckBox,
    folders_edit: gui::Edit,
    max_edit: gui::Edit,
    btn_connect: gui::Button,

    sync_src_host: gui::Edit,
    sync_src_port: gui::Edit,
    sync_src_user: gui::Edit,
    sync_src_auth_combo: gui::ComboBox,
    sync_src_pass: gui::Edit,
    sync_src_oauth: gui::Edit,
    sync_src_chk_tls: gui::CheckBox,
    sync_dst_host: gui::Edit,
    sync_dst_port: gui::Edit,
    sync_dst_user: gui::Edit,
    sync_dst_auth_combo: gui::ComboBox,
    sync_dst_pass: gui::Edit,
    sync_dst_oauth: gui::Edit,
    sync_dst_chk_tls: gui::CheckBox,
    sync_chk_insecure: gui::CheckBox,
    sync_folders: gui::Edit,
    sync_prefix: gui::Edit,
    sync_chk_flags: gui::CheckBox,
    sync_chk_dates: gui::CheckBox,
    sync_chk_dry_run: gui::CheckBox,
    btn_sync: gui::Button,
    status_edit: gui::Edit,
}

impl ImapPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Presets:", 12, 14, 58);
        let preset_gmail = btn(&page, "Gmail", 74, 10, 60, 22, (gui::Horz::None, gui::Vert::None));
        let preset_outlook = btn(&page, "Outlook", 138, 10, 68, 22, (gui::Horz::None, gui::Vert::None));
        let preset_yahoo = btn(&page, "Yahoo", 210, 10, 60, 22, (gui::Horz::None, gui::Vert::None));
        let preset_proton = btn(
            &page,
            "Proton Bridge",
            274,
            10,
            96,
            22,
            (gui::Horz::None, gui::Vert::None),
        );
        let preset_icloud = btn(&page, "iCloud", 374, 10, 60, 22, (gui::Horz::None, gui::Vert::None));
        let preset_fastmail = btn(&page, "Fastmail", 438, 10, 68, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "IMAP Host:", 12, 42, 74);
        let host_edit = edit(&page, 90, 38, 210, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Port:", 310, 42, 36);
        let port_edit = edit(&page, 348, 38, 56, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Auth:", 416, 42, 40);
        let auth_combo = combo(&page, 458, 38, 150, &["password", "xoauth2", "oauthbearer"]);

        lbl(&page, "Username:", 12, 70, 74);
        let user_edit = edit(&page, 90, 66, 210, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Password:", 310, 70, 64);
        let pass_edit = edit_pass(&page, 376, 66, 160, 22);
        lbl(&page, "Token:", 546, 70, 46);
        let oauth_edit = edit_pass(&page, 594, 66, 170, 22);

        let chk_tls = chk(&page, "Use SSL/TLS", 90, 96);
        let chk_insecure = chk(&page, "Accept Self-Signed Certs", 200, 96);
        lbl(&page, "Folders:", 380, 98, 52);
        let folders_edit = edit(&page, 434, 94, 150, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Max:", 592, 98, 32);
        let max_edit = edit(&page, 626, 94, 60, 22, (gui::Horz::None, gui::Vert::None));
        let btn_connect = btn(
            &page,
            "Connect && Ingest",
            700,
            93,
            140,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        lbl(&page, "Server-to-Server IMAP Sync (Zero Disk):", 12, 134, 280);
        let sync_chk_insecure = chk(&page, "Accept Self-Signed Certs (Sync)", 310, 132);

        lbl(&page, "Src Host:", 12, 160, 60);
        let sync_src_host = edit(&page, 74, 156, 140, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Port:", 220, 160, 32);
        let sync_src_port = edit(&page, 254, 156, 44, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "User:", 304, 160, 34);
        let sync_src_user = edit(&page, 340, 156, 120, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Auth:", 466, 160, 34);
        let sync_src_auth_combo = combo(&page, 502, 156, 96, &["password", "xoauth2", "oauthbearer"]);
        lbl(&page, "Pass:", 604, 160, 34);
        let sync_src_pass = edit_pass(&page, 640, 156, 100, 22);
        lbl(&page, "Tok:", 746, 160, 28);
        let sync_src_oauth = edit_pass(&page, 776, 156, 100, 22);
        let sync_src_chk_tls = chk(&page, "Src TLS", 884, 158);

        lbl(&page, "Dst Host:", 12, 188, 60);
        let sync_dst_host = edit(&page, 74, 184, 140, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Port:", 220, 188, 32);
        let sync_dst_port = edit(&page, 254, 184, 44, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "User:", 304, 188, 34);
        let sync_dst_user = edit(&page, 340, 184, 120, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Auth:", 466, 188, 34);
        let sync_dst_auth_combo = combo(&page, 502, 184, 96, &["password", "xoauth2", "oauthbearer"]);
        lbl(&page, "Pass:", 604, 188, 34);
        let sync_dst_pass = edit_pass(&page, 640, 184, 100, 22);
        lbl(&page, "Tok:", 746, 188, 28);
        let sync_dst_oauth = edit_pass(&page, 776, 184, 100, 22);
        let sync_dst_chk_tls = chk(&page, "Dst TLS", 884, 186);

        lbl(&page, "Folders:", 12, 218, 56);
        let sync_folders = edit(&page, 72, 214, 160, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Prefix:", 240, 218, 44);
        let sync_prefix = edit(&page, 286, 214, 110, 22, (gui::Horz::None, gui::Vert::None));
        let sync_chk_flags = chk(&page, "Preserve Flags", 404, 216);
        let sync_chk_dates = chk(&page, "Preserve Dates", 516, 216);
        let sync_chk_dry_run = chk(&page, "Dry Run", 630, 216);
        let btn_sync = btn(
            &page,
            "Start IMAP Sync",
            714,
            213,
            126,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        let status_edit = readonly_multiline(&page, 12, 248, 920, 240);

        {
            let status_edit = status_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let pad = gui::dpi_x(12);
                let w = (p.client_area.cx - 2 * pad).max(gui::dpi_x(260));
                let y = gui::dpi_y(248);
                let h = (p.client_area.cy - y - gui::dpi_y(10)).max(gui::dpi_y(90));
                move_ctrl(&status_edit, pad, y, w, h);
                Ok(())
            });
        }

        Self {
            page,
            preset_gmail,
            preset_outlook,
            preset_yahoo,
            preset_proton,
            preset_icloud,
            preset_fastmail,
            host_edit,
            port_edit,
            auth_combo,
            user_edit,
            pass_edit,
            oauth_edit,
            chk_tls,
            chk_insecure,
            folders_edit,
            max_edit,
            btn_connect,
            sync_src_host,
            sync_src_port,
            sync_src_user,
            sync_src_auth_combo,
            sync_src_pass,
            sync_src_oauth,
            sync_src_chk_tls,
            sync_dst_host,
            sync_dst_port,
            sync_dst_user,
            sync_dst_auth_combo,
            sync_dst_pass,
            sync_dst_oauth,
            sync_dst_chk_tls,
            sync_chk_insecure,
            sync_folders,
            sync_prefix,
            sync_chk_flags,
            sync_chk_dates,
            sync_chk_dry_run,
            btn_sync,
            status_edit,
        }
    }
}

#[derive(Clone)]
struct MergePage {
    page: gui::TabPage,
    btn_add_file: gui::Button,
    btn_add_folder: gui::Button,
    btn_add_samples: gui::Button,
    btn_clear: gui::Button,
    sources_edit: gui::Edit,
    folder_strat_combo: gui::ComboBox,
    dedup_combo: gui::ComboBox,
    format_combo: gui::ComboBox,
    chk_sort: gui::CheckBox,
    dest_edit: gui::Edit,
    btn_browse_dest: gui::Button,
    btn_merge_wb: gui::Button,
    btn_merge_file: gui::Button,
    report_edit: gui::Edit,
}

impl MergePage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Source Mailboxes:", 12, 14, 120);
        let btn_add_file = btn(
            &page,
            "Add File...",
            138,
            10,
            88,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_add_folder = btn(
            &page,
            "Add Folder...",
            232,
            10,
            96,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_add_samples = btn(
            &page,
            "Add Samples",
            334,
            10,
            96,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_clear = btn(&page, "Clear", 436, 10, 62, 24, (gui::Horz::None, gui::Vert::None));

        let sources_edit = readonly_multiline(&page, 12, 40, 920, 110);

        lbl(&page, "Folders:", 12, 162, 54);
        let folder_strat_combo = combo(&page, 70, 158, 140, &["combine", "prefix", "flatten"]);
        lbl(&page, "Dedup:", 220, 162, 46);
        let dedup_combo = combo(&page, 270, 158, 130, &["message-id", "sha256", "content", "none"]);
        lbl(&page, "Output:", 410, 162, 50);
        let format_combo = combo(&page, 464, 158, 130, &["Outlook PST", "MBOX", "EML Tree"]);
        let chk_sort = chk(&page, "Sort UTC", 604, 160);

        lbl(&page, "Destination:", 12, 194, 80);
        let dest_edit = edit(&page, 96, 190, 320, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse_dest = btn(&page, "Browse...", 422, 189, 80, 24, (gui::Horz::None, gui::Vert::None));
        let btn_merge_wb = btn(
            &page,
            "Merge into Workbench",
            514,
            189,
            150,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_merge_file = btn(
            &page,
            "Merge && Export",
            670,
            189,
            124,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        let report_edit = readonly_multiline(&page, 12, 224, 920, 260);

        {
            let sources_edit = sources_edit.clone();
            let report_edit = report_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let pad = gui::dpi_x(12);
                let w = (p.client_area.cx - 2 * pad).max(gui::dpi_x(260));
                move_ctrl(&sources_edit, pad, gui::dpi_y(40), w, gui::dpi_y(110));
                let ry = gui::dpi_y(224);
                let rh = (p.client_area.cy - ry - gui::dpi_y(10)).max(gui::dpi_y(100));
                move_ctrl(&report_edit, pad, ry, w, rh);
                Ok(())
            });
        }

        Self {
            page,
            btn_add_file,
            btn_add_folder,
            btn_add_samples,
            btn_clear,
            sources_edit,
            folder_strat_combo,
            dedup_combo,
            format_combo,
            chk_sort,
            dest_edit,
            btn_browse_dest,
            btn_merge_wb,
            btn_merge_file,
            report_edit,
        }
    }
}

#[derive(Clone)]
struct ForensicsPage {
    page: gui::TabPage,
    since_edit: gui::Edit,
    until_edit: gui::Edit,
    inc_folder_edit: gui::Edit,
    exc_folder_edit: gui::Edit,
    chk_deleted: gui::CheckBox,
    btn_apply_filter: gui::Button,
    btn_reset_filter: gui::Button,

    case_edit: gui::Edit,
    examiner_edit: gui::Edit,
    bates_prefix_edit: gui::Edit,
    bates_start_edit: gui::Edit,
    manifest_edit: gui::Edit,
    btn_browse_csv: gui::Button,
    btn_stamp: gui::Button,
    btn_dry_run: gui::Button,
    result_edit: gui::Edit,
}

impl ForensicsPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Since Date:", 12, 16, 76);
        let since_edit = edit(&page, 92, 12, 140, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Until Date:", 244, 16, 72);
        let until_edit = edit(&page, 320, 12, 140, 22, (gui::Horz::None, gui::Vert::None));
        let chk_deleted = chk(&page, "Include Deleted", 472, 14);
        let btn_apply_filter = btn(
            &page,
            "Apply Filters",
            600,
            11,
            96,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_reset_filter = btn(&page, "Reset", 702, 11, 64, 24, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Include Globs:", 12, 48, 92);
        let inc_folder_edit = edit(&page, 108, 44, 190, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Exclude Globs:", 314, 48, 92);
        let exc_folder_edit = edit(&page, 410, 44, 220, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Case Number:", 12, 84, 92);
        let case_edit = edit(&page, 108, 80, 190, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Examiner:", 314, 84, 68);
        let examiner_edit = edit(&page, 386, 80, 190, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Bates Prefix:", 12, 116, 92);
        let bates_prefix_edit = edit(&page, 108, 112, 110, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Start #:", 234, 116, 54);
        let bates_start_edit = edit(&page, 292, 112, 90, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Manifest CSV:", 12, 148, 92);
        let manifest_edit = edit(&page, 108, 144, 390, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse_csv = btn(&page, "Browse...", 504, 143, 82, 24, (gui::Horz::None, gui::Vert::None));

        let btn_stamp = btn(
            &page,
            "Execute Bates Stamping && Audit",
            108,
            178,
            220,
            26,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_dry_run = btn(
            &page,
            "Pre-Flight Dry-Run Inventory",
            338,
            178,
            200,
            26,
            (gui::Horz::None, gui::Vert::None),
        );

        let result_edit = readonly_multiline(&page, 12, 216, 920, 270);

        {
            let result_edit = result_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let pad = gui::dpi_x(12);
                let w = (p.client_area.cx - 2 * pad).max(gui::dpi_x(260));
                let y = gui::dpi_y(216);
                let h = (p.client_area.cy - y - gui::dpi_y(10)).max(gui::dpi_y(100));
                move_ctrl(&result_edit, pad, y, w, h);
                Ok(())
            });
        }

        Self {
            page,
            since_edit,
            until_edit,
            inc_folder_edit,
            exc_folder_edit,
            chk_deleted,
            btn_apply_filter,
            btn_reset_filter,
            case_edit,
            examiner_edit,
            bates_prefix_edit,
            bates_start_edit,
            manifest_edit,
            btn_browse_csv,
            btn_stamp,
            btn_dry_run,
            result_edit,
        }
    }
}

#[derive(Clone)]
struct ValidatorPage {
    page: gui::TabPage,
    path_edit: gui::Edit,
    btn_browse: gui::Button,
    pwd_edit: gui::Edit,
    btn_validate: gui::Button,
    report_edit: gui::Edit,
}

impl ValidatorPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "PST / OST File:", 12, 16, 100);
        let path_edit = edit(&page, 116, 12, 460, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse = btn(&page, "Browse...", 584, 11, 84, 24, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "PST Password:", 12, 48, 100);
        let pwd_edit = edit_pass(&page, 116, 44, 220, 22);
        let btn_validate = btn(
            &page,
            "Validate [MS-PST] Container",
            350,
            43,
            210,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        let report_edit = readonly_multiline(&page, 12, 82, 920, 400);

        {
            let report_edit = report_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let pad = gui::dpi_x(12);
                let w = (p.client_area.cx - 2 * pad).max(gui::dpi_x(260));
                let y = gui::dpi_y(82);
                let h = (p.client_area.cy - y - gui::dpi_y(10)).max(gui::dpi_y(100));
                move_ctrl(&report_edit, pad, y, w, h);
                Ok(())
            });
        }

        Self {
            page,
            path_edit,
            btn_browse,
            pwd_edit,
            btn_validate,
            report_edit,
        }
    }
}

#[derive(Clone)]
struct OutlookPage {
    page: gui::TabPage,
    tool_combo: gui::ComboBox,
    source_edit: gui::Edit,
    btn_browse: gui::Button,
    btn_scan: gui::Button,
    filter_edit: gui::Edit,
    btn_export: gui::Button,
    btn_mutate: gui::Button,
    list: gui::ListView,
    detail_edit: gui::Edit,
}

impl OutlookPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Tool:", 10, 12, 36);
        let tool_combo = combo(
            &page,
            48,
            9,
            230,
            &[
                "AutoComplete (.nk2 / Stream_Autocomplete)",
                "Attachments (PST/OST/MSG/EML)",
                "Correspondent Stats (PST/OST/MSG)",
                "Address Book & Contacts (OAB/VCF)",
                "Office/Outlook Add-ins (Registry/regf)",
            ],
        );

        lbl(&page, "Source / Hive:", 286, 12, 86);
        let source_edit = edit(&page, 374, 9, 250, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse = btn(&page, "Browse...", 628, 8, 72, 24, (gui::Horz::None, gui::Vert::None));
        let btn_scan = btn(&page, "Scan / Load", 704, 8, 84, 24, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Filter:", 10, 42, 40);
        let filter_edit = edit(&page, 54, 39, 280, 22, (gui::Horz::None, gui::Vert::None));
        let btn_export = btn(
            &page,
            "Export CSV...",
            342,
            38,
            96,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_mutate = btn(
            &page,
            "Dedup NK2 / Toggle Add-in...",
            444,
            38,
            180,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        let list = make_list(
            &page,
            10,
            68,
            640,
            460,
            &[("Column", 180), ("Value", 240), ("Info", 180)],
            true,
        );
        let detail_edit = readonly_multiline(&page, 658, 68, 400, 460);

        {
            let list = list.clone();
            let detail_edit = detail_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let gap = gui::dpi_x(8);
                let top = gui::dpi_y(68);
                let body_h = (h - top - gui::dpi_y(8)).max(gui::dpi_y(120));
                let insp_w = ((w - 2 * pad) * 35 / 100).clamp(gui::dpi_x(260), gui::dpi_x(480));
                let list_w = (w - 2 * pad - gap - insp_w).max(gui::dpi_x(280));
                move_ctrl(&list, pad, top, list_w, body_h);
                move_ctrl(&detail_edit, pad + list_w + gap, top, insp_w, body_h);
                Ok(())
            });
        }

        Self {
            page,
            tool_combo,
            source_edit,
            btn_browse,
            btn_scan,
            filter_edit,
            btn_export,
            btn_mutate,
            list,
            detail_edit,
        }
    }
}

#[derive(Clone)]
struct Win32App {
    wnd: gui::WindowMain,
    path_edit: gui::Edit,
    btn_open_file: gui::Button,
    btn_open_folder: gui::Button,
    btn_ingest: gui::Button,
    btn_sample: gui::Button,
    btn_go_export: gui::Button,

    tab: gui::Tab,
    tab_pages: Vec<gui::TabPage>,
    wb_pg: WorkbenchPage,
    export_pg: ExportPage,
    imap_pg: ImapPage,
    merge_pg: MergePage,
    forensics_pg: ForensicsPage,
    val_pg: ValidatorPage,
    outlook_pg: OutlookPage,

    status_bar: gui::StatusBar,
    state: Arc<Mutex<Win32State>>,
    displayed_ids: Arc<Mutex<Vec<String>>>,
    suppress_sync: Arc<AtomicBool>,
    launch: Arc<Mutex<Option<LaunchArgs>>>,
}

fn build_main_menu() -> w::SysResult<w::HMENU> {
    let menu = w::HMENU::CreateMenu()?;

    let file_m = w::HMENU::CreatePopupMenu()?;
    file_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_OPEN_FILE,
            text: "Open Mailbox File...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_OPEN_FOLDER,
            text: "Open Mailbox Directory...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_LOAD_SAMPLE,
            text: "Load Sample Evaluation Data",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_ALL,
            text: "Export All Messages...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_FILTERED,
            text: "Export Filtered Messages...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_SELECTED,
            text: "Export Selected Items...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXIT,
            text: "Exit",
        },
    ])?;

    let action_m = w::HMENU::CreatePopupMenu()?;
    action_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_ROW_SEL,
            text: "Toggle Selected Row Check",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_SELECT_ALL,
            text: "Select All Visible Messages",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_INVERT_SEL,
            text: "Invert Selection",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_CLEAR_SEL,
            text: "Clear Selection",
        },
    ])?;

    let view_m = w::HMENU::CreatePopupMenu()?;
    view_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_PREV_BODY,
            text: "Preview: Message Body",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_PREV_HEADERS,
            text: "Preview: RFC 5322 Headers",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_PREV_MAPI,
            text: "Preview: MAPI Properties",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_PREV_FORENSICS,
            text: "Preview: Forensics && Hashes",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_REFRESH,
            text: "Refresh Folders && List",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_CLEAR_SEARCH,
            text: "Clear Search Filter",
        },
    ])?;

    let tools_m = w::HMENU::CreatePopupMenu()?;
    tools_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE,
            text: "Mailbox Workbench",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 1,
            text: "Export && Auto-Split",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 2,
            text: "Live IMAP && Sync",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 3,
            text: "Multi-Format Merger",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 4,
            text: "eDiscovery Forensics",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 5,
            text: "PST Validator",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 6,
            text: "Outlook && Office",
        },
    ])?;

    let help_m = w::HMENU::CreatePopupMenu()?;
    help_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_CLEAR_DATA,
            text: "Clear Loaded Messages",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_ABOUT,
            text: "About Mail2Rust Win32...",
        },
    ])?;

    menu.append_item(&[
        w::MenuItem::Submenu {
            submenu: &file_m,
            text: "&File",
        },
        w::MenuItem::Submenu {
            submenu: &action_m,
            text: "&Action",
        },
        w::MenuItem::Submenu {
            submenu: &view_m,
            text: "&View",
        },
        w::MenuItem::Submenu {
            submenu: &tools_m,
            text: "&Tools",
        },
        w::MenuItem::Submenu {
            submenu: &help_m,
            text: "&Help",
        },
    ])?;
    Ok(menu)
}

pub fn run(launch: LaunchArgs) -> anyhow::Result<()> {
    let hmenu = build_main_menu().map_err(|e| anyhow::anyhow!("Menu creation failed: {e}"))?;
    let state = Arc::new(Mutex::new(Win32State::default()));

    let wnd = gui::WindowMain::new(gui::WindowMainOpts {
        title: "Mail2Rust Studio (Native Win32)",
        size: gui::dpi(1140, 720),
        style: co::WS::CAPTION
            | co::WS::SYSMENU
            | co::WS::CLIPCHILDREN
            | co::WS::BORDER
            | co::WS::VISIBLE
            | co::WS::SIZEBOX
            | co::WS::MINIMIZEBOX
            | co::WS::MAXIMIZEBOX,
        class_icon: gui::Icon::Id(101),
        class_bg_brush: gui::Brush::Color(co::COLOR::BTNFACE),
        menu: hmenu,
        ..Default::default()
    });

    lbl(&wnd, "Source:", 10, 12, 50);
    let path_edit = edit(&wnd, 64, 9, 450, 22, (gui::Horz::Resize, gui::Vert::None));
    let btn_open_file = btn(
        &wnd,
        "Open File...",
        520,
        8,
        86,
        24,
        (gui::Horz::Repos, gui::Vert::None),
    );
    let btn_open_folder = btn(
        &wnd,
        "Open Folder...",
        610,
        8,
        96,
        24,
        (gui::Horz::Repos, gui::Vert::None),
    );
    let btn_ingest = btn(
        &wnd,
        "Load / Refresh",
        710,
        8,
        102,
        24,
        (gui::Horz::Repos, gui::Vert::None),
    );
    let btn_sample = btn(&wnd, "Sample Data", 816, 8, 92, 24, (gui::Horz::Repos, gui::Vert::None));
    let btn_go_export = btn(&wnd, "Export...", 914, 8, 76, 24, (gui::Horz::Repos, gui::Vert::None));

    let wb_pg = WorkbenchPage::new(&wnd);
    let export_pg = ExportPage::new(&wnd);
    let imap_pg = ImapPage::new(&wnd);
    let merge_pg = MergePage::new(&wnd);
    let forensics_pg = ForensicsPage::new(&wnd);
    let val_pg = ValidatorPage::new(&wnd);
    let outlook_pg = OutlookPage::new(&wnd);

    let tab_pages = vec![
        wb_pg.page.clone(),
        export_pg.page.clone(),
        imap_pg.page.clone(),
        merge_pg.page.clone(),
        forensics_pg.page.clone(),
        val_pg.page.clone(),
        outlook_pg.page.clone(),
    ];

    let tab = gui::Tab::new(
        &wnd,
        gui::TabOpts {
            position: gui::dpi(10, 40),
            size: gui::dpi(1120, 640),
            resize_behavior: (gui::Horz::Resize, gui::Vert::Resize),
            pages: &[
                ("Mailbox Workbench", wb_pg.page.clone()),
                ("Export && Auto-Split", export_pg.page.clone()),
                ("Live IMAP && Sync", imap_pg.page.clone()),
                ("Multi-Format Merger", merge_pg.page.clone()),
                ("eDiscovery Forensics", forensics_pg.page.clone()),
                ("PST Validator", val_pg.page.clone()),
                ("Outlook && Office", outlook_pg.page.clone()),
            ],
            ..Default::default()
        },
    );

    let status_bar = gui::StatusBar::new(
        &wnd,
        &[
            gui::SbPart::Proportional(2),
            gui::SbPart::Fixed(gui::dpi_x(165)),
            gui::SbPart::Fixed(gui::dpi_x(180)),
            gui::SbPart::Fixed(gui::dpi_x(210)),
        ],
    );

    let app = Win32App {
        wnd,
        path_edit,
        btn_open_file,
        btn_open_folder,
        btn_ingest,
        btn_sample,
        btn_go_export,
        tab,
        tab_pages,
        wb_pg,
        export_pg,
        imap_pg,
        merge_pg,
        forensics_pg,
        val_pg,
        outlook_pg,
        status_bar,
        state,
        displayed_ids: Arc::new(Mutex::new(Vec::new())),
        suppress_sync: Arc::new(AtomicBool::new(false)),
        launch: Arc::new(Mutex::new(Some(launch))),
    };

    app.register_events();
    app.wnd
        .run_main(None)
        .map_err(|e| anyhow::anyhow!("Win32 message loop error: {e}"))?;
    Ok(())
}

#[path = "win32_actions.rs"]
mod win32_actions;
