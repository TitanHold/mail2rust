#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod app;
mod message;
mod state;
mod views;

use app::Mail2RustApp;
use guap_gui_iced::run_iced_cockpit;
use guap_table::{GuapShellMode, TableProvidersWorkbenchHost, UiPolicyPosture};
use mail2rust_core::init_logging;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub path: Option<PathBuf>,
    pub sample: bool,
    pub pick: bool,
    pub cockpit: bool,
}

pub fn parse_launch_args_from<I>(args: I) -> LaunchArgs
where
    I: IntoIterator<Item = String>,
{
    let mut out = LaunchArgs::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--sample" => out.sample = true,
            "--pick" => out.pick = true,
            "--cockpit" => out.cockpit = true,
            "--path" => {
                if let Some(p) = iter.next() {
                    out.path = Some(PathBuf::from(p));
                }
            }
            "--help" | "-h" => {
                println!(
                    "mail2rust-iced [PATH] [--path DIR_OR_FILE] [--sample] [--pick] [--cockpit]\n\
                     Launch the cross-platform Iced 0.14 desktop studio for mail2rust (Linux, macOS, Windows)."
                );
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other if !other.starts_with('-') && out.path.is_none() => {
                out.path = Some(PathBuf::from(other));
            }
            _ => {}
        }
    }
    out
}

const APP_ICON_RGBA: &[u8] = include_bytes!("../assets/icon_32x32.rgba");

fn build_cockpit_host() -> TableProvidersWorkbenchHost {
    let empty_nk2 = mail2rust_outlook::Nk2Archive {
        meta_major: 0,
        meta_minor: 0,
        entries: Vec::new(),
        footer: Vec::new(),
    };
    TableProvidersWorkbenchHost::new(
        "mail2rust",
        "mail2rust — Pure-Rust Email & MS-PST Studio",
        UiPolicyPosture::DryRunOnly,
        vec![
            Arc::new(mail2rust_outlook::ContactsTableProvider::from_records(&[])),
            Arc::new(mail2rust_outlook::AttachTableProvider::from_records(&[])),
            Arc::new(mail2rust_outlook::StatsTableProvider::from_records(&[])),
            Arc::new(mail2rust_outlook::Nk2TableProvider::from_archive(&empty_nk2)),
            Arc::new(mail2rust_outlook::OfficeAddinsTableProvider::from_report(
                mail2rust_outlook::OfficeScanReport::default(),
            )),
        ],
    )
}

fn main() -> iced::Result {
    let _ = init_logging("warn", None);
    let launch = parse_launch_args_from(std::env::args().skip(1));
    if launch.cockpit {
        let host = build_cockpit_host();
        return run_iced_cockpit(
            host,
            GuapShellMode::StandaloneSuite,
            "mail2rust — Pure-Rust Email & MS-PST Studio",
        );
    }
    let icon = iced::window::icon::from_rgba(APP_ICON_RGBA.to_vec(), 32, 32).ok();

    iced::application(
        move || Mail2RustApp::new(launch.clone()),
        Mail2RustApp::update,
        Mail2RustApp::view,
    )
    .title(Mail2RustApp::title)
    .theme(Mail2RustApp::theme)
    .window(iced::window::Settings {
        size: iced::Size::new(1360.0, 820.0),
        min_size: Some(iced::Size::new(900.0, 540.0)),
        position: iced::window::Position::Centered,
        icon,
        ..Default::default()
    })
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_gui_iced::IcedCockpitApp;

    #[test]
    fn parses_launch_args_with_path_and_sample() {
        let parsed = parse_launch_args_from(
            ["/tmp/mailbox.mbox", "--sample", "--cockpit"]
                .into_iter()
                .map(str::to_string),
        );
        assert!(parsed.sample);
        assert!(parsed.cockpit);
        assert_eq!(parsed.path, Some(PathBuf::from("/tmp/mailbox.mbox")));
    }

    #[test]
    fn standalone_cockpit_initializes_with_contacts_provider_and_dry_run_posture() {
        let host = build_cockpit_host();
        assert_eq!(host.providers().len(), 5);
        let app = IcedCockpitApp::new(host, GuapShellMode::StandaloneSuite);
        assert!(!app.state().ai_drawer_open);
        assert_eq!(app.state().selected_suite, "mail2rust");
        assert_eq!(app.state().selected_tool, "mail2rust_outlook_contacts");
        assert_eq!(app.state().effective_policy(), UiPolicyPosture::DryRunOnly);
    }
}
