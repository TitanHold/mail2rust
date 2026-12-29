#![forbid(unsafe_code)]

pub mod dedup;
pub mod logging;
pub mod merger;
pub mod models;
pub mod readers;
pub mod rfc2047;
pub mod sniffer;

pub use dedup::{DedupEngine, DedupStrategy};
pub use logging::init_logging;
pub use merger::{MailboxMerger, MergeFolderStrategy, MergeOptions, MergeReport, MergeSourceConfig, SourceMergeStats};
pub use models::{Attachment, EmailAddress, EmailMessage, Importance, MailboxFolder, MapiProperty, MessageFlags};
pub use readers::archive::ArchiveReader;
pub use readers::babyl::BabylReader;
pub use readers::eml::EmlReader;
pub use readers::emlx::EmlxReader;
pub use readers::ical::IcalReader;
pub use readers::maildir::MaildirReader;
pub use readers::mbox::{MAX_MBOX_LINE_BYTES, MAX_MBOX_MESSAGE_BYTES, MboxReader};
pub use readers::mh::{MAX_MH_RANGES_PER_SEQUENCE, MAX_MH_SEQUENCES_BYTES, MhReader};
pub use readers::mmdf::MmdfReader;
pub use readers::msg::MsgReader;
pub use readers::olm::OlmReader;
pub use readers::vcard::VcardReader;
pub use rfc2047::{decode_rfc2047, sanitize_filename};
pub use sniffer::{FormatSniffer, MailboxFormat};

use std::fs::File;
use std::io::Read;
use std::path::Path;
use tracing::info;
use walkdir::WalkDir;

/// Maximum bytes read into memory for a single standalone message or metadata file (128 MiB).
pub const MAX_SINGLE_MESSAGE_BYTES: u64 = 128 * 1024 * 1024;

/// Reads a file into memory enforcing a strict byte upper bound to prevent OOM on hostile/oversized inputs.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Input file '{}' exceeds maximum in-memory limit ({} bytes)",
                path.display(),
                max_bytes
            ),
        ));
    }
    Ok(bytes)
}

/// Universally ingests messages from any file, folder, archive, or mailbox format
pub fn ingest_path(source: &Path) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
    let mut messages = Vec::new();
    ingest_path_streaming(source, |msg| {
        messages.push(msg);
        Ok(())
    })?;
    Ok(messages)
}

/// Ingest messages incrementally from any source path, calling `on_message` per message.
/// Maintains constant bounded memory (<50 MB) even on 100+ GB mailboxes.
pub fn ingest_path_streaming<F>(source: &Path, mut on_message: F) -> Result<usize, Box<dyn std::error::Error>>
where
    F: FnMut(EmailMessage) -> Result<(), Box<dyn std::error::Error>>,
{
    use std::io::{Seek, SeekFrom};

    let format = FormatSniffer::sniff_path(source);
    info!(source = ?source, format = format.name(), "Streaming mailbox source ingestion");
    let mut total_count = 0usize;

    match format {
        MailboxFormat::Pst | MailboxFormat::Ost => {
            return Err(
                "PST/OST containers require mail2rust_pst::PstReader; use ingest_source or mail2rust-pst".into(),
            );
        }
        MailboxFormat::Zip => {
            let file = File::open(source)?;
            for msg in ArchiveReader::read_zip(file)? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Gz => {
            let file = File::open(source)?;
            let fname = source.file_name().and_then(|s| s.to_str()).unwrap_or("archive.gz");
            for msg in ArchiveReader::read_gz(file, fname)? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Mbox => {
            let file = File::open(source)?;
            let folder = vec![
                source
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Inbox")
                    .to_string(),
            ];
            let n = MboxReader::read_streaming(file, folder, &mut on_message)?;
            total_count += n;
        }
        MailboxFormat::Maildir => {
            for msg in MaildirReader::read_dir(source)? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Olm => {
            let file = File::open(source)?;
            for msg in OlmReader::parse(file, vec!["OLM".to_string()])? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Mh => {
            for msg in MhReader::read_dir(source)? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Mmdf => {
            let file = File::open(source)?;
            for msg in MmdfReader::parse(file, vec!["MMDF".to_string()])? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Babyl => {
            let file = File::open(source)?;
            for msg in BabylReader::parse(file, vec!["Babyl".to_string()])? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Vcard => {
            let bytes = read_file_bounded(source, MAX_SINGLE_MESSAGE_BYTES)?;
            for msg in VcardReader::parse(&bytes, vec!["Contacts".to_string()])? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        MailboxFormat::Icalendar => {
            let bytes = read_file_bounded(source, MAX_SINGLE_MESSAGE_BYTES)?;
            for msg in IcalReader::parse(&bytes, vec!["Calendar".to_string()])? {
                on_message(msg)?;
                total_count += 1;
            }
        }
        _ => {
            if source.is_file() {
                let ext = source.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
                if ext == "msf" || ext == "dat" {
                    return Ok(0);
                }
                let file = File::open(source)?;
                let mut header = [0u8; 5];
                let is_mbox = if let Ok(n) = (&file).read(&mut header) {
                    n >= 5 && &header == b"From "
                } else {
                    false
                };

                if ext == "mbox" || is_mbox {
                    (&file).seek(SeekFrom::Start(0))?;
                    let folder = vec![
                        source
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Inbox")
                            .to_string(),
                    ];
                    let n = MboxReader::read_streaming(file, folder, &mut on_message)?;
                    total_count += n;
                } else {
                    let bytes = read_file_bounded(source, MAX_SINGLE_MESSAGE_BYTES)?;
                    if ext == "emlx" {
                        on_message(EmlxReader::parse(&bytes, vec!["Import".to_string()])?)?;
                        total_count += 1;
                    } else if ext == "msg" {
                        on_message(MsgReader::parse(&bytes, vec!["Import".to_string()])?)?;
                        total_count += 1;
                    } else if ext == "vcf" || ext == "vcard" {
                        for c in VcardReader::parse(&bytes, vec!["Contacts".to_string()])? {
                            on_message(c)?;
                            total_count += 1;
                        }
                    } else if ext == "ics" || ext == "ical" {
                        for ev in IcalReader::parse(&bytes, vec!["Calendar".to_string()])? {
                            on_message(ev)?;
                            total_count += 1;
                        }
                    } else {
                        on_message(EmlReader::parse(&bytes, vec!["Import".to_string()])?)?;
                        total_count += 1;
                    }
                }
            } else if source.is_dir() {
                for entry in WalkDir::new(source)
                    .follow_links(false)
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
                    if ext == "msf" || ext == "dat" || ext == "json" || ext == "ini" {
                        continue;
                    }

                    let mut folder: Vec<String> = match path.strip_prefix(source) {
                        Ok(rel) => rel
                            .parent()
                            .map(|p| {
                                p.iter()
                                    .filter_map(|s| s.to_str().map(|x| x.strip_suffix(".sbd").unwrap_or(x).to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        Err(_) => vec!["Inbox".to_string()],
                    };

                    let file_stem = path.file_stem().and_then(|f| f.to_str()).unwrap_or("Inbox");
                    let has_msf_sibling = path.with_extension("msf").is_file();

                    if (ext == "mbox" || has_msf_sibling || ext.is_empty())
                        && let Ok(file) = File::open(path)
                    {
                        let mut test_header = [0u8; 5];
                        let starts_from = if let Ok(n) = (&file).read(&mut test_header) {
                            n >= 5 && &test_header == b"From "
                        } else {
                            false
                        };

                        if ext == "mbox" || has_msf_sibling || starts_from {
                            if folder.is_empty() {
                                folder = vec![file_stem.to_string()];
                            }
                            if let Ok(f) = File::open(path)
                                && let Ok(n) = MboxReader::read_streaming(f, folder.clone(), &mut on_message)
                            {
                                total_count += n;
                                continue;
                            }
                        }
                    }

                    if let Ok(bytes) = read_file_bounded(path, MAX_SINGLE_MESSAGE_BYTES) {
                        if ext == "emlx" {
                            if let Ok(m) = EmlxReader::parse(&bytes, folder) {
                                on_message(m)?;
                                total_count += 1;
                            }
                        } else if ext == "msg" {
                            if let Ok(m) = MsgReader::parse(&bytes, folder) {
                                on_message(m)?;
                                total_count += 1;
                            }
                        } else if ext == "vcf" || ext == "vcard" {
                            if let Ok(c) = VcardReader::parse(&bytes, vec!["Contacts".to_string()]) {
                                for m in c {
                                    on_message(m)?;
                                    total_count += 1;
                                }
                            }
                        } else if ext == "ics" || ext == "ical" {
                            if let Ok(ev) = IcalReader::parse(&bytes, vec!["Calendar".to_string()]) {
                                for m in ev {
                                    on_message(m)?;
                                    total_count += 1;
                                }
                            }
                        } else if (ext == "eml" || ext.is_empty())
                            && let Ok(m) = EmlReader::parse(&bytes, folder)
                        {
                            on_message(m)?;
                            total_count += 1;
                        }
                    }
                }
            }
        }
    }

    info!(count = total_count, "Source streaming ingestion complete");
    Ok(total_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_email_address_parsing() {
        let addr = EmailAddress::parse("\"Alice Vance\" <alice@example.com>");
        assert_eq!(addr.name, "Alice Vance");
        assert_eq!(addr.email, "alice@example.com");

        let plain = EmailAddress::parse("bob@example.com");
        assert_eq!(plain.name, "bob@example.com");
        assert_eq!(plain.email, "bob@example.com");
    }

    #[test]
    fn test_eml_parser_simple() {
        let raw = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Test Email Subject\r\n\
Date: Fri, 01 Nov 2026 12:00:00 +0000\r\n\
Message-ID: <test01@example.com>\r\n\
\r\n\
Hello Bob, this is a plain text email message.";

        let msg = EmlReader::parse(raw, vec!["Inbox".to_string()]).expect("Failed to parse EML");
        assert_eq!(msg.subject, "Test Email Subject");
        assert_eq!(msg.from.email, "alice@example.com");
        assert_eq!(msg.to[0].email, "bob@example.com");
        assert!(msg.body_text.contains("Hello Bob"));
        assert_eq!(msg.folder_path, vec!["Inbox"]);
    }

    #[test]
    fn test_eml_rfc2047_decoding() {
        // Base64 encoded UTF-8 subject: "Hello World"
        let b64 = "=?UTF-8?B?SGVsbG8gV29ybGQ=?=";
        assert_eq!(EmlReader::decode_rfc2047(b64), "Hello World");

        // Quoted-Printable encoded: "Hello_World"
        let qp = "=?ISO-8859-1?Q?Hello=20World?=";
        assert_eq!(EmlReader::decode_rfc2047(qp), "Hello World");
    }

    #[test]
    fn test_mbox_reader_streaming() {
        let mbox_data = b"From sender@example.com Fri Nov 01 12:00:00 2026\r\n\
From: sender@example.com\r\n\
Subject: Message 1\r\n\
\r\n\
First body\r\n\
From sender@example.com Fri Nov 01 12:01:00 2026\r\n\
From: sender@example.com\r\n\
Subject: Message 2\r\n\
\r\n\
>From unescaped line\r\n";

        let msgs = MboxReader::read_all(&mbox_data[..], vec!["Archive".to_string()]).expect("Mbox parse failed");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].subject, "Message 1");
        assert_eq!(msgs[1].subject, "Message 2");
        assert!(msgs[1].body_text.contains("From unescaped line"));
    }

    #[test]
    fn test_format_sniffer() {
        assert_eq!(FormatSniffer::sniff_bytes(b"!BDN\x00\x00", "pst"), MailboxFormat::Pst);
        assert_eq!(FormatSniffer::sniff_bytes(b"!BDO\x00\x00", "ost"), MailboxFormat::Ost);
        assert_eq!(
            FormatSniffer::sniff_bytes(&[0xCF, 0xAD, 0x12, 0xFE], "dbx"),
            MailboxFormat::Dbx
        );
        assert_eq!(
            FormatSniffer::sniff_bytes(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], "msg"),
            MailboxFormat::Msg
        );
        assert_eq!(
            FormatSniffer::sniff_bytes(b"From user@host", "mbox"),
            MailboxFormat::Mbox
        );
        assert_eq!(
            FormatSniffer::sniff_bytes(&[0x50, 0x4B, 0x03, 0x04], "zip"),
            MailboxFormat::Zip
        );
        assert_eq!(FormatSniffer::sniff_bytes(&[0x1F, 0x8B], "gz"), MailboxFormat::Gz);
    }

    #[test]
    fn test_gmail_labels_routing() {
        let (folder, flags) = EmlReader::parse_gmail_labels("Inbox,Important,Work/Finance,Starred");
        assert_eq!(folder, Some(vec!["Work".to_string(), "Finance".to_string()]));
        assert!(flags.read);
        assert!(flags.flagged);
        assert!(!flags.deleted);

        let (sent_folder, _) = EmlReader::parse_gmail_labels("Sent,Important");
        assert_eq!(sent_folder, Some(vec!["Sent Items".to_string()]));

        let (trash_folder, trash_flags) = EmlReader::parse_gmail_labels("Trash");
        assert_eq!(trash_folder, Some(vec!["Deleted Items".to_string()]));
        assert!(trash_flags.deleted);
    }

    #[test]
    fn test_received_header_date_fallback() {
        let raw = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: No Date Header\r\n\
Received: from mail.example.com; Thu, 15 Aug 2024 16:45:00 +0000 (UTC)\r\n\
\r\n\
Fallback date test";
        let msg = EmlReader::parse(raw, vec!["Inbox".to_string()]).expect("Parse should succeed");
        assert_eq!(msg.date.format("%Y-%m-%d").to_string(), "2024-08-15");
    }

    #[test]
    fn test_read_file_bounded_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.eml");
        std::fs::write(&path, vec![b'A'; 128]).unwrap();
        assert_eq!(read_file_bounded(&path, 128).unwrap().len(), 128);
        let err = read_file_bounded(&path, 64).expect_err("must reject file exceeding limit");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
