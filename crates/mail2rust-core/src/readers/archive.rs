use crate::models::EmailMessage;
use crate::readers::eml::EmlReader;
use crate::readers::emlx::EmlxReader;
use crate::readers::mbox::MboxReader;
use crate::readers::msg::MsgReader;
use crate::readers::olm::OlmReader;
use flate2::read::GzDecoder;
use std::io::{self, Cursor, Read, Seek};
use tracing::{debug, info};
use zip::ZipArchive;

/// Maximum decompressed bytes permitted for a single archive entry or gzip stream (64 MiB).
pub const MAX_ARCHIVE_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum cumulative decompressed bytes permitted across an entire archive (1 GiB).
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

pub struct ArchiveReader;

fn read_bounded_entry<R: Read>(
    reader: &mut R,
    entry_name: &str,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    total_bytes_read: &mut u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let remaining = max_total_bytes.saturating_sub(*total_bytes_read);
    let entry_cap = max_entry_bytes.min(remaining);
    let mut data = Vec::new();
    reader
        .by_ref()
        .take(entry_cap.saturating_add(1))
        .read_to_end(&mut data)?;

    if data.len() as u64 > max_entry_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Archive entry '{}' exceeds maximum decompressed entry size ({} bytes)",
                entry_name, max_entry_bytes
            ),
        )
        .into());
    }

    *total_bytes_read = total_bytes_read.saturating_add(data.len() as u64);
    if *total_bytes_read > max_total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Archive exceeds maximum cumulative decompressed size ({} bytes)",
                max_total_bytes
            ),
        )
        .into());
    }

    Ok(data)
}

fn is_decompression_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let msg = err.to_string();
    msg.contains("exceeds maximum decompressed") || msg.contains("exceeds maximum cumulative decompressed")
}

impl ArchiveReader {
    /// Read emails directly from a ZIP archive (e.g. Google Takeout .zip, or compressed mailbox trees)
    pub fn read_zip<R: Read + Seek>(reader: R) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        Self::read_zip_with_limits(reader, MAX_ARCHIVE_ENTRY_BYTES, MAX_ARCHIVE_TOTAL_BYTES)
    }

    /// Read emails from a ZIP archive enforcing explicit per-entry and cumulative decompressed byte limits.
    pub fn read_zip_with_limits<R: Read + Seek>(
        reader: R,
        max_entry_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        let mut archive = ZipArchive::new(reader)?;
        let mut messages = Vec::new();
        let mut total_bytes_read: u64 = 0;
        info!(entries = archive.len(), "Reading emails from ZIP archive");

        for i in 0..archive.len() {
            let mut file = archive.by_index(i)?;
            if file.is_dir() {
                continue;
            }

            let entry_name = file.name()?.into_owned();
            let lower_name = entry_name.to_lowercase();

            // Extract folder path from ZIP path
            let folder_parts: Vec<String> = entry_name
                .split('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            let folder_hierarchy = if folder_parts.len() > 1 {
                folder_parts[..folder_parts.len() - 1].to_vec()
            } else {
                vec!["Archive".to_string()]
            };

            if lower_name.ends_with(".mbox") {
                debug!(entry = %entry_name, "Found MBOX inside ZIP");
                let data = read_bounded_entry(
                    &mut file,
                    &entry_name,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                )?;
                let cursor = Cursor::new(data);
                let mut mbox_msgs = MboxReader::read_all(cursor, folder_hierarchy)?;
                messages.append(&mut mbox_msgs);
            } else if lower_name.ends_with(".eml") {
                let data = read_bounded_entry(
                    &mut file,
                    &entry_name,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                )?;
                if let Ok(msg) = EmlReader::parse(&data, folder_hierarchy) {
                    messages.push(msg);
                }
            } else if lower_name.ends_with(".emlx") {
                let data = read_bounded_entry(
                    &mut file,
                    &entry_name,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                )?;
                if let Ok(msg) = EmlxReader::parse(&data, folder_hierarchy) {
                    messages.push(msg);
                }
            } else if lower_name.ends_with(".msg") {
                let data = read_bounded_entry(
                    &mut file,
                    &entry_name,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                )?;
                if let Ok(msg) = MsgReader::parse(&data, folder_hierarchy) {
                    messages.push(msg);
                }
            } else if lower_name.ends_with(".olm") {
                let data = read_bounded_entry(
                    &mut file,
                    &entry_name,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                )?;
                let cursor = Cursor::new(data);
                match OlmReader::parse_with_budget(
                    cursor,
                    folder_hierarchy,
                    max_entry_bytes,
                    max_total_bytes,
                    &mut total_bytes_read,
                ) {
                    Ok(mut olm_msgs) => messages.append(&mut olm_msgs),
                    Err(err) => {
                        if is_decompression_limit_error(err.as_ref()) {
                            return Err(err);
                        }
                    }
                }
            }
        }

        info!(count = messages.len(), "Completed ZIP archive extraction");
        Ok(messages)
    }

    /// Read emails directly from a GZ-compressed stream (e.g. .mbox.gz or .eml.gz)
    pub fn read_gz<R: Read>(reader: R, original_name: &str) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        Self::read_gz_with_limits(reader, original_name, MAX_ARCHIVE_ENTRY_BYTES)
    }

    /// Read emails from a GZ-compressed stream enforcing an explicit decompressed byte limit.
    pub fn read_gz_with_limits<R: Read>(
        reader: R,
        original_name: &str,
        max_bytes: u64,
    ) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        let mut decoder = GzDecoder::new(reader);
        let mut decompressed = Vec::new();
        decoder
            .by_ref()
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut decompressed)?;

        if decompressed.len() as u64 > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Gzip stream '{}' exceeds maximum decompressed entry size ({} bytes)",
                    original_name, max_bytes
                ),
            )
            .into());
        }

        let folder = vec![
            original_name
                .trim_end_matches(".gz")
                .trim_end_matches(".mbox")
                .to_string(),
        ];
        if original_name.to_lowercase().ends_with(".mbox.gz")
            || decompressed.starts_with(b"From ")
            || original_name.to_lowercase().ends_with(".mbox")
        {
            let cursor = Cursor::new(decompressed);
            MboxReader::read_all(cursor, folder)
        } else {
            let msg = EmlReader::parse(&decompressed, folder)?;
            Ok(vec![msg])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, options).expect("start_file");
                writer.write_all(data).expect("write_all");
            }
            writer.finish().expect("finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn test_archive_zip_rejects_oversized_entry_bomb() {
        let mut bomb_eml = b"From: a@example.com\r\nSubject: Bomb\r\n\r\n".to_vec();
        bomb_eml.extend(std::iter::repeat_n(b'A', 8192));
        let archive = build_zip(&[("Inbox/bomb.eml", &bomb_eml)]);

        let err = ArchiveReader::read_zip_with_limits(Cursor::new(archive), 2048, 65_536)
            .expect_err("oversized ZIP entry must be rejected");
        assert!(
            err.to_string().contains("exceeds maximum decompressed entry size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_archive_zip_rejects_cumulative_bomb() {
        let mut part = b"From: a@example.com\r\nSubject: Part\r\n\r\n".to_vec();
        part.extend(std::iter::repeat_n(b'B', 2000));
        let archive = build_zip(&[("Inbox/1.eml", &part), ("Inbox/2.eml", &part), ("Inbox/3.eml", &part)]);

        let err = ArchiveReader::read_zip_with_limits(Cursor::new(archive), 4096, 4500)
            .expect_err("cumulative ZIP bomb must be rejected");
        assert!(
            err.to_string().contains("exceeds maximum cumulative decompressed size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_archive_zip_propagates_nested_olm_limit_error() {
        let mut big_xml = b"<email><OP:messageSubject>Nested OLM Bomb</OP:messageSubject><OP:messageBody>".to_vec();
        big_xml.extend(std::iter::repeat_n(b'X', 8192));
        big_xml.extend_from_slice(b"</OP:messageBody></email>");

        let inner_olm = build_zip(&[("com.microsoft.__Messages/Inbox/message_0001.xml", &big_xml)]);
        // Outer ZIP entry is small (compressed OLM < 1 KiB), but nested OLM expands > 2 KiB limit
        let outer_zip = build_zip(&[("Backup/nested.olm", &inner_olm)]);

        let err = ArchiveReader::read_zip_with_limits(Cursor::new(outer_zip), 2048, 65_536)
            .expect_err("nested OLM decompression limit error must propagate out of read_zip");
        assert!(
            err.to_string().contains("exceeds maximum decompressed entry size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_archive_gz_rejects_oversized_decompression_bomb() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"From: a@example.com\r\nSubject: GzBomb\r\n\r\n")
            .unwrap();
        encoder.write_all(&vec![b'Z'; 8192]).unwrap();
        let gz_bytes = encoder.finish().unwrap();

        let err = ArchiveReader::read_gz_with_limits(Cursor::new(gz_bytes), "bomb.eml.gz", 2048)
            .expect_err("oversized gzip stream must be rejected");
        assert!(
            err.to_string().contains("exceeds maximum decompressed entry size"),
            "unexpected error: {err}"
        );
    }
}
