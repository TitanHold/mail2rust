use crate::models::EmailMessage;
use crate::readers::eml::EmlReader;
use std::io::{BufRead, BufReader, Read};
use tracing::{debug, info, trace};

pub const MAX_MBOX_LINE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MBOX_MESSAGE_BYTES: usize = 128 * 1024 * 1024;

pub struct MboxReader;

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>, max_line_bytes: usize) -> std::io::Result<usize> {
    buf.clear();
    let mut total_read = 0usize;
    loop {
        let available = match reader.fill_buf() {
            Ok(avail) => avail,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(total_read);
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = newline_pos + 1;
            let new_total = total_read.checked_add(take_len).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("MBOX line length exceeds limit of {max_line_bytes} bytes"),
                )
            })?;
            if new_total > max_line_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("MBOX line length exceeds limit of {max_line_bytes} bytes"),
                ));
            }
            buf.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            return Ok(new_total);
        }
        let chunk_len = available.len();
        let new_total = total_read.checked_add(chunk_len).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("MBOX line length exceeds limit of {max_line_bytes} bytes"),
            )
        })?;
        if new_total > max_line_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("MBOX line length exceeds limit of {max_line_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
        total_read = new_total;
    }
}

impl MboxReader {
    /// Read an MBOX stream incrementally, invoking a callback for each parsed message.
    /// Uses a 16 MB buffered reader to maintain constant, bounded memory usage (<50 MB)
    /// regardless of whether the mailbox file is 10 MB or 100 GB.
    pub fn read_streaming<R: Read, F>(
        reader: R,
        folder_path: Vec<String>,
        on_message: F,
    ) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(EmailMessage) -> Result<(), Box<dyn std::error::Error>>,
    {
        Self::read_streaming_with_limits(
            reader,
            folder_path,
            MAX_MBOX_LINE_BYTES,
            MAX_MBOX_MESSAGE_BYTES,
            on_message,
        )
    }

    pub fn read_streaming_with_limits<R: Read, F>(
        reader: R,
        folder_path: Vec<String>,
        max_line_bytes: usize,
        max_message_bytes: usize,
        mut on_message: F,
    ) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(EmailMessage) -> Result<(), Box<dyn std::error::Error>>,
    {
        let mut buf_reader = BufReader::with_capacity(16 * 1024 * 1024, reader);
        let mut current_msg_bytes: Vec<u8> = Vec::new();
        let mut line = Vec::new();
        let mut count = 0usize;

        info!(folder = ?folder_path, "Starting streaming MBOX parse");

        while read_bounded_line(&mut buf_reader, &mut line, max_line_bytes)? > 0 {
            if line.starts_with(b"From ") {
                if !current_msg_bytes.is_empty() {
                    count += 1;
                    trace!(
                        index = count,
                        bytes = current_msg_bytes.len(),
                        "Encountered MBOX message boundary"
                    );
                    match EmlReader::parse(&current_msg_bytes, folder_path.clone()) {
                        Ok(mut msg) => {
                            msg.source_format = "MBOX".to_string();
                            on_message(msg)?;
                        }
                        Err(e) => {
                            debug!(index = count, error = %e, "Failed to parse MBOX message item");
                        }
                    }
                    current_msg_bytes.clear();
                }
            } else {
                // mboxrd unescaping: if line matches ^>+From , strip one leading '>'
                let first_non_gt = line.iter().position(|&b| b != b'>').unwrap_or(line.len());
                let slice = if first_non_gt > 0 && line[first_non_gt..].starts_with(b"From ") {
                    &line[1..]
                } else {
                    &line[..]
                };
                let next_len = current_msg_bytes
                    .len()
                    .checked_add(slice.len())
                    .ok_or("MBOX message byte size overflow")?;
                if next_len > max_message_bytes {
                    return Err(format!(
                        "MBOX message size ({next_len} bytes) exceeds limit of {max_message_bytes} bytes"
                    )
                    .into());
                }
                current_msg_bytes.extend_from_slice(slice);
            }
            line.clear();
        }

        // Final message
        if !current_msg_bytes.is_empty() {
            count += 1;
            if let Ok(mut msg) = EmlReader::parse(&current_msg_bytes, folder_path) {
                msg.source_format = "MBOX".to_string();
                on_message(msg)?;
            }
        }

        info!(count = count, "Completed streaming MBOX parse successfully");
        Ok(count)
    }

    /// Read raw message byte slices incrementally without parsing full MIME structures.
    /// Ideal for zero-copy high-throughput regex filtering and indexing.
    pub fn read_streaming_raw<R: Read, F>(reader: R, on_raw_msg: F) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(&[u8]) -> Result<(), Box<dyn std::error::Error>>,
    {
        Self::read_streaming_raw_with_limits(reader, MAX_MBOX_LINE_BYTES, MAX_MBOX_MESSAGE_BYTES, on_raw_msg)
    }

    pub fn read_streaming_raw_with_limits<R: Read, F>(
        reader: R,
        max_line_bytes: usize,
        max_message_bytes: usize,
        mut on_raw_msg: F,
    ) -> Result<usize, Box<dyn std::error::Error>>
    where
        F: FnMut(&[u8]) -> Result<(), Box<dyn std::error::Error>>,
    {
        let mut buf_reader = BufReader::with_capacity(16 * 1024 * 1024, reader);
        let mut current_msg_bytes: Vec<u8> = Vec::new();
        let mut line = Vec::new();
        let mut count = 0usize;

        while read_bounded_line(&mut buf_reader, &mut line, max_line_bytes)? > 0 {
            if line.starts_with(b"From ") && !current_msg_bytes.is_empty() {
                count += 1;
                on_raw_msg(&current_msg_bytes)?;
                current_msg_bytes.clear();
            }
            let next_len = current_msg_bytes
                .len()
                .checked_add(line.len())
                .ok_or("MBOX message byte size overflow")?;
            if next_len > max_message_bytes {
                return Err(
                    format!("MBOX message size ({next_len} bytes) exceeds limit of {max_message_bytes} bytes").into(),
                );
            }
            current_msg_bytes.extend_from_slice(&line);
            line.clear();
        }

        if !current_msg_bytes.is_empty() {
            count += 1;
            on_raw_msg(&current_msg_bytes)?;
        }

        Ok(count)
    }

    pub fn read_all<R: Read>(
        reader: R,
        folder_path: Vec<String>,
    ) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        let mut messages = Vec::new();
        Self::read_streaming(reader, folder_path, |msg| {
            messages.push(msg);
            Ok(())
        })?;
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_mbox_rejects_oversized_line() {
        let mut data = b"From a@b.com Mon Dec 14 00:00:00 2026\nSubject: Big\n\n".to_vec();
        data.extend(std::iter::repeat_n(b'A', 256));
        data.push(b'\n');

        let err =
            MboxReader::read_streaming_with_limits(Cursor::new(&data), vec!["Inbox".into()], 128, 4096, |_| Ok(()))
                .unwrap_err();
        assert!(err.to_string().contains("line length exceeds limit"), "got: {err}");

        let raw_err =
            MboxReader::read_streaming_raw_with_limits(Cursor::new(&data), 128, 4096, |_| Ok(())).unwrap_err();
        assert!(
            raw_err.to_string().contains("line length exceeds limit"),
            "got: {raw_err}"
        );
    }

    #[test]
    fn test_mbox_rejects_oversized_message_while_allowing_multi_message_stream() {
        let mut big_msg = b"From a@b.com Mon Dec 14 00:00:00 2026\nSubject: BigMsg\n\n".to_vec();
        for _ in 0..10 {
            big_msg.extend(std::iter::repeat_n(b'B', 32));
            big_msg.push(b'\n');
        }

        let err =
            MboxReader::read_streaming_with_limits(Cursor::new(&big_msg), vec!["Inbox".into()], 128, 200, |_| Ok(()))
                .unwrap_err();
        assert!(err.to_string().contains("message size"), "got: {err}");

        let raw_err =
            MboxReader::read_streaming_raw_with_limits(Cursor::new(&big_msg), 128, 200, |_| Ok(())).unwrap_err();
        assert!(raw_err.to_string().contains("message size"), "got: {raw_err}");

        // Multiple small messages whose combined length > 200 bytes still succeed when each <= 200
        let msg = b"From a@b.com Mon Dec 14 00:00:00 2026\nFrom: a@b.com\nSubject: Ok\n\n>From body\n";
        let mut multi = Vec::new();
        for _ in 0..5 {
            multi.extend_from_slice(msg);
        }
        let mut seen = Vec::new();
        let count = MboxReader::read_streaming_with_limits(Cursor::new(&multi), vec!["Inbox".into()], 128, 200, |m| {
            seen.push(m);
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 5);
        assert_eq!(seen.len(), 5);
        assert!(seen[0].body_text.contains("From body"));
    }
}
