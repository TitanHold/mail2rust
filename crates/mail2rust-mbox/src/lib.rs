#![forbid(unsafe_code)]

use flate2::Compression;
use flate2::write::GzEncoder;
use mail2rust_core::EmailMessage;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use tracing::{debug, info};

pub struct MboxWriter<W: Write> {
    writer: W,
    count: usize,
}

impl<W: Write> MboxWriter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer, count: 0 }
    }

    fn sanitize_envelope_sender(raw: &str) -> String {
        let cleaned = raw
            .trim()
            .split(|c: char| c.is_control() || c.is_whitespace())
            .next()
            .unwrap_or("");
        if cleaned.is_empty() {
            "MAILER-DAEMON@mail2rust.local".to_string()
        } else {
            cleaned.to_string()
        }
    }

    fn sanitize_header_value(raw: &str) -> String {
        raw.chars()
            .map(|c| if matches!(c, '\r' | '\n' | '\0') { ' ' } else { c })
            .collect()
    }

    pub fn write_message(&mut self, msg: &EmailMessage) -> io::Result<()> {
        let sender = Self::sanitize_envelope_sender(&msg.from.email);

        let asctime = msg.date.format("%a %b %d %H:%M:%S %Y").to_string();
        writeln!(self.writer, "From {} {}", sender, asctime)?;

        if !msg.raw_mime.is_empty() {
            Self::write_escaped_bytes(&mut self.writer, &msg.raw_mime)?;
        } else {
            writeln!(
                self.writer,
                "From: {} <{}>",
                Self::sanitize_header_value(&msg.from.name),
                Self::sanitize_header_value(&msg.from.email)
            )?;
            for to in &msg.to {
                writeln!(
                    self.writer,
                    "To: {} <{}>",
                    Self::sanitize_header_value(&to.name),
                    Self::sanitize_header_value(&to.email)
                )?;
            }
            writeln!(self.writer, "Subject: {}", Self::sanitize_header_value(&msg.subject))?;
            writeln!(self.writer, "Date: {}", msg.date.to_rfc2822())?;
            writeln!(
                self.writer,
                "Message-ID: {}",
                Self::sanitize_header_value(&msg.message_id)
            )?;

            // Status headers
            let mut status = String::new();
            if msg.flags.read {
                status.push('R');
                status.push('O');
            }
            if !status.is_empty() {
                writeln!(self.writer, "Status: {}", status)?;
            }
            if msg.flags.flagged {
                writeln!(self.writer, "X-Status: F")?;
            }

            writeln!(self.writer, "Content-Type: text/plain; charset=utf-8")?;
            writeln!(self.writer)?;
            Self::write_escaped_bytes(&mut self.writer, msg.body_text.as_bytes())?;
        }

        writeln!(self.writer)?;
        self.count += 1;
        debug!(count = self.count, id = %msg.id, "Wrote message to MBOX");
        Ok(())
    }

    fn write_escaped_bytes<O: Write>(out: &mut O, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        for line in bytes.split_inclusive(|&b| b == b'\n') {
            // mboxrd escaping: prepend '>' to every line matching ^>*From
            let first_non_gt = line.iter().position(|&b| b != b'>').unwrap_or(line.len());
            if line[first_non_gt..].starts_with(b"From ") {
                out.write_all(b">")?;
            }
            out.write_all(line)?;
        }
        if !bytes.ends_with(b"\n") {
            out.write_all(b"\n")?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub struct MboxFileExporter;

impl MboxFileExporter {
    pub fn export_to_file(messages: &[EmailMessage], file_path: &Path, compress_gzip: bool) -> io::Result<usize> {
        Self::export_to_file_options(messages, file_path, compress_gzip, false)
    }

    pub fn export_to_file_options(
        messages: &[EmailMessage],
        file_path: &Path,
        compress_gzip: bool,
        append: bool,
    ) -> io::Result<usize> {
        info!(path = ?file_path, compress = compress_gzip, append = append, items = messages.len(), "Writing MBOX file");
        let file = if append && !compress_gzip {
            std::fs::OpenOptions::new().create(true).append(true).open(file_path)?
        } else {
            File::create(file_path)?
        };
        let buf = BufWriter::new(file);

        if compress_gzip {
            let mut gz = GzEncoder::new(buf, Compression::default());
            let mut writer = MboxWriter::new(&mut gz);
            for m in messages {
                writer.write_message(m)?;
            }
            writer.flush()?;
            gz.finish()?;
        } else {
            let mut writer = MboxWriter::new(buf);
            for m in messages {
                writer.write_message(m)?;
            }
            writer.flush()?;
        }

        Ok(messages.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use mail2rust_core::{EmailAddress, EmailMessage, Importance, MessageFlags};
    use std::io::Cursor;

    #[test]
    fn test_mbox_escaping() {
        let mut buffer = Cursor::new(Vec::new());
        let mut writer = MboxWriter::new(&mut buffer);

        let msg = EmailMessage {
            id: "msg_1".to_string(),
            message_id: "<id1@host>".to_string(),
            conversation_id: "conv_1".to_string(),
            folder_path: vec!["Inbox".to_string()],
            subject: "Mbox Escape Test".to_string(),
            from: EmailAddress::new("Tester", "test@domain.com"),
            to: vec![],
            cc: vec![],
            bcc: vec![],
            date: Utc::now(),
            size_bytes: 50,
            body_text: "Line 1\nFrom someone\n>From quote\nLine 4".to_string(),
            body_html: None,
            raw_mime: Vec::new(),
            attachments: Vec::new(),
            mapi_properties: Vec::new(),
            flags: MessageFlags::default(),
            importance: Importance::Normal,
            sha256: "sha".to_string(),
            md5: "md5".to_string(),
            bates_number: None,
            legal_hold: false,
            source_format: "test".to_string(),
        };

        writer.write_message(&msg).unwrap();
        let output = String::from_utf8(buffer.into_inner()).unwrap();
        assert!(output.contains(">From someone"));
        assert!(output.contains(">>From quote"));
    }

    #[test]
    fn test_mbox_preserves_non_utf8_raw_mime_and_mboxrd_deep_quotes() {
        let mut buffer = Cursor::new(Vec::new());
        let mut writer = MboxWriter::new(&mut buffer);

        let mut raw_mime = b"From: latin1@example.com\nSubject: Caf\xe9\n\n>>From deep\n\xe9\xff".to_vec();
        let msg = EmailMessage {
            id: "msg_2".to_string(),
            message_id: "<id2@host>".to_string(),
            conversation_id: "conv_2".to_string(),
            folder_path: vec!["Inbox".to_string()],
            subject: "Hi\nFrom spoof@evil.com Mon Jan 01 00:00:00 2026".to_string(),
            from: EmailAddress::new("Tester", "a@b.com\nSubject: Injected"),
            to: vec![],
            cc: vec![],
            bcc: vec![],
            date: Utc::now(),
            size_bytes: raw_mime.len(),
            body_text: String::new(),
            body_html: None,
            raw_mime: std::mem::take(&mut raw_mime),
            attachments: Vec::new(),
            mapi_properties: Vec::new(),
            flags: MessageFlags::default(),
            importance: Importance::Normal,
            sha256: "sha".to_string(),
            md5: "md5".to_string(),
            bates_number: None,
            legal_hold: false,
            source_format: "test".to_string(),
        };

        writer.write_message(&msg).unwrap();
        let out = buffer.into_inner();
        // Raw ISO-8859-1 / binary bytes preserved verbatim (no UTF-8 replacement U+FFFD)
        assert!(out.windows(2).any(|w| w == [0xe9, 0xff]));
        assert!(!out.windows(3).any(|w| w == [0xef, 0xbf, 0xbd]));
        // mboxrd deep quote escaped to >>>From deep
        assert!(out.windows(b">>>From deep".len()).any(|w| w == b">>>From deep"));
        // Envelope line sanitized against newline injection
        let first_line_end = out.iter().position(|&b| b == b'\n').unwrap();
        let first_line = std::str::from_utf8(&out[..first_line_end]).unwrap();
        assert!(!first_line.contains("Subject:"));
    }
}
