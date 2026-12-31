use crate::models::EmailMessage;
use crate::readers::eml::EmlReader;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tracing::info;
use walkdir::WalkDir;

pub const MAX_MH_SEQUENCES_BYTES: u64 = 1024 * 1024;
pub const MAX_MH_RANGES_PER_SEQUENCE: usize = 65_536;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct SequenceSet {
    ranges: Vec<(u32, u32)>,
}

impl SequenceSet {
    fn insert_range(&mut self, start: u32, end: u32) {
        if start > end || self.ranges.len() >= MAX_MH_RANGES_PER_SEQUENCE {
            return;
        }
        self.ranges.push((start, end));
    }

    fn insert(&mut self, n: u32) {
        self.insert_range(n, n);
    }

    fn contains(&self, msg_num: u32) -> bool {
        self.ranges
            .iter()
            .any(|&(start, end)| msg_num >= start && msg_num <= end)
    }
}

pub struct MhReader;

impl MhReader {
    pub fn read_dir(root_dir: &Path) -> Result<Vec<EmailMessage>, Box<dyn std::error::Error>> {
        let mut messages = Vec::new();
        info!(path = ?root_dir, "Scanning MH / Sylpheed mailbox");

        // Parse .mh_sequences if present
        let sequences = Self::parse_sequences(root_dir);

        for entry in WalkDir::new(root_dir)
            .follow_links(false)
            .max_depth(2)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();

            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if let Ok(msg_num) = file_name.parse::<u32>()
                && let Ok(bytes) = crate::read_file_bounded(path, crate::MAX_SINGLE_MESSAGE_BYTES)
            {
                let folder_path = vec!["MH_Mailbox".to_string()];
                if let Ok(mut msg) = EmlReader::parse(&bytes, folder_path) {
                    msg.source_format = "MH".to_string();
                    // Apply flags from sequences
                    if let Some(seq_set) = sequences.get("unseen") {
                        msg.flags.read = !seq_set.contains(msg_num);
                    }
                    if let Some(seq_set) = sequences.get("flagged")
                        && seq_set.contains(msg_num)
                    {
                        msg.flags.flagged = true;
                    }
                    if let Some(seq_set) = sequences.get("replied")
                        && seq_set.contains(msg_num)
                    {
                        msg.flags.replied = true;
                    }
                    messages.push(msg);
                }
            }
        }

        info!(count = messages.len(), "MH parsing complete");
        Ok(messages)
    }

    fn parse_sequences(dir: &Path) -> HashMap<String, SequenceSet> {
        let seq_file = dir.join(".mh_sequences");
        let mut map: HashMap<String, SequenceSet> = HashMap::new();
        let Ok(file) = File::open(seq_file) else {
            return map;
        };
        let mut buf = Vec::new();
        if file.take(MAX_MH_SEQUENCES_BYTES).read_to_end(&mut buf).is_err() {
            return map;
        }
        let content = String::from_utf8_lossy(&buf);
        for line in content.lines() {
            if let Some(colon) = line.find(':') {
                let name = line[..colon].trim().to_lowercase();
                if name.is_empty() {
                    continue;
                }
                let nums_part = &line[colon + 1..];
                let set = map.entry(name).or_default();
                for token in nums_part.split_whitespace() {
                    if set.ranges.len() >= MAX_MH_RANGES_PER_SEQUENCE {
                        break;
                    }
                    if let Some((s, e)) = token.split_once('-') {
                        if let (Ok(start), Ok(end)) = (s.parse::<u32>(), e.parse::<u32>()) {
                            set.insert_range(start, end);
                        }
                    } else if let Ok(n) = token.parse::<u32>() {
                        set.insert(n);
                    }
                }
            }
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_mh_sequences_full_u32_range_does_not_oom() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".mh_sequences"), "unseen: 0-4294967295\n").unwrap();
        std::fs::write(
            dir.path().join("42"),
            b"From: a@example.com\r\nSubject: MH Range\r\n\r\nBody\r\n",
        )
        .unwrap();

        let seqs = MhReader::parse_sequences(dir.path());
        let unseen = seqs.get("unseen").expect("unseen sequence");
        assert_eq!(unseen.ranges, vec![(0, u32::MAX)]);
        assert!(unseen.contains(0));
        assert!(unseen.contains(42));
        assert!(unseen.contains(u32::MAX));

        let msgs = MhReader::read_dir(dir.path()).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(!msgs[0].flags.read);
    }

    #[test]
    #[cfg_attr(miri, ignore = "large sequence/byte cap stress test; verified natively")]
    fn test_mh_sequences_ignores_inverted_ranges_merges_repeats_and_caps_ranges_and_bytes() {
        let dir = tempdir().unwrap();
        // Inverted range 10-5 is ignored; repeated sequence names merge
        std::fs::write(
            dir.path().join(".mh_sequences"),
            "flagged: 10-5 2-4\nflagged: 9\nreplied: 100-50\n",
        )
        .unwrap();
        let seqs = MhReader::parse_sequences(dir.path());
        let flagged = seqs.get("flagged").expect("flagged sequence");
        assert!(flagged.contains(2));
        assert!(flagged.contains(4));
        assert!(flagged.contains(9));
        assert!(!flagged.contains(6));
        assert!(!seqs.get("replied").unwrap().contains(75));

        // Range count cap at MAX_MH_RANGES_PER_SEQUENCE
        let many_dir = tempdir().unwrap();
        {
            let mut f = File::create(many_dir.path().join(".mh_sequences")).unwrap();
            write!(f, "unseen:").unwrap();
            for i in 1..=(MAX_MH_RANGES_PER_SEQUENCE + 500) {
                write!(f, " {i}").unwrap();
            }
            writeln!(f).unwrap();
        }
        let many_seqs = MhReader::parse_sequences(many_dir.path());
        let many_unseen = many_seqs.get("unseen").unwrap();
        assert_eq!(many_unseen.ranges.len(), MAX_MH_RANGES_PER_SEQUENCE);

        // File size cap at MAX_MH_SEQUENCES_BYTES (1 MiB)
        let big_dir = tempdir().unwrap();
        let mut big = String::from("unseen: 1\n");
        big.push_str(&" ".repeat(usize::try_from(MAX_MH_SEQUENCES_BYTES).unwrap() + 4096));
        big.push_str("\nflagged: 99\n");
        std::fs::write(big_dir.path().join(".mh_sequences"), big).unwrap();
        let big_seqs = MhReader::parse_sequences(big_dir.path());
        assert!(big_seqs.get("unseen").unwrap().contains(1));
        assert!(!big_seqs.contains_key("flagged"));
    }
}
