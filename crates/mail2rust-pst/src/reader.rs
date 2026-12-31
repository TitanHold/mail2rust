use crate::ltp::{
    PR_ATTACH_DATA_BIN, PR_ATTACH_NUM, PR_BODY_A, PR_BODY_HTML_W, PR_BODY_W, PR_CLIENT_SUBMIT_TIME, PR_CREATION_TIME,
    PR_DISPLAY_BCC_W, PR_DISPLAY_CC_W, PR_DISPLAY_NAME_W, PR_DISPLAY_TO_W, PR_IMPORTANCE, PR_INTERNET_MESSAGE_ID_W,
    PR_LAST_MODIFICATION_TIME, PR_MAIL2RUST_PRESERVED, PR_MAIL2RUST_PRESERVED_COUNT, PR_MESSAGE_CLASS_A,
    PR_MESSAGE_CLASS_W, PR_MESSAGE_DELIVERY_TIME, PR_MESSAGE_FLAGS, PR_PST_PASSWORD, PR_RECIPIENT_TYPE,
    PR_SENDER_EMAIL_ADDRESS_A, PR_SENDER_EMAIL_ADDRESS_W, PR_SENDER_NAME_A, PR_SENDER_NAME_W,
    PR_SENT_REPRESENTING_EMAIL_ADDRESS_W, PR_SENT_REPRESENTING_NAME_W, PR_SUBJECT_A, PR_SUBJECT_W,
    ParsedPropertyContext, TableContext, filetime_to_datetime, mail2rust_chunk_tag,
};
use crate::ndb::{
    BtreePageTrailerAnsiRaw, BtreePageTrailerRaw, NDB_CRYPT_CYCLIC, NDB_CRYPT_NONE, NDB_CRYPT_PERMUTE,
    NID_ATTACHMENT_TABLE, NID_MESSAGE_STORE, NID_NAME_TO_ID_MAP, NID_RECIPIENT_TABLE, NID_ROOT_FOLDER,
    NID_TYPE_ATTACHMENT, PST_HEADER_SIZE, PST_PAGE_DATA_SIZE, PST_PAGE_SIZE, PTYPE_BBT, PTYPE_NBT, PstEncryption,
    PstHeaderRaw, compute_pst_password_crc, cyclic_crypt, depermute_bytes,
};
use crate::preserve::PreservedMessage;
use byteorder::{LittleEndian, ReadBytesExt};
use chrono::{DateTime, Utc};
use mail2rust_core::{Attachment, EmailAddress, EmailMessage, Importance, MapiProperty, MessageFlags};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use tracing::{debug, info};
use zerocopy::FromBytes;

/// Maximum cumulative bytes assembled for a single PST data/HTML stream (64 MiB).
pub const MAX_PST_STREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_SUBNODES: usize = 65_536;

enum StreamReadResult {
    Ok(Vec<u8>),
    Missing,
    LimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NbtNode {
    pub nid: u32,
    pub bid_data: u64,
    pub bid_sub: u64,
    pub nid_parent: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnodeEntry {
    pub nid: u32,
    pub bid_data: u64,
    pub bid_sub: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NameToIdMap {
    /// Maps `(guid_bytes, lid_or_hash)` -> `prop_id` (0x8000..0xFFFF)
    pub lid_to_prop_id: HashMap<([u8; 16], u32), u16>,
}

impl NameToIdMap {
    pub fn resolve_lid(&self, guid: &[u8; 16], lid: u32) -> Option<u16> {
        self.lid_to_prop_id.get(&(*guid, lid)).copied()
    }
}

pub struct PstReader<R: Read + Seek> {
    reader: R,
    format_name: String,
    crypt_method: u8,
    is_ansi: bool,
    bbt_map: HashMap<u64, (u64, u32)>, // BID -> (Offset, Length)
    nbt_nodes: Vec<NbtNode>,
}

impl<R: Read + Seek> PstReader<R> {
    pub fn open(mut reader: R) -> io::Result<Self> {
        reader.seek(SeekFrom::Start(0))?;
        let mut header_buf = [0u8; PST_HEADER_SIZE];
        reader.read_exact(&mut header_buf)?;
        let header = PstHeaderRaw::ref_from_bytes(&header_buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "failed to map PST header"))?;

        // Magic check
        let magic_val = header.magic_be.get();
        let version = header.w_ver.get();
        let is_ansi = version <= 0x000F && magic_val == 0x2142444E;
        let format_name = if is_ansi {
            "Microsoft Outlook PST (ANSI)".to_string()
        } else if version >= 23 {
            "Microsoft Outlook PST (Unicode)".to_string()
        } else if magic_val == 0x2142444F {
            "Offline Exchange OST (!BDO)".to_string()
        } else {
            "Legacy ANSI PST".to_string()
        };

        let crypt_method = if is_ansi {
            header.b_crypt_method_ansi
        } else {
            let c = header.b_crypt_method_unicode;
            if c == NDB_CRYPT_NONE || c == NDB_CRYPT_PERMUTE || c == NDB_CRYPT_CYCLIC {
                c
            } else {
                header.b_crypt_method_ansi
            }
        };
        info!(format = %format_name, crypt = crypt_method, "Opened PST/OST container for reading");

        let file_len = reader.seek(SeekFrom::End(0))?;

        // ANSI (32-bit) files keep 32-bit root fields at 0xB8/0xBC (NBT) and 0xC0/0xC4 (BBT);
        // Unicode files use spec 0xD8/0xE0 and 0xE8/0xF0 with +4 and 0xB4/0xC4 fallbacks.
        let (nbt_bid, nbt_offset, bbt_bid, bbt_offset) = if is_ansi {
            header.ansi_roots()
        } else {
            let (nbt_bid_u, nbt_off_u) = header.unicode_bref_pair(0xD8 - 0xB4);
            let (nbt_bid, nbt_offset) = if nbt_bid_u > 0 && nbt_off_u > 0 && nbt_off_u < file_len {
                (nbt_bid_u, nbt_off_u)
            } else {
                let (nbt_bid_u2, nbt_off_u2) = header.unicode_bref_pair(0xDC - 0xB4);
                if nbt_bid_u2 > 0 && nbt_off_u2 > 0 && nbt_off_u2 < file_len {
                    (nbt_bid_u2, nbt_off_u2)
                } else {
                    header.unicode_bref_pair(0)
                }
            };

            let (bbt_bid_u, bbt_off_u) = header.unicode_bref_pair(0xE8 - 0xB4);
            let (bbt_bid, bbt_offset) = if bbt_bid_u > 0 && bbt_off_u > 0 && bbt_off_u < file_len {
                (bbt_bid_u, bbt_off_u)
            } else {
                let (bbt_bid_u2, bbt_off_u2) = header.unicode_bref_pair(0xEC - 0xB4);
                if bbt_bid_u2 > 0 && bbt_off_u2 > 0 && bbt_off_u2 < file_len {
                    (bbt_bid_u2, bbt_off_u2)
                } else {
                    header.unicode_bref_pair(0xC4 - 0xB4)
                }
            };
            (nbt_bid, nbt_offset, bbt_bid, bbt_offset)
        };

        let mut bbt_map = HashMap::new();
        let mut nbt_nodes = Vec::new();

        // 1. Read BBT (Block B-Tree)
        let mut bbt_is_btpage = false;
        if bbt_offset > 0
            && bbt_offset
                .checked_add(PST_PAGE_SIZE as u64)
                .is_some_and(|end| end <= file_len)
            && reader.seek(SeekFrom::Start(bbt_offset)).is_ok()
        {
            let mut page = [0u8; PST_PAGE_SIZE];
            if reader.read_exact(&mut page).is_ok() && page[if is_ansi { 500 } else { 496 }] == PTYPE_BBT {
                bbt_is_btpage = true;
            }
        }

        if bbt_is_btpage {
            let mut visited = HashSet::new();
            traverse_bbt(&mut reader, bbt_offset, &mut bbt_map, is_ansi, &mut visited, 0)?;
        } else if bbt_offset > 0
            && bbt_bid > 0
            && bbt_offset < file_len
            && reader.seek(SeekFrom::Start(bbt_offset)).is_ok()
        {
            let to_read = (file_len - bbt_offset).min(100 * 1024 * 1024) as usize;
            let mut bbt_raw = Vec::with_capacity(to_read.min(10 * 1024 * 1024));
            if reader.by_ref().take(to_read as u64).read_to_end(&mut bbt_raw).is_ok() {
                if crypt_method == 0x01 {
                    depermute_bytes(&mut bbt_raw);
                } else if crypt_method == 0x02 {
                    cyclic_crypt(&mut bbt_raw, bbt_bid);
                }
                // Parse 24-byte BBT records: (bid: u64, offset: u64, len: u32, ref_count: u32)
                let mut cur = &bbt_raw[..];
                while cur.len() >= 24 {
                    if let (Ok(bid), Ok(off), Ok(len), Ok(_ref_count)) = (
                        cur.read_u64::<LittleEndian>(),
                        cur.read_u64::<LittleEndian>(),
                        cur.read_u32::<LittleEndian>(),
                        cur.read_u32::<LittleEndian>(),
                    ) {
                        if bid > 0 && off > 0 && len > 0 && len <= 100 * 1024 * 1024 {
                            bbt_map.insert(bid, (off, len));
                        }
                    } else {
                        break;
                    }
                }
            }
        }

        // 2. Read NBT (Node B-Tree)
        let mut nbt_is_btpage = false;
        if nbt_offset > 0
            && nbt_offset
                .checked_add(PST_PAGE_SIZE as u64)
                .is_some_and(|end| end <= file_len)
            && reader.seek(SeekFrom::Start(nbt_offset)).is_ok()
        {
            let mut page = [0u8; PST_PAGE_SIZE];
            if reader.read_exact(&mut page).is_ok() && page[if is_ansi { 500 } else { 496 }] == PTYPE_NBT {
                nbt_is_btpage = true;
            }
        }

        if nbt_is_btpage {
            let mut visited = HashSet::new();
            traverse_nbt(&mut reader, nbt_offset, &mut nbt_nodes, is_ansi, &mut visited, 0)?;
        } else if nbt_offset > 0
            && nbt_bid > 0
            && nbt_offset < file_len
            && reader.seek(SeekFrom::Start(nbt_offset)).is_ok()
        {
            let to_read = if bbt_offset > nbt_offset {
                (bbt_offset - nbt_offset).min(100 * 1024 * 1024) as usize
            } else {
                (file_len - nbt_offset).min(100 * 1024 * 1024) as usize
            };
            let mut nbt_raw = Vec::with_capacity(to_read.min(10 * 1024 * 1024));
            if reader.by_ref().take(to_read as u64).read_to_end(&mut nbt_raw).is_ok() {
                if crypt_method == 0x01 {
                    depermute_bytes(&mut nbt_raw);
                } else if crypt_method == 0x02 {
                    cyclic_crypt(&mut nbt_raw, nbt_bid);
                }
                // Parse 16-byte NBT records: (nid: u32, bid: u64, parent_nid: u32)
                let mut cur = &nbt_raw[..];
                while cur.len() >= 16 {
                    if let (Ok(nid), Ok(bid), Ok(parent_nid)) = (
                        cur.read_u32::<LittleEndian>(),
                        cur.read_u64::<LittleEndian>(),
                        cur.read_u32::<LittleEndian>(),
                    ) {
                        if nid > 0 && bid > 0 && nid != 0x47474747 {
                            nbt_nodes.push(NbtNode {
                                nid,
                                bid_data: bid,
                                bid_sub: 0,
                                nid_parent: parent_nid,
                            });
                        }
                    } else {
                        break;
                    }
                }
            }
        }

        debug!(
            blocks = bbt_map.len(),
            nodes = nbt_nodes.len(),
            "Parsed PST B-Tree headers"
        );

        Ok(Self {
            reader,
            format_name,
            crypt_method,
            is_ansi,
            bbt_map,
            nbt_nodes,
        })
    }

    pub fn nbt_entries(&self) -> &[NbtNode] {
        &self.nbt_nodes
    }

    pub fn format_name(&self) -> &str {
        &self.format_name
    }

    /// Reads and decrypts a single raw block by BID (skipping encryption for internal blocks `(bid & 0x02) != 0`).
    pub fn read_block(&mut self, bid: u64) -> Option<Vec<u8>> {
        self.read_block_by_bid(bid)
    }

    /// Reads a data stream by BID, transparently expanding MS-PST `XBLOCK` (`0x01/0x01`) and `XXBLOCK` (`0x01/0x02`) trees.
    pub fn read_data_stream(&mut self, bid: u64) -> Option<Vec<u8>> {
        self.read_data_stream_with_limit(bid, MAX_PST_STREAM_BYTES)
    }

    pub fn read_data_stream_with_limit(&mut self, bid: u64, max_bytes: usize) -> Option<Vec<u8>> {
        let mut visited = HashSet::new();
        let mut remaining_bytes = max_bytes;
        match self.read_data_stream_inner(bid, &mut visited, &mut remaining_bytes, 0) {
            StreamReadResult::Ok(data) => Some(data),
            StreamReadResult::Missing | StreamReadResult::LimitExceeded => None,
        }
    }

    fn read_data_stream_inner(
        &mut self,
        bid: u64,
        visited: &mut HashSet<u64>,
        remaining_bytes: &mut usize,
        depth: usize,
    ) -> StreamReadResult {
        if depth > 8 || bid == 0 || !visited.insert(bid) {
            return StreamReadResult::Missing;
        }
        let Some(block) = self.read_block_by_bid(bid) else {
            return StreamReadResult::Missing;
        };
        if (bid & 0x02) != 0 && block.len() >= 8 && block[0] == 0x01 && (block[1] == 0x01 || block[1] == 0x02) {
            let c_ent = u16::from_le_bytes([block[2], block[3]]) as usize;
            let Ok(lcb_bytes) = block[4..8].try_into() else {
                return StreamReadResult::Missing;
            };
            let lcb_total = u32::from_le_bytes(lcb_bytes) as usize;
            let max_entries = ((block.len() - 8) / 8).min(c_ent);
            let mut out = Vec::with_capacity(lcb_total.min(*remaining_bytes).min(64 * 1024));
            for i in 0..max_entries {
                let off = 8 + i * 8;
                let Ok(bid_bytes) = block[off..off + 8].try_into() else {
                    return StreamReadResult::Missing;
                };
                let child_bid = u64::from_le_bytes(bid_bytes);
                match self.read_data_stream_inner(child_bid, visited, remaining_bytes, depth + 1) {
                    StreamReadResult::Ok(chunk) => {
                        out.extend_from_slice(&chunk);
                        if lcb_total > 0 && out.len() >= lcb_total {
                            out.truncate(lcb_total);
                            break;
                        }
                    }
                    StreamReadResult::Missing => {}
                    StreamReadResult::LimitExceeded => return StreamReadResult::LimitExceeded,
                }
            }
            if lcb_total > 0 && out.len() > lcb_total {
                out.truncate(lcb_total);
            }
            return StreamReadResult::Ok(out);
        }
        if block.len() > *remaining_bytes {
            return StreamReadResult::LimitExceeded;
        }
        *remaining_bytes -= block.len();
        StreamReadResult::Ok(block)
    }

    /// Traverses `SLBLOCK` (`0x02/0x00`) and `SIBLOCK` (`0x02/0x01`) subnode trees rooted at `bid_sub`.
    pub fn read_subnodes(&mut self, bid_sub: u64) -> Vec<SubnodeEntry> {
        let mut out = Vec::new();
        let mut visited = HashSet::new();
        self.read_subnodes_inner(bid_sub, &mut out, &mut visited, 0);
        out
    }

    fn read_subnodes_inner(
        &mut self,
        bid_sub: u64,
        out: &mut Vec<SubnodeEntry>,
        visited: &mut HashSet<u64>,
        depth: usize,
    ) {
        if depth > 8 || bid_sub == 0 || out.len() >= MAX_SUBNODES || !visited.insert(bid_sub) {
            return;
        }
        let Some(block) = self.read_block_by_bid(bid_sub) else {
            return;
        };
        if block.len() < 8 || block[0] != 0x02 {
            return;
        }
        let c_level = block[1];
        let c_ent = u16::from_le_bytes([block[2], block[3]]) as usize;
        if c_level == 0 {
            let (entry_size, data_offset) = if self.is_ansi {
                (12usize, 4usize)
            } else {
                (24usize, 8usize)
            };
            if block.len() < data_offset {
                return;
            }
            let max_ent = ((block.len() - data_offset) / entry_size).min(c_ent);
            for i in 0..max_ent {
                if out.len() >= MAX_SUBNODES {
                    return;
                }
                let base = data_offset + i * entry_size;
                let (nid, bid_data, sub) = if self.is_ansi {
                    (
                        u32::from_le_bytes(block[base..base + 4].try_into().unwrap_or([0; 4])),
                        u32::from_le_bytes(block[base + 4..base + 8].try_into().unwrap_or([0; 4])) as u64,
                        u32::from_le_bytes(block[base + 8..base + 12].try_into().unwrap_or([0; 4])) as u64,
                    )
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    (
                        u64::from_le_bytes(block[base..base + 8].try_into().unwrap_or([0; 8])) as u32,
                        u64::from_le_bytes(block[base + 8..base + 16].try_into().unwrap_or([0; 8])),
                        u64::from_le_bytes(block[base + 16..base + 24].try_into().unwrap_or([0; 8])),
                    )
                };
                if nid > 0 {
                    out.push(SubnodeEntry {
                        nid,
                        bid_data,
                        bid_sub: sub,
                    });
                }
            }
        } else {
            let (entry_size, data_offset) = if self.is_ansi {
                (8usize, 4usize)
            } else {
                (16usize, 8usize)
            };
            if block.len() < data_offset {
                return;
            }
            let max_ent = ((block.len() - data_offset) / entry_size).min(c_ent);
            for i in 0..max_ent {
                if out.len() >= MAX_SUBNODES {
                    return;
                }
                let base = data_offset + i * entry_size;
                let child_bid = if self.is_ansi {
                    u32::from_le_bytes(block[base + 4..base + 8].try_into().unwrap_or([0; 4])) as u64
                } else {
                    u64::from_le_bytes(block[base + 8..base + 16].try_into().unwrap_or([0; 8]))
                };
                self.read_subnodes_inner(child_bid, out, visited, depth + 1);
            }
        }
    }

    /// Reads a node's `ParsedPropertyContext`, resolving `XBLOCK` streams and subnode-backed HNIDs.
    pub fn read_property_context(&mut self, bid_data: u64, bid_sub: u64) -> Option<ParsedPropertyContext> {
        const MAX_PST_SUBNODE_BYTES: usize = 128 * 1024 * 1024;
        let block = self.read_data_stream(bid_data)?;
        if bid_sub == 0 {
            return ParsedPropertyContext::parse(&block);
        }
        let subnodes = self.read_subnodes(bid_sub);
        let mut sub_bytes: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut bid_cache: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut total_subnode_bytes: usize = 0;
        for sn in &subnodes {
            if let Some(cached) = bid_cache.get(&sn.bid_data) {
                let next = total_subnode_bytes.saturating_add(cached.len());
                if next > MAX_PST_SUBNODE_BYTES {
                    tracing::warn!(
                        bid = sn.bid_data,
                        limit = MAX_PST_SUBNODE_BYTES,
                        "PST subnode cumulative byte budget exceeded; stopping subnode materialization"
                    );
                    break;
                }
                total_subnode_bytes = next;
                sub_bytes.insert(sn.nid, cached.clone());
                continue;
            }
            if let Some(data) = self.read_data_stream(sn.bid_data) {
                let next = total_subnode_bytes.saturating_add(data.len());
                if next > MAX_PST_SUBNODE_BYTES {
                    tracing::warn!(
                        bid = sn.bid_data,
                        limit = MAX_PST_SUBNODE_BYTES,
                        "PST subnode cumulative byte budget exceeded; stopping subnode materialization"
                    );
                    break;
                }
                total_subnode_bytes = next;
                bid_cache.insert(sn.bid_data, data.clone());
                sub_bytes.insert(sn.nid, data);
            }
        }
        ParsedPropertyContext::parse_with_subnodes(&block, &|nid| sub_bytes.get(&nid).cloned())
    }

    /// Reads `NID_NAME_TO_ID_MAP (0x61)` to map Outlook named property LIDs (e.g., `PSETID_Address`) to MAPI property IDs.
    pub fn read_name_to_id_map(&mut self) -> NameToIdMap {
        let mut map = NameToIdMap::default();
        let Some(node) = self.nbt_nodes.iter().find(|n| n.nid == NID_NAME_TO_ID_MAP).copied() else {
            return map;
        };
        let Some(pc) = self.read_property_context(node.bid_data, node.bid_sub) else {
            return map;
        };
        let Some(guids_raw) = pc.get_binary(0x00020102) else {
            return map;
        };
        let Some(entries_raw) = pc.get_binary(0x00030102) else {
            return map;
        };

        let mut guids: Vec<[u8; 16]> = Vec::new();
        // Built-in GUID indices 0=None, 1=PS_MAPI, 2=PS_PUBLIC_STRINGS; streams start at index 3
        guids.push([0u8; 16]);
        guids.push([
            0x28, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ]);
        guids.push([
            0x29, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ]);
        for chunk in guids_raw.as_chunks::<16>().0 {
            guids.push(*chunk);
        }

        // NAMEID entries are 8 bytes: dwPropertyID (u32), wGuid (u16), wPropIdx (u16)
        for chunk in entries_raw.as_chunks::<8>().0 {
            let dw_prop_id = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let w_guid = u16::from_le_bytes([chunk[4], chunk[5]]);
            let w_prop_idx = u16::from_le_bytes([chunk[6], chunk[7]]);
            let is_string = (w_guid & 0x0001) != 0;
            let guid_idx = (w_guid >> 1) as usize;
            if !is_string && let Some(guid) = guids.get(guid_idx) {
                let prop_id = 0x8000u16.saturating_add(w_prop_idx);
                map.lid_to_prop_id.insert((*guid, dw_prop_id), prop_id);
            }
        }
        map
    }

    pub fn read_folder_paths(&mut self) -> HashMap<u32, Vec<String>> {
        let nodes = self.nbt_nodes.clone();
        let mut folder_names: HashMap<u32, (String, u32)> = HashMap::new();
        for node in &nodes {
            // Skip message store / root from path prefix, and skip actual messages
            if node.nid == NID_MESSAGE_STORE || node.nid == NID_NAME_TO_ID_MAP {
                continue;
            }
            if let Some(pc) = self.read_property_context(node.bid_data, node.bid_sub)
                && let Some(name) = pc
                    .get_string_w(PR_DISPLAY_NAME_W)
                    .or_else(|| pc.get_string_a(PR_DISPLAY_NAME_W))
            {
                let has_msg_fields = pc.get_string_w(PR_SUBJECT_W).is_some()
                    || pc.get_string_w(PR_MESSAGE_CLASS_W).is_some()
                    || pc.get_string_a(PR_MESSAGE_CLASS_W).is_some();
                if !has_msg_fields {
                    folder_names.insert(node.nid, (name, node.nid_parent));
                }
            }
        }

        let mut paths = HashMap::new();
        for &nid in folder_names.keys() {
            if nid == NID_ROOT_FOLDER {
                paths.insert(nid, vec!["Top of Personal Folders".to_string()]);
                continue;
            }
            let mut chain = Vec::new();
            let mut cur = nid;
            let mut guard = 0usize;
            while cur != 0 && cur != NID_ROOT_FOLDER && guard < 32 {
                if let Some((name, parent)) = folder_names.get(&cur) {
                    chain.push(name.clone());
                    if *parent == cur {
                        break;
                    }
                    cur = *parent;
                } else {
                    break;
                }
                guard += 1;
            }
            chain.reverse();
            if !chain.is_empty() {
                paths.insert(nid, chain);
            }
        }
        paths
    }

    /// Reads a message property context, following the BID-list indirection used
    /// by genuine Unicode PSTs when the NBT data block is a short list of BIDs.
    fn resolve_message_pc(&mut self, bid: u64, bid_sub: u64) -> Option<ParsedPropertyContext> {
        let direct = self.read_property_context(bid, bid_sub);
        let has_content = |pc: &ParsedPropertyContext| {
            pc.get_string_w(PR_SUBJECT_W).is_some()
                || pc.get_string_a(PR_SUBJECT_A).is_some()
                || pc.get_string_w(PR_BODY_W).is_some()
                || pc.get_string_a(PR_BODY_A).is_some()
        };
        if direct.as_ref().is_some_and(has_content) {
            return direct;
        }

        if let Some(raw) = self.read_block_by_bid_raw(bid) {
            let mut candidates = Vec::new();
            for offset in (0..raw.len().saturating_sub(7)).step_by(8) {
                let candidate = u64::from_le_bytes(raw[offset..offset + 8].try_into().ok()?);
                if candidate != bid && self.bbt_map.get(&candidate).is_some_and(|(_, size)| *size >= 16) {
                    candidates.push(candidate);
                }
            }
            for candidate in candidates {
                if let Some(pc) = self.read_property_context(candidate, bid_sub)
                    && has_content(&pc)
                {
                    return Some(pc);
                }
            }
        }
        direct
    }

    pub fn read_all_messages(&mut self) -> io::Result<Vec<EmailMessage>> {
        const MAX_PST_TOTAL_MATERIALIZED_BYTES: usize = 512 * 1024 * 1024;
        let mut materialized_bytes: usize = 0;
        let mut messages = Vec::new();
        let folder_paths = self.read_folder_paths();
        let nodes = self.nbt_nodes.clone();

        // Read messages from NBT nodes (with full subnode attachments, recipients, timestamps, and BID-list indirection)
        for node in &nodes {
            if node.nid == NID_MESSAGE_STORE || node.nid == NID_NAME_TO_ID_MAP || node.nid == NID_ROOT_FOLDER {
                continue;
            }
            if materialized_bytes >= MAX_PST_TOTAL_MATERIALIZED_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "PST cumulative decoded message budget exceeded ({} MiB); aborting to prevent OOM",
                        MAX_PST_TOTAL_MATERIALIZED_BYTES / (1024 * 1024)
                    ),
                ));
            }
            if let Some(pc) = self.resolve_message_pc(node.bid_data, node.bid_sub) {
                let subject = pc.get_string_w(PR_SUBJECT_W).or_else(|| pc.get_string_a(PR_SUBJECT_A));
                let body = pc.get_string_w(PR_BODY_W).or_else(|| pc.get_string_a(PR_BODY_A));
                let msg_class = pc
                    .get_string_w(PR_MESSAGE_CLASS_W)
                    .or_else(|| pc.get_string_a(PR_MESSAGE_CLASS_A));

                if subject.is_some() || body.is_some() || msg_class.is_some() {
                    let folder = folder_paths
                        .get(&node.nid_parent)
                        .cloned()
                        .unwrap_or_else(|| vec!["Inbox".to_string()]);
                    let (to, cc, bcc, attachments) = self.read_message_subnodes(node.bid_sub);
                    let mut msg = self.build_email_message(node.nid, node.bid_sub, &pc, folder, &attachments);
                    if msg.to.is_empty() && !to.is_empty() {
                        msg.to = to;
                    }
                    if msg.cc.is_empty() && !cc.is_empty() {
                        msg.cc = cc;
                    }
                    if msg.bcc.is_empty() && !bcc.is_empty() {
                        msg.bcc = bcc;
                    }
                    if msg.attachments.is_empty() && !attachments.is_empty() {
                        msg.attachments = attachments;
                    }
                    let msg_bytes = msg
                        .body_text
                        .len()
                        .saturating_add(msg.body_html.as_ref().map_or(0, String::len))
                        .saturating_add(msg.subject.len())
                        .saturating_add(msg.attachments.iter().map(|a| a.data.len()).sum::<usize>());
                    materialized_bytes = materialized_bytes.saturating_add(msg_bytes);
                    messages.push(msg);
                }
            }
        }

        // Step 3: Forensic Fallback Scanner
        if messages.is_empty() {
            info!("No messages located via root B-trees; activating forensic block carving scanner");
            let carved = self.carve_messages_from_stream()?;
            info!(carved = carved.len(), "Forensic carving completed");
            messages = carved;
        }

        if messages.is_empty() && self.nbt_nodes.len() > 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PST header and B-trees parsed, but 0 messages were extracted. \
                 This PST's property layout is not supported by this reader \
                 (the file may be a genuine Outlook PST; use mail2mail with Outlook \
                 installed, or a conformant PST tool, to read it).",
            ));
        }

        info!(
            count = messages.len(),
            format = %self.format_name,
            "Successfully extracted messages from PST/OST container"
        );
        Ok(messages)
    }

    fn read_message_subnodes(
        &mut self,
        bid_sub: u64,
    ) -> (Vec<EmailAddress>, Vec<EmailAddress>, Vec<EmailAddress>, Vec<Attachment>) {
        let mut to = Vec::new();
        let mut cc = Vec::new();
        let mut bcc = Vec::new();
        let mut attachments = Vec::new();

        if bid_sub == 0 {
            return (to, cc, bcc, attachments);
        }

        let subnodes = self.read_subnodes(bid_sub);

        // 1. Recipient table (NID_RECIPIENT_TABLE = 0x0692)
        if let Some(recip_sn) = subnodes.iter().find(|s| s.nid == NID_RECIPIENT_TABLE)
            && let Some(raw) = self.read_data_stream(recip_sn.bid_data)
            && let Some(tc) = TableContext::parse(&raw)
        {
            for row in tc.rows {
                let rtype = row.get_u32(PR_RECIPIENT_TYPE).unwrap_or(1);
                let name = row.get_string_any(0x3001).unwrap_or_default();
                let email = row
                    .get_string_any(0x39FE)
                    .or_else(|| row.get_string_any(0x3003))
                    .unwrap_or_default();
                if email.is_empty() && name.is_empty() {
                    continue;
                }
                let addr = EmailAddress::new(
                    if name.is_empty() { email.clone() } else { name },
                    if email.is_empty() {
                        "unknown@pst.local".to_string()
                    } else {
                        email
                    },
                );
                match rtype {
                    2 => cc.push(addr),
                    3 => bcc.push(addr),
                    _ => to.push(addr),
                }
            }
        }

        // 2. Attachment subnodes (NID type 0x0E) + optional NID_ATTACHMENT_TABLE (0x0671)
        let mut att_nums: HashSet<u32> = HashSet::new();
        if let Some(att_tbl_sn) = subnodes.iter().find(|s| s.nid == NID_ATTACHMENT_TABLE)
            && let Some(raw) = self.read_data_stream(att_tbl_sn.bid_data)
            && let Some(tc) = TableContext::parse(&raw)
        {
            for row in tc.rows {
                if let Some(num) = row.get_u32(PR_ATTACH_NUM) {
                    att_nums.insert(num);
                }
            }
        }

        const MAX_PST_MSG_ATTACHMENT_BYTES: usize = 128 * 1024 * 1024;
        let mut att_bytes_total: usize = 0;
        for sn in &subnodes {
            if (sn.nid & 0x1F) == NID_TYPE_ATTACHMENT as u32
                && att_bytes_total < MAX_PST_MSG_ATTACHMENT_BYTES
                && let Some(pc) = self.read_property_context(sn.bid_data, sn.bid_sub)
            {
                let filename = pc
                    .get_string_any(0x3707)
                    .or_else(|| pc.get_string_any(0x3704))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("attachment_{:x}.bin", sn.nid));
                let mime = pc
                    .get_string_any(0x370E)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "application/octet-stream".to_string());
                let content_id = pc.get_string_any(0x3712).filter(|s| !s.is_empty());
                let data = pc.get_binary(PR_ATTACH_DATA_BIN).unwrap_or_default();
                let next_total = att_bytes_total.saturating_add(data.len());
                if next_total > MAX_PST_MSG_ATTACHMENT_BYTES {
                    tracing::warn!(
                        nid = sn.nid,
                        limit = MAX_PST_MSG_ATTACHMENT_BYTES,
                        "PST attachment cumulative byte budget exceeded; skipping remaining attachments"
                    );
                    break;
                }
                att_bytes_total = next_total;
                attachments.push(Attachment::new(filename, mime, data, content_id));
            }
        }

        (to, cc, bcc, attachments)
    }

    pub fn get_encryption(&self) -> PstEncryption {
        PstEncryption::from_u8(self.crypt_method)
    }

    pub fn get_stored_password_crc(&mut self) -> Option<u32> {
        let store_node = self.nbt_nodes.iter().find(|n| n.nid == NID_MESSAGE_STORE)?;
        let block = self.read_block_by_bid(store_node.bid_data)?;
        let pc = ParsedPropertyContext::parse(&block)?;
        pc.get_u32(PR_PST_PASSWORD)
    }

    pub fn is_password_protected(&mut self) -> bool {
        self.get_stored_password_crc().is_some()
    }

    pub fn verify_password(&mut self, password: &str) -> bool {
        match self.get_stored_password_crc() {
            Some(stored_crc) => stored_crc == compute_pst_password_crc(password),
            None => password.is_empty(),
        }
    }

    fn read_block_by_bid(&mut self, bid: u64) -> Option<Vec<u8>> {
        let (offset, len) = self
            .bbt_map
            .get(&bid)
            .or_else(|| self.bbt_map.get(&(bid & !0x01)))
            .copied()?;
        if (len as usize) > MAX_PST_STREAM_BYTES || offset.checked_add(len as u64).is_none() {
            return None;
        }
        self.reader.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = vec![0u8; len as usize];
        self.reader.read_exact(&mut buf).ok()?;

        // Internal NDB blocks (XBLOCK/XXBLOCK/SLBLOCK/SIBLOCK) have bit 1 (0x02) set and are unencrypted
        if (bid & 0x02) == 0 {
            if self.crypt_method == 0x01 {
                depermute_bytes(&mut buf);
            } else if self.crypt_method == 0x02 {
                cyclic_crypt(&mut buf, bid);
            }
        }

        Some(buf)
    }

    /// Reads a data block without applying the NDB cipher. Local descriptor
    /// trees are stored unencrypted even in compressed-encryption PSTs.
    fn read_block_by_bid_raw(&mut self, bid: u64) -> Option<Vec<u8>> {
        let (offset, len) = self
            .bbt_map
            .get(&bid)
            .or_else(|| self.bbt_map.get(&(bid & !0x01)))
            .copied()?;
        if (len as usize) > MAX_PST_STREAM_BYTES || offset.checked_add(len as u64).is_none() {
            return None;
        }
        self.reader.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = vec![0u8; len as usize];
        self.reader.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    /// Recovers an HTML stream from a subnode data block, following the BID-list
    /// indirection used for large streams in Unicode PSTs.
    fn sniff_html_stream(&mut self, bid: u64) -> Option<String> {
        self.sniff_html_stream_with_limit(bid, MAX_PST_STREAM_BYTES)
    }

    fn sniff_html_stream_with_limit(&mut self, bid: u64, max_bytes: usize) -> Option<String> {
        let looks_like_html = |bytes: &[u8]| -> Option<String> {
            let text = String::from_utf8_lossy(bytes).to_string();
            if text.contains("<!DOCTYPE") || text.contains("<html") || text.contains("<HTML") {
                Some(text)
            } else {
                None
            }
        };

        if let Some(stream) = self.read_block_by_bid(bid) {
            if stream.len() > max_bytes {
                return None;
            }
            if let Some(text) = looks_like_html(&stream) {
                return Some(text);
            }
        }

        let raw = self.read_block_by_bid_raw(bid)?;
        let mut assembled = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(bid);
        for offset in (8..raw.len().saturating_sub(7)).step_by(8) {
            let part_bid = u64::from_le_bytes(raw[offset..offset + 8].try_into().ok()?);
            if part_bid == 0 || !visited.insert(part_bid) {
                continue;
            }
            if let Some(part) = self.read_block_by_bid(part_bid) {
                if assembled.len().checked_add(part.len()).is_none_or(|n| n > max_bytes) {
                    return None;
                }
                assembled.extend_from_slice(&part);
            }
        }
        looks_like_html(&assembled)
    }

    fn carve_messages_from_stream(&mut self) -> io::Result<Vec<EmailMessage>> {
        let stream_len = self.reader.seek(SeekFrom::End(0))?;
        self.reader.seek(SeekFrom::Start(0))?;

        // Guard against unbounded memory allocation on massive containers
        const MAX_CARVE_BYTES: u64 = 256 * 1024 * 1024; // 256 MB threshold
        const MAX_CARVED_MESSAGES: usize = 50_000;
        const MAX_CARVED_TOTAL_BYTES: usize = 256 * 1024 * 1024;
        if stream_len > MAX_CARVE_BYTES {
            info!(
                size = stream_len,
                threshold = MAX_CARVE_BYTES,
                "Container size exceeds 256MB in-memory carving threshold; skipping deep block carving"
            );
            return Ok(Vec::new());
        }

        let mut data = Vec::with_capacity(usize::try_from(stream_len).unwrap_or(0));
        self.reader.by_ref().take(MAX_CARVE_BYTES + 1).read_to_end(&mut data)?;
        if (data.len() as u64) > MAX_CARVE_BYTES {
            return Ok(Vec::new());
        }

        let mut recovered = Vec::new();
        let mut carved_bytes: usize = 0;
        let mut dep_buf: Vec<u8> = Vec::with_capacity(4096);
        // MS-PST blocks are 64-byte aligned; round up past the 564-byte header (576 = 0 mod 64).
        let mut offset = PST_HEADER_SIZE.div_ceil(64) * 64;

        while offset + 6 < data.len() && recovered.len() < MAX_CARVED_MESSAGES && carved_bytes < MAX_CARVED_TOTAL_BYTES
        {
            let end = offset.saturating_add(4096).min(data.len());
            let chunk = &data[offset..end];

            // Test raw
            if let Some(pc) = ParsedPropertyContext::parse(chunk)
                && (pc.get_string_w(PR_SUBJECT_W).is_some() || pc.get_string_w(PR_BODY_W).is_some())
            {
                let msg = self.build_email_message(
                    u32::try_from(offset).unwrap_or(u32::MAX),
                    0,
                    &pc,
                    vec!["Recovered Items".to_string()],
                    &[],
                );
                carved_bytes = carved_bytes
                    .saturating_add(msg.body_text.len())
                    .saturating_add(msg.subject.len());
                recovered.push(msg);
                offset = offset.saturating_add(chunk.len().div_ceil(64) * 64);
                continue;
            }

            // Test depermuted
            if self.crypt_method == 0x01 || data[offset] == crate::ndb::MPBB[0xBC] {
                dep_buf.clear();
                dep_buf.extend_from_slice(chunk);
                depermute_bytes(&mut dep_buf);
                if let Some(pc) = ParsedPropertyContext::parse(&dep_buf)
                    && (pc.get_string_w(PR_SUBJECT_W).is_some() || pc.get_string_w(PR_BODY_W).is_some())
                {
                    let msg = self.build_email_message(
                        u32::try_from(offset).unwrap_or(u32::MAX),
                        0,
                        &pc,
                        vec!["Recovered Items".to_string()],
                        &[],
                    );
                    carved_bytes = carved_bytes
                        .saturating_add(msg.body_text.len())
                        .saturating_add(msg.subject.len());
                    recovered.push(msg);
                    offset = offset.saturating_add(chunk.len().div_ceil(64) * 64);
                    continue;
                }
            }

            offset += 64; // Blocks are 64-byte aligned in MS-PST
        }

        Ok(recovered)
    }

    fn build_email_message(
        &mut self,
        nid: u32,
        bid_sub: u64,
        pc: &ParsedPropertyContext,
        folder: Vec<String>,
        sub_attachments: &[Attachment],
    ) -> EmailMessage {
        // Restore mail2rust's lossless preservation blob when present.
        const MAX_PRESERVED_CHUNKS: u32 = 1024;
        const MAX_PRESERVED_BLOB_BYTES: usize = 16 * 1024 * 1024;
        let mut chunked = None;
        if let Some(count) = pc.get_u32(PR_MAIL2RUST_PRESERVED_COUNT)
            && count > 0
            && count <= MAX_PRESERVED_CHUNKS
        {
            let mut blob = Vec::new();
            let mut complete = true;
            for i in 0..count {
                if let Some(chunk) = pc.get_binary(mail2rust_chunk_tag(i)) {
                    if blob.len().saturating_add(chunk.len()) > MAX_PRESERVED_BLOB_BYTES {
                        complete = false;
                        break;
                    }
                    blob.extend_from_slice(&chunk);
                } else {
                    complete = false;
                    break;
                }
            }
            if complete {
                chunked = Some(blob);
            }
        }
        let preserved_blob = chunked.or_else(|| pc.get_binary(PR_MAIL2RUST_PRESERVED));
        if let Some(blob) = preserved_blob
            && let Ok(preserved) = serde_json::from_slice::<PreservedMessage>(&blob)
        {
            let mut msg = preserved.into_message(folder, self.format_name.clone());
            msg.id = format!("pst_{:x}", nid);
            for (idx, att) in msg.attachments.iter_mut().enumerate() {
                if att.data.is_empty()
                    && let Some(sub_att) = sub_attachments.get(idx)
                {
                    att.data = sub_att.data.clone();
                }
            }
            return msg;
        }

        let parse_addresses = |raw: Option<String>| -> Vec<EmailAddress> {
            raw.map(|s| {
                s.split([';', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(EmailAddress::parse)
                    .collect()
            })
            .unwrap_or_default()
        };
        let to = parse_addresses(
            pc.get_string_w(PR_DISPLAY_TO_W)
                .or_else(|| pc.get_string_a(PR_DISPLAY_TO_W)),
        );
        let cc = parse_addresses(
            pc.get_string_w(PR_DISPLAY_CC_W)
                .or_else(|| pc.get_string_a(PR_DISPLAY_CC_W)),
        );
        let bcc = parse_addresses(
            pc.get_string_w(PR_DISPLAY_BCC_W)
                .or_else(|| pc.get_string_a(PR_DISPLAY_BCC_W)),
        );

        let subject = pc
            .get_string_w(PR_SUBJECT_W)
            .or_else(|| pc.get_string_a(PR_SUBJECT_A))
            .unwrap_or_else(|| "(No Subject)".to_string());

        let body_text = pc
            .get_string_w(PR_BODY_W)
            .or_else(|| pc.get_string_a(PR_BODY_A))
            .unwrap_or_default();

        let mut body_html = pc.get_binary(PR_BODY_HTML_W).and_then(|b| String::from_utf8(b).ok());

        // Genuine Outlook PST messages may store their HTML body in a subnode stream.
        if body_html.is_none() && bid_sub != 0 {
            for sn in self.read_subnodes(bid_sub) {
                if sn.nid == NID_RECIPIENT_TABLE
                    || sn.nid == NID_ATTACHMENT_TABLE
                    || (sn.nid & 0x1F) == NID_TYPE_ATTACHMENT as u32
                {
                    continue;
                }
                if let Some(text) = self.sniff_html_stream(sn.bid_data) {
                    body_html = Some(text);
                    break;
                }
            }
        }

        let sender_name = pc
            .get_string_w(PR_SENDER_NAME_W)
            .or_else(|| pc.get_string_a(PR_SENDER_NAME_A))
            .or_else(|| pc.get_string_w(PR_SENT_REPRESENTING_NAME_W))
            .unwrap_or_else(|| "Unknown Sender".to_string());

        let sender_email = pc
            .get_string_w(PR_SENDER_EMAIL_ADDRESS_W)
            .or_else(|| pc.get_string_a(PR_SENDER_EMAIL_ADDRESS_A))
            .or_else(|| pc.get_string_w(PR_SENT_REPRESENTING_EMAIL_ADDRESS_W))
            .unwrap_or_else(|| "unknown@pst.local".to_string());

        let message_id = pc
            .get_string_w(PR_INTERNET_MESSAGE_ID_W)
            .or_else(|| pc.get_string_a(PR_INTERNET_MESSAGE_ID_W))
            .unwrap_or_else(|| format!("<pst-{:08x}@mail2rust.local>", nid));

        let flags_val = pc.get_u32(PR_MESSAGE_FLAGS).unwrap_or(0);
        let read = (flags_val & 0x01) != 0;
        let replied = (flags_val & 0x04) != 0;
        let unsent = (flags_val & 0x08) != 0;

        let imp_val = pc.get_u32(PR_IMPORTANCE).unwrap_or(1);
        let importance = match imp_val {
            2 => Importance::High,
            0 => Importance::Low,
            _ => Importance::Normal,
        };

        let systime_prop = |tag: u32| -> Option<DateTime<Utc>> {
            pc.get_systime(tag).or_else(|| {
                let b = pc.get_binary(tag)?;
                if b.len() < 8 {
                    return None;
                }
                filetime_to_datetime(u64::from_le_bytes(b[..8].try_into().ok()?))
            })
        };
        let date = systime_prop(PR_CLIENT_SUBMIT_TIME)
            .or_else(|| systime_prop(PR_MESSAGE_DELIVERY_TIME))
            .or_else(|| systime_prop(PR_CREATION_TIME))
            .or_else(|| systime_prop(PR_LAST_MODIFICATION_TIME))
            .unwrap_or_else(Utc::now);

        let mut mapi_properties = Vec::new();
        if let Some(mc) = pc
            .get_string_w(PR_MESSAGE_CLASS_W)
            .or_else(|| pc.get_string_a(PR_MESSAGE_CLASS_A))
        {
            mapi_properties.push(MapiProperty {
                tag: PR_MESSAGE_CLASS_W,
                name: "PR_MESSAGE_CLASS_W".to_string(),
                prop_type: "PT_UNICODE".to_string(),
                value: mc,
            });
        }
        if flags_val != 0 {
            mapi_properties.push(MapiProperty {
                tag: PR_MESSAGE_FLAGS,
                name: "PR_MESSAGE_FLAGS".to_string(),
                prop_type: "PT_LONG".to_string(),
                value: flags_val.to_string(),
            });
        }

        let raw_bytes = body_text.as_bytes();
        let (sha256, md5) = EmailMessage::compute_hashes(raw_bytes);
        let conversation_id = EmailMessage::generate_conversation_id(&subject, &message_id, None);

        EmailMessage {
            id: format!("pst_{:x}", nid),
            message_id,
            conversation_id,
            folder_path: folder,
            subject,
            from: EmailAddress::new(sender_name, sender_email),
            to,
            cc,
            bcc,
            date,
            size_bytes: raw_bytes.len(),
            body_text,
            body_html,
            raw_mime: Vec::new(),
            attachments: Vec::new(),
            mapi_properties,
            flags: MessageFlags {
                read,
                replied,
                draft: unsent,
                ..Default::default()
            },
            importance,
            sha256,
            md5,
            bates_number: None,
            legal_hold: false,
            source_format: self.format_name.clone(),
        }
    }
}

impl PstReader<File> {
    pub fn read_path(path: &Path) -> io::Result<Vec<EmailMessage>> {
        let file = File::open(path)?;
        let mut reader = PstReader::open(file)?;
        reader.read_all_messages()
    }
}

const MAX_BTREE_DEPTH: usize = 64;

fn traverse_bbt<R: Read + Seek>(
    reader: &mut R,
    page_offset: u64,
    bbt_map: &mut HashMap<u64, (u64, u32)>,
    is_ansi: bool,
    visited: &mut HashSet<u64>,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_BTREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PST BBT recursion depth exceeded limit ({})", MAX_BTREE_DEPTH),
        ));
    }
    if !visited.insert(page_offset) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Cyclic PST BBT page reference detected at offset {:#x}", page_offset),
        ));
    }

    reader.seek(SeekFrom::Start(page_offset))?;
    let mut page = [0u8; PST_PAGE_SIZE];
    reader.read_exact(&mut page)?;

    let (ptype, c_ent, raw_cb_ent, c_level, max_entries_bytes) = if is_ansi {
        let tr = BtreePageTrailerAnsiRaw::ref_from_bytes(&page[496..512])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "failed to map ANSI BBT trailer"))?;
        (
            tr.ptype,
            tr.c_ent as usize,
            tr.cb_ent as usize,
            tr.c_level,
            PST_PAGE_DATA_SIZE,
        )
    } else {
        let tr = BtreePageTrailerRaw::ref_from_bytes(&page[488..512])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "failed to map Unicode BBT trailer"))?;
        (tr.ptype, tr.c_ent as usize, tr.cb_ent as usize, tr.c_level, 488usize)
    };
    if ptype != PTYPE_BBT {
        return Ok(());
    }

    if c_level == 0 {
        let min_ent = if is_ansi { 12 } else { 24 };
        let cb_ent = if raw_cb_ent == 0 { min_ent } else { raw_cb_ent };
        if cb_ent < min_ent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST BBT leaf page: cb_ent ({}) < minimum ({})",
                    cb_ent, min_ent
                ),
            ));
        }
        let required_bytes = c_ent
            .checked_mul(cb_ent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PST BBT leaf entry span overflow"))?;
        if required_bytes > max_entries_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST BBT leaf page: {} entries * {} bytes exceeds page capacity ({})",
                    c_ent, cb_ent, max_entries_bytes
                ),
            ));
        }

        for i in 0..c_ent {
            let base = i * cb_ent;
            if is_ansi {
                let entry = page
                    .get(base..base + 12)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Truncated ANSI PST BBT leaf entry"))?;
                let bid = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64;
                let ib = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
                let cb = u16::from_le_bytes(entry[8..10].try_into().unwrap()) as u32;
                if bid > 0 && ib > 0 && cb > 0 {
                    bbt_map.insert(bid, (ib, cb));
                }
            } else {
                let entry = page.get(base..base + 24).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Truncated Unicode PST BBT leaf entry")
                })?;
                let bid = u64::from_le_bytes(entry[0..8].try_into().unwrap());
                let ib = u64::from_le_bytes(entry[8..16].try_into().unwrap());
                let cb = u16::from_le_bytes(entry[16..18].try_into().unwrap()) as u32;
                if bid > 0 && ib > 0 && cb > 0 {
                    bbt_map.insert(bid, (ib, cb));
                }
            }
        }
    } else {
        let min_stride = if is_ansi { 12 } else { 24 };
        let stride = if raw_cb_ent == 0 { min_stride } else { raw_cb_ent };
        if stride < min_stride {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST BBT intermediate page: cb_ent ({}) < minimum ({})",
                    stride, min_stride
                ),
            ));
        }
        let required_bytes = c_ent
            .checked_mul(stride)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PST BBT intermediate entry span overflow"))?;
        if required_bytes > max_entries_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST BBT intermediate page: {} entries * {} bytes exceeds page capacity ({})",
                    c_ent, stride, max_entries_bytes
                ),
            ));
        }

        let mut child_offsets = Vec::with_capacity(c_ent);
        for i in 0..c_ent {
            let base = i * stride;
            if is_ansi {
                let entry = page.get(base..base + 12).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Truncated ANSI PST BBT intermediate entry")
                })?;
                let child_ib = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
                if child_ib > 0 {
                    child_offsets.push(child_ib);
                }
            } else {
                let entry = page.get(base..base + 24).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Truncated Unicode PST BBT intermediate entry",
                    )
                })?;
                let child_ib = u64::from_le_bytes(entry[16..24].try_into().unwrap());
                if child_ib > 0 {
                    child_offsets.push(child_ib);
                }
            }
        }
        for child_ib in child_offsets {
            traverse_bbt(reader, child_ib, bbt_map, is_ansi, visited, depth + 1)?;
        }
    }
    Ok(())
}

fn traverse_nbt<R: Read + Seek>(
    reader: &mut R,
    page_offset: u64,
    nbt_nodes: &mut Vec<NbtNode>,
    is_ansi: bool,
    visited: &mut HashSet<u64>,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_BTREE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PST NBT recursion depth exceeded limit ({})", MAX_BTREE_DEPTH),
        ));
    }
    if !visited.insert(page_offset) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Cyclic PST NBT page reference detected at offset {:#x}", page_offset),
        ));
    }

    reader.seek(SeekFrom::Start(page_offset))?;
    let mut page = [0u8; PST_PAGE_SIZE];
    reader.read_exact(&mut page)?;

    let (ptype, c_ent, raw_cb_ent, c_level, max_entries_bytes) = if is_ansi {
        let tr = BtreePageTrailerAnsiRaw::ref_from_bytes(&page[496..512])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "failed to map ANSI NBT trailer"))?;
        (
            tr.ptype,
            tr.c_ent as usize,
            tr.cb_ent as usize,
            tr.c_level,
            PST_PAGE_DATA_SIZE,
        )
    } else {
        let tr = BtreePageTrailerRaw::ref_from_bytes(&page[488..512])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "failed to map Unicode NBT trailer"))?;
        (tr.ptype, tr.c_ent as usize, tr.cb_ent as usize, tr.c_level, 488usize)
    };
    if ptype != PTYPE_NBT {
        return Ok(());
    }

    if c_level == 0 {
        let min_ent = if is_ansi { 16 } else { 24 };
        let default_ent = if is_ansi { 16 } else { 32 };
        let cb_ent = if raw_cb_ent == 0 { default_ent } else { raw_cb_ent };
        if cb_ent < min_ent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST NBT leaf page: cb_ent ({}) < minimum ({})",
                    cb_ent, min_ent
                ),
            ));
        }
        let required_bytes = c_ent
            .checked_mul(cb_ent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PST NBT leaf entry span overflow"))?;
        if required_bytes > max_entries_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST NBT leaf page: {} entries * {} bytes exceeds page capacity ({})",
                    c_ent, cb_ent, max_entries_bytes
                ),
            ));
        }

        for i in 0..c_ent {
            let base = i * cb_ent;
            if is_ansi {
                let entry = page
                    .get(base..base + 16)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Truncated ANSI PST NBT leaf entry"))?;
                let nid = u32::from_le_bytes(entry[0..4].try_into().unwrap());
                let bid_data = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
                let bid_sub = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
                let nid_parent = u32::from_le_bytes(entry[12..16].try_into().unwrap());
                if nid > 0 && bid_data > 0 && nid != 0x47474747 {
                    nbt_nodes.push(NbtNode {
                        nid,
                        bid_data,
                        bid_sub,
                        nid_parent,
                    });
                }
            } else {
                let entry = page.get(base..base + cb_ent).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Truncated Unicode PST NBT leaf entry")
                })?;
                #[allow(clippy::cast_possible_truncation)]
                let nid = u64::from_le_bytes(entry[0..8].try_into().unwrap()) as u32;
                let bid_data = u64::from_le_bytes(entry[8..16].try_into().unwrap());
                let bid_sub = u64::from_le_bytes(entry[16..24].try_into().unwrap());
                #[allow(clippy::cast_possible_truncation)]
                let nid_parent = if cb_ent >= 28 {
                    u32::from_le_bytes(entry[24..28].try_into().unwrap())
                } else {
                    bid_sub as u32
                };
                if nid > 0 && bid_data > 0 && nid != 0x47474747 {
                    nbt_nodes.push(NbtNode {
                        nid,
                        bid_data,
                        bid_sub,
                        nid_parent,
                    });
                }
            }
        }
    } else {
        let min_stride = if is_ansi { 12 } else { 24 };
        let stride = if raw_cb_ent == 0 { min_stride } else { raw_cb_ent };
        if stride < min_stride {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST NBT intermediate page: cb_ent ({}) < minimum ({})",
                    stride, min_stride
                ),
            ));
        }
        let required_bytes = c_ent
            .checked_mul(stride)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PST NBT intermediate entry span overflow"))?;
        if required_bytes > max_entries_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Malformed PST NBT intermediate page: {} entries * {} bytes exceeds page capacity ({})",
                    c_ent, stride, max_entries_bytes
                ),
            ));
        }

        let mut child_offsets = Vec::with_capacity(c_ent);
        for i in 0..c_ent {
            let base = i * stride;
            if is_ansi {
                let entry = page.get(base..base + 12).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Truncated ANSI PST NBT intermediate entry")
                })?;
                let child_ib = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
                if child_ib > 0 {
                    child_offsets.push(child_ib);
                }
            } else {
                let entry = page.get(base..base + 24).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Truncated Unicode PST NBT intermediate entry",
                    )
                })?;
                let child_ib = u64::from_le_bytes(entry[16..24].try_into().unwrap());
                if child_ib > 0 {
                    child_offsets.push(child_ib);
                }
            }
        }
        for child_ib in child_offsets {
            traverse_nbt(reader, child_ib, nbt_nodes, is_ansi, visited, depth + 1)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_unicode_btpage(ptype: u8, c_ent: u8, cb_ent: u8, c_level: u8) -> [u8; PST_PAGE_SIZE] {
        let mut page = [0u8; PST_PAGE_SIZE];
        page[488] = c_ent;
        page[489] = 20;
        page[490] = cb_ent;
        page[491] = c_level;
        page[496] = ptype;
        page[497] = ptype;
        page
    }

    #[test]
    fn test_traverse_bbt_rejects_cyclic_page() {
        let mut buf = vec![0u8; PST_PAGE_SIZE * 2];
        let mut page = make_unicode_btpage(PTYPE_BBT, 1, 24, 1);
        // Point child_ib back to self (offset 512)
        page[16..24].copy_from_slice(&(PST_PAGE_SIZE as u64).to_le_bytes());
        buf[PST_PAGE_SIZE..PST_PAGE_SIZE * 2].copy_from_slice(&page);

        let mut cursor = Cursor::new(buf);
        let mut bbt_map = HashMap::new();
        let mut visited = HashSet::new();
        let err = traverse_bbt(&mut cursor, PST_PAGE_SIZE as u64, &mut bbt_map, false, &mut visited, 0)
            .expect_err("cyclic BBT must return error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("Cyclic PST BBT"));
    }

    #[test]
    fn test_traverse_nbt_rejects_cyclic_page() {
        let mut buf = vec![0u8; PST_PAGE_SIZE * 3];
        let mut page1 = make_unicode_btpage(PTYPE_NBT, 1, 24, 1);
        page1[16..24].copy_from_slice(&((PST_PAGE_SIZE * 2) as u64).to_le_bytes());
        let mut page2 = make_unicode_btpage(PTYPE_NBT, 1, 24, 1);
        page2[16..24].copy_from_slice(&(PST_PAGE_SIZE as u64).to_le_bytes());

        buf[PST_PAGE_SIZE..PST_PAGE_SIZE * 2].copy_from_slice(&page1);
        buf[PST_PAGE_SIZE * 2..PST_PAGE_SIZE * 3].copy_from_slice(&page2);

        let mut cursor = Cursor::new(buf);
        let mut nodes = Vec::new();
        let mut visited = HashSet::new();
        let err = traverse_nbt(&mut cursor, PST_PAGE_SIZE as u64, &mut nodes, false, &mut visited, 0)
            .expect_err("cyclic NBT must return error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("Cyclic PST NBT"));
    }

    #[test]
    fn test_traverse_nbt_rejects_excessive_recursion_depth() {
        let total_pages = MAX_BTREE_DEPTH + 3;
        let mut buf = vec![0u8; PST_PAGE_SIZE * total_pages];
        for idx in 1..total_pages {
            let mut page = make_unicode_btpage(PTYPE_NBT, 1, 24, 1);
            let next_off = ((idx + 1) * PST_PAGE_SIZE) as u64;
            page[16..24].copy_from_slice(&next_off.to_le_bytes());
            buf[idx * PST_PAGE_SIZE..(idx + 1) * PST_PAGE_SIZE].copy_from_slice(&page);
        }

        let mut cursor = Cursor::new(buf);
        let mut nodes = Vec::new();
        let mut visited = HashSet::new();
        let err = traverse_nbt(&mut cursor, PST_PAGE_SIZE as u64, &mut nodes, false, &mut visited, 0)
            .expect_err("overly deep NBT must return error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("recursion depth"));
    }

    #[test]
    fn test_traverse_rejects_malformed_cb_ent_below_24_and_oob() {
        // 1. Unicode NBT leaf with cb_ent = 8 (< 24)
        let mut buf = vec![0u8; PST_PAGE_SIZE * 2];
        let bad_nbt = make_unicode_btpage(PTYPE_NBT, 1, 8, 0);
        buf[PST_PAGE_SIZE..PST_PAGE_SIZE * 2].copy_from_slice(&bad_nbt);

        let mut cursor = Cursor::new(buf);
        let mut nodes = Vec::new();
        let mut visited = HashSet::new();
        let err = traverse_nbt(&mut cursor, PST_PAGE_SIZE as u64, &mut nodes, false, &mut visited, 0)
            .expect_err("NBT leaf with cb_ent < 24 must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("cb_ent"));

        // 2. Unicode BBT leaf with cb_ent = 16 (< 24)
        let mut buf_bbt = vec![0u8; PST_PAGE_SIZE * 2];
        let bad_bbt = make_unicode_btpage(PTYPE_BBT, 1, 16, 0);
        buf_bbt[PST_PAGE_SIZE..PST_PAGE_SIZE * 2].copy_from_slice(&bad_bbt);

        let mut cursor_bbt = Cursor::new(buf_bbt);
        let mut bbt_map = HashMap::new();
        let mut visited_bbt = HashSet::new();
        let err_bbt = traverse_bbt(
            &mut cursor_bbt,
            PST_PAGE_SIZE as u64,
            &mut bbt_map,
            false,
            &mut visited_bbt,
            0,
        )
        .expect_err("BBT leaf with cb_ent < 24 must fail");
        assert_eq!(err_bbt.kind(), io::ErrorKind::InvalidData);
        assert!(err_bbt.to_string().contains("cb_ent"));

        // 3. Unicode NBT leaf with out-of-bounds c_ent * cb_ent > 488
        let mut buf_oob = vec![0u8; PST_PAGE_SIZE * 2];
        let oob_nbt = make_unicode_btpage(PTYPE_NBT, 200, 32, 0);
        buf_oob[PST_PAGE_SIZE..PST_PAGE_SIZE * 2].copy_from_slice(&oob_nbt);

        let mut cursor_oob = Cursor::new(buf_oob);
        let mut nodes_oob = Vec::new();
        let mut visited_oob = HashSet::new();
        let err_oob = traverse_nbt(
            &mut cursor_oob,
            PST_PAGE_SIZE as u64,
            &mut nodes_oob,
            false,
            &mut visited_oob,
            0,
        )
        .expect_err("NBT leaf with out-of-bounds c_ent must fail");
        assert_eq!(err_oob.kind(), io::ErrorKind::InvalidData);
        assert!(err_oob.to_string().contains("exceeds page capacity"));
    }

    #[test]
    fn test_open_handles_overflowing_page_offsets_without_panic() {
        let mut header = vec![0u8; PST_HEADER_SIZE];
        header[0..4].copy_from_slice(&0x2142444Eu32.to_be_bytes());
        header[0x0A..0x0C].copy_from_slice(&23u16.to_le_bytes());
        // Place overflowing u64::MAX - 10 offsets in fallback NBT/BBT header slots (0xBC and 0xCC)
        let huge_off = u64::MAX - 10;
        header[0xB4..0xBC].copy_from_slice(&4u64.to_le_bytes());
        header[0xBC..0xC4].copy_from_slice(&huge_off.to_le_bytes());
        header[0xC4..0xCC].copy_from_slice(&8u64.to_le_bytes());
        header[0xCC..0xD4].copy_from_slice(&huge_off.to_le_bytes());

        let reader = PstReader::open(Cursor::new(header)).expect("overflowing offsets must not panic");
        assert!(reader.nbt_entries().is_empty());
    }

    #[test]
    fn test_read_data_stream_enforces_byte_cap_and_cycle_guard() {
        let mut backing = vec![0u8; 4096];
        // Leaf block 1 (BID 0x04) at offset 0: 1024 bytes of 'A'
        backing[0..1024].fill(b'A');
        // Leaf block 2 (BID 0x08) at offset 1024: 1024 bytes of 'B'
        backing[1024..2048].fill(b'B');
        // XBLOCK (BID 0x0A, internal bit 0x02 set) at offset 2048 pointing to BID 0x04, 0x08, and cyclic self 0x0A
        let mut xblock = Vec::new();
        xblock.push(0x01); // btype XBLOCK
        xblock.push(0x01); // cLevel = 1
        xblock.extend_from_slice(&3u16.to_le_bytes()); // cEnt = 3
        xblock.extend_from_slice(&2048u32.to_le_bytes()); // lcbTotal
        xblock.extend_from_slice(&0x04u64.to_le_bytes());
        xblock.extend_from_slice(&0x08u64.to_le_bytes());
        xblock.extend_from_slice(&0x0Au64.to_le_bytes()); // self-cycle
        backing[2048..2048 + xblock.len()].copy_from_slice(&xblock);

        let mut bbt_map = HashMap::new();
        bbt_map.insert(0x04, (0, 1024));
        bbt_map.insert(0x08, (1024, 1024));
        bbt_map.insert(0x0A, (2048, u32::try_from(xblock.len()).unwrap()));

        let mut pst = PstReader {
            reader: Cursor::new(backing),
            format_name: "Test PST".to_string(),
            crypt_method: NDB_CRYPT_NONE,
            is_ansi: false,
            bbt_map,
            nbt_nodes: Vec::new(),
        };

        // Under generous limit, cycle is skipped and 2048 bytes assembled cleanly
        let ok = pst
            .read_data_stream_with_limit(0x0A, 4096)
            .expect("within limit should succeed");
        assert_eq!(ok.len(), 2048);

        // Under tight limit (1500 < 2048), cap triggers and returns None without exceeding limit
        assert!(pst.read_data_stream_with_limit(0x0A, 1500).is_none());
    }

    #[test]
    fn test_sniff_html_stream_deduplicates_bids_and_enforces_cap() {
        let mut backing = vec![0u8; 4096];
        let html_chunk = b"<html><body>Hello</body></html>";
        backing[0..html_chunk.len()].copy_from_slice(html_chunk);
        let pad_chunk = vec![b'X'; 512];
        backing[256..256 + pad_chunk.len()].copy_from_slice(&pad_chunk);

        // Indirect BID list at offset 1024: repeats BID 0x04 three times + BID 0x08
        let mut bid_list = vec![0u8; 8];
        for part_bid in [0x04u64, 0x04, 0x04, 0x08, 0x0C] {
            bid_list.extend_from_slice(&part_bid.to_le_bytes());
        }
        backing[1024..1024 + bid_list.len()].copy_from_slice(&bid_list);

        let mut bbt_map = HashMap::new();
        bbt_map.insert(0x04, (0, u32::try_from(html_chunk.len()).unwrap()));
        bbt_map.insert(0x08, (256, u32::try_from(pad_chunk.len()).unwrap()));
        bbt_map.insert(0x0C, (1024, u32::try_from(bid_list.len()).unwrap()));

        let mut pst = PstReader {
            reader: Cursor::new(backing),
            format_name: "Test PST".to_string(),
            crypt_method: NDB_CRYPT_NONE,
            is_ansi: false,
            bbt_map,
            nbt_nodes: Vec::new(),
        };

        // Duplicate BID 0x04 and self-reference 0x0C are skipped; only one copy of html_chunk + pad_chunk assembled
        let html = pst.sniff_html_stream_with_limit(0x0C, 1024).expect("html within limit");
        assert_eq!(html.matches("<html>").count(), 1);
        assert_eq!(html.len(), html_chunk.len() + pad_chunk.len());

        // Tight limit rejects stream exceeding cap
        assert!(pst.sniff_html_stream_with_limit(0x0C, 200).is_none());
    }
}
