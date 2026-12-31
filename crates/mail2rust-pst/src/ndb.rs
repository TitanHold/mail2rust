use byteorder::{LittleEndian, WriteBytesExt};
use crc32fast::Hasher;
use std::io::{self, Write};
use zerocopy::big_endian::U32 as BeU32;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub const PST_UNICODE_MAGIC: u32 = 0x4E44424E; // "!BDN"
pub const PST_CLIENT_MAGIC: u16 = 0x4D53; // "SM" (bytes 53 4D when written little-endian)
pub const PST_UNICODE_VER: u16 = 23; // Outlook 2003 - 2024 / M365
pub const PST_CLIENT_VER: u16 = 19;
pub const PST_HEADER_SIZE: usize = 564; // MS-PST file header is 564 bytes

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct PstHeaderRaw {
    pub magic_be: BeU32,
    pub _pad_04: [u8; 6],
    pub w_ver: U16,
    pub _pad_0c: [u8; 168],
    pub root_brefs: [u8; 72],
    pub _pad_fc: [u8; 209],
    pub b_crypt_method_ansi: u8,
    pub _pad_1ce: [u8; 51],
    pub b_crypt_method_unicode: u8,
    pub _pad_202: [u8; 50],
}

const _: () = assert!(size_of::<PstHeaderRaw>() == PST_HEADER_SIZE);

impl PstHeaderRaw {
    fn read_u32_in_brefs(&self, rel: usize) -> u64 {
        U32::ref_from_bytes(&self.root_brefs[rel..rel + 4])
            .map(|v| u64::from(v.get()))
            .unwrap_or(0)
    }

    fn read_u64_in_brefs(&self, rel: usize) -> u64 {
        U64::ref_from_bytes(&self.root_brefs[rel..rel + 8])
            .map(|v| v.get())
            .unwrap_or(0)
    }

    pub fn ansi_roots(&self) -> (u64, u64, u64, u64) {
        (
            self.read_u32_in_brefs(0x04),
            self.read_u32_in_brefs(0x08),
            self.read_u32_in_brefs(0x0C),
            self.read_u32_in_brefs(0x10),
        )
    }

    /// Reads `(bid, offset)` pair at `rel_to_0xb4` within `root_brefs`.
    pub fn unicode_bref_pair(&self, rel_to_0xb4: usize) -> (u64, u64) {
        (
            self.read_u64_in_brefs(rel_to_0xb4),
            self.read_u64_in_brefs(rel_to_0xb4 + 8),
        )
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct BtreePageTrailerRaw {
    pub c_ent: u8,
    pub c_ent_max: u8,
    pub cb_ent: u8,
    pub c_level: u8,
    pub dw_padding: U32,
    pub ptype: u8,
    pub ptype_repeat: u8,
    pub w_sig: U16,
    pub dw_crc: U32,
    pub bid: U64,
}

const _: () = assert!(size_of::<BtreePageTrailerRaw>() == 24);

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct BtreePageTrailerAnsiRaw {
    pub c_ent: u8,
    pub c_ent_max: u8,
    pub cb_ent: u8,
    pub c_level: u8,
    pub ptype: u8,
    pub ptype_repeat: u8,
    pub w_sig: U16,
    pub bid: U32,
    pub dw_crc: U32,
}

const _: () = assert!(size_of::<BtreePageTrailerAnsiRaw>() == 16);

pub const PST_PAGE_SIZE: usize = 512;
pub const PST_PAGE_DATA_SIZE: usize = 496;
// NOTE: MS-PST page trailers do not use a fixed wSig. Genuine files carry
// varying values here (and 0x0000 on AMap/PMap pages). Do not gate on it.
pub const PST_TRAILER_SIG: u16 = 0x0000;

pub const PTYPE_BBT: u8 = 0x80;
pub const PTYPE_NBT: u8 = 0x81;
pub const PTYPE_FMAP: u8 = 0x82;
pub const PTYPE_PMAP: u8 = 0x83;
pub const PTYPE_AMAP: u8 = 0x84;
pub const PTYPE_FPMAP: u8 = 0x85;

pub const AMAP_START_OFFSET: u64 = 0x4400;
pub const PMAP_START_OFFSET: u64 = 0x4600;
pub const DATA_START_OFFSET: u64 = 0x4800;

pub const NID_MESSAGE_STORE: u32 = 0x21;
pub const NID_NAME_TO_ID_MAP: u32 = 0x61;
pub const NID_ROOT_FOLDER: u32 = 0x122;
pub const NID_ATTACHMENT_TABLE: u32 = 0x0671;
pub const NID_RECIPIENT_TABLE: u32 = 0x0692;

pub const NID_TYPE_NORMAL_FOLDER: u8 = 0x02;
pub const NID_TYPE_NORMAL_MESSAGE: u8 = 0x04;
pub const NID_TYPE_ATTACHMENT: u8 = 0x0E;
pub const NID_TYPE_ATTACHMENT_TABLE: u8 = 0x11;
pub const NID_TYPE_RECIPIENT_TABLE: u8 = 0x12;

pub const NDB_CRYPT_NONE: u8 = 0x00;
pub const NDB_CRYPT_PERMUTE: u8 = 0x01;
pub const NDB_CRYPT_CYCLIC: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PstEncryption {
    None,
    #[default]
    Permute,
    Cyclic,
}

impl PstEncryption {
    pub fn as_u8(&self) -> u8 {
        match self {
            PstEncryption::None => NDB_CRYPT_NONE,
            PstEncryption::Permute => NDB_CRYPT_PERMUTE,
            PstEncryption::Cyclic => NDB_CRYPT_CYCLIC,
        }
    }

    pub fn from_u8(val: u8) -> Self {
        match val {
            NDB_CRYPT_CYCLIC => PstEncryption::Cyclic,
            NDB_CRYPT_NONE => PstEncryption::None,
            _ => PstEncryption::Permute,
        }
    }
}

/// Official Microsoft [MS-PST] 5.1 Permutative and Cyclic Encoding Tables (mpbbCrypt: R, S, I)
#[rustfmt::skip]
pub static MPBB: [u8; 768] = [
     65,  54,  19,  98, 168,  33, 110, 187, 244,  22, 204,   4, 127, 100, 232,  93,
     30, 242, 203,  42, 116, 197,  94,  53, 210, 149,  71, 158, 150,  45, 154, 136,
     76, 125, 132,  63, 219, 172,  49, 182,  72,  95, 246, 196, 216,  57, 139, 231,
     35,  59,  56, 142, 200, 193, 223,  37, 177,  32, 165,  70,  96,  78, 156, 251,
    170, 211,  86,  81,  69, 124,  85,   0,   7, 201,  43, 157, 133, 155,   9, 160,
    143, 173, 179,  15,  99, 171, 137,  75, 215, 167,  21,  90, 113, 102,  66, 191,
     38,  74, 107, 152, 250, 234, 119,  83, 178, 112,   5,  44, 253,  89,  58, 134,
    126, 206,   6, 235, 130, 120,  87, 199, 141,  67, 175, 180,  28, 212,  91, 205,
    226, 233,  39,  79, 195,   8, 114, 128, 207, 176, 239, 245,  40, 109, 190,  48,
     77,  52, 146, 213,  14,  60,  34,  50, 229, 228, 249, 159, 194, 209,  10, 129,
     18, 225, 238, 145, 131, 118, 227, 151, 230,  97, 138,  23, 121, 164, 183, 220,
    144, 122,  92, 140,   2, 166, 202, 105, 222,  80,  26,  17, 147, 185,  82, 135,
     88, 252, 237,  29,  55,  73,  27, 106, 224,  41,  51, 153, 189, 108, 217, 148,
    243,  64,  84, 111, 240, 198, 115, 184, 214,  62, 101,  24,  68,  31, 221, 103,
     16, 241,  12,  25, 236, 174,   3, 161,  20, 123, 169,  11, 255, 248, 163, 192,
    162,   1, 247,  46, 188,  36, 104, 117,  13, 254, 186,  47, 181, 208, 218,  61,
     20,  83,  15,  86, 179, 200, 122, 156, 235, 101,  72,  23,  22,  21, 159,   2,
    204,  84, 124, 131,   0,  13,  12,  11, 162,  98, 168, 118, 219, 217, 237, 199,
    197, 164, 220, 172, 133, 116, 214, 208, 167, 155, 174, 154, 150, 113, 102, 195,
     99, 153, 184, 221, 115, 146, 142, 132, 125, 165,  94, 209,  93, 147, 177,  87,
     81,  80, 128, 137,  82, 148,  79,  78,  10, 107, 188, 141, 127, 110,  71,  70,
     65,  64,  68,   1,  17, 203,   3,  63, 247, 244, 225, 169, 143,  60,  58, 249,
    251, 240,  25,  48, 130,   9,  46, 201, 157, 160, 134,  73, 238, 111,  77, 109,
    196,  45, 129,  52,  37, 135,  27, 136, 170, 252,   6, 161,  18,  56, 253,  76,
     66, 114, 100,  19,  55,  36, 106, 117, 119,  67, 255, 230, 180,  75,  54,  92,
    228, 216,  53,  61,  69, 185,  44, 236, 183,  49,  43,  41,   7, 104, 163,  14,
    105, 123,  24, 158,  33,  57, 190,  40,  26,  91, 120, 245,  35, 202,  42, 176,
    175,  62, 254,   4, 140, 231, 229, 152,  50, 149, 211, 246,  74, 232, 166, 234,
    233, 243, 213,  47, 112,  32, 242,  31,   5, 103, 173,  85,  16, 206, 205, 227,
     39,  59, 218, 186, 215, 194,  38, 212, 145,  29, 210,  28,  34,  51, 248, 250,
    241,  90, 239, 207, 144, 182, 139, 181, 189, 192, 191,   8, 151,  30, 108, 226,
     97, 224, 198, 193,  89, 171, 187,  88, 222,  95, 223,  96, 121, 126, 178, 138,
     71, 241, 180, 230,  11, 106, 114,  72, 133,  78, 158, 235, 226, 248, 148,  83,
    224, 187, 160,   2, 232,  90,   9, 171, 219, 227, 186, 198, 124, 195,  16, 221,
     57,   5, 150,  48, 245,  55,  96, 130, 140, 201,  19,  74, 107,  29, 243, 251,
    143,  38, 151, 202, 145,  23,   1, 196,  50,  45, 110,  49, 149, 255, 217,  35,
    209,   0,  94, 121, 220,  68,  59,  26,  40, 197,  97,  87,  32, 144,  61, 131,
    185,  67, 190, 103, 210,  70,  66, 118, 192, 109,  91, 126, 178,  15,  22,  41,
     60, 169,   3,  84,  13, 218,  93, 223, 246, 183, 199,  98, 205, 141,   6, 211,
    105,  92, 134, 214,  20, 247, 165, 102, 117, 172, 177, 233,  69,  33, 112,  12,
    135, 159, 116, 164,  34,  76, 111, 191,  31,  86, 170,  46, 179, 120,  51,  80,
    176, 163, 146, 188, 207,  25,  28, 167,  99, 203,  30,  77,  62,  75,  27, 155,
     79, 231, 240, 238, 173,  58, 181,  89,   4, 234,  64,  85,  37,  81, 229, 122,
    137,  56, 104,  82, 123, 252,  39, 174, 215, 189, 250,   7, 244, 204, 142,  95,
    239,  53, 156, 132,  43,  21, 213, 119,  52,  73, 182,  18,  10, 127, 113, 136,
    253, 157,  24,  65, 125, 147, 216,  88,  44, 206, 254,  36, 175, 222, 184,  54,
    200, 161, 128, 166, 153, 152, 168,  47,  14, 129, 101, 115, 228, 194, 162, 138,
    212, 225,  17, 208,   8, 139,  42, 242, 237, 154, 100,  63, 193, 108, 249, 236,
];

pub static PERMUTE_TABLE: std::sync::LazyLock<&'static [u8]> = std::sync::LazyLock::new(|| &MPBB[0..256]);

pub fn permute_bytes(data: &mut [u8]) {
    for b in data.iter_mut() {
        *b = MPBB[*b as usize];
    }
}

pub static DEPERMUTE_TABLE: std::sync::LazyLock<&'static [u8]> = std::sync::LazyLock::new(|| &MPBB[512..768]);

pub fn depermute_bytes(data: &mut [u8]) {
    for b in data.iter_mut() {
        *b = MPBB[512 + *b as usize];
    }
}

/// NDB_CRYPT_CYCLIC symmetric cipher per Microsoft [MS-PST] 5.2.
/// Encodes or decodes data blocks in place; the key is the low 32 bits of the block BID.
#[allow(clippy::cast_possible_truncation)]
pub fn cyclic_crypt(buf: &mut [u8], bid: u64) {
    let key = bid as u32;
    let mut w = (key ^ (key >> 16)) as u16;
    for p in buf.iter_mut() {
        let mut b = p.wrapping_add(w as u8);
        b = MPBB[b as usize];
        b = b.wrapping_add((w >> 8) as u8);
        b = MPBB[256 + b as usize];
        b = b.wrapping_sub((w >> 8) as u8);
        b = MPBB[512 + b as usize];
        *p = b.wrapping_sub(w as u8);
        w = w.wrapping_add(1);
    }
}

/// Compute Microsoft Outlook CRC32 password hash stored in PidTagPstPassword (0x67FF0003)
pub fn compute_pst_password_crc(password: &str) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(password.as_bytes());
    hasher.finalize()
}

#[derive(Debug, Clone, Copy)]
pub struct Bref {
    pub bid: u64,
    pub ib: u64,
}

impl Bref {
    pub fn write_le<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_u64::<LittleEndian>(self.bid)?;
        writer.write_u64::<LittleEndian>(self.ib)?;
        Ok(())
    }
}

/// Microsoft Outlook "weak" CRC-32: reflected polynomial 0xEDB88320, initial
/// value 0, NO final inversion. This is NOT the standard zlib/crc32fast CRC.
pub fn weak_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &byte in data {
        let mut c = crc ^ (byte as u32);
        for _ in 0..8 {
            c = if c & 1 == 1 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
        }
        crc = c;
    }
    crc
}

pub fn calculate_partial_header_crc(header: &[u8; PST_HEADER_SIZE]) -> u32 {
    // In MS-PST, dwCRCPartial is the weak CRC-32 of 471 bytes from 0x08 to 0x1DF.
    weak_crc32(&header[0x08..0x1DF])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTrailer {
    pub ptype: u8,
    pub ptype_repeat: u8,
    pub w_sig: u16,
    pub dw_crc: u32,
    pub bid: u64,
}

impl PageTrailer {
    pub fn new(ptype: u8, bid: u64, page_data_496: &[u8]) -> Self {
        let dw_crc = weak_crc32(&page_data_496[0..PST_PAGE_DATA_SIZE]);
        Self {
            ptype,
            ptype_repeat: ptype,
            w_sig: PST_TRAILER_SIG,
            dw_crc,
            bid,
        }
    }

    pub fn write_to_slice(&self, slice: &mut [u8]) {
        if slice.len() >= 16 {
            slice[0] = self.ptype;
            slice[1] = self.ptype_repeat;
            slice[2..4].copy_from_slice(&self.w_sig.to_le_bytes());
            slice[4..8].copy_from_slice(&self.dw_crc.to_le_bytes());
            slice[8..16].copy_from_slice(&self.bid.to_le_bytes());
        }
    }

    pub fn verify(page_512: &[u8], expected_ptype: u8) -> bool {
        if page_512.len() < PST_PAGE_SIZE {
            return false;
        }
        let ptype = page_512[496];
        let ptype_repeat = page_512[497];
        let declared_crc = u32::from_le_bytes([page_512[500], page_512[501], page_512[502], page_512[503]]);

        if ptype != expected_ptype || ptype_repeat != expected_ptype {
            return false;
        }

        let calc_crc = weak_crc32(&page_512[0..PST_PAGE_DATA_SIZE]);
        calc_crc == declared_crc
    }
}
