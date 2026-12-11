//! Lettura dei campi little-endian e dell'intestazione comune degli oggetti APFS
//! (obj_phys_t, 32 byte: checksum, oid, xid, tipo, sottotipo).

pub const OT_NX_SUPERBLOCK: u32 = 0x01;
pub const OT_BTREE: u32 = 0x02;
pub const OT_BTREE_NODE: u32 = 0x03;
pub const OT_OMAP: u32 = 0x0b;

pub fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

pub fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

pub fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

pub fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

pub fn obj_type(b: &[u8]) -> u32 {
    le32(b, 24) & 0xffff
}

pub fn obj_xid(b: &[u8]) -> u64 {
    le64(b, 16)
}

/// Fletcher-64 come definito da Apple: calcolato su tutto il blocco tranne
/// i primi 8 byte (dove è memorizzato il checksum stesso).
pub fn fletcher64(b: &[u8]) -> u64 {
    const M: u64 = 0xffff_ffff;
    let (mut s1, mut s2) = (0u64, 0u64);
    for ch in b[8..].chunks_exact(4) {
        let w = u32::from_le_bytes(ch.try_into().unwrap()) as u64;
        s1 = (s1 + w) % M;
        s2 = (s2 + s1) % M;
    }
    let c1 = M - ((s1 + s2) % M);
    let c2 = M - ((s1 + c1) % M);
    (c2 << 32) | c1
}

pub fn checksum_ok(b: &[u8]) -> bool {
    b.len() >= 32 && le64(b, 0) == fletcher64(b)
}

/// Stringa terminata da NUL.
pub fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
