//! Trova l'offset del container APFS leggendo la tabella delle partizioni GPT.

use crate::bail;
use crate::device::Device;
use crate::error::Result;
use crate::obj::*;

/// GUID del tipo di partizione APFS (7C3457EF-0000-11AA-AA11-00306543ECAC)
/// nella codifica mista little/big-endian usata su disco.
const APFS_GUID: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
const NX_MAGIC: u32 = 0x4253_584e; // "NXSB"

pub fn find_apfs_offset(path: &str) -> Result<u64> {
    let dev = Device::open(path, 0)?;
    let head = dev.read_raw(0, 16384)?;
    // La sorgente è già un container APFS (immagine della sola partizione).
    if le32(&head, 32) == NX_MAGIC {
        return Ok(0);
    }
    for ss in [512usize, 4096] {
        if &head[ss..ss + 8] != b"EFI PART" {
            continue;
        }
        let h = &head[ss..];
        let ent_lba = le64(h, 72);
        let n = le32(h, 80) as usize;
        let esz = le32(h, 84) as usize;
        if esz < 128 || n == 0 || n > 1024 {
            bail!("tabella GPT anomala ({n} voci da {esz} byte)");
        }
        let tbl = dev.read_raw(ent_lba * ss as u64, n * esz)?;
        let found: Vec<u64> = (0..n)
            .map(|i| &tbl[i * esz..(i + 1) * esz])
            .filter(|e| e[..16] == APFS_GUID)
            .map(|e| le64(e, 32) * ss as u64)
            .collect();
        match found.len() {
            0 => bail!("nessuna partizione APFS nella tabella GPT"),
            1 => return Ok(found[0]),
            k => {
                eprintln!("attenzione: {k} partizioni APFS, uso la prima (usa --offset per sceglierne un'altra)");
                return Ok(found[0]);
            }
        }
    }
    bail!("non trovo né una tabella GPT né un container APFS (prova con --offset)")
}
