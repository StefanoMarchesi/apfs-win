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

/// Numero massimo di voci accettato (lo standard ne usa 128).
const MAX_ENTRIES: u32 = 1024;
/// Dimensione minima e massima di una voce (lo standard: 128 x 2^k).
const MIN_ENTRY_SIZE: u32 = 128;
const MAX_ENTRY_SIZE: u32 = 4096;
/// Tetto sulla dimensione totale della tabella letta dal disco.
const MAX_TABLE_BYTES: usize = 1 << 20;

pub fn find_apfs_offset(path: &str) -> Result<u64> {
    let dev = Device::open(path, 0)?;
    let head = dev.read_raw(0, 16384)?;
    find_in(&head, |off, len| dev.read_raw(off, len))
}

/// Logica di `find_apfs_offset` separata dalla lettura, per i test.
/// `head` sono i primi 16 KiB della sorgente; `read(off, len)` legge byte
/// assoluti dalla sorgente.
fn find_in(head: &[u8], read: impl Fn(u64, usize) -> Result<Vec<u8>>) -> Result<u64> {
    if head.len() < 16384 {
        bail!("sorgente troppo piccola per contenere una tabella GPT");
    }
    // La sorgente è già un container APFS (immagine della sola partizione).
    if le32(head, 32) == NX_MAGIC {
        return Ok(0);
    }
    for ss in [512usize, 4096] {
        if &head[ss..ss + 8] != b"EFI PART" {
            continue;
        }
        let h = &head[ss..];
        let ent_lba = le64(h, 72);
        let n32 = le32(h, 80);
        let esz32 = le32(h, 84);
        if n32 == 0 || n32 > MAX_ENTRIES {
            bail!("tabella GPT anomala: {n32} voci (massimo {MAX_ENTRIES})");
        }
        if !(MIN_ENTRY_SIZE..=MAX_ENTRY_SIZE).contains(&esz32) || !esz32.is_power_of_two() {
            bail!("tabella GPT anomala: voci da {esz32} byte (ammessi 128..{MAX_ENTRY_SIZE}, potenze di 2)");
        }
        let (n, esz) = (n32 as usize, esz32 as usize);
        let total = match n.checked_mul(esz) {
            Some(t) if t <= MAX_TABLE_BYTES => t,
            _ => bail!("tabella GPT anomala: {n} voci da {esz} byte superano {MAX_TABLE_BYTES} byte"),
        };
        if ent_lba < 2 {
            bail!("tabella GPT anomala: voci all'LBA {ent_lba}");
        }
        let Some(tbl_off) = ent_lba.checked_mul(ss as u64) else {
            bail!("tabella GPT anomala: LBA delle voci {ent_lba} fuori intervallo");
        };
        let tbl = read(tbl_off, total)?;
        if tbl.len() < total {
            bail!("tabella GPT troncata");
        }
        let mut found: Vec<u64> = Vec::new();
        for e in tbl.chunks_exact(esz) {
            if e[..16] != APFS_GUID {
                continue;
            }
            let first = le64(e, 32);
            match first.checked_mul(ss as u64) {
                Some(off) if first != 0 => found.push(off),
                _ => bail!("partizione APFS con LBA iniziale non valido ({first})"),
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use std::cell::Cell;

    /// Disco sintetico: intestazione GPT con settori da 512 byte e una voce
    /// APFS all'LBA 40.
    fn disco(n: u32, esz: u32, ent_lba: u64) -> Vec<u8> {
        let mut d = vec![0u8; 64 * 1024];
        d[512..520].copy_from_slice(b"EFI PART");
        d[512 + 72..512 + 80].copy_from_slice(&ent_lba.to_le_bytes());
        d[512 + 80..512 + 84].copy_from_slice(&n.to_le_bytes());
        d[512 + 84..512 + 88].copy_from_slice(&esz.to_le_bytes());
        let e = 1024;
        d[e..e + 16].copy_from_slice(&APFS_GUID);
        d[e + 32..e + 40].copy_from_slice(&40u64.to_le_bytes());
        d
    }

    fn cerca(d: &[u8], letti: &Cell<usize>) -> Result<u64> {
        find_in(&d[..16384], |off, len| {
            letti.set(letti.get().max(len));
            let o = off as usize;
            if o.checked_add(len).is_none_or(|e| e > d.len()) {
                return Err(Error::msg("fuori dal disco"));
            }
            Ok(d[o..o + len].to_vec())
        })
    }

    #[test]
    fn gpt_valida_e_limiti() {
        let letti = Cell::new(0);
        assert_eq!(cerca(&disco(128, 128, 2), &letti).unwrap(), 40 * 512);
        assert_eq!(letti.get(), 128 * 128);

        // Voci enormi o in numero eccessivo: rifiutate prima di leggere.
        for (n, esz) in [(1, u32::MAX), (1024, 1 << 31), (0, 128), (2000, 128), (128, 100), (128, 192), (1024, 4096)] {
            let letti = Cell::new(0);
            assert!(cerca(&disco(n, esz, 2), &letti).is_err(), "{n} x {esz}");
            assert_eq!(letti.get(), 0, "{n} x {esz} non deve leggere");
        }
        // LBA della tabella che trabocca o non valido.
        assert!(cerca(&disco(128, 128, u64::MAX), &Cell::new(0)).is_err());
        assert!(cerca(&disco(128, 128, 0), &Cell::new(0)).is_err());

        // Partizione APFS con LBA iniziale che trabocca.
        let mut d = disco(128, 128, 2);
        d[1024 + 32..1024 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(cerca(&d, &Cell::new(0)).is_err());

        // Container APFS diretto e sorgente troppo corta.
        let mut c = vec![0u8; 16384];
        c[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        assert_eq!(cerca(&c, &Cell::new(0)).unwrap(), 0);
        assert!(find_in(&c[..100], |_, _| Ok(vec![])).is_err());
    }
}
