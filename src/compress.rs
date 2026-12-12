//! File compressi in modo trasparente da macOS (decmpfs).
//! Supportati: zlib (tipi 3 e 4) e dati non compressi (tipo 1).
//! LZVN e LZFSE (tipi 7, 8, 11, 12) non sono ancora supportati.

use crate::bail;
use crate::error::{Error, Result};
use crate::obj::*;
use crate::volume::{Inode, Volume};

const DECMPFS_MAGIC: u32 = 0x636d_7066; // "fpmc"

fn header(vol: &Volume, ino: &Inode) -> Result<Vec<u8>> {
    let h = vol
        .xattr(ino.id, "com.apple.decmpfs")?
        .ok_or_else(|| Error::msg("file compresso senza attributo com.apple.decmpfs"))?;
    if h.len() < 16 || le32(&h, 0) != DECMPFS_MAGIC {
        bail!("intestazione decmpfs non valida");
    }
    Ok(h)
}

pub fn decmpfs_size(vol: &Volume, ino: &Inode) -> Result<u64> {
    Ok(le64(&header(vol, ino)?, 8))
}

pub fn decmpfs(vol: &Volume, ino: &Inode) -> Result<Vec<u8>> {
    let h = header(vol, ino)?;
    let ctype = le32(&h, 4);
    let size = le64(&h, 8) as usize;
    let payload = &h[16..];
    let mut out = match ctype {
        1 => payload.to_vec(),
        3 => zlib_chunk(payload)?,
        4 => {
            let r = vol
                .xattr(ino.id, "com.apple.ResourceFork")?
                .ok_or_else(|| Error::msg("file compresso senza resource fork"))?;
            zlib_rsrc(&r, size)?
        }
        7 | 8 => bail!("compressione LZVN non ancora supportata"),
        11 | 12 => bail!("compressione LZFSE non ancora supportata"),
        t => bail!("tipo di compressione decmpfs {t} sconosciuto"),
    };
    out.truncate(size);
    Ok(out)
}

/// Un blocco zlib; se il primo byte ha i 4 bit bassi a 0xF i dati sono
/// salvati senza compressione dopo quel byte.
fn zlib_chunk(c: &[u8]) -> Result<Vec<u8>> {
    match c.first() {
        None => Ok(Vec::new()),
        Some(&b) if b & 0x0f == 0x0f => Ok(c[1..].to_vec()),
        Some(_) => miniz_oxide::inflate::decompress_to_vec_zlib(c)
            .map_err(|e| Error::msg(format!("decompressione zlib fallita: {e:?}"))),
    }
}

/// Resource fork con tabella di blocchi da 64 KiB compressi con zlib.
fn zlib_rsrc(r: &[u8], size: usize) -> Result<Vec<u8>> {
    if r.len() < 16 {
        bail!("resource fork troppo corto");
    }
    let base = be32(r, 0) as usize + 4;
    if base + 4 > r.len() {
        bail!("resource fork malformato");
    }
    let count = le32(r, base) as usize;
    // Tetto alla riserva: `size` viene da un'intestazione su disco.
    let mut out = Vec::with_capacity(size.min(64 << 20));
    for i in 0..count {
        let e = base + 4 + i * 8;
        if e + 8 > r.len() {
            bail!("tabella del resource fork fuori dai limiti");
        }
        let off = base + le32(r, e) as usize;
        let len = le32(r, e + 4) as usize;
        let chunk = r
            .get(off..off + len)
            .ok_or_else(|| Error::msg("blocco del resource fork fuori dai limiti"))?;
        out.extend(zlib_chunk(chunk)?);
    }
    Ok(out)
}
