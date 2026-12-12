//! Container APFS (nx_superblock_t): trova il checkpoint più recente e
//! l'elenco dei volumi.

use crate::bail;
use crate::btree::Omap;
use crate::device::Device;
use crate::error::{Error, Result};
use crate::obj::*;
use crate::volume::Volume;

const NX_MAGIC: u32 = 0x4253_584e; // "NXSB"
const NX_MAX_FS: usize = 100;
const MAX_DESC_SCAN: u64 = 1 << 16;

pub struct Container {
    pub dev: Device,
    pub block_size: u64,
    pub block_count: u64,
    /// Transazione del checkpoint usato: tutte le letture la usano come limite.
    pub xid: u64,
    pub omap: Omap,
    pub fs_oids: Vec<u64>,
    /// Copia del superblock del checkpoint in uso (nx_superblock_t).
    pub sb: Vec<u8>,
}

impl Container {
    pub fn open(mut dev: Device) -> Result<Container> {
        let b0 = dev.read_raw(0, 4096)?;
        if le32(&b0, 32) != NX_MAGIC {
            bail!("superblock APFS (NXSB) non trovato: la sorgente non sembra un container APFS");
        }
        let bs = le32(&b0, 36) as u64;
        if !(4096..=65536).contains(&bs) || !bs.is_power_of_two() {
            bail!("dimensione dei blocchi non valida: {bs}");
        }
        dev.set_block_size(bs);

        // Il blocco 0 può essere vecchio: il superblock valido è quello con
        // lo xid più alto nell'area dei checkpoint.
        let b0 = dev.block(0)?;
        let mut best = b0.clone();
        let mut best_xid = if checksum_ok(&b0) { obj_xid(&b0) } else { 0 };
        let desc_blocks = le32(&b0, 104);
        let desc_base = le64(&b0, 112);
        if desc_blocks & 0x8000_0000 == 0 {
            // Tetto: un'area descrittori enorme indica un superblock corrotto.
            for i in 0..(desc_blocks as u64).min(MAX_DESC_SCAN) {
                let Ok(b) = dev.block(desc_base + i) else { continue };
                if obj_type(&b) == OT_NX_SUPERBLOCK
                    && le32(&b, 32) == NX_MAGIC
                    && checksum_ok(&b)
                    // A parità di xid vale la copia nell'area dei checkpoint:
                    // ha gli indici dei checkpoint, il blocco 0 può averli a zero.
                    && obj_xid(&b) >= best_xid
                {
                    best_xid = obj_xid(&b);
                    best = b;
                }
            }
        } else {
            eprintln!("attenzione: area dei checkpoint non contigua, uso il superblock nel blocco 0");
        }
        if best_xid == 0 {
            bail!("nessun superblock APFS valido (checksum errati)");
        }
        let sb = best;
        // L'UUID del container (nx_uuid) permette di ritrovare il disco se
        // viene scollegato e ricollegato con un altro numero.
        dev.set_identity(sb[72..88].try_into().unwrap());
        // Nessuna scrittura oltre la fine del container.
        dev.set_write_limit(le64(&sb, 40));
        let omap = Omap::open(&dev, le64(&sb, 160))?;
        let max_fs = (le32(&sb, 180) as usize).min(NX_MAX_FS);
        let fs_oids = (0..max_fs).map(|i| le64(&sb, 184 + 8 * i)).filter(|&o| o != 0).collect();
        Ok(Container {
            block_size: bs,
            block_count: le64(&sb, 40),
            xid: best_xid,
            omap,
            fs_oids,
            sb: sb.to_vec(),
            dev,
        })
    }

    pub fn volume(&self, idx: usize) -> Result<Volume<'_>> {
        let oid = *self.fs_oids.get(idx).ok_or_else(|| {
            Error::msg(format!("il volume {idx} non esiste (ce ne sono {})", self.fs_oids.len()))
        })?;
        Volume::open(self, oid)
    }
}
