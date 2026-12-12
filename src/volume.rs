//! Volume APFS (apfs_superblock_t) e lettura del file system: inode,
//! cartelle, attributi estesi e contenuto dei file.

use crate::bail;
use crate::btree::{Omap, Tree};
use crate::compress;
use crate::container::Container;
use crate::error::{Error, Result};
use crate::obj::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use unicode_normalization::UnicodeNormalization;

pub const ROOT_DIR_ID: u64 = 2;

const APSB_MAGIC: u32 = 0x4253_5041; // "APSB"

// Tipi di record nel B-tree del file system (4 bit alti della chiave).
const T_INODE: u8 = 3;
const T_XATTR: u8 = 4;
const T_FILE_EXTENT: u8 = 8;
const T_DIR_REC: u8 = 9;

const APFS_FS_UNENCRYPTED: u64 = 0x1;
const INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
const INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
const INCOMPAT_SEALED_VOLUME: u64 = 0x20;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const UF_COMPRESSED: u32 = 0x20;

/// Tipo di extended field con il data stream (j_dstream_t) del file.
const INO_EXT_TYPE_DSTREAM: u8 = 8;
/// Tipo di extended field con la chiave delle statistiche di cartella.
const INO_EXT_TYPE_DIR_STATS_KEY: u8 = 10;

/// Massimo stream letto tutto in memoria (read_stream_all).
const MAX_STREAM_IN_RAM: u64 = 4 << 30;

#[derive(Clone, Debug, Default)]
pub struct Inode {
    pub id: u64,
    pub parent: u64,
    /// Identificativo del data stream: chiave dei record di extent.
    pub private_id: u64,
    pub create_ns: u64,
    pub mod_ns: u64,
    pub change_ns: u64,
    pub access_ns: u64,
    pub nlink: u32,
    pub bsd_flags: u32,
    /// j_inode_val_t.internal_flags (offset 48): WAS_CLONED, ecc.
    pub internal_flags: u64,
    #[allow(dead_code)]
    pub uid: u32,
    #[allow(dead_code)]
    pub gid: u32,
    pub mode: u16,
    /// Dimensione logica del data stream (0 se assente).
    pub size: u64,
    pub alloc: u64,
    pub has_dstream: bool,
    /// Presente l'xfield INO_EXT_TYPE_DIR_STATS_KEY (statistiche di cartella).
    pub dir_stats_xf: bool,
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    pub fn is_compressed(&self) -> bool {
        self.bsd_flags & UF_COMPRESSED != 0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Extent {
    pub logical: u64,
    pub len: u64,
    /// 0 = zona sparsa (zeri).
    pub phys: u64,
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    pub id: u64,
    pub dtype: u8,
}

pub struct Volume<'c> {
    pub c: &'c Container,
    /// oid virtuale del superblock del volume (chiave nell'object map del container).
    pub oid: u64,
    /// apfs_incompatible_features del superblock del volume.
    pub incompat: u64,
    pub omap: Omap,
    pub root_tree: u64,
    pub name: String,
    pub role: u16,
    pub encrypted: bool,
    pub case_insensitive: bool,
    pub sealed: bool,
    hashed_names: bool,
    pub num_files: u64,
    pub num_dirs: u64,
    ext_cache: Mutex<HashMap<u64, Arc<Vec<Extent>>>>,
    dec_cache: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
}

pub fn role_name(role: u16) -> &'static str {
    match role {
        0x0000 => "-",
        0x0001 => "System",
        0x0002 => "User",
        0x0004 => "Recovery",
        0x0008 => "VM",
        0x0010 => "Preboot",
        0x0020 => "Installer",
        0x0040 => "Data",
        0x0080 => "Baseband",
        0x00c0 => "Update",
        0x0100 => "xART",
        0x0140 => "Hardware",
        0x0180 => "Backup",
        0x0200 => "Enterprise",
        0x0280 => "Prelogin",
        _ => "altro",
    }
}

/// (identificativo oggetto, tipo di record) dalla chiave j_key_t.
pub fn split_key(k: &[u8]) -> (u64, u8) {
    if k.len() < 8 {
        return (0, 0);
    }
    let v = le64(k, 0);
    (v & 0x0fff_ffff_ffff_ffff, (v >> 60) as u8)
}

fn parse_inode(id: u64, v: &[u8]) -> Result<Inode> {
    if v.len() < 92 {
        bail!("record dell'inode {id} troppo corto");
    }
    let mut ino = Inode {
        id,
        parent: le64(v, 0),
        private_id: le64(v, 8),
        create_ns: le64(v, 16),
        mod_ns: le64(v, 24),
        change_ns: le64(v, 32),
        access_ns: le64(v, 40),
        nlink: le32(v, 56),
        bsd_flags: le32(v, 68),
        internal_flags: le64(v, 48),
        uid: le32(v, 72),
        gid: le32(v, 76),
        mode: le16(v, 80),
        ..Default::default()
    };
    // Extended fields (xf_blob_t): intestazioni da 4 byte, poi i dati
    // allineati a 8 byte.
    if v.len() >= 96 {
        let n = le16(v, 92) as usize;
        let mut hdr = 96;
        let mut data = 96 + n * 4;
        for _ in 0..n {
            if hdr + 4 > v.len() {
                break;
            }
            let t = v[hdr];
            let sz = le16(v, hdr + 2) as usize;
            if data + sz > v.len() {
                break;
            }
            if t == INO_EXT_TYPE_DSTREAM && sz >= 16 {
                ino.size = le64(v, data);
                ino.alloc = le64(v, data + 8);
                ino.has_dstream = true;
            }
            if t == INO_EXT_TYPE_DIR_STATS_KEY {
                ino.dir_stats_xf = true;
            }
            hdr += 4;
            data += (sz + 7) & !7;
        }
    }
    Ok(ino)
}

impl<'c> Volume<'c> {
    pub fn open(c: &'c Container, oid: u64) -> Result<Volume<'c>> {
        let paddr = c.omap.resolve(&c.dev, oid, c.xid)?;
        let b = c.dev.block(paddr)?;
        if le32(&b, 32) != APSB_MAGIC || !checksum_ok(&b) {
            bail!("superblock del volume (APSB) non valido al blocco {paddr}");
        }
        let incompat = le64(&b, 56);
        let fs_flags = le64(&b, 264);
        Ok(Volume {
            c,
            oid,
            incompat,
            omap: Omap::open(&c.dev, le64(&b, 128))?,
            root_tree: le64(&b, 136),
            name: cstr(&b[704..960]),
            role: le16(&b, 964),
            encrypted: fs_flags & APFS_FS_UNENCRYPTED == 0,
            case_insensitive: incompat & INCOMPAT_CASE_INSENSITIVE != 0,
            sealed: incompat & INCOMPAT_SEALED_VOLUME != 0,
            hashed_names: incompat & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE) != 0,
            num_files: le64(&b, 184),
            num_dirs: le64(&b, 192),
            ext_cache: Mutex::new(HashMap::new()),
            dec_cache: Mutex::new(HashMap::new()),
        })
    }

    fn tree(&self) -> Result<Tree<'_>> {
        if self.encrypted {
            bail!("il volume \"{}\" è cifrato: la decifratura non è ancora supportata", self.name);
        }
        Ok(Tree { dev: &self.c.dev, root: self.root_tree, omap: Some(&self.omap), fixed: None, xid: self.c.xid })
    }

    /// Tutti i record di tipo `typ` appartenenti all'oggetto `oid`.
    pub fn records(&self, oid: u64, typ: u8, f: &mut dyn FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let t = self.tree()?;
        t.scan(&|k| split_key(k).cmp(&(oid, typ)), f)
    }

    pub fn hashed(&self) -> bool {
        self.hashed_names
    }

    pub fn inode(&self, id: u64) -> Result<Inode> {
        let mut out = None;
        self.records(id, T_INODE, &mut |_, v| {
            out = Some(parse_inode(id, v)?);
            Ok(())
        })?;
        out.ok_or_else(|| Error::msg(format!("inode {id} non trovato")))
    }

    pub fn readdir(&self, id: u64) -> Result<Vec<DirEntry>> {
        let hashed = self.hashed_names;
        let mut out = Vec::new();
        self.records(id, T_DIR_REC, &mut |k, v| {
            // j_drec_hashed_key_t: lunghezza nei 10 bit bassi, poi l'hash.
            // j_drec_key_t: lunghezza su 16 bit.
            let (start, len) = if hashed {
                if k.len() < 12 {
                    return Ok(());
                }
                (12, (le32(k, 8) & 0x3ff) as usize)
            } else {
                if k.len() < 10 {
                    return Ok(());
                }
                (10, le16(k, 8) as usize)
            };
            if v.len() < 18 {
                return Ok(());
            }
            let name = cstr(&k[start..(start + len).min(k.len())]);
            out.push(DirEntry { name, id: le64(v, 0), dtype: (le16(v, 16) & 0xf) as u8 });
            Ok(())
        })?;
        Ok(out)
    }

    /// Forma dei nomi usata per i confronti e per l'hash: Unicode NFD e, se
    /// il volume non distingue le maiuscole, case folding completo (come APFS).
    pub fn norm(&self, s: &str) -> String {
        if self.case_insensitive {
            crate::casefold::fold_nfd(s)
        } else {
            s.nfd().collect()
        }
    }

    /// Cerca un nome dentro una cartella.
    pub fn lookup_in(&self, dir: u64, name: &str) -> Result<Option<DirEntry>> {
        let want = self.norm(name);
        Ok(self.readdir(dir)?.into_iter().find(|e| self.norm(&e.name) == want))
    }

    /// Risolve un percorso (separatori / o \) partendo dalla radice.
    pub fn lookup(&self, path: &str) -> Result<u64> {
        let mut cur = ROOT_DIR_ID;
        for comp in path.split(['/', '\\']).filter(|s| !s.is_empty()) {
            cur = self
                .lookup_in(cur, comp)?
                .ok_or_else(|| Error::msg(format!("non trovato: {comp} (in {path})")))?
                .id;
        }
        Ok(cur)
    }

    /// Valore di un attributo esteso, letto anche quando è salvato come stream.
    pub fn xattr(&self, id: u64, name: &str) -> Result<Option<Vec<u8>>> {
        let mut found: Option<Vec<u8>> = None;
        self.records(id, T_XATTR, &mut |k, v| {
            if k.len() >= 10 {
                let l = le16(k, 8) as usize;
                if cstr(&k[10..(10 + l).min(k.len())]) == name {
                    found = Some(v.to_vec());
                }
            }
            Ok(())
        })?;
        let Some(v) = found else { return Ok(None) };
        if v.len() < 4 {
            bail!("attributo {name} malformato");
        }
        let flags = le16(&v, 0);
        let len = le16(&v, 2) as usize;
        if flags & 0x2 != 0 {
            // XATTR_DATA_EMBEDDED
            let end = (4 + len).min(v.len());
            Ok(Some(v[4..end].to_vec()))
        } else if flags & 0x1 != 0 && v.len() >= 20 {
            // XATTR_DATA_STREAM: j_xattr_dstream_t (id dello stream + j_dstream_t)
            let sid = le64(&v, 4);
            let size = le64(&v, 12);
            Ok(Some(self.read_stream_all(sid, size)?))
        } else {
            bail!("attributo {name}: formato sconosciuto (flag {flags:#x})")
        }
    }

    #[allow(dead_code)]
    pub fn xattr_names(&self, id: u64) -> Result<Vec<String>> {
        let mut out = Vec::new();
        self.records(id, T_XATTR, &mut |k, _| {
            if k.len() >= 10 {
                let l = le16(k, 8) as usize;
                out.push(cstr(&k[10..(10 + l).min(k.len())]));
            }
            Ok(())
        })?;
        Ok(out)
    }

    pub fn symlink_target(&self, id: u64) -> Result<String> {
        let v = self
            .xattr(id, "com.apple.fs.symlink")?
            .ok_or_else(|| Error::msg("link simbolico senza destinazione"))?;
        Ok(cstr(&v))
    }

    fn extents(&self, stream_id: u64) -> Result<Arc<Vec<Extent>>> {
        if let Some(e) = self.ext_cache.lock().unwrap().get(&stream_id) {
            return Ok(e.clone());
        }
        let mut v = Vec::new();
        self.records(stream_id, T_FILE_EXTENT, &mut |k, val| {
            if k.len() >= 16 && val.len() >= 16 {
                v.push(Extent {
                    logical: le64(k, 8),
                    len: le64(val, 0) & 0x00ff_ffff_ffff_ffff,
                    phys: le64(val, 8),
                });
            }
            Ok(())
        })?;
        v.sort_by_key(|e| e.logical);
        let v = Arc::new(v);
        let mut c = self.ext_cache.lock().unwrap();
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(stream_id, v.clone());
        Ok(v)
    }

    /// Legge da un data stream; restituisce i byte letti (0 a fine file).
    pub fn read_stream(&self, stream_id: u64, size: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        if self.sealed {
            bail!("volume sigillato (di sistema): lettura dei file non ancora supportata");
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        buf[..want].fill(0);
        let end = offset + want as u64;
        let bs = self.c.block_size;
        for e in self.extents(stream_id)?.iter() {
            let (rs, re) = (offset.max(e.logical), end.min(e.logical + e.len));
            if rs >= re || e.phys == 0 {
                continue;
            }
            let bo = (rs - offset) as usize;
            let dst = &mut buf[bo..bo + (re - rs) as usize];
            self.c.dev.read_into(e.phys * bs + (rs - e.logical), dst)?;
        }
        Ok(want)
    }

    pub fn read_stream_all(&self, stream_id: u64, size: u64) -> Result<Vec<u8>> {
        // Tetto all'allocazione: la dimensione viene da un'intestazione su disco.
        let max = self.c.block_count.saturating_mul(self.c.block_size).min(MAX_STREAM_IN_RAM);
        if size > max {
            bail!("stream {stream_id} di {size} byte: troppo grande per essere letto in memoria");
        }
        let mut v = vec![0u8; size as usize];
        let n = self.read_stream(stream_id, size, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }

    fn decompressed(&self, ino: &Inode) -> Result<Arc<Vec<u8>>> {
        if let Some(d) = self.dec_cache.lock().unwrap().get(&ino.id) {
            return Ok(d.clone());
        }
        let d = Arc::new(compress::decmpfs(self, ino)?);
        let mut c = self.dec_cache.lock().unwrap();
        if c.len() > 64 {
            c.clear();
        }
        c.insert(ino.id, d.clone());
        Ok(d)
    }

    /// Dimensione del contenuto del file (decompresso, se compresso).
    pub fn file_size(&self, ino: &Inode) -> Result<u64> {
        if ino.is_compressed() {
            Ok(compress::decmpfs_size(self, ino)?)
        } else {
            Ok(ino.size)
        }
    }

    /// Legge il contenuto di un file a partire da `offset`.
    pub fn read_file(&self, ino: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if ino.is_compressed() {
            let d = self.decompressed(ino)?;
            if offset >= d.len() as u64 {
                return Ok(0);
            }
            let s = offset as usize;
            let n = buf.len().min(d.len() - s);
            buf[..n].copy_from_slice(&d[s..s + n]);
            Ok(n)
        } else if ino.has_dstream {
            self.read_stream(ino.private_id, ino.size, offset, buf)
        } else {
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_flag_interni_e_chiavi_corte() {
        let mut v = vec![0u8; 92];
        v[8..16].copy_from_slice(&77u64.to_le_bytes()); // private_id
        v[48..56].copy_from_slice(&0x410u64.to_le_bytes()); // WAS_CLONED | WAS_EVER_CLONED
        let ino = parse_inode(5, &v).unwrap();
        assert_eq!(ino.private_id, 77);
        assert_eq!(ino.internal_flags, 0x410);
        assert!(parse_inode(5, &v[..50]).is_err());
        assert!(!ino.dir_stats_xf);
        // xfield DIR_STATS_KEY (tipo 10, 8 byte)
        let mut d = v.clone();
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&8u16.to_le_bytes());
        d.extend_from_slice(&[10, 0x20, 8, 0]);
        d.extend_from_slice(&[0u8; 8]);
        assert!(parse_inode(5, &d).unwrap().dir_stats_xf);
        assert_eq!(split_key(&[1, 2, 3]), (0, 0));
    }
}
