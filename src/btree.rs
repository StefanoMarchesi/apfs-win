//! B-tree APFS (btree_node_phys_t) e object map (omap) che traduce gli
//! identificativi virtuali in indirizzi fisici.

use crate::bail;
use crate::device::Device;
use crate::error::Result;
use crate::obj::*;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const BTNODE_ROOT: u16 = 0x1;
const BTNODE_LEAF: u16 = 0x2;
const BTNODE_FIXED_KV_SIZE: u16 = 0x4;
/// Dimensione di btree_info_t, presente in fondo al nodo radice.
const BTREE_INFO_SIZE: usize = 40;
/// Inizio di btn_data dentro il nodo.
const BTN_DATA: usize = 56;
const MAX_DEPTH: u32 = 16;

pub struct Node {
    data: Arc<Vec<u8>>,
    flags: u16,
    nkeys: usize,
    toc_start: usize,
    key_start: usize,
    val_end: usize,
    fixed: Option<(usize, usize)>,
}

impl Node {
    pub fn parse(data: Arc<Vec<u8>>, fixed: Option<(usize, usize)>) -> Result<Node> {
        let t = obj_type(&data);
        if t != OT_BTREE && t != OT_BTREE_NODE {
            bail!("atteso un nodo B-tree, trovato oggetto di tipo {t:#x}");
        }
        let flags = le16(&data, 32);
        let nkeys = le32(&data, 36) as usize;
        let toc_start = BTN_DATA + le16(&data, 40) as usize;
        let key_start = toc_start + le16(&data, 42) as usize;
        let val_end = data.len() - if flags & BTNODE_ROOT != 0 { BTREE_INFO_SIZE } else { 0 };
        let fixed = if flags & BTNODE_FIXED_KV_SIZE != 0 { Some(fixed.unwrap_or((16, 16))) } else { None };
        if key_start > val_end {
            bail!("nodo B-tree corrotto (tabella fuori dai limiti)");
        }
        Ok(Node { data, flags, nkeys, toc_start, key_start, val_end, fixed })
    }

    pub fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }

    pub fn len(&self) -> usize {
        self.nkeys
    }

    /// Restituisce (inizio chiave, lunghezza chiave, inizio valore, lunghezza valore).
    fn entry(&self, i: usize) -> Result<(usize, usize, usize, usize)> {
        let d = &self.data;
        let (k, kl, v, vl) = match self.fixed {
            Some((ks, vs)) => {
                let e = self.toc_start + i * 4;
                if e + 4 > d.len() {
                    bail!("indice B-tree fuori dai limiti");
                }
                let vl = if self.is_leaf() { vs } else { 8 };
                (le16(d, e) as usize, ks, le16(d, e + 2) as usize, vl)
            }
            None => {
                let e = self.toc_start + i * 8;
                if e + 8 > d.len() {
                    bail!("indice B-tree fuori dai limiti");
                }
                (le16(d, e) as usize, le16(d, e + 2) as usize, le16(d, e + 4) as usize, le16(d, e + 6) as usize)
            }
        };
        let ks = self.key_start + k;
        if ks + kl > d.len() || v > self.val_end || self.val_end - v + vl > d.len() {
            bail!("voce B-tree fuori dai limiti");
        }
        Ok((ks, kl, self.val_end - v, vl))
    }

    pub fn key(&self, i: usize) -> Result<&[u8]> {
        let (k, kl, _, _) = self.entry(i)?;
        Ok(&self.data[k..k + kl])
    }

    pub fn val(&self, i: usize) -> Result<&[u8]> {
        let (_, _, v, vl) = self.entry(i)?;
        Ok(&self.data[v..v + vl])
    }
}

/// Un B-tree. Se `omap` è presente gli identificativi dei nodi sono virtuali
/// e vanno tradotti; altrimenti sono indirizzi fisici.
pub struct Tree<'a> {
    pub dev: &'a Device,
    pub root: u64,
    pub omap: Option<&'a Omap>,
    pub fixed: Option<(usize, usize)>,
    pub xid: u64,
}

impl<'a> Tree<'a> {
    fn load(&self, oid: u64) -> Result<Node> {
        let paddr = match self.omap {
            Some(om) => om.resolve(self.dev, oid, self.xid)?,
            None => oid,
        };
        let b = self.dev.block(paddr)?;
        if !checksum_ok(&b) {
            bail!("checksum errato nel nodo B-tree al blocco {paddr}");
        }
        Node::parse(b, self.fixed)
    }

    /// Visita in ordine tutte le voci la cui chiave sta nell'intervallo
    /// descritto da `cmp`: Less = prima dell'intervallo, Equal = dentro,
    /// Greater = dopo. Le chiavi sono ordinate, quindi i sottoalberi fuori
    /// intervallo vengono saltati.
    pub fn scan(
        &self,
        cmp: &dyn Fn(&[u8]) -> Ordering,
        f: &mut dyn FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.visit(self.root, cmp, f, 0).map(|_| ())
    }

    /// Restituisce true quando la visita può fermarsi.
    fn visit(
        &self,
        oid: u64,
        cmp: &dyn Fn(&[u8]) -> Ordering,
        f: &mut dyn FnMut(&[u8], &[u8]) -> Result<()>,
        depth: u32,
    ) -> Result<bool> {
        if depth > MAX_DEPTH {
            bail!("B-tree troppo profondo: probabile corruzione");
        }
        let n = self.load(oid)?;
        if n.is_leaf() {
            for i in 0..n.len() {
                let k = n.key(i)?;
                match cmp(k) {
                    Ordering::Less => continue,
                    Ordering::Equal => f(k, n.val(i)?)?,
                    Ordering::Greater => return Ok(true),
                }
            }
            return Ok(false);
        }
        for i in 0..n.len() {
            if cmp(n.key(i)?) == Ordering::Greater {
                return Ok(true);
            }
            // Il figlio i copre [chiave i, chiave i+1): se anche la chiave
            // successiva è prima dell'intervallo, questo figlio non serve.
            if i + 1 < n.len() && cmp(n.key(i + 1)?) == Ordering::Less {
                continue;
            }
            let child = le64(n.val(i)?, 0);
            if self.visit(child, cmp, f, depth + 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

const OMAP_VAL_DELETED: u32 = 0x1;
const OMAP_VAL_ENCRYPTED: u32 = 0x4;

pub struct Omap {
    tree: u64,
    cache: Mutex<HashMap<(u64, u64), u64>>,
}

impl Omap {
    pub fn open(dev: &Device, paddr: u64) -> Result<Omap> {
        let b = dev.block(paddr)?;
        if !checksum_ok(&b) || obj_type(&b) != OT_OMAP {
            bail!("object map non valida al blocco {paddr}");
        }
        Ok(Omap { tree: le64(&b, 48), cache: Mutex::new(HashMap::new()) })
    }

    /// Indirizzo fisico del nodo radice dell'albero dell'object map.
    #[allow(dead_code)]
    pub fn tree_root(&self) -> u64 {
        self.tree
    }

    /// Indirizzo fisico della versione più recente di `oid` con xid <= `xid`.
    pub fn resolve(&self, dev: &Device, oid: u64, xid: u64) -> Result<u64> {
        if let Some(&p) = self.cache.lock().unwrap().get(&(oid, xid)) {
            return Ok(p);
        }
        let t = Tree { dev, root: self.tree, omap: None, fixed: Some((16, 16)), xid };
        let mut best: Option<(u64, u64, u32)> = None;
        t.scan(
            &|k| {
                let (ko, kx) = (le64(k, 0), le64(k, 8));
                if ko != oid {
                    ko.cmp(&oid)
                } else if kx > xid {
                    Ordering::Greater
                } else {
                    Ordering::Equal
                }
            },
            &mut |k, v| {
                let kx = le64(k, 8);
                if best.map_or(true, |b| kx >= b.0) {
                    best = Some((kx, le64(v, 8), le32(v, 0)));
                }
                Ok(())
            },
        )?;
        let Some((_, paddr, flags)) = best else {
            bail!("oggetto virtuale {oid:#x} non trovato nell'object map");
        };
        if flags & OMAP_VAL_DELETED != 0 {
            bail!("oggetto virtuale {oid:#x} cancellato");
        }
        if flags & OMAP_VAL_ENCRYPTED != 0 {
            bail!("oggetto {oid:#x} cifrato: volumi cifrati non ancora supportati");
        }
        let mut c = self.cache.lock().unwrap();
        if c.len() > 100_000 {
            c.clear();
        }
        c.insert((oid, xid), paddr);
        Ok(paddr)
    }
}
