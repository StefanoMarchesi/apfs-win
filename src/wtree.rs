#![allow(dead_code)]
//! Editor di B-tree APFS copy-on-write in memoria.
//!
//! Ogni operazione scende dalla radice, modifica le voci del nodo foglia e
//! ricostruisce (sempre da un vettore di voci ordinate) tutti i nodi toccati,
//! dividendoli quando non entrano in un blocco. Un nodo già allocato nella
//! transazione corrente (`is_new`) viene riscritto sul posto; gli altri
//! vengono copiati in un blocco nuovo e il vecchio viene liberato.

use crate::bail;
use crate::error::Result;
use crate::obj::*;
use std::cmp::Ordering;

#[derive(Clone, Copy)]
pub enum KeyKind {
    Omap,
    Fs { hashed: bool },
    Phys,
}

const OID_MASK: u64 = 0x0fff_ffff_ffff_ffff;

fn u64_at(b: &[u8], o: usize) -> u64 {
    if b.len() >= o + 8 {
        le64(b, o)
    } else {
        0
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    if b.len() >= o + 4 {
        le32(b, o)
    } else {
        0
    }
}

fn tail(b: &[u8], o: usize) -> &[u8] {
    if b.len() > o {
        &b[o..]
    } else {
        &[]
    }
}

pub fn cmp_keys(kind: KeyKind, a: &[u8], b: &[u8]) -> Ordering {
    match kind {
        KeyKind::Omap => u64_at(a, 0).cmp(&u64_at(b, 0)).then_with(|| u64_at(a, 8).cmp(&u64_at(b, 8))),
        KeyKind::Phys => {
            let (ha, hb) = (u64_at(a, 0), u64_at(b, 0));
            (ha & OID_MASK).cmp(&(hb & OID_MASK)).then_with(|| (ha >> 60).cmp(&(hb >> 60)))
        }
        KeyKind::Fs { hashed } => {
            let (ha, hb) = (u64_at(a, 0), u64_at(b, 0));
            let o = (ha & OID_MASK).cmp(&(hb & OID_MASK)).then_with(|| (ha >> 60).cmp(&(hb >> 60)));
            if o != Ordering::Equal {
                return o;
            }
            match ha >> 60 {
                9 => {
                    if hashed {
                        u32_at(a, 8).cmp(&u32_at(b, 8)).then_with(|| tail(a, 12).cmp(tail(b, 12)))
                    } else {
                        tail(a, 10).cmp(tail(b, 10))
                    }
                }
                4 => tail(a, 10).cmp(tail(b, 10)),
                8 | 1 | 5 => u64_at(a, 8).cmp(&u64_at(b, 8)),
                _ => Ordering::Equal,
            }
        }
    }
}

pub trait TreeIo {
    fn read(&mut self, paddr: u64) -> Result<Vec<u8>>;
    fn alloc(&mut self) -> Result<u64>;
    fn free(&mut self, paddr: u64);
    fn is_new(&self, paddr: u64) -> bool;
    fn write(&mut self, paddr: u64, data: Vec<u8>);
    fn resolve(&mut self, virt_oid: u64) -> Result<u64>;
    fn map(&mut self, virt_oid: u64, paddr: u64);
    /// Un nodo è rimasto vuoto ed è stato tolto dall'albero: se era nuovo in
    /// questa transazione il suo blocco va restituito; se l'albero è virtuale
    /// la sua voce nell'object map va rimossa (senza nuova mappatura).
    fn drop_node(&mut self, _id: u64, _paddr: u64, _was_new: bool, _virt: bool) {}
    fn new_virt_oid(&mut self) -> u64;
    fn xid(&self) -> u64;
    fn block_size(&self) -> usize;
}

#[derive(Clone, Copy)]
pub struct TreeSpec {
    pub kind: KeyKind,
    pub fixed: Option<(usize, usize)>,
    pub virtual_: bool,
}

pub enum Op {
    Insert { key: Vec<u8>, val: Vec<u8> },
    Remove { key: Vec<u8> },
}

const F_ROOT: u16 = 0x1;
const F_LEAF: u16 = 0x2;
const F_FIXED: u16 = 0x4;
const INFO: usize = 40;
const DATA: usize = 56;
const MAX_DEPTH: usize = 40;

type Entry = (Vec<u8>, Vec<u8>);

struct PNode {
    typ: u32,
    subtype: u32,
    flags: u16,
    level: u16,
    entries: Vec<Entry>,
    info: Option<[u8; INFO]>,
}

/// Chiavi e valori sono impacchettati senza riempimento: fsck_apfs verifica
/// che lo spazio libero coincida con la lunghezza esatta dei valori.
fn a8(n: usize) -> usize {
    n
}

fn parse_node(b: &[u8], spec: &TreeSpec) -> Result<PNode> {
    let t = obj_type(b);
    if t != OT_BTREE && t != OT_BTREE_NODE {
        bail!("atteso un nodo B-tree, trovato oggetto di tipo {t:#x}");
    }
    let flags = le16(b, 32);
    let level = le16(b, 34);
    let n = le32(b, 36) as usize;
    let toc = DATA + le16(b, 40) as usize;
    let key_start = toc + le16(b, 42) as usize;
    let root = flags & F_ROOT != 0;
    let val_end = b.len() - if root { INFO } else { 0 };
    if key_start > val_end {
        bail!("nodo B-tree corrotto (tabella fuori dai limiti)");
    }
    let leaf = flags & F_LEAF != 0;
    let fx = flags & F_FIXED != 0;
    let (ks, vs) = spec.fixed.unwrap_or((16, 16));
    // n viene dal nodo: non può superare le voci che stanno in un blocco.
    let mut entries = Vec::with_capacity(n.min(b.len() / 4));
    for i in 0..n {
        let (ko, kl, vo, vl) = if fx {
            let e = toc + i * 4;
            if e + 4 > b.len() {
                bail!("indice B-tree fuori dai limiti");
            }
            (le16(b, e) as usize, ks, le16(b, e + 2) as usize, if leaf { vs } else { 8 })
        } else {
            let e = toc + i * 8;
            if e + 8 > b.len() {
                bail!("indice B-tree fuori dai limiti");
            }
            (le16(b, e) as usize, le16(b, e + 2) as usize, le16(b, e + 4) as usize, le16(b, e + 6) as usize)
        };
        let k0 = key_start + ko;
        if k0 + kl > b.len() || vo > val_end || val_end - vo + vl > b.len() {
            bail!("voce B-tree fuori dai limiti");
        }
        let v0 = val_end - vo;
        entries.push((b[k0..k0 + kl].to_vec(), b[v0..v0 + vl].to_vec()));
    }
    let info = if root {
        let mut a = [0u8; INFO];
        a.copy_from_slice(&b[b.len() - INFO..]);
        Some(a)
    } else {
        None
    };
    Ok(PNode { typ: le32(b, 24), subtype: le32(b, 28), flags, level, entries, info })
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

struct Hdr {
    typ: u32,
    subtype: u32,
    oid: u64,
    xid: u64,
    flags: u16, // ROOT/LEAF/FIXED
    level: u16,
}

/// Costruisce un blocco da un vettore di voci ordinate.
fn build(bs: usize, spec: &TreeSpec, h: &Hdr, entries: &[Entry], info: Option<&[u8; INFO]>) -> Result<Vec<u8>> {
    let root = h.flags & F_ROOT != 0;
    let leaf = h.flags & F_LEAF != 0;
    let fx = h.flags & F_FIXED != 0;
    let es = if fx { 4 } else { 8 };
    let n = entries.len();
    // Come fa Apple, la tabella ha una capacità a multipli di 8 voci (minimo 8).
    let toc_len = toc_capacity(bs, fx, entries) * es;
    let key_start = DATA + toc_len;
    let val_end = bs - if root { INFO } else { 0 };
    let keys_total: usize = entries.iter().map(|e| a8(e.0.len())).sum();
    let vals_total: usize = entries.iter().map(|e| a8(e.1.len())).sum();
    if key_start + keys_total + vals_total > val_end {
        bail!("le voci non entrano nel nodo B-tree");
    }
    let (ks, vs) = spec.fixed.unwrap_or((16, 16));
    let mut b = vec![0u8; bs];
    let (mut ko, mut vo) = (0usize, 0usize);
    for (i, (k, v)) in entries.iter().enumerate() {
        if fx && (k.len() != ks || v.len() != if leaf { vs } else { 8 }) {
            bail!("voce di dimensione errata in un nodo FIXED_KV");
        }
        vo += a8(v.len());
        b[key_start + ko..key_start + ko + k.len()].copy_from_slice(k);
        b[val_end - vo..val_end - vo + v.len()].copy_from_slice(v);
        if fx {
            put16(&mut b, DATA + i * 4, ko as u16);
            put16(&mut b, DATA + i * 4 + 2, vo as u16);
        } else {
            let e = DATA + i * 8;
            put16(&mut b, e, ko as u16);
            put16(&mut b, e + 2, k.len() as u16);
            put16(&mut b, e + 4, vo as u16);
            put16(&mut b, e + 6, v.len() as u16);
        }
        ko += a8(k.len());
    }
    put64(&mut b, 8, h.oid);
    put64(&mut b, 16, h.xid);
    put32(&mut b, 24, h.typ);
    put32(&mut b, 28, h.subtype);
    put16(&mut b, 32, h.flags);
    put16(&mut b, 34, h.level);
    put32(&mut b, 36, n as u32);
    put16(&mut b, 40, 0);
    put16(&mut b, 42, toc_len as u16);
    put16(&mut b, 44, keys_total as u16);
    put16(&mut b, 46, (val_end - vals_total - (key_start + keys_total)) as u16);
    put16(&mut b, 48, 0xFFFF);
    put16(&mut b, 50, 0);
    put16(&mut b, 52, 0xFFFF);
    put16(&mut b, 54, 0);
    if let Some(i) = info {
        b[bs - INFO..].copy_from_slice(i);
    }
    let c = fletcher64(&b);
    put64(&mut b, 0, c);
    Ok(b)
}

/// Capacità della tabella delle voci, come la dimensiona Apple: nei nodi a
/// chiavi fisse è l'intero spazio diviso per (chiave + valore + voce); negli
/// altri cresce a multipli di 8 voci. (Misurato sui nodi scritti da macOS.)
fn toc_capacity(bs: usize, fixed: bool, entries: &[Entry]) -> usize {
    if fixed {
        let (k, v) = entries.first().map(|e| (e.0.len(), e.1.len())).unwrap_or((16, 16));
        ((bs - DATA) / (k + v + 4)).max(entries.len())
    } else {
        entries.len().div_ceil(8).max(1) * 8
    }
}

fn weight(fixed: bool, e: &Entry) -> usize {
    (if fixed { 4 } else { 8 }) + a8(e.0.len()) + a8(e.1.len())
}

fn fits(entries: &[Entry], fixed: bool, root: bool, bs: usize) -> bool {
    let es = if fixed { 4 } else { 8 };
    let w: usize = entries.iter().map(|e| a8(e.0.len()) + a8(e.1.len())).sum();
    DATA + toc_capacity(bs, fixed, entries) * es + w + if root { INFO } else { 0 } <= bs
}

/// Divide le voci in blocchi non-radice di dimensione bilanciata.
fn partition(entries: Vec<Entry>, fixed: bool, bs: usize) -> Result<Vec<Vec<Entry>>> {
    // margine per l'arrotondamento della tabella a multipli di 8 voci
    let cap = bs - DATA - 64;
    let ws: Vec<usize> = entries.iter().map(|e| weight(fixed, e)).collect();
    if ws.iter().any(|&w| w > cap) {
        bail!("una voce è troppo grande per un nodo B-tree");
    }
    let total: usize = ws.iter().sum();
    let mut n = total.div_ceil(cap).max(1);
    while n <= entries.len() {
        let mut idx = Vec::with_capacity(entries.len());
        let mut cum = 0usize;
        for &w in &ws {
            idx.push(((cum + w / 2) * n / total.max(1)).min(n - 1));
            cum += w;
        }
        let mut sums = vec![0usize; n];
        for (i, &c) in idx.iter().enumerate() {
            sums[c] += ws[i];
        }
        if sums.iter().all(|&s| s <= cap) {
            let mut out: Vec<Vec<Entry>> = (0..n).map(|_| Vec::new()).collect();
            for (e, c) in entries.into_iter().zip(idx) {
                out[c].push(e);
            }
            out.retain(|c| !c.is_empty());
            return Ok(out);
        }
        n += 1;
    }
    // Ripiego: riempimento sequenziale.
    let mut out: Vec<Vec<Entry>> = vec![Vec::new()];
    let mut cur = 0;
    for (e, w) in entries.into_iter().zip(ws) {
        if cur + w > cap {
            out.push(Vec::new());
            cur = 0;
        }
        cur += w;
        out.last_mut().unwrap().push(e);
    }
    Ok(out)
}

struct Ctx<'a> {
    io: &'a mut dyn TreeIo,
    spec: &'a TreeSpec,
    bs: usize,
    keys: i64,
    nodes: i64,
    lk: u32,
    lv: u32,
}

type Piece = (Vec<u8>, u64);

impl<'a> Ctx<'a> {
    fn paddr_of(&mut self, id: u64) -> Result<u64> {
        if self.spec.virtual_ {
            self.io.resolve(id)
        } else {
            Ok(id)
        }
    }

    /// Posto per un nodo già esistente: ritorna (id, paddr) da usare.
    fn place_existing(&mut self, id: u64) -> Result<(u64, u64)> {
        let old = self.paddr_of(id)?;
        if self.io.is_new(old) {
            return Ok((id, old));
        }
        let np = self.io.alloc()?;
        self.io.free(old);
        if self.spec.virtual_ {
            self.io.map(id, np);
            Ok((id, np))
        } else {
            Ok((np, np))
        }
    }

    fn place_fresh(&mut self) -> Result<(u64, u64)> {
        self.nodes += 1;
        let p = self.io.alloc()?;
        if self.spec.virtual_ {
            let oid = self.io.new_virt_oid();
            self.io.map(oid, p);
            Ok((oid, p))
        } else {
            Ok((p, p))
        }
    }

    fn write_node(
        &mut self,
        place: (u64, u64),
        tmpl: &PNode,
        flags: u16,
        level: u16,
        entries: &[Entry],
        info: Option<&[u8; INFO]>,
    ) -> Result<()> {
        let low = if flags & F_ROOT != 0 { OT_BTREE } else { OT_BTREE_NODE };
        let h = Hdr {
            typ: (tmpl.typ & !0xffff) | low,
            subtype: tmpl.subtype,
            oid: place.0,
            xid: self.io.xid(),
            flags,
            level,
        };
        let b = build(self.bs, self.spec, &h, entries, info)?;
        self.io.write(place.1, b);
        Ok(())
    }

    fn descend(&mut self, id: u64, op: &Op, is_root: bool, depth: usize) -> Result<Vec<Piece>> {
        if depth > MAX_DEPTH {
            bail!("B-tree troppo profondo: probabile corruzione");
        }
        let paddr = self.paddr_of(id)?;
        let data = self.io.read(paddr)?;
        if !checksum_ok(&data) {
            bail!("checksum errato nel nodo B-tree al blocco {paddr}");
        }
        let mut node = parse_node(&data, self.spec)?;
        if (node.flags & F_ROOT != 0) != is_root {
            bail!("flag ROOT incoerente nel nodo al blocco {paddr}");
        }
        let kind = self.spec.kind;
        let leaf = node.flags & F_LEAF != 0;
        let mut entries = std::mem::take(&mut node.entries);
        if leaf {
            match op {
                Op::Insert { key, val } => {
                    if node.flags & F_FIXED != 0 {
                        let (ks, vs) = self.spec.fixed.unwrap_or((16, 16));
                        if key.len() != ks || val.len() != vs {
                            bail!("chiave/valore di dimensione errata per un albero FIXED_KV");
                        }
                    }
                    self.lk = self.lk.max(key.len() as u32);
                    self.lv = self.lv.max(val.len() as u32);
                    let pos = entries.partition_point(|e| cmp_keys(kind, &e.0, key) == Ordering::Less);
                    if pos < entries.len() && cmp_keys(kind, &entries[pos].0, key) == Ordering::Equal {
                        entries[pos] = (key.clone(), val.clone());
                    } else {
                        entries.insert(pos, (key.clone(), val.clone()));
                        self.keys += 1;
                    }
                }
                Op::Remove { key } => {
                    let pos = entries.partition_point(|e| cmp_keys(kind, &e.0, key) == Ordering::Less);
                    if pos < entries.len() && cmp_keys(kind, &entries[pos].0, key) == Ordering::Equal {
                        entries.remove(pos);
                        self.keys -= 1;
                    } else {
                        bail!("chiave da rimuovere non trovata");
                    }
                }
            }
        } else {
            let key = match op {
                Op::Insert { key, .. } | Op::Remove { key } => key,
            };
            if entries.is_empty() {
                bail!("nodo indice vuoto");
            }
            let cnt = entries.partition_point(|e| cmp_keys(kind, &e.0, key) != Ordering::Greater);
            let idx = cnt.saturating_sub(1);
            if entries[idx].1.len() < 8 {
                bail!("valore indice troppo corto");
            }
            let child = le64(&entries[idx].1, 0);
            let pieces = self.descend(child, op, false, depth + 1)?;
            let new: Vec<Entry> = pieces.into_iter().map(|(k, c)| (k, c.to_le_bytes().to_vec())).collect();
            entries.splice(idx..idx + 1, new);
        }
        node.entries = Vec::new();
        if is_root {
            let id = self.emit_root(id, &node, entries)?;
            Ok(vec![(Vec::new(), id)])
        } else {
            self.emit_nonroot(id, paddr, &node, entries)
        }
    }

    fn emit_nonroot(&mut self, id: u64, old_paddr: u64, node: &PNode, entries: Vec<Entry>) -> Result<Vec<Piece>> {
        if entries.is_empty() {
            let was_new = self.io.is_new(old_paddr);
            if !was_new {
                self.io.free(old_paddr);
            }
            self.io.drop_node(id, old_paddr, was_new, self.spec.virtual_);
            self.nodes -= 1;
            return Ok(vec![]);
        }
        let fx = node.flags & F_FIXED != 0;
        let fl = node.flags & !F_ROOT;
        let chunks = if fits(&entries, fx, false, self.bs) { vec![entries] } else { partition(entries, fx, self.bs)? };
        let mut out = Vec::new();
        for (i, c) in chunks.into_iter().enumerate() {
            let place = if i == 0 { self.place_existing(id)? } else { self.place_fresh()? };
            self.write_node(place, node, fl, node.level, &c, None)?;
            out.push((c[0].0.clone(), place.0));
        }
        Ok(out)
    }

    fn emit_root(&mut self, id: u64, node: &PNode, entries: Vec<Entry>) -> Result<u64> {
        let fx = node.flags & F_FIXED != 0;
        let mut flags = (node.flags & F_FIXED) | F_ROOT;
        let mut level = node.level;
        let mut leaf = node.flags & F_LEAF != 0;
        let mut entries = entries;
        if entries.is_empty() {
            leaf = true;
            level = 0;
        }
        while !fits(&entries, fx, true, self.bs) {
            let chunks = partition(entries, fx, self.bs)?;
            let mut up = Vec::new();
            for c in chunks {
                let place = self.place_fresh()?;
                let fl = (node.flags & F_FIXED) | if leaf { F_LEAF } else { 0 };
                self.write_node(place, node, fl, level, &c, None)?;
                up.push((c[0].0.clone(), place.0.to_le_bytes().to_vec()));
            }
            entries = up;
            leaf = false;
            level += 1;
        }
        if leaf {
            flags |= F_LEAF;
        }
        let mut info = node.info.unwrap_or([0u8; INFO]);
        let lk = le32(&info, 16).max(self.lk);
        let lv = le32(&info, 20).max(self.lv);
        put32(&mut info, 16, lk);
        put32(&mut info, 20, lv);
        let kc = (le64(&info, 24) as i64 + self.keys).max(0) as u64;
        let nc = (le64(&info, 32) as i64 + self.nodes).max(0) as u64;
        put64(&mut info, 24, kc);
        put64(&mut info, 32, nc);
        let place = self.place_existing(id)?;
        self.write_node(place, node, flags, level, &entries, Some(&info))?;
        Ok(place.0)
    }
}

/// Applica le operazioni in ordine copiando i nodi toccati (COW).
/// Ritorna l'identificatore della radice (nuovo paddr per alberi fisici,
/// lo stesso oid virtuale per quelli virtuali).
pub fn apply(io: &mut dyn TreeIo, spec: &TreeSpec, root: u64, ops: &[Op]) -> Result<u64> {
    let bs = io.block_size();
    let mut cur = root;
    // I contatori vanno accumulati sull'intera chiamata, ma la radice viene
    // riscritta a ogni operazione: i delta si azzerano dopo ogni scrittura.
    for op in ops {
        let mut ctx = Ctx { io: &mut *io, spec, bs, keys: 0, nodes: 0, lk: 0, lv: 0 };
        let p = ctx.descend(cur, op, true, 0)?;
        cur = p[0].1;
    }
    Ok(cur)
}

pub fn lookup(io: &mut dyn TreeIo, spec: &TreeSpec, root: u64, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut id = root;
    for _ in 0..MAX_DEPTH {
        let paddr = if spec.virtual_ { io.resolve(id)? } else { id };
        let data = io.read(paddr)?;
        if !checksum_ok(&data) {
            bail!("checksum errato nel nodo B-tree al blocco {paddr}");
        }
        let n = parse_node(&data, spec)?;
        if n.flags & F_LEAF != 0 {
            return Ok(n
                .entries
                .into_iter()
                .find(|e| cmp_keys(spec.kind, &e.0, key) == Ordering::Equal)
                .map(|e| e.1));
        }
        if n.entries.is_empty() {
            return Ok(None);
        }
        let cnt = n.entries.partition_point(|e| cmp_keys(spec.kind, &e.0, key) != Ordering::Greater);
        id = le64(&n.entries[cnt.saturating_sub(1)].1, 0);
    }
    bail!("B-tree troppo profondo: probabile corruzione")
}

pub fn scan_all(io: &mut dyn TreeIo, spec: &TreeSpec, root: u64) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    scan_rec(io, spec, root, &mut out, 0)?;
    Ok(out)
}

fn scan_rec(io: &mut dyn TreeIo, spec: &TreeSpec, id: u64, out: &mut Vec<Entry>, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("B-tree troppo profondo: probabile corruzione");
    }
    let paddr = if spec.virtual_ { io.resolve(id)? } else { id };
    let data = io.read(paddr)?;
    if !checksum_ok(&data) {
        bail!("checksum errato nel nodo B-tree al blocco {paddr}");
    }
    let n = parse_node(&data, spec)?;
    if n.flags & F_LEAF != 0 {
        out.extend(n.entries);
    } else {
        for e in n.entries {
            scan_rec(io, spec, le64(&e.1, 0), out, depth + 1)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btree::Node;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::sync::Arc;

    const BS: usize = 4096;

    struct MemIo {
        blocks: HashMap<u64, Vec<u8>>,
        next: u64,
        new: HashSet<u64>,
        freed: HashSet<u64>,
        map: HashMap<u64, u64>,
        next_virt: u64,
        xid: u64,
    }

    impl MemIo {
        fn new() -> MemIo {
            MemIo {
                blocks: HashMap::new(),
                next: 100,
                new: HashSet::new(),
                freed: HashSet::new(),
                map: HashMap::new(),
                next_virt: 1000,
                xid: 10,
            }
        }
        fn commit(&mut self) {
            self.new.clear();
            self.xid += 1;
        }
    }

    impl TreeIo for MemIo {
        fn read(&mut self, p: u64) -> Result<Vec<u8>> {
            assert!(!self.freed.contains(&p), "lettura di un blocco liberato {p}");
            match self.blocks.get(&p) {
                Some(b) => Ok(b.clone()),
                None => bail!("blocco {p} inesistente"),
            }
        }
        fn alloc(&mut self) -> Result<u64> {
            let p = self.next;
            self.next += 1;
            self.new.insert(p);
            Ok(p)
        }
        fn free(&mut self, p: u64) {
            assert!(!self.new.contains(&p), "free di un blocco new {p}");
            assert!(self.freed.insert(p), "doppio free di {p}");
        }
        fn is_new(&self, p: u64) -> bool {
            self.new.contains(&p)
        }
        fn write(&mut self, p: u64, d: Vec<u8>) {
            assert!(self.new.contains(&p), "riscrittura di un blocco non new {p}");
            assert_eq!(d.len(), BS);
            assert!(checksum_ok(&d), "checksum non valido scritto in {p}");
            self.blocks.insert(p, d);
        }
        fn resolve(&mut self, v: u64) -> Result<u64> {
            match self.map.get(&v) {
                Some(&p) => Ok(p),
                None => bail!("oid virtuale {v} non mappato"),
            }
        }
        fn map(&mut self, v: u64, p: u64) {
            self.map.insert(v, p);
        }
        fn new_virt_oid(&mut self) -> u64 {
            self.next_virt += 1;
            self.next_virt
        }
        fn xid(&self) -> u64 {
            self.xid
        }
        fn block_size(&self) -> usize {
            BS
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn omap_spec() -> TreeSpec {
        TreeSpec { kind: KeyKind::Omap, fixed: Some((16, 16)), virtual_: false }
    }
    fn fs_spec(virtual_: bool) -> TreeSpec {
        TreeSpec { kind: KeyKind::Fs { hashed: true }, fixed: None, virtual_ }
    }

    /// Crea una radice foglia vuota con il costruttore del modulo.
    fn init_tree(io: &mut MemIo, spec: &TreeSpec) -> u64 {
        let p = io.alloc().unwrap();
        let (oid, fl, subtype) = if spec.fixed.is_some() { (p, F_ROOT | F_LEAF | F_FIXED, 0x0b) } else { (p, F_ROOT | F_LEAF, 0x0e) };
        let oid = if spec.virtual_ { 7 } else { oid };
        let h = Hdr { typ: 0x4000_0002, subtype, oid, xid: io.xid, flags: fl, level: 0 };
        let mut info = [0u8; INFO];
        put32(&mut info, 4, BS as u32);
        put64(&mut info, 32, 1);
        let b = build(BS, spec, &h, &[], Some(&info)).unwrap();
        io.write(p, b);
        if spec.virtual_ {
            io.map(oid, p);
        }
        oid
    }

    fn omap_key(oid: u64, xid: u64) -> Vec<u8> {
        let mut k = oid.to_le_bytes().to_vec();
        k.extend_from_slice(&xid.to_le_bytes());
        k
    }

    fn dir_key(oid: u64, name: &str) -> Vec<u8> {
        let mut k = (oid | (9u64 << 60)).to_le_bytes().to_vec();
        let nb = name.as_bytes();
        let mut h = 0x2545F491u32;
        for &c in nb {
            h = h.wrapping_mul(31).wrapping_add(c as u32);
        }
        let l = (nb.len() + 1) as u32 & 0x3ff;
        k.extend_from_slice(&((h << 10) | l).to_le_bytes());
        k.extend_from_slice(nb);
        k.push(0);
        k
    }

    fn inode_key(oid: u64) -> Vec<u8> {
        (oid | (3u64 << 60)).to_le_bytes().to_vec()
    }

    #[derive(Clone, PartialEq, Eq)]
    struct K(Vec<u8>);
    impl Ord for K {
        fn cmp(&self, o: &K) -> Ordering {
            cmp_keys(KeyKind::Fs { hashed: true }, &self.0, &o.0)
        }
    }
    impl PartialOrd for K {
        fn partial_cmp(&self, o: &K) -> Option<Ordering> {
            Some(self.cmp(o))
        }
    }

    /// Controlla struttura, checksum, ordine, separatori, info e Node::parse.
    fn check(io: &mut MemIo, spec: &TreeSpec, root: u64, expect: &[Entry]) {
        let mut nodes = 0u64;
        let mut keys = 0u64;
        let rp = if spec.virtual_ { io.resolve(root).unwrap() } else { root };
        let rb = io.read(rp).unwrap();
        let rn = parse_node(&rb, spec).unwrap();
        walk(io, spec, root, true, rn.level, &mut nodes, &mut keys, None);
        let info = rn.info.unwrap();
        assert_eq!(le64(&info, 24), keys, "key_count");
        assert_eq!(le64(&info, 32), nodes, "node_count");
        assert_eq!(keys as usize, expect.len());
        let all = scan_all(io, spec, root).unwrap();
        assert!(all == expect, "contenuto diverso dal riferimento");
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(io: &mut MemIo, spec: &TreeSpec, id: u64, root: bool, level: u16, nodes: &mut u64, keys: &mut u64, sep: Option<&[u8]>) -> Vec<u8> {
        let p = if spec.virtual_ { io.resolve(id).unwrap() } else { id };
        let b = io.read(p).unwrap();
        assert!(checksum_ok(&b));
        assert_eq!(le64(&b, 8), id, "oid del nodo");
        assert_eq!(le32(&b, 24) & 0xffff, if root { 2 } else { 3 });
        assert_eq!(le32(&b, 24) & 0xffff0000, 0x4000_0000);
        assert!(le64(&b, 16) <= io.xid, "xid del nodo");
        let n = parse_node(&b, spec).unwrap();
        assert_eq!(n.level, level);
        *nodes += 1;
        // Prova di round-trip con il parser esistente.
        let old = Node::parse(Arc::new(b.clone()), spec.fixed).unwrap();
        assert_eq!(old.len(), n.entries.len());
        assert_eq!(old.is_leaf(), n.flags & F_LEAF != 0);
        for (i, e) in n.entries.iter().enumerate() {
            assert_eq!(old.key(i).unwrap(), &e.0[..]);
            assert_eq!(old.val(i).unwrap(), &e.1[..]);
            if i > 0 {
                assert_eq!(cmp_keys(spec.kind, &n.entries[i - 1].0, &e.0), Ordering::Less, "ordine chiavi");
            }
        }
        if !root {
            assert!(!n.entries.is_empty(), "nodo non radice vuoto");
        }
        if let (Some(s), Some(e)) = (sep, n.entries.first()) {
            assert_eq!(s, &e.0[..], "separatore diverso dalla prima chiave");
        }
        if n.flags & F_LEAF != 0 {
            *keys += n.entries.len() as u64;
        } else {
            assert!(level > 0);
            for e in &n.entries {
                walk(io, spec, le64(&e.1, 0), false, level - 1, nodes, keys, Some(&e.0));
            }
        }
        n.entries.first().map(|e| e.0.clone()).unwrap_or_default()
    }

    fn put_all(io: &mut MemIo, spec: &TreeSpec, root: u64, ops: &[Op]) -> u64 {
        let r = apply(io, spec, root, ops).unwrap();
        io.commit();
        r
    }

    #[test]
    fn mano_omap_fixed_e_fs_variabile() {
        // Radice foglia FIXED omap a mano: 3 voci (16/16).
        let mut io = MemIo::new();
        let p = io.alloc().unwrap();
        let mut b = vec![0u8; BS];
        let n = 3usize;
        put64(&mut b, 8, p);
        put64(&mut b, 16, 5);
        put32(&mut b, 24, 0x4000_0002);
        put32(&mut b, 28, 0x0b);
        put16(&mut b, 32, F_ROOT | F_LEAF | F_FIXED);
        put32(&mut b, 36, n as u32);
        put16(&mut b, 40, 0);
        put16(&mut b, 42, 12);
        let ks = DATA + 12;
        let ve = BS - INFO;
        for i in 0..n {
            put16(&mut b, DATA + i * 4, (i * 16) as u16);
            put16(&mut b, DATA + i * 4 + 2, ((i + 1) * 16) as u16);
            let k = omap_key(10 + i as u64, 1);
            b[ks + i * 16..ks + i * 16 + 16].copy_from_slice(&k);
            let mut v = vec![0u8; 16];
            put64(&mut v, 8, 500 + i as u64);
            b[ve - (i + 1) * 16..ve - i * 16].copy_from_slice(&v);
        }
        put64(&mut b, BS - INFO + 24, 3);
        put64(&mut b, BS - INFO + 32, 1);
        let c = fletcher64(&b);
        put64(&mut b, 0, c);
        io.blocks.insert(p, b);
        io.commit();
        let spec = omap_spec();
        assert_eq!(lookup(&mut io, &spec, p, &omap_key(11, 1)).unwrap().unwrap()[8..], 501u64.to_le_bytes());
        assert!(lookup(&mut io, &spec, p, &omap_key(11, 2)).unwrap().is_none());
        let mut v = vec![0u8; 16];
        put64(&mut v, 8, 999);
        let r = put_all(
            &mut io,
            &spec,
            p,
            &[Op::Insert { key: omap_key(9, 1), val: v.clone() }, Op::Remove { key: omap_key(12, 1) }],
        );
        assert_ne!(r, p);
        assert!(io.freed.contains(&p));
        let all = scan_all(&mut io, &spec, r).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].0, omap_key(9, 1));
        assert_eq!(all[0].1, v);
        assert_eq!(all[2].0, omap_key(11, 1));
        let exp = all.clone();
        check(&mut io, &spec, r, &exp);

        // Radice foglia variabile Fs a mano: 2 voci (chiavi 8 byte inode, valori 12 byte).
        let p = io.alloc().unwrap();
        let mut b = vec![0u8; BS];
        put64(&mut b, 8, p);
        put64(&mut b, 16, 5);
        put32(&mut b, 24, 0x4000_0002);
        put32(&mut b, 28, 0x0e);
        put16(&mut b, 32, F_ROOT | F_LEAF);
        put32(&mut b, 36, 2);
        put16(&mut b, 40, 0);
        put16(&mut b, 42, 16);
        let ks = DATA + 16;
        for i in 0..2usize {
            let e = DATA + i * 8;
            put16(&mut b, e, (i * 8) as u16);
            put16(&mut b, e + 2, 8);
            put16(&mut b, e + 4, ((i + 1) * 16) as u16);
            put16(&mut b, e + 6, 12);
            b[ks + i * 8..ks + i * 8 + 8].copy_from_slice(&inode_key(2 + i as u64));
            let ve = BS - INFO;
            b[ve - (i + 1) * 16..ve - (i + 1) * 16 + 12].copy_from_slice(&[i as u8 + 1; 12]);
        }
        put64(&mut b, BS - INFO + 24, 2);
        put64(&mut b, BS - INFO + 32, 1);
        let c = fletcher64(&b);
        put64(&mut b, 0, c);
        io.blocks.insert(p, b);
        io.commit();
        let spec = fs_spec(false);
        assert_eq!(lookup(&mut io, &spec, p, &inode_key(3)).unwrap().unwrap(), vec![2u8; 12]);
        let r = put_all(&mut io, &spec, p, &[Op::Insert { key: dir_key(2, "ciao"), val: vec![7; 18] }]);
        let all = scan_all(&mut io, &spec, r).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].0, dir_key(2, "ciao"));
        check(&mut io, &spec, r, &all);
        assert!(put_res(&mut io, &spec, r, Op::Remove { key: inode_key(99) }).is_err());
    }

    fn put_res(io: &mut MemIo, spec: &TreeSpec, r: u64, op: Op) -> Result<u64> {
        apply(io, spec, r, &[op])
    }

    #[test]
    fn omap_migliaia_split_radice_e_rimozioni() {
        let mut io = MemIo::new();
        let spec = omap_spec();
        let mut root = init_tree(&mut io, &spec);
        io.commit();
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let mut refm: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
        let mut maxlevel = 0;
        for _batch in 0..18 {
            let mut ops = Vec::new();
            for _ in 0..1000 {
                let (o, x) = (rng.next() % 40000, rng.next() % 3);
                let mut v = vec![0u8; 16];
                put64(&mut v, 0, rng.next());
                put64(&mut v, 8, rng.next());
                refm.insert((o, x), v.clone());
                ops.push(Op::Insert { key: omap_key(o, x), val: v });
            }
            root = put_all(&mut io, &spec, root, &ops);
            let exp: Vec<Entry> = refm.iter().map(|(k, v)| (omap_key(k.0, k.1), v.clone())).collect();
            check(&mut io, &spec, root, &exp);
            let rb = io.read(root).unwrap();
            maxlevel = maxlevel.max(le16(&rb, 34));
        }
        assert!(maxlevel >= 2, "attesi almeno 3 livelli, livello massimo {maxlevel}");
        // Rimozioni casuali e poi totali.
        let keys: Vec<(u64, u64)> = refm.keys().cloned().collect();
        let mut i = 0;
        while !refm.is_empty() {
            let mut ops = Vec::new();
            for _ in 0..1500 {
                if keys.is_empty() {
                    break;
                }
                let k = keys[(rng.next() as usize) % keys.len()];
                if refm.remove(&k).is_some() {
                    ops.push(Op::Remove { key: omap_key(k.0, k.1) });
                }
                if refm.is_empty() {
                    break;
                }
            }
            if ops.is_empty() {
                // Svuota il resto in ordine.
                for k in refm.keys() {
                    ops.push(Op::Remove { key: omap_key(k.0, k.1) });
                }
                refm.clear();
            }
            root = put_all(&mut io, &spec, root, &ops);
            let exp: Vec<Entry> = refm.iter().map(|(k, v)| (omap_key(k.0, k.1), v.clone())).collect();
            check(&mut io, &spec, root, &exp);
            i += 1;
            assert!(i < 200);
        }
        let rb = io.read(root).unwrap();
        let rn = parse_node(&rb, &spec).unwrap();
        assert!(rn.flags & F_LEAF != 0 && rn.entries.is_empty());
    }

    fn random_name(rng: &mut Rng) -> String {
        let len = 1 + (rng.next() % 60) as usize;
        (0..len).map(|_| (b'a' + (rng.next() % 26) as u8) as char).collect()
    }

    fn fs_run(virtual_: bool) {
        let mut io = MemIo::new();
        let spec = fs_spec(virtual_);
        let mut root = init_tree(&mut io, &spec);
        io.commit();
        let mut rng = Rng(0xdead_beef_cafe_f00d);
        let mut refm: BTreeMap<K, Vec<u8>> = BTreeMap::new();
        let mut maxlevel = 0;
        for _batch in 0..12 {
            let mut ops = Vec::new();
            for _ in 0..500 {
                let oid = 2 + rng.next() % 300;
                let (key, val) = match rng.next() % 4 {
                    0 => (inode_key(oid), vec![(rng.next() & 0xff) as u8; 20 + (rng.next() % 100) as usize]),
                    _ => {
                        let nm = random_name(&mut rng);
                        (dir_key(oid, &nm), vec![(rng.next() & 0xff) as u8; 18])
                    }
                };
                refm.insert(K(key.clone()), val.clone());
                ops.push(Op::Insert { key, val });
            }
            root = put_all(&mut io, &spec, root, &ops);
            assert_eq!(!spec.virtual_ || root == 7, true, "la radice virtuale deve restare 7");
            let exp: Vec<Entry> = refm.iter().map(|(k, v)| (k.0.clone(), v.clone())).collect();
            check(&mut io, &spec, root, &exp);
            let rp = if spec.virtual_ { io.resolve(root).unwrap() } else { root };
            maxlevel = maxlevel.max(le16(&io.read(rp).unwrap(), 34));
        }
        assert!(maxlevel >= 2, "attesi almeno 3 livelli, livello {maxlevel}");
        // Lookup e rimozione di una metà.
        let ks: Vec<K> = refm.keys().cloned().collect();
        for k in ks.iter().take(50) {
            assert_eq!(lookup(&mut io, &spec, root, &k.0).unwrap().as_ref(), refm.get(k));
        }
        assert!(lookup(&mut io, &spec, root, &dir_key(100000, "assente")).unwrap().is_none());
        for chunk in ks.chunks(300) {
            let mut ops = Vec::new();
            for (i, k) in chunk.iter().enumerate() {
                if i % 2 == 0 {
                    refm.remove(k);
                    ops.push(Op::Remove { key: k.0.clone() });
                }
            }
            root = put_all(&mut io, &spec, root, &ops);
            let exp: Vec<Entry> = refm.iter().map(|(k, v)| (k.0.clone(), v.clone())).collect();
            check(&mut io, &spec, root, &exp);
        }
        // Sostituzione di valori esistenti: il numero di chiavi non cambia.
        let k0 = refm.keys().next().unwrap().clone();
        let nv = vec![9u8; 33];
        refm.insert(k0.clone(), nv.clone());
        root = put_all(&mut io, &spec, root, &[Op::Insert { key: k0.0.clone(), val: nv }]);
        let exp: Vec<Entry> = refm.iter().map(|(k, v)| (k.0.clone(), v.clone())).collect();
        check(&mut io, &spec, root, &exp);
    }

    #[test]
    fn fs_fisico_hashed_multilivello() {
        fs_run(false);
    }

    #[test]
    fn fs_virtuale_hashed_multilivello() {
        fs_run(true);
    }

    #[test]
    fn cow_non_riscrive_vecchi_blocchi_e_riusa_nuovi() {
        let mut io = MemIo::new();
        let spec = omap_spec();
        let mut root = init_tree(&mut io, &spec);
        io.commit();
        let ops: Vec<Op> = (0..400u64).map(|i| Op::Insert { key: omap_key(i, 1), val: vec![1; 16] }).collect();
        root = put_all(&mut io, &spec, root, &ops);
        let snapshot = io.blocks.clone();
        // Una singola modifica: MemIo::write già asserisce che si scriva solo su blocchi new.
        let r2 = apply(&mut io, &spec, root, &[Op::Insert { key: omap_key(5, 1), val: vec![2; 16] }]).unwrap();
        assert_ne!(r2, root);
        for (p, b) in &snapshot {
            assert_eq!(io.blocks.get(p).unwrap(), b, "il vecchio blocco {p} è stato modificato");
        }
        // Una seconda operazione nella stessa transazione riusa i blocchi new.
        let before = io.next;
        let r3 = apply(&mut io, &spec, r2, &[Op::Insert { key: omap_key(5, 1), val: vec![3; 16] }]).unwrap();
        assert_eq!(r3, r2);
        assert_eq!(io.next, before);
        // L'albero vecchio è ancora leggibile (i blocchi liberati restano sul "disco").
        io.freed.clear();
        let old = scan_all(&mut io, &spec, root).unwrap();
        assert_eq!(old.len(), 400);
        assert_eq!(old[5].1, vec![1; 16]);
    }

    #[test]
    fn cmp_keys_regole() {
        let fs = KeyKind::Fs { hashed: true };
        assert_eq!(cmp_keys(fs, &inode_key(5), &dir_key(5, "a")), Ordering::Less);
        assert_eq!(cmp_keys(fs, &dir_key(5, "a"), &inode_key(6)), Ordering::Less);
        assert_eq!(cmp_keys(KeyKind::Omap, &omap_key(2, 9), &omap_key(10, 1)), Ordering::Less);
        let nh = KeyKind::Fs { hashed: false };
        let mk = |n: &str| {
            let mut k = (9u64 << 60 | 2).to_le_bytes().to_vec();
            k.extend_from_slice(&(n.len() as u16).to_le_bytes());
            k.extend_from_slice(n.as_bytes());
            k
        };
        assert_eq!(cmp_keys(nh, &mk("abc"), &mk("abd")), Ordering::Less);
        assert_eq!(cmp_keys(KeyKind::Phys, &(1u64 << 60 | 5).to_le_bytes(), &(2u64 << 60 | 4).to_le_bytes()), Ordering::Greater);
    }
}
