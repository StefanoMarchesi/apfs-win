//! Controllo di coerenza in sola lettura: `apfsread <sorgente> verify [-v N]`.
//!
//! Ricostruisce dai metadati l'insieme dei blocchi davvero raggiunti (una
//! bitmap compatta, un bit per blocco) e lo confronta con le bitmap dello
//! spaceman; controlla checkpoint, spaceman, object map, B-tree e file
//! system. Le regole seguono la documentazione di Apple e, dove questa
//! tace, `apfsck` di apfsprogs (Linux). Il giudizio di riferimento resta
//! `fsck_apfs -n` sul Mac.
//!
//! Non scrive mai: usa solo le letture del `Device` e rifiuta un device
//! aperto in scrittura.
//!
//! Ogni problema è un ERRORE (incoerenza che `fsck_apfs` segnalerebbe) o un
//! AVVISO (stranezza, spreco di spazio, caso non verificabile). Il codice
//! tra parentesi quadre in ogni messaggio identifica il tipo di problema.

use crate::bail;
use crate::container::Container;
use crate::error::Result;
use crate::inspect::crc32c_raw;
use crate::obj::*;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;

const NX_MAGIC: u32 = 0x4253_584e; // "NXSB"
const APSB_MAGIC: u32 = 0x4253_5041; // "APSB"

const OT_SPACEMAN: u32 = 0x05;
const OT_CAB: u32 = 0x06;
const OT_CIB: u32 = 0x07;
const OT_FREE_QUEUE: u32 = 0x09;
const OT_CHECKPOINT_MAP: u32 = 0x0c;
const OT_FS: u32 = 0x0d;
const OT_FSTREE: u32 = 0x0e;
const OT_EXTENTREF: u32 = 0x0f;
const OT_SNAPMETA: u32 = 0x10;
const OT_OMAP_SNAPSHOT: u32 = 0x13;
const OT_FEXT: u32 = 0x1f;

const ST_MASK: u32 = 0xc000_0000;
const ST_VIRTUAL: u32 = 0;
const ST_EPHEMERAL: u32 = 0x8000_0000;
const ST_PHYSICAL: u32 = 0x4000_0000;

const OID_MASK: u64 = 0x0fff_ffff_ffff_ffff;
const OMAP_VAL_DELETED: u32 = 0x1;
const OMAP_VAL_ENCRYPTED: u32 = 0x4;
const ROOT_PARENT_ID: u64 = 1;
const PRIV_DIR_ID: u64 = 3;
const INODE_IS_SPARSE: u64 = 0x200;
const MIN_USER_ID: u64 = 16;

/// Messaggi mostrati per ogni tipo di problema (gli altri sono solo contati).
const MAX_SHOWN: u64 = 20;
const MAX_DEPTH: u32 = 16;
/// Indirizzi mostrati negli elenchi di esempio.
const SAMPLE: usize = 20;
const PROGRESS_EVERY: Duration = Duration::from_secs(5);

// ------------------------------------------------------------- resoconto

/// Esito della verifica: errori, avvisi e tipi di problema incontrati.
pub struct Report {
    pub errors: u64,
    pub warnings: u64,
    /// codice -> (è un errore, quante volte)
    counts: BTreeMap<&'static str, (bool, u64)>,
}

impl Report {
    fn new() -> Report {
        Report { errors: 0, warnings: 0, counts: BTreeMap::new() }
    }

    fn emit(&mut self, err: bool, code: &'static str, msg: String) {
        if err {
            self.errors += 1;
        } else {
            self.warnings += 1;
        }
        let e = self.counts.entry(code).or_insert((err, 0));
        e.0 |= err;
        e.1 += 1;
        let n = e.1;
        let tag = if err { "ERRORE" } else { "AVVISO" };
        if n <= MAX_SHOWN {
            println!("  {tag} [{code}]: {msg}");
        } else if n == MAX_SHOWN + 1 {
            println!("  {tag} [{code}]: altri messaggi di questo tipo non mostrati (il totale è nel riepilogo)");
        }
    }

    fn error(&mut self, code: &'static str, msg: impl Into<String>) {
        self.emit(true, code, msg.into());
    }

    fn warn(&mut self, code: &'static str, msg: impl Into<String>) {
        self.emit(false, code, msg.into());
    }

    /// Che cosa è stato controllato (anche quando va tutto bene).
    fn done(&self, msg: impl AsRef<str>) {
        println!("  verificato: {}", msg.as_ref());
    }

    fn info(&self, msg: impl AsRef<str>) {
        println!("  {}", msg.as_ref());
    }

    fn section(&self, t: &str) {
        println!("\n== {t} ==");
    }

    /// Nessun errore (gli avvisi non contano).
    pub fn ok(&self) -> bool {
        self.errors == 0
    }

    /// È stato segnalato almeno un problema con questo codice?
    #[allow(dead_code)]
    pub fn has(&self, code: &str) -> bool {
        self.counts.contains_key(code)
    }

    /// È stato segnalato almeno un ERRORE con questo codice?
    #[allow(dead_code)]
    pub fn has_error(&self, code: &str) -> bool {
        self.counts.get(code).is_some_and(|c| c.0)
    }

    fn summary(&self) {
        println!("\n== Riepilogo ==");
        for (code, (err, n)) in &self.counts {
            println!("  {:<7} [{code}]: {n}", if *err { "ERRORE" } else { "AVVISO" });
        }
        println!("  errori: {}  avvisi: {}", self.errors, self.warnings);
        if self.ok() {
            println!("OK");
        } else {
            println!("PROBLEMI: {}", self.errors);
        }
    }
}

// ------------------------------------------------------------- strumenti

/// Bitmap compatta: un bit per blocco del container.
struct Bits {
    w: Vec<u64>,
    n: u64,
}

impl Bits {
    fn new(n: u64) -> Bits {
        Bits { w: vec![0; n.div_ceil(64) as usize], n }
    }

    fn get(&self, i: u64) -> bool {
        i < self.n && self.w[(i / 64) as usize] >> (i % 64) & 1 == 1
    }

    /// Accende il bit e restituisce il valore precedente.
    fn set(&mut self, i: u64) -> bool {
        if i >= self.n {
            return true;
        }
        let (w, m) = ((i / 64) as usize, 1u64 << (i % 64));
        let old = self.w[w] & m != 0;
        self.w[w] |= m;
        old
    }
}

/// Conteggio con i primi indirizzi come esempio.
#[derive(Default)]
struct Sample {
    n: u64,
    first: Vec<u64>,
}

impl Sample {
    fn add(&mut self, x: u64) {
        self.n += 1;
        if self.first.len() < SAMPLE {
            self.first.push(x);
        }
    }

    fn list(&self) -> String {
        let v: Vec<String> = self.first.iter().map(|x| x.to_string()).collect();
        let more = if self.n > self.first.len() as u64 { ", ..." } else { "" };
        format!("{}{more}", v.join(", "))
    }
}

fn bit(b: &[u8], i: usize) -> bool {
    b[i / 8] >> (i % 8) & 1 == 1
}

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

fn split_key(k: &[u8]) -> (u64, u8) {
    let h = u64_at(k, 0);
    (h & OID_MASK, (h >> 60) as u8)
}

/// Hash del nome nelle chiavi delle voci di cartella (22 bit): CRC-32C dei
/// caratteri UTF-32 del nome normalizzato (NFD, più case folding se il
/// volume non distingue le maiuscole).
fn name_hash(name: &str, case_insensitive: bool) -> u32 {
    let norm: String = if case_insensitive { crate::casefold::fold_nfd(name) } else { name.nfd().collect() };
    let u: Vec<u8> = norm.chars().flat_map(|c| (c as u32).to_le_bytes()).collect();
    crc32c_raw(0xffff_ffff, &u) & 0x3f_ffff
}

// ------------------------------------------------------------- contesto

struct Ctx<'a> {
    c: &'a Container,
    bs: u64,
    nb: u64,
    rep: Report,
    /// Blocchi raggiunti da qualche struttura.
    used: Bits,
    /// Blocchi usati dagli extent dei file (per trovare file sovrapposti).
    fdata: Bits,
    /// Blocchi coperti da un extent fisico (alberi extent-ref).
    pext: Bits,
    t0: Instant,
    last: Instant,
    phase: String,
    nodes: u64,
}

impl<'a> Ctx<'a> {
    fn progress(&mut self) {
        self.nodes += 1;
        if self.nodes % 64 == 0 && self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            eprintln!(
                "verify: {} ({} nodi letti, {} s)",
                self.phase,
                self.nodes,
                self.t0.elapsed().as_secs()
            );
        }
    }

    fn set_phase(&mut self, p: String) {
        self.phase = p;
    }

    fn in_range(&self, p: u64, n: u64) -> bool {
        p.checked_add(n).is_some_and(|e| e <= self.nb)
    }

    fn read(&mut self, p: u64, what: &str) -> Option<Arc<Vec<u8>>> {
        if p >= self.nb {
            self.rep.error("fuori-container", format!("{what}: blocco {p} oltre la fine del container ({} blocchi)", self.nb));
            return None;
        }
        match self.c.dev.block(p) {
            Ok(b) => Some(b),
            Err(e) => {
                self.rep.error("lettura", format!("{what}: lettura del blocco {p} non riuscita: {e}"));
                None
            }
        }
    }

    /// Segna i blocchi come raggiunti; segnala quelli già raggiunti da
    /// un'altra struttura (blocco usato due volte).
    fn claim(&mut self, p: u64, n: u64, what: &str) -> bool {
        if n == 0 {
            return true;
        }
        if !self.in_range(p, n) {
            self.rep.error("fuori-container", format!("{what}: blocchi {p}..+{n} fuori dal container ({} blocchi)", self.nb));
            return false;
        }
        let (mut dup, mut first) = (0u64, 0u64);
        for b in p..p + n {
            if self.used.set(b) {
                if dup == 0 {
                    first = b;
                }
                dup += 1;
            }
        }
        if dup > 0 {
            self.rep.error(
                "blocco-doppio",
                format!("{what}: {dup} blocchi già usati da un'altra struttura (primo: {first})"),
            );
            return false;
        }
        true
    }
}

// ------------------------------------------------------------- object map in memoria

#[derive(Clone, Copy)]
struct ORec {
    oid: u64,
    xid: u64,
    paddr: u64,
    flags: u32,
}

#[derive(Default)]
struct OmapMem {
    recs: Vec<ORec>,
    seen: Vec<bool>,
    snap_count: u32,
    /// Blocchi dell'omap: oggetto, nodi dell'albero e dell'albero degli snapshot.
    blocks: u64,
    broken: bool,
}

impl OmapMem {
    /// Versione più recente di `oid` con xid <= `xid`.
    fn find(&self, oid: u64, xid: u64) -> Option<usize> {
        let i = self.recs.partition_point(|r| (r.oid, r.xid) <= (oid, xid));
        (i > 0 && self.recs[i - 1].oid == oid).then(|| i - 1)
    }

    /// Le mappature mai usate: (quante, esempi di oid).
    fn unseen(&self) -> Sample {
        let mut s = Sample::default();
        for (r, &seen) in self.recs.iter().zip(&self.seen) {
            if !seen {
                s.add(r.oid);
            }
        }
        s
    }
}

// ------------------------------------------------------------- B-tree

#[derive(Clone, Copy, PartialEq)]
enum KeyCmp {
    /// Due u64 (omap, free queue, fext).
    Pair,
    /// Un u64 (albero degli snapshot dell'omap).
    Single,
    /// Chiavi j_key_t del file system (e degli snapshot).
    Fs { hashed: bool },
    /// Albero degli extent fisici: (indirizzo, tipo).
    Phys,
}

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    subtype: u32,
    storage: u32,
    fixed: Option<(usize, usize)>,
    cmp: KeyCmp,
}

fn kcmp(c: KeyCmp, a: &[u8], b: &[u8]) -> Ordering {
    match c {
        KeyCmp::Pair => (u64_at(a, 0), u64_at(a, 8)).cmp(&(u64_at(b, 0), u64_at(b, 8))),
        KeyCmp::Single => u64_at(a, 0).cmp(&u64_at(b, 0)),
        KeyCmp::Phys | KeyCmp::Fs { .. } => {
            let (ha, hb) = (u64_at(a, 0), u64_at(b, 0));
            let o = (ha & OID_MASK, ha >> 60).cmp(&(hb & OID_MASK, hb >> 60));
            if o != Ordering::Equal || c == KeyCmp::Phys {
                return o;
            }
            let hashed = c == KeyCmp::Fs { hashed: true };
            match ha >> 60 {
                9 if hashed => (u32_at(a, 8) >> 10).cmp(&(u32_at(b, 8) >> 10)).then_with(|| tail(a, 12).cmp(tail(b, 12))),
                9 | 4 | 11 => tail(a, 10).cmp(tail(b, 10)),
                5 | 8 | 13 => u64_at(a, 8).cmp(&u64_at(b, 8)),
                _ => Ordering::Equal,
            }
        }
    }
}

/// Due voci di cartella con lo stesso hash: l'ordine tra loro non è
/// documentato, quindi non viene giudicato.
fn same_hash(c: KeyCmp, a: &[u8], b: &[u8]) -> bool {
    c == KeyCmp::Fs { hashed: true }
        && u64_at(a, 0) == u64_at(b, 0)
        && u64_at(a, 0) >> 60 == 9
        && u32_at(a, 8) >> 10 == u32_at(b, 8) >> 10
        && a != b
}

/// `a` dovrebbe precedere strettamente `b` e non lo fa.
fn misordered(c: KeyCmp, a: &[u8], b: &[u8]) -> bool {
    kcmp(c, a, b) != Ordering::Less && !same_hash(c, a, b)
}

struct PNode {
    flags: u16,
    level: u16,
    /// (chiave, valore); valore None = voce "fantasma" senza valore.
    entries: Vec<(Range<usize>, Option<Range<usize>>)>,
}

fn parse_node(b: &[u8], fixed: Option<(usize, usize)>) -> std::result::Result<PNode, String> {
    if b.len() < 56 + 40 {
        return Err("blocco troppo corto".into());
    }
    let flags = le16(b, 32);
    let level = le16(b, 34);
    let n = le32(b, 36) as usize;
    let toc = 56 + le16(b, 40) as usize;
    let toc_len = le16(b, 42) as usize;
    let key_start = toc + toc_len;
    let val_end = b.len() - if flags & 1 != 0 { 40 } else { 0 };
    if key_start > val_end {
        return Err("tabella delle voci fuori dal nodo".into());
    }
    let leaf = flags & 2 != 0;
    let fx = flags & 4 != 0;
    let es = if fx { 4 } else { 8 };
    if n.saturating_mul(es) > toc_len {
        return Err(format!("{n} voci non entrano nella tabella ({toc_len} byte)"));
    }
    let mut entries = Vec::with_capacity(n);
    for i in 0..n {
        let e = toc + i * es;
        let (ko, kl, vo, vl) = if fx {
            let (ks, vs) = fixed.unwrap_or((16, 16));
            (le16(b, e) as usize, ks, le16(b, e + 2) as usize, if leaf { vs } else { 8 })
        } else {
            (le16(b, e) as usize, le16(b, e + 2) as usize, le16(b, e + 4) as usize, le16(b, e + 6) as usize)
        };
        let k0 = key_start + ko;
        if k0 + kl > val_end {
            return Err(format!("chiave {i} fuori dai limiti"));
        }
        let v = if vo == 0xffff {
            None
        } else {
            if vo < vl || vo > val_end - key_start {
                return Err(format!("valore {i} fuori dai limiti"));
            }
            let v0 = val_end - vo;
            Some(v0..v0 + vl)
        };
        entries.push((k0..k0 + kl, v));
    }
    Ok(PNode { flags, level, entries })
}

/// Come si traducono gli identificativi dei nodi.
enum Res<'r> {
    Phys,
    Virt(&'r mut OmapMem, u64),
    Eph(&'r HashMap<u64, u64>),
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Albero corrente: ogni nodo deve essere nuovo (altrimenti ciclo o condivisione).
    Live,
    /// Albero di uno snapshot: i nodi già visti sono condivisi e si saltano.
    Shared,
    /// Oggetti effimeri (nell'area dei checkpoint, già contata).
    Eph,
}

#[derive(Default)]
struct Stats {
    nodes: u64,
    keys: u64,
    max_k: u64,
    max_v: u64,
    broken: bool,
}

type Leaf<'f, 'a> = dyn FnMut(&mut Ctx<'a>, &[u8], Option<&[u8]>) + 'f;

struct Walk<'s> {
    spec: &'s Spec,
    mode: Mode,
    st: Stats,
    seen: HashSet<u64>,
    info: Option<Vec<u8>>,
}

/// Visita un B-tree controllando ogni nodo (checksum, intestazione, livelli,
/// ordine delle chiavi, contatori del nodo radice) e passa le voci delle
/// foglie a `leaf`.
fn walk<'a>(ctx: &mut Ctx<'a>, spec: &Spec, root: u64, res: &mut Res, mode: Mode, leaf: &mut Leaf<'_, 'a>) -> Stats {
    let mut w = Walk { spec, mode, st: Stats::default(), seen: HashSet::new(), info: None };
    walk_node(ctx, &mut w, root, res, leaf, 0, None, None, None);
    let name = spec.name;
    if let Some(info) = w.info.take() {
        if mode != Mode::Shared && !w.st.broken {
            if le32(&info, 4) as u64 != ctx.bs {
                ctx.rep.error("contatori-albero", format!("{name}: dimensione dei nodi {} nel nodo radice, attesa {}", le32(&info, 4), ctx.bs));
            }
            if le64(&info, 24) != w.st.keys {
                ctx.rep.error(
                    "contatori-albero",
                    format!("{name}: il nodo radice dichiara {} chiavi, trovate {}", le64(&info, 24), w.st.keys),
                );
            }
            if le64(&info, 32) != w.st.nodes {
                ctx.rep.error(
                    "contatori-albero",
                    format!("{name}: il nodo radice dichiara {} nodi, trovati {}", le64(&info, 32), w.st.nodes),
                );
            }
            if (le32(&info, 16) as u64) < w.st.max_k || (le32(&info, 20) as u64) < w.st.max_v {
                ctx.rep.warn(
                    "contatori-albero",
                    format!(
                        "{name}: chiave/valore più lunghi dichiarati {}/{}, trovati {}/{}",
                        le32(&info, 16),
                        le32(&info, 20),
                        w.st.max_k,
                        w.st.max_v
                    ),
                );
            }
        }
    }
    w.st
}

#[allow(clippy::too_many_arguments)]
fn walk_node<'a>(
    ctx: &mut Ctx<'a>,
    w: &mut Walk,
    id: u64,
    res: &mut Res,
    leaf: &mut Leaf<'_, 'a>,
    depth: u32,
    level: Option<u16>,
    lo: Option<&[u8]>,
    hi: Option<&[u8]>,
) {
    let spec = *w.spec;
    let name = spec.name;
    if depth > MAX_DEPTH {
        ctx.rep.error("albero-profondo", format!("{name}: più di {MAX_DEPTH} livelli (ciclo o corruzione)"));
        w.st.broken = true;
        return;
    }
    let paddr = match res {
        Res::Phys => id,
        Res::Virt(om, xid) => match om.find(id, *xid) {
            Some(i) => {
                om.seen[i] = true;
                let r = om.recs[i];
                if r.flags & OMAP_VAL_DELETED != 0 {
                    ctx.rep.error("nodo-non-mappato", format!("{name}: il nodo virtuale {id:#x} è segnato cancellato nell'object map"));
                    w.st.broken = true;
                    return;
                }
                if r.flags & OMAP_VAL_ENCRYPTED != 0 {
                    ctx.rep.warn("non-verificabile", format!("{name}: il nodo {id:#x} è cifrato e non viene controllato"));
                    w.st.broken = true;
                    return;
                }
                r.paddr
            }
            None => {
                ctx.rep.error("nodo-non-mappato", format!("{name}: il nodo virtuale {id:#x} non è nell'object map (xid {})", *xid));
                w.st.broken = true;
                return;
            }
        },
        Res::Eph(m) => match m.get(&id) {
            Some(&p) => p,
            None => {
                ctx.rep.error("nodo-non-mappato", format!("{name}: il nodo effimero {id:#x} non è nella mappa del checkpoint"));
                w.st.broken = true;
                return;
            }
        },
    };
    if paddr >= ctx.nb || paddr == 0 {
        ctx.rep.error("fuori-container", format!("{name}: nodo all'indirizzo {paddr} non valido"));
        w.st.broken = true;
        return;
    }
    match w.mode {
        Mode::Live => {
            if !ctx.claim(paddr, 1, &format!("{name}: nodo al blocco {paddr}")) {
                w.st.broken = true;
                return;
            }
        }
        Mode::Shared => {
            if ctx.used.set(paddr) {
                return;
            }
        }
        Mode::Eph => {
            if !w.seen.insert(paddr) {
                ctx.rep.error("ciclo", format!("{name}: il nodo al blocco {paddr} è raggiunto due volte"));
                w.st.broken = true;
                return;
            }
        }
    }
    w.st.nodes += 1;
    ctx.progress();
    let Some(b) = ctx.read(paddr, name) else {
        w.st.broken = true;
        return;
    };
    if !checksum_ok(&b) {
        ctx.rep.error("checksum", format!("{name}: checksum errato nel nodo al blocco {paddr}"));
        w.st.broken = true;
        return;
    }
    let ty = le32(&b, 24);
    let want = if depth == 0 { OT_BTREE } else { OT_BTREE_NODE };
    if ty & 0xffff != want || ty & ST_MASK != spec.storage {
        ctx.rep.error("nodo-intestazione", format!("{name}: blocco {paddr}: tipo {ty:#x}, atteso {:#x}", want | spec.storage));
    }
    if le32(&b, 28) != spec.subtype {
        ctx.rep.error("nodo-intestazione", format!("{name}: blocco {paddr}: sottotipo {:#x}, atteso {:#x}", le32(&b, 28), spec.subtype));
    }
    if le64(&b, 8) != id {
        ctx.rep.error("nodo-intestazione", format!("{name}: blocco {paddr}: oid {:#x}, atteso {id:#x}", le64(&b, 8)));
    }
    if obj_xid(&b) > ctx.c.xid {
        ctx.rep.error("nodo-xid", format!("{name}: blocco {paddr}: xid {} più recente del checkpoint ({})", obj_xid(&b), ctx.c.xid));
    }
    let p = match parse_node(&b, spec.fixed) {
        Ok(p) => p,
        Err(e) => {
            ctx.rep.error("nodo-formato", format!("{name}: nodo al blocco {paddr}: {e}"));
            w.st.broken = true;
            return;
        }
    };
    let is_leaf = p.flags & 2 != 0;
    if (p.flags & 1 != 0) != (depth == 0) {
        ctx.rep.error("nodo-intestazione", format!("{name}: blocco {paddr}: flag di radice errato"));
    }
    if (p.flags & 4 != 0) != spec.fixed.is_some() {
        ctx.rep.warn("nodo-intestazione", format!("{name}: blocco {paddr}: flag delle chiavi a dimensione fissa inatteso"));
    }
    if is_leaf != (p.level == 0) {
        ctx.rep.error("livello", format!("{name}: blocco {paddr}: livello {} ma {}foglia", p.level, if is_leaf { "" } else { "non " }));
        w.st.broken = true;
        return;
    }
    if let Some(l) = level {
        if p.level != l {
            ctx.rep.error("livello", format!("{name}: blocco {paddr}: livello {}, atteso {l}", p.level));
            w.st.broken = true;
        }
    }
    if depth == 0 && p.flags & 1 != 0 {
        w.info = Some(b[b.len() - 40..].to_vec());
    }
    let n = p.entries.len();
    if depth > 0 && n == 0 {
        ctx.rep.error("nodo-formato", format!("{name}: nodo non radice vuoto al blocco {paddr}"));
    }
    let key = |i: usize| &b[p.entries[i].0.clone()];
    for i in 1..n {
        if misordered(spec.cmp, key(i - 1), key(i)) {
            ctx.rep.error("ordine-chiavi", format!("{name}: chiavi fuori ordine o ripetute nel nodo al blocco {paddr} (voce {i})"));
            w.st.broken = true;
            break;
        }
    }
    if n > 0 {
        if let Some(lo) = lo {
            if kcmp(spec.cmp, lo, key(0)) == Ordering::Greater && !same_hash(spec.cmp, lo, key(0)) {
                ctx.rep.error("ordine-chiavi", format!("{name}: la prima chiave del nodo al blocco {paddr} precede la chiave del genitore"));
                w.st.broken = true;
            }
        }
        if let Some(hi) = hi {
            if misordered(spec.cmp, key(n - 1), hi) {
                ctx.rep.error("ordine-chiavi", format!("{name}: l'ultima chiave del nodo al blocco {paddr} supera la chiave successiva del genitore"));
                w.st.broken = true;
            }
        }
    }
    if is_leaf {
        for (k, v) in &p.entries {
            w.st.max_k = w.st.max_k.max(k.len() as u64);
            w.st.max_v = w.st.max_v.max(v.as_ref().map_or(0, |v| v.len() as u64));
            leaf(ctx, &b[k.clone()], v.clone().map(|v| &b[v]));
        }
        w.st.keys += n as u64;
        return;
    }
    for i in 0..n {
        let v = match &p.entries[i].1 {
            Some(r) if r.len() >= 8 => &b[r.clone()],
            _ => {
                ctx.rep.error("nodo-formato", format!("{name}: valore dell'indice troppo corto nel nodo al blocco {paddr}"));
                w.st.broken = true;
                continue;
            }
        };
        let k = key(i);
        w.st.max_k = w.st.max_k.max(k.len() as u64);
        let next_hi = if i + 1 < n { Some(key(i + 1)) } else { hi };
        walk_node(ctx, w, le64(v, 0), res, leaf, depth + 1, Some(p.level - 1), Some(k), next_hi);
    }
}

// ------------------------------------------------------------- container

/// Legge un oggetto di `n` blocchi contigui (il checksum copre tutto l'oggetto).
fn read_obj(ctx: &mut Ctx, p: u64, n: u64, what: &str) -> Option<Arc<Vec<u8>>> {
    if n <= 1 {
        return ctx.read(p, what);
    }
    if !ctx.in_range(p, n) || n > 1024 {
        ctx.rep.error("fuori-container", format!("{what}: {n} blocchi dal blocco {p} fuori dal container"));
        return None;
    }
    match ctx.c.dev.read_raw(p * ctx.bs, (n * ctx.bs) as usize) {
        Ok(b) => Some(Arc::new(b)),
        Err(e) => {
            ctx.rep.error("lettura", format!("{what}: lettura dei blocchi {p}..+{n} non riuscita: {e}"));
            None
        }
    }
}

struct Cp {
    eph: HashMap<u64, u64>,
    /// Indirizzo e blocchi dello spaceman.
    sm_paddr: Option<(u64, u64)>,
}

fn in_ring(rel: u64, idx: u64, len: u64, blocks: u64) -> bool {
    blocks > 0 && idx < blocks && (rel + blocks - idx) % blocks < len
}

fn check_container(ctx: &mut Ctx) -> Option<Cp> {
    ctx.rep.section("Container");
    ctx.set_phase("container".into());
    let c = ctx.c;
    let sb = &c.sb;
    ctx.rep.info(format!(
        "{} blocchi da {} byte ({:.1} GB), checkpoint in uso: xid {}",
        c.block_count,
        c.block_size,
        (c.block_count * c.block_size) as f64 / 1e9,
        c.xid
    ));
    if let Some(b0) = ctx.read(0, "superblocco nel blocco 0") {
        if le32(&b0, 32) != NX_MAGIC {
            ctx.rep.error("superblocco", "blocco 0: firma NXSB assente");
        } else if !checksum_ok(&b0) {
            ctx.rep.warn("superblocco", "blocco 0: checksum errato (vale la copia nell'area dei checkpoint)");
        } else if obj_xid(&b0) > c.xid {
            ctx.rep.warn("superblocco", format!("blocco 0: xid {} più recente del checkpoint valido ({}): l'ultimo checkpoint potrebbe essere incompleto", obj_xid(&b0), c.xid));
        }
    }
    ctx.claim(0, 1, "superblocco (blocco 0)");
    if !checksum_ok(sb) || le32(sb, 32) != NX_MAGIC || obj_type(sb) != OT_NX_SUPERBLOCK {
        ctx.rep.error("superblocco", "superblocco del checkpoint in uso non valido");
    }
    if le32(sb, 36) as u64 != c.block_size {
        ctx.rep.error("superblocco", "dimensione dei blocchi incoerente");
    }
    if le64(sb, 96) <= c.xid {
        ctx.rep.error("superblocco", format!("next_xid {} non maggiore dello xid corrente {}", le64(sb, 96), c.xid));
    }
    if le64(sb, 64) & 0x100 != 0 {
        ctx.rep.warn("non-verificabile", "container Fusion: il secondo dispositivo non è verificato");
    }
    let (desc_raw, data_raw) = (le32(sb, 104), le32(sb, 108));
    if (desc_raw | data_raw) & 0x8000_0000 != 0 {
        ctx.rep.warn("non-verificabile", "aree dei checkpoint non contigue: checkpoint e spaceman non verificati");
        return None;
    }
    let (desc_blocks, data_blocks) = (desc_raw as u64, data_raw as u64);
    let (desc_base, data_base) = (le64(sb, 112), le64(sb, 120));
    let (desc_idx, desc_len) = (le32(sb, 136) as u64, le32(sb, 140) as u64);
    let (data_idx, data_len) = (le32(sb, 144) as u64, le32(sb, 148) as u64);
    let a = ctx.claim(desc_base, desc_blocks, "area dei descrittori dei checkpoint");
    let b = ctx.claim(data_base, data_blocks, "area dati dei checkpoint");
    if !(a && b) {
        return None;
    }
    if desc_blocks == 0 || data_blocks == 0 || desc_idx >= desc_blocks || data_idx >= data_blocks || desc_len == 0 || desc_len > desc_blocks || data_len > data_blocks {
        ctx.rep.error("checkpoint", format!("indici dei checkpoint fuori dalle aree (descrittori {desc_idx}+{desc_len} su {desc_blocks}, dati {data_idx}+{data_len} su {data_blocks})"));
        return None;
    }
    // Il checkpoint scelto deve essere il più recente valido.
    let mut best = 0;
    for i in 0..desc_blocks.min(1 << 16) {
        let Ok(b) = c.dev.block(desc_base + i) else { continue };
        if le32(&b, 32) == NX_MAGIC && obj_type(&b) == OT_NX_SUPERBLOCK && checksum_ok(&b) {
            best = best.max(obj_xid(&b));
        }
    }
    if best != c.xid {
        ctx.rep.error("checkpoint", format!("il checkpoint in uso (xid {}) non è il più recente valido (xid {best})", c.xid));
    }
    ctx.rep.done("superblocco del container: firma, checksum Fletcher-64, xid, scelta del checkpoint più recente valido");

    // Descrittori del checkpoint: mappe, poi il superblocco.
    let mut eph: HashMap<u64, u64> = HashMap::new();
    let mut eph_size: HashMap<u64, u64> = HashMap::new();
    let mut eph_blocks: HashSet<u64> = HashSet::new();
    let mut total = 0u64;
    let mut last_flags = 0u32;
    for k in 0..desc_len {
        let p = desc_base + (desc_idx + k) % desc_blocks;
        let Some(b) = ctx.read(p, "descrittore del checkpoint") else { continue };
        if k + 1 == desc_len {
            if !(checksum_ok(&b) && obj_type(&b) == OT_NX_SUPERBLOCK && obj_xid(&b) == c.xid) {
                ctx.rep.error("checkpoint", format!("l'ultimo descrittore (blocco {p}) non è il superblocco del checkpoint {}", c.xid));
            }
            continue;
        }
        if !checksum_ok(&b) {
            ctx.rep.error("checksum", format!("mappa del checkpoint al blocco {p}: checksum errato"));
            continue;
        }
        if obj_type(&b) != OT_CHECKPOINT_MAP || obj_xid(&b) != c.xid {
            ctx.rep.error("checkpoint", format!("blocco {p}: atteso una mappa del checkpoint {}, trovato tipo {:#x} xid {}", c.xid, obj_type(&b), obj_xid(&b)));
            continue;
        }
        last_flags = le32(&b, 32);
        let n = le32(&b, 36) as usize;
        if 40 + n * 40 > b.len() {
            ctx.rep.error("checkpoint", format!("mappa del checkpoint al blocco {p}: {n} voci, fuori dal blocco"));
            continue;
        }
        for i in 0..n {
            let e = 40 + i * 40;
            let (ty, size, oid, pa) = (le32(&b, e), le32(&b, e + 8) as u64, le64(&b, e + 24), le64(&b, e + 32));
            let nblk = size.div_ceil(ctx.bs);
            if nblk == 0 {
                ctx.rep.error("checkpoint", format!("oggetto effimero {oid:#x}: dimensione nulla"));
                continue;
            }
            total += nblk;
            let mut inside = true;
            for j in 0..nblk {
                let blk = pa.saturating_add(j);
                inside &= blk >= data_base && blk < data_base + data_blocks && in_ring(blk - data_base, data_idx, data_len, data_blocks);
                if !eph_blocks.insert(blk) {
                    ctx.rep.error("checkpoint", format!("oggetti effimeri sovrapposti al blocco {blk}"));
                }
            }
            if !inside {
                ctx.rep.error("checkpoint", format!("oggetto effimero {oid:#x} (blocco {pa}) fuori dalla parte in uso dell'area dati"));
                continue;
            }
            if let Some(ob) = read_obj(ctx, pa, nblk, "oggetto effimero") {
                if !checksum_ok(&ob) {
                    ctx.rep.error("checksum", format!("oggetto effimero {oid:#x} al blocco {pa}: checksum errato"));
                } else {
                    if le64(&ob, 8) != oid || le32(&ob, 24) & 0xffff != ty & 0xffff {
                        ctx.rep.error("checkpoint", format!("oggetto al blocco {pa}: oid/tipo diversi dalla mappa del checkpoint"));
                    }
                    if obj_xid(&ob) > c.xid {
                        ctx.rep.error("checkpoint", format!("oggetto effimero al blocco {pa}: xid {} più recente del checkpoint", obj_xid(&ob)));
                    }
                }
            }
            eph_size.insert(oid, nblk);
            if eph.insert(oid, pa).is_some() {
                ctx.rep.error("checkpoint", format!("oid effimero {oid:#x} ripetuto nella mappa del checkpoint"));
            }
        }
    }
    if desc_len > 1 && last_flags & 1 == 0 {
        ctx.rep.warn("checkpoint", "l'ultima mappa del checkpoint non ha il flag CHECKPOINT_MAP_LAST");
    }
    if total != data_len {
        ctx.rep.warn("checkpoint", format!("gli oggetti effimeri occupano {total} blocchi, l'area dati in uso ne dichiara {data_len}"));
    }
    let sm_oid = le64(sb, 152);
    let sm_paddr = eph.get(&sm_oid).map(|&p| (p, eph_size.get(&sm_oid).copied().unwrap_or(1)));
    if sm_paddr.is_none() {
        ctx.rep.error("checkpoint", format!("lo spaceman (oid {sm_oid:#x}) non è nella mappa del checkpoint"));
    }
    let reaper = le64(sb, 168);
    if reaper != 0 && !eph.contains_key(&reaper) {
        ctx.rep.warn("checkpoint", format!("il reaper (oid {reaper:#x}) non è nella mappa del checkpoint"));
    }
    ctx.rep.done(format!(
        "checkpoint: {} descrittori, {} oggetti effimeri (checksum, oid, tipo, posizione nell'area dati, nessuna sovrapposizione)",
        desc_len,
        eph.len()
    ));

    // Altri blocchi del container.
    let efi = le64(sb, 1272);
    if efi != 0 && ctx.claim(efi, 1, "EFI jumpstart") {
        if let Some(b) = ctx.read(efi, "EFI jumpstart") {
            if !checksum_ok(&b) {
                ctx.rep.error("checksum", format!("EFI jumpstart al blocco {efi}: checksum errato"));
            } else {
                let n = (le32(&b, 44) as usize).min((b.len() - 176) / 16);
                for i in 0..n {
                    let (p, cnt) = (le64(&b, 176 + i * 16), le64(&b, 184 + i * 16));
                    ctx.claim(p, cnt, "driver EFI");
                }
            }
        }
    }
    for (o, what) in [(1296usize, "keylocker"), (1392, "mkb locker")] {
        let (p, cnt) = (le64(sb, o), le64(sb, o + 8));
        if p != 0 && cnt != 0 {
            ctx.claim(p, cnt, what);
        }
    }
    Some(Cp { eph, sm_paddr })
}

// ------------------------------------------------------------- spaceman

struct SpaceInfo {
    /// (primo blocco, blocchi, indirizzo della bitmap o 0)
    chunks: Vec<(u64, u64, u64)>,
    /// Intervalli nelle free queue del dispositivo principale (ordinati).
    fq: Vec<(u64, u64)>,
}

fn check_spaceman(ctx: &mut Ctx, cp: &Cp) -> Option<SpaceInfo> {
    ctx.rep.section("Gestore dello spazio (spaceman)");
    ctx.set_phase("spaceman".into());
    let (p, sm_blocks) = cp.sm_paddr?;
    let sm = read_obj(ctx, p, sm_blocks, "spaceman")?;
    if !checksum_ok(&sm) || obj_type(&sm) != OT_SPACEMAN {
        ctx.rep.error("checksum", format!("spaceman al blocco {p}: checksum o tipo errati"));
        return None;
    }
    let c = ctx.c;
    let bs = ctx.bs;
    if le32(&sm, 32) as u64 != bs {
        ctx.rep.error("spaceman", format!("dimensione dei blocchi {} nello spaceman", le32(&sm, 32)));
    }
    let bpc = le32(&sm, 36) as u64;
    let cpc = le32(&sm, 40) as u64;
    if bpc == 0 || cpc == 0 || bpc > bs * 8 {
        ctx.rep.error("spaceman", format!("blocchi per zona {bpc} o zone per CIB {cpc} non validi"));
        return None;
    }
    if bpc != bs * 8 || cpc != (bs - 40) / 32 {
        ctx.rep.warn("spaceman", format!("geometria insolita: {bpc} blocchi per zona, {cpc} zone per CIB"));
    }
    let (dev_bc, chunk_count, cib_count, cab_count, free) =
        (le64(&sm, 48), le64(&sm, 56), le32(&sm, 64) as u64, le32(&sm, 68) as u64, le64(&sm, 72));
    let addr_off = le32(&sm, 80) as usize;
    if dev_bc != ctx.nb {
        ctx.rep.error("spaceman", format!("lo spaceman descrive {dev_bc} blocchi, il container ne ha {}", ctx.nb));
    }
    if chunk_count != dev_bc.div_ceil(bpc) || cib_count != chunk_count.div_ceil(cpc) {
        ctx.rep.error("spaceman", format!("conteggi incoerenti: {chunk_count} zone, {cib_count} CIB per {dev_bc} blocchi"));
    }
    if le64(&sm, 96) != 0 {
        ctx.rep.warn("non-verificabile", "spaceman con secondo dispositivo (Fusion): non verificato");
    }

    // Indirizzi dei CIB (direttamente o tramite i CAB).
    let mut cib_addrs: Vec<u64> = Vec::new();
    let mut cab_addrs: Vec<u64> = Vec::new();
    let top = (if cab_count > 0 { cab_count } else { cib_count }) as usize;
    if addr_off + top * 8 > sm.len() {
        ctx.rep.error("spaceman", "array degli indirizzi dei CIB/CAB fuori dal blocco");
        return None;
    }
    let top_addrs: Vec<u64> = (0..top).map(|i| le64(&sm, addr_off + i * 8)).collect();
    if cab_count > 0 {
        for (i, &pa) in top_addrs.iter().enumerate() {
            cab_addrs.push(pa);
            let Some(b) = ctx.read(pa, "CAB") else { continue };
            if !checksum_ok(&b) || obj_type(&b) != OT_CAB || le32(&b, 32) as usize != i {
                ctx.rep.error("spaceman", format!("CAB {i} al blocco {pa}: checksum, tipo o indice errati"));
                continue;
            }
            let n = (le32(&b, 36) as usize).min((b.len() - 40) / 8);
            cib_addrs.extend((0..n).map(|j| le64(&b, 40 + j * 8)));
        }
    } else {
        cib_addrs = top_addrs;
    }
    if cib_addrs.len() as u64 != cib_count {
        ctx.rep.error("spaceman", format!("trovati {} CIB, attesi {cib_count}", cib_addrs.len()));
    }

    // Pool interno e anello delle sue bitmap.
    let (ip_count, bm_size, bm_cnt) = (le64(&sm, 152), le32(&sm, 160) as u64, le32(&sm, 164) as u64);
    let (bm_base, ip_base) = (le64(&sm, 168), le64(&sm, 176));
    let (head, tail_slot) = (le16(&sm, 320), le16(&sm, 322));
    let (off_xid, off_slot, off_next) = (le32(&sm, 324) as usize, le32(&sm, 328) as usize, le32(&sm, 332) as usize);
    let in_pool = |a: u64| a >= ip_base && a - ip_base < ip_count;
    ctx.claim(ip_base, ip_count, "pool interno dello spaceman");
    ctx.claim(bm_base, bm_cnt, "anello delle bitmap del pool interno");
    let mut pool_bits: Option<Vec<u8>> = None;
    let ring_ok = bm_size > 0
        && bm_cnt > 0
        && bm_cnt < 0xffff
        && off_xid + 8 * bm_cnt as usize <= sm.len()
        && off_slot + 2 * bm_size as usize <= sm.len()
        && off_next + 2 * bm_cnt as usize <= sm.len();
    if !ring_ok {
        ctx.rep.error("pool", format!("anello delle bitmap del pool non valido ({bm_cnt} blocchi da {bm_size}, tabelle a {off_xid}/{off_slot}/{off_next})"));
    } else {
        if bm_cnt != 16 * bm_size {
            ctx.rep.warn("pool", format!("l'anello ha {bm_cnt} blocchi invece di 16 x {bm_size}"));
        }
        let slots: Vec<u64> = (0..bm_size as usize).map(|i| le16(&sm, off_slot + 2 * i) as u64).collect();
        let mut ok = true;
        for (i, &s) in slots.iter().enumerate() {
            if s >= bm_cnt || slots[..i].contains(&s) {
                ctx.rep.error("pool", format!("slot {s} della bitmap del pool fuori dall'anello o ripetuto"));
                ok = false;
            }
        }
        // La tabella degli xid è indicizzata per blocco LOGICO della bitmap (come
        // la tabella degli slot), non per slot dell'anello: la voce i è lo xid
        // della versione corrente del blocco logico i. Gli slot liberi non hanno
        // una voce e non vanno letti.
        for (i, &s) in slots.iter().enumerate() {
            if s >= bm_cnt {
                continue;
            }
            let x = le64(&sm, off_xid + 8 * i);
            if x > c.xid {
                ctx.rep.error("pool", format!("blocco logico {i} (slot in uso {s}) dell'anello: xid {x} più recente del checkpoint"));
            }
        }
        // Lista libera degli slot: da head seguendo next fino a 0xFFFF.
        let next = |i: u64| le16(&sm, off_next + 2 * i as usize);
        let mut free_slots = HashSet::new();
        let mut cur = head;
        let mut last = None;
        while cur != 0xffff {
            if cur as u64 >= bm_cnt {
                ctx.rep.error("pool", format!("lista libera dell'anello: slot {cur} fuori dai limiti"));
                break;
            }
            if !free_slots.insert(cur as u64) {
                ctx.rep.error("pool", "lista libera dell'anello: ciclo");
                break;
            }
            if slots.contains(&(cur as u64)) {
                ctx.rep.error("pool", format!("lista libera dell'anello: contiene lo slot in uso {cur}"));
            }
            last = Some(cur);
            cur = next(cur as u64);
        }
        if let Some(l) = last {
            if l != tail_slot {
                ctx.rep.warn("pool", format!("lista libera dell'anello: termina allo slot {l}, la coda dichiarata è {tail_slot}"));
            }
        }
        if free_slots.len() as u64 + bm_size != bm_cnt {
            ctx.rep.warn("pool", format!("anello: {} slot liberi + {bm_size} in uso su {bm_cnt}", free_slots.len()));
        }
        if ok {
            let mut bits = Vec::new();
            for &s in &slots {
                match ctx.read(bm_base + s, "bitmap del pool") {
                    Some(b) => bits.extend_from_slice(&b),
                    None => ok = false,
                }
            }
            if ok {
                pool_bits = Some(bits);
            }
        }
        ctx.rep.done("pool interno: anello delle bitmap (slot in uso, lista libera head/tail/next, tabella degli xid)");
    }
    if (chunk_count + cib_count + cab_count) * 3 != ip_count {
        ctx.rep.warn("pool", format!("pool interno di {ip_count} blocchi, attesi {}", (chunk_count + cib_count + cab_count) * 3));
    }

    // CIB e zone.
    let mut referenced: Vec<(u64, &'static str)> = Vec::new();
    let mut bm_seen: HashMap<u64, usize> = HashMap::new();
    let meta: HashSet<u64> = cib_addrs.iter().chain(&cab_addrs).copied().collect();
    for &a in &cab_addrs {
        referenced.push((a, "CAB"));
    }
    let mut chunks: Vec<(u64, u64, u64)> = Vec::new();
    let (mut free_sum, mut free_real) = (0u64, 0u64);
    for (i, &pa) in cib_addrs.iter().enumerate() {
        referenced.push((pa, "CIB"));
        let Some(b) = ctx.read(pa, "CIB") else { continue };
        if !checksum_ok(&b) {
            ctx.rep.error("checksum", format!("CIB {i} al blocco {pa}: checksum errato"));
            continue;
        }
        if obj_type(&b) != OT_CIB || le32(&b, 32) as usize != i {
            ctx.rep.error("spaceman", format!("CIB {i} al blocco {pa}: tipo {:#x} o indice {} errati", obj_type(&b), le32(&b, 32)));
            continue;
        }
        if obj_xid(&b) > c.xid {
            ctx.rep.error("spaceman", format!("CIB {i}: xid {} più recente del checkpoint", obj_xid(&b)));
        }
        let n = le32(&b, 36) as usize;
        if 40 + n * 32 > b.len() {
            ctx.rep.error("spaceman", format!("CIB {i}: {n} zone, fuori dal blocco"));
            continue;
        }
        for j in 0..n {
            let k = chunks.len() as u64;
            let o = 40 + j * 32;
            let (ci_xid, addr, cnt, fr, bm) = (le64(&b, o), le64(&b, o + 8), le32(&b, o + 16) as u64, le32(&b, o + 20) as u64, le64(&b, o + 24));
            let exp_addr = k * bpc;
            let exp_cnt = bpc.min(dev_bc.saturating_sub(exp_addr));
            if addr != exp_addr || cnt != exp_cnt {
                ctx.rep.error("spaceman", format!("zona {k}: inizia a {addr} con {cnt} blocchi, attesi {exp_addr} e {exp_cnt}"));
            }
            if ci_xid > c.xid {
                ctx.rep.error("spaceman", format!("zona {k}: xid {ci_xid} più recente del checkpoint"));
            }
            free_sum += fr;
            let cnt = cnt.min(bpc).min(bs * 8);
            if bm == 0 {
                if fr != cnt {
                    ctx.rep.error("zona-libera", format!("zona {k} senza bitmap (tutta libera) ma con {fr} liberi su {cnt}"));
                }
                free_real += cnt;
            } else {
                if let Some(prev) = bm_seen.insert(bm, k as usize) {
                    ctx.rep.error("bitmap-condivisa", format!("la bitmap al blocco {bm} è usata dalle zone {prev} e {k}"));
                }
                if meta.contains(&bm) {
                    ctx.rep.error("bitmap-condivisa", format!("la bitmap della zona {k} (blocco {bm}) coincide con un CIB o CAB"));
                }
                referenced.push((bm, "bitmap di zona"));
                if let Some(bb) = ctx.read(bm, "bitmap di zona") {
                    let real = (0..cnt as usize).filter(|&x| !bit(&bb, x)).count() as u64;
                    free_real += real;
                    if real != fr {
                        ctx.rep.error("zona-libera", format!("zona {k}: il CIB dichiara {fr} blocchi liberi, la bitmap ne ha {real}"));
                    }
                }
            }
            chunks.push((addr, cnt, bm));
        }
    }
    if chunks.len() as u64 != chunk_count {
        ctx.rep.error("spaceman", format!("trovate {} zone nei CIB, attese {chunk_count}", chunks.len()));
    }
    if free_sum != free {
        ctx.rep.error("spaceman-liberi", format!("free_count dello spaceman {free}, somma delle zone {free_sum}"));
    }
    if free_real != free_sum {
        ctx.rep.error("spaceman-liberi", format!("blocchi liberi contati nelle bitmap: {free_real}, dichiarati nelle zone: {free_sum}"));
    }
    ctx.rep.done(format!(
        "{} CIB, {} zone: checksum, indirizzi, conteggi dei liberi (zone e totale {free}), nessuna bitmap condivisa",
        cib_addrs.len(),
        chunks.len()
    ));

    // Free queue: 0 = pool interno, 1 = dispositivo principale, 2 = secondo (Fusion).
    let mut ip_fq: HashSet<u64> = HashSet::new();
    let mut fq_main: Vec<(u64, u64)> = Vec::new();
    for q in 0..3usize {
        let o = 200 + q * 40;
        let (count, tree, oldest) = (le64(&sm, o), le64(&sm, o + 8), le64(&sm, o + 16));
        if tree == 0 {
            if count != 0 {
                ctx.rep.error("free-queue", format!("free queue {q}: {count} blocchi dichiarati ma nessun albero"));
            }
            continue;
        }
        if q == 2 {
            ctx.rep.warn("non-verificabile", "free queue del secondo dispositivo (Fusion) non verificata");
            continue;
        }
        let spec = Spec { name: "free queue", subtype: OT_FREE_QUEUE, storage: ST_EPHEMERAL, fixed: Some((16, 8)), cmp: KeyCmp::Pair };
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let (mut total, mut min_xid) = (0u64, u64::MAX);
        let xid_now = c.xid;
        let nb = ctx.nb;
        walk(ctx, &spec, tree, &mut Res::Eph(&cp.eph), Mode::Eph, &mut |ctx, k, v| {
            let (x, pa) = (u64_at(k, 0), u64_at(k, 8));
            let len = match v {
                None => 1,
                Some(v) if v.len() >= 8 => le64(v, 0),
                Some(_) => 1,
            };
            if len == 0 || x > xid_now || pa.checked_add(len).map_or(true, |e| e > nb) {
                ctx.rep.error("free-queue", format!("free queue {q}: voce non valida (xid {x}, blocco {pa}, {len} blocchi)"));
                return;
            }
            if (q == 0) != (in_pool(pa) && in_pool(pa + len - 1)) {
                ctx.rep.error("free-queue", format!("free queue {q}: blocchi {pa}..+{len} {} il pool interno", if q == 0 { "fuori dal" } else { "dentro" }));
            }
            total += len;
            min_xid = min_xid.min(x);
            ranges.push((pa, len));
        });
        if total != count {
            ctx.rep.error("free-queue", format!("free queue {q}: dichiara {count} blocchi, ne elenca {total}"));
        }
        if total > 0 && min_xid != oldest {
            ctx.rep.warn("free-queue", format!("free queue {q}: xid più vecchio {min_xid}, dichiarato {oldest}"));
        }
        if q == 0 {
            for (pa, len) in ranges {
                ip_fq.extend(pa..pa + len);
            }
        } else {
            fq_main.extend(ranges);
        }
    }
    fq_main.sort_unstable();
    for w in fq_main.windows(2) {
        if w[0].0 + w[0].1 > w[1].0 {
            ctx.rep.error("free-queue", format!("free queue: intervalli sovrapposti al blocco {}", w[1].0));
            break;
        }
    }
    ctx.rep.done(format!(
        "free queue: {} intervalli nel dispositivo principale, {} blocchi del pool (conteggi, xid, posizione)",
        fq_main.len(),
        ip_fq.len()
    ));

    // Bitmap del pool contro gli oggetti dello spaceman.
    let mut in_use_pool: HashSet<u64> = HashSet::new();
    for &(a, what) in &referenced {
        if in_pool(a) {
            in_use_pool.insert(a);
            if let Some(bits) = &pool_bits {
                let i = (a - ip_base) as usize;
                if i / 8 >= bits.len() || !bit(bits, i) {
                    ctx.rep.error("pool-libero", format!("{what} al blocco {a}: nel pool interno ma segnato libero"));
                }
            }
            if ip_fq.contains(&a) {
                ctx.rep.error("free-queue", format!("{what} al blocco {a}: in uso ma nella free queue del pool"));
            }
        } else {
            ctx.rep.warn("pool", format!("{what} al blocco {a}: fuori dal pool interno"));
            ctx.claim(a, 1, what);
        }
    }
    if let Some(bits) = &pool_bits {
        let mut waste = Sample::default();
        let lim = (ip_count as usize).min(bits.len() * 8);
        for i in 0..lim {
            let a = ip_base + i as u64;
            if bit(bits, i) && !in_use_pool.contains(&a) && !ip_fq.contains(&a) {
                waste.add(a);
            }
        }
        if waste.n > 0 {
            ctx.rep.warn("pool-spreco", format!("{} blocchi del pool interno segnati usati ma non usati: {}", waste.n, waste.list()));
        }
        ctx.rep.done("bitmap del pool interno: CIB e bitmap delle zone segnati in uso");
    }
    Some(SpaceInfo { chunks, fq: fq_main })
}

// ------------------------------------------------------------- object map

fn load_omap(ctx: &mut Ctx, paddr: u64, what: &'static str) -> Option<OmapMem> {
    if !ctx.claim(paddr, 1, what) {
        return None;
    }
    let b = ctx.read(paddr, what)?;
    if !checksum_ok(&b) {
        ctx.rep.error("checksum", format!("{what} al blocco {paddr}: checksum errato"));
        return None;
    }
    if obj_type(&b) != OT_OMAP || le32(&b, 24) & ST_MASK != ST_PHYSICAL || le64(&b, 8) != paddr {
        ctx.rep.error("omap", format!("{what} al blocco {paddr}: tipo {:#x} o oid {} errati", le32(&b, 24), le64(&b, 8)));
        return None;
    }
    if obj_xid(&b) > ctx.c.xid {
        ctx.rep.error("omap", format!("{what}: xid {} più recente del checkpoint", obj_xid(&b)));
    }
    let mut om = OmapMem { snap_count: le32(&b, 36), ..Default::default() };
    let (tree, snap_tree) = (le64(&b, 48), le64(&b, 56));
    let spec = Spec { name: what, subtype: OT_OMAP, storage: ST_PHYSICAL, fixed: Some((16, 16)), cmp: KeyCmp::Pair };
    let mut recs: Vec<ORec> = Vec::new();
    let (xid_now, nb, bs) = (ctx.c.xid, ctx.nb, ctx.bs);
    let st = walk(ctx, &spec, tree, &mut Res::Phys, Mode::Live, &mut |ctx, k, v| {
        let Some(v) = v else {
            ctx.rep.error("omap", format!("{what}: voce senza valore"));
            return;
        };
        let r = ORec { oid: u64_at(k, 0), xid: u64_at(k, 8), flags: u32_at(v, 0), paddr: u64_at(v, 8) };
        if r.xid > xid_now {
            ctx.rep.error("omap", format!("{what}: mappatura di {:#x} con xid {} più recente del checkpoint", r.oid, r.xid));
        }
        if r.paddr == 0 || r.paddr >= nb {
            ctx.rep.error("fuori-container", format!("{what}: {:#x} mappato al blocco {} fuori dal container", r.oid, r.paddr));
        }
        let size = u32_at(v, 4) as u64;
        if size == 0 || size % bs != 0 {
            ctx.rep.warn("omap", format!("{what}: oggetto {:#x} con dimensione {size}", r.oid));
        }
        recs.push(r);
    });
    om.blocks = 1 + st.nodes;
    om.broken = st.broken;
    if snap_tree != 0 {
        let sspec = Spec { name: "albero degli snapshot dell'omap", subtype: OT_OMAP_SNAPSHOT, storage: ST_PHYSICAL, fixed: Some((8, 16)), cmp: KeyCmp::Single };
        let s = walk(ctx, &sspec, snap_tree, &mut Res::Phys, Mode::Live, &mut |_, _, _| {});
        om.blocks += s.nodes;
        if s.keys != om.snap_count as u64 {
            ctx.rep.warn("omap", format!("{what}: {} snapshot dichiarati, {} nell'albero", om.snap_count, s.keys));
        }
    }
    om.seen = vec![false; recs.len()];
    om.recs = recs;
    Some(om)
}

// ------------------------------------------------------------- file system

struct Ino {
    flags: u64,
    parent: u64,
    private_id: u64,
    nlink: u32,
    mode: u16,
    ds: Option<(u64, u64)>,
}

fn parse_ino(v: &[u8]) -> Ino {
    let mut ino = Ino { flags: le64(v, 48), parent: le64(v, 0), private_id: le64(v, 8), nlink: le32(v, 56), mode: le16(v, 80), ds: None };
    if v.len() >= 96 {
        let n = le16(v, 92) as usize;
        let (mut hdr, mut data) = (96, 96 + n * 4);
        for _ in 0..n {
            if hdr + 4 > v.len() {
                break;
            }
            let (t, sz) = (v[hdr], le16(v, hdr + 2) as usize);
            if data + sz > v.len() {
                break;
            }
            if t == 8 && sz >= 16 {
                ino.ds = Some((le64(v, data), le64(v, data + 8)));
            }
            hdr += 4;
            data += (sz + 7) & !7;
        }
    }
    ino
}

#[derive(Clone, Copy)]
struct Ref {
    stream: u64,
    owner: u64,
    size: u64,
    alloced: u64,
    xattr: bool,
    orphan: bool,
    /// INODE_IS_SPARSE: buchi possibili anche senza extent che li descrivano.
    sparse: bool,
}

struct Stream {
    id: u64,
    d_bytes: u64,
    logic_bad: bool,
    refcnt: Option<u32>,
    self_ref: Option<Ref>,
}

struct InoRec {
    id: u64,
    nlink: u32,
    kind: u8,
    orphan: bool,
}

#[derive(Default)]
struct Group {
    oid: u64,
    inode: Option<Ino>,
    drecs: u64,
    siblings: u64,
    refcnt: Option<u32>,
    extents: u64,
    d_bytes: u64,
    logic_bad: bool,
    len_bad: bool,
    range_bad: bool,
    uncovered: Sample,
    dup: Sample,
    xrefs: Vec<Ref>,
}

/// Controlli del file system sulle voci dell'albero, lette in ordine di
/// chiave: le voci dello stesso oggetto sono consecutive (un "gruppo").
struct FsCheck<'s> {
    /// Il volume ha snapshot: copertura e sovrapposizioni degli extent sono
    /// solo avvisi (la contabilità condivisa non è ricostruita per intero).
    snapshots: bool,
    bs: u64,
    hashed: bool,
    ci: bool,
    next_id: u64,
    clones: &'s [(u64, u64)],
    started: bool,
    g: Group,
    inodes: Vec<InoRec>,
    drecs: Vec<u64>,
    streams: Vec<Stream>,
    refs: Vec<Ref>,
    counts: [u64; 4],
    unknown: BTreeMap<u8, u64>,
    bad_ids: Sample,
    reserved_ids: Sample,
}

/// Il blocco fa parte di un extent fisico condiviso (refcnt > 1)?
fn in_clone(clones: &[(u64, u64)], b: u64) -> bool {
    let i = clones.partition_point(|c| c.0 <= b);
    i > 0 && b < clones[i - 1].0 + clones[i - 1].1
}

impl FsCheck<'_> {
    fn rec(&mut self, ctx: &mut Ctx, k: &[u8], v: Option<&[u8]>) {
        let (oid, ty) = split_key(k);
        if !self.started || oid != self.g.oid {
            if self.started {
                self.finish_group(ctx);
            }
            self.g = Group { oid, ..Default::default() };
            self.started = true;
        }
        let Some(v) = v else {
            ctx.rep.error("fs-record", format!("oggetto {oid}: voce senza valore nell'albero del file system"));
            return;
        };
        match ty {
            3 => {
                if v.len() < 92 {
                    ctx.rep.error("fs-record", format!("inode {oid}: record troppo corto ({} byte)", v.len()));
                    return;
                }
                if oid >= self.next_id {
                    self.bad_ids.add(oid);
                }
                if oid < MIN_USER_ID && ![2, 3, 6, 7].contains(&oid) {
                    self.reserved_ids.add(oid);
                }
                self.g.inode = Some(parse_ino(v));
            }
            4 => self.xattr(ctx, oid, k, v),
            5 => self.g.siblings += 1,
            6 => {
                if v.len() < 4 {
                    ctx.rep.error("fs-record", format!("stream {oid}: record DSTREAM_ID troppo corto"));
                } else {
                    self.g.refcnt = Some(le32(v, 0));
                }
            }
            8 => self.extent(ctx, k, v),
            9 => self.drec(ctx, oid, k, v),
            7 | 10 | 12 | 13 => {}
            t => *self.unknown.entry(t).or_insert(0) += 1,
        }
    }

    fn xattr(&mut self, ctx: &mut Ctx, oid: u64, k: &[u8], v: &[u8]) {
        if k.len() < 10 || 10 + le16(k, 8) as usize != k.len() {
            ctx.rep.warn("xattr", format!("oggetto {oid}: chiave di un attributo esteso malformata"));
            return;
        }
        let name = cstr(&k[10..]);
        if v.len() < 4 {
            ctx.rep.warn("xattr", format!("oggetto {oid}: attributo {name} troppo corto"));
            return;
        }
        let (fl, xl) = (le16(v, 0), le16(v, 2) as usize);
        let (stream, emb) = (fl & 1 != 0, fl & 2 != 0);
        if stream == emb {
            ctx.rep.warn("xattr", format!("oggetto {oid}: attributo {name} con flag {fl:#x} (né incorporato né su stream)"));
        } else if emb && 4 + xl != v.len() {
            ctx.rep.warn("xattr", format!("oggetto {oid}: attributo incorporato {name}: {xl} byte dichiarati, {} presenti", v.len() - 4));
        } else if stream {
            if v.len() < 28 {
                ctx.rep.warn("xattr", format!("oggetto {oid}: attributo su stream {name} troppo corto"));
            } else {
                self.g.xrefs.push(Ref { stream: le64(v, 4), owner: oid, size: le64(v, 12), alloced: le64(v, 20), xattr: true, orphan: false, sparse: false });
            }
        }
    }

    fn extent(&mut self, ctx: &mut Ctx, k: &[u8], v: &[u8]) {
        let clones = self.clones;
        let g = &mut self.g;
        if k.len() < 16 || v.len() < 24 {
            ctx.rep.error("fs-record", format!("stream {}: record di extent malformato", g.oid));
            return;
        }
        let logical = le64(k, 8);
        let len = le64(v, 0) & 0x00ff_ffff_ffff_ffff;
        let phys = le64(v, 8);
        if logical != g.d_bytes {
            g.logic_bad = true;
        }
        g.extents += 1;
        g.d_bytes += len;
        if len == 0 || len % self.bs != 0 {
            g.len_bad = true;
            return;
        }
        if phys == 0 {
            return; // zona sparsa
        }
        let n = len / self.bs;
        if !ctx.in_range(phys, n) {
            g.range_bad = true;
            return;
        }
        for b in phys..phys + n {
            ctx.used.set(b);
            if !ctx.pext.get(b) {
                g.uncovered.add(b);
            }
            if ctx.fdata.set(b) && !in_clone(clones, b) {
                g.dup.add(b);
            }
        }
    }

    fn drec(&mut self, ctx: &mut Ctx, oid: u64, k: &[u8], v: &[u8]) {
        let (start, len) = if self.hashed {
            (12, (u32_at(k, 8) & 0x3ff) as usize)
        } else {
            (10, if k.len() >= 10 { le16(k, 8) as usize } else { 0 })
        };
        if k.len() < start || start + len != k.len() || v.len() < 18 {
            ctx.rep.error("fs-record", format!("cartella {oid}: voce malformata"));
            return;
        }
        if self.hashed {
            let raw = &k[start..start + len];
            let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
            if let Ok(name) = std::str::from_utf8(raw) {
                let h = name_hash(name, self.ci);
                if h != u32_at(k, 8) >> 10 {
                    ctx.rep.warn("hash-nome", format!("cartella {oid}: hash del nome \"{name}\" diverso da quello calcolato"));
                }
            }
        }
        let target = le64(v, 0) & OID_MASK;
        let dtype = (le16(v, 16) & 0xf) as u64;
        self.drecs.push(target | dtype << 60);
        self.g.drecs += 1;
    }

    fn finish_group(&mut self, ctx: &mut Ctx) {
        let g = std::mem::take(&mut self.g);
        let oid = g.oid;
        if g.len_bad {
            ctx.rep.error("extent", format!("stream {oid}: extent di lunghezza nulla o non multipla del blocco"));
        }
        if g.range_bad {
            ctx.rep.error("fuori-container", format!("stream {oid}: extent oltre la fine del container"));
        }
        if g.uncovered.n > 0 {
            ctx.rep.emit(
                !self.snapshots,
                "extent-non-coperto",
                format!("stream {oid}: {} blocchi di dati non coperti da un extent fisico dell'albero extent-ref: {}", g.uncovered.n, g.uncovered.list()),
            );
        }
        if g.dup.n > 0 {
            ctx.rep.emit(
                !self.snapshots,
                "blocco-in-due-file",
                format!("stream {oid}: {} blocchi già usati da un altro file, senza clonazione dichiarata: {}", g.dup.n, g.dup.list()),
            );
        }
        let has_stream = g.extents > 0 || g.refcnt.is_some();
        let mut self_ref = None;
        if let Some(ino) = &g.inode {
            let kind = (ino.mode >> 12) as u8;
            if oid >= MIN_USER_ID {
                let slot = match kind {
                    8 => 0,
                    4 => 1,
                    10 => 2,
                    _ => 3,
                };
                self.counts[slot] += 1;
            }
            let orphan = ino.parent == PRIV_DIR_ID;
            if kind == 4 {
                if ino.nlink as u64 != g.drecs {
                    // Cartelle speciali (root, private-dir, ...): solo avviso.
                    ctx.rep.emit(oid >= MIN_USER_ID, "figli-cartella", format!("cartella {oid}: {} figli dichiarati, {} voci", ino.nlink, g.drecs));
                }
            } else {
                if g.drecs > 0 {
                    ctx.rep.error("fs-record", format!("inode {oid}: non è una cartella ma ha {} voci", g.drecs));
                }
                if ino.nlink > 1 && g.siblings != ino.nlink as u64 {
                    ctx.rep.warn("link", format!("inode {oid}: nlink {} ma {} record di link fratelli", ino.nlink, g.siblings));
                }
            }
            if let Some((size, alloced)) = ino.ds {
                let r = Ref { stream: ino.private_id, owner: oid, size, alloced, xattr: false, orphan, sparse: ino.flags & INODE_IS_SPARSE != 0 };
                if ino.private_id == oid {
                    self_ref = Some(r);
                } else {
                    self.refs.push(r);
                }
            }
            self.inodes.push(InoRec { id: oid, nlink: ino.nlink, kind, orphan });
        } else if g.drecs > 0 && oid != ROOT_PARENT_ID {
            // Il genitore 1 non ha inode: contiene solo "root" (2) e
            // "private-dir" (3), la cui esistenza si controlla in finish().
            ctx.rep.error("voci-senza-inode", format!("{} voci nella cartella {oid}, che non ha un inode", g.drecs));
        }
        self.refs.extend(g.xrefs);
        let s = Stream { id: oid, d_bytes: g.d_bytes, logic_bad: g.logic_bad, refcnt: g.refcnt, self_ref };
        match (has_stream, self_ref) {
            (false, None) => {}
            (false, Some(r)) => check_stream(ctx, &Stream { refcnt: None, ..s }, &[r]),
            (true, Some(r)) if g.refcnt == Some(1) => check_stream(ctx, &s, &[r]),
            _ => self.streams.push(s),
        }
    }

    /// Fine dell'albero. Con `partial` (albero danneggiato, nodi saltati)
    /// i controlli incrociati tra oggetti diversi darebbero solo errori di
    /// conseguenza: non si eseguono.
    fn finish(&mut self, ctx: &mut Ctx, partial: bool) {
        if self.started {
            self.finish_group(ctx);
            self.started = false;
        }
        if partial {
            ctx.rep.info("albero del file system danneggiato: controlli incrociati (nlink, voci, stream condivisi) non eseguiti");
            return;
        }
        // Stream condivisi (cloni), stream degli xattr e riferimenti rimasti.
        self.refs.sort_unstable_by_key(|r| r.stream);
        self.streams.sort_unstable_by_key(|s| s.id);
        let refs = std::mem::take(&mut self.refs);
        let streams = std::mem::take(&mut self.streams);
        let mut j = 0;
        let mut missing = Sample::default();
        let mut tmp: Vec<Ref> = Vec::new();
        for s in &streams {
            while j < refs.len() && refs[j].stream < s.id {
                no_stream(ctx, &refs[j], &mut missing);
                j += 1;
            }
            tmp.clear();
            tmp.extend(s.self_ref);
            while j < refs.len() && refs[j].stream == s.id {
                tmp.push(refs[j]);
                j += 1;
            }
            check_stream(ctx, s, &tmp);
        }
        for r in &refs[j..] {
            no_stream(ctx, r, &mut missing);
        }
        if missing.n > 0 {
            ctx.rep.error("extent-mancanti", format!("{} file con dimensione non nulla e senza extent: {}", missing.n, missing.list()));
        }

        // Voci di cartella contro inode.
        self.inodes.sort_unstable_by_key(|i| i.id);
        self.drecs.sort_unstable_by_key(|d| d & OID_MASK);
        let drecs = std::mem::take(&mut self.drecs);
        let (mut j, mut no_ino, mut orphans, mut odirs, mut dtype_bad) = (0, Sample::default(), Sample::default(), Sample::default(), Sample::default());
        for ino in &self.inodes {
            while j < drecs.len() && drecs[j] & OID_MASK < ino.id {
                no_ino.add(drecs[j] & OID_MASK);
                j += 1;
            }
            let mut cnt = 0u64;
            while j < drecs.len() && drecs[j] & OID_MASK == ino.id {
                if (drecs[j] >> 60) as u8 != ino.kind {
                    dtype_bad.add(ino.id);
                }
                cnt += 1;
                j += 1;
            }
            if ino.kind == 4 {
                if ino.id < MIN_USER_ID {
                    continue;
                }
                if cnt == 0 {
                    odirs.add(ino.id);
                } else if cnt > 1 {
                    ctx.rep.error("nlink", format!("cartella {}: {cnt} voci la puntano (le cartelle non hanno hard link)", ino.id));
                }
            } else if ino.orphan && ino.nlink == 0 && cnt == 1 {
                // file aperto e cancellato: vive nella cartella privata
            } else if cnt == 0 {
                orphans.add(ino.id);
            } else if cnt != ino.nlink as u64 {
                ctx.rep.error("nlink", format!("inode {}: nlink {} ma {cnt} voci di cartella lo puntano", ino.id, ino.nlink));
            }
        }
        for d in &drecs[j..] {
            no_ino.add(d & OID_MASK);
        }
        if no_ino.n > 0 {
            ctx.rep.error("voce-senza-inode", format!("{} voci di cartella puntano a inode inesistenti: {}", no_ino.n, no_ino.list()));
        }
        if orphans.n > 0 {
            ctx.rep.warn("inode-orfano", format!("{} inode senza nessuna voce di cartella: {}", orphans.n, orphans.list()));
        }
        if odirs.n > 0 {
            ctx.rep.warn("inode-orfano", format!("{} cartelle senza voce nella cartella genitore: {}", odirs.n, odirs.list()));
        }
        if dtype_bad.n > 0 {
            ctx.rep.warn("tipo-voce", format!("{} voci di cartella con un tipo diverso da quello dell'inode: {}", dtype_bad.n, dtype_bad.list()));
        }
        if self.bad_ids.n > 0 {
            ctx.rep.error("inode-id", format!("{} inode con numero >= next_obj_id ({}): {}", self.bad_ids.n, self.next_id, self.bad_ids.list()));
        }
        if self.reserved_ids.n > 0 {
            ctx.rep.warn("inode-id", format!("inode con numeri riservati: {}", self.reserved_ids.list()));
        }
        if !self.unknown.is_empty() {
            let l: Vec<String> = self.unknown.iter().map(|(t, n)| format!("tipo {t}: {n}")).collect();
            ctx.rep.warn("record-sconosciuto", format!("record non riconosciuti nell'albero del file system ({})", l.join(", ")));
        }
    }
}

/// Riferimento a uno stream che non ha né extent né DSTREAM_ID.
fn no_stream(ctx: &mut Ctx, r: &Ref, missing: &mut Sample) {
    if r.orphan {
        return;
    }
    if r.size > 0 && r.sparse {
        ctx.rep.warn("extent-mancanti", format!("file sparso {}: dimensione {} senza extent", r.owner, r.size));
    } else if r.size > 0 {
        missing.add(r.owner);
    } else if r.alloced > 0 {
        ctx.rep.error("spazio-allocato", format!("oggetto {}: spazio allocato {} ma nessun extent", r.owner, r.alloced));
    }
}

fn check_stream(ctx: &mut Ctx, s: &Stream, refs: &[Ref]) {
    let id = s.id;
    let nonx = refs.iter().filter(|r| !r.xattr).count() as u64;
    match s.refcnt {
        Some(rc) if nonx > 0 && rc as u64 != nonx => {
            ctx.rep.error("refcnt-stream", format!("stream {id}: refcnt {rc} ma {nonx} inode lo usano"));
        }
        None if nonx > 0 && s.d_bytes > 0 => {
            ctx.rep.error("refcnt-stream", format!("stream {id}: manca il record DSTREAM_ID"));
        }
        _ => {}
    }
    if refs.is_empty() {
        if s.d_bytes > 0 {
            ctx.rep.warn("stream-orfano", format!("stream {id}: {} byte di extent senza inode né attributo che lo usi", s.d_bytes));
        }
        return;
    }
    if s.logic_bad && refs.iter().any(|r| !r.orphan) {
        let sparse = refs.iter().all(|r| r.sparse);
        ctx.rep.emit(!sparse, "extent-ordine", format!("stream {id}: extent non consecutivi (buchi non descritti o sovrapposizioni){}", if sparse { "; file sparso" } else { "" }));
    }
    for r in refs {
        if r.orphan {
            if r.size > r.alloced {
                ctx.rep.error("spazio-allocato", format!("file orfano {}: dimensione {} oltre lo spazio allocato {}", r.owner, r.size, r.alloced));
            }
            continue;
        }
        let what = if r.xattr { "attributo dell'oggetto" } else if r.sparse { "file sparso" } else { "file" };
        // Per i file sparsi (es. gli indici di Spotlight) solo avvisi.
        if s.d_bytes < r.size {
            ctx.rep.emit(!r.sparse, "extent-mancanti", format!("{what} {}: dimensione {} ma gli extent coprono {} byte", r.owner, r.size, s.d_bytes));
        } else if s.d_bytes != r.alloced {
            ctx.rep.emit(!r.sparse, "spazio-allocato", format!("{what} {}: spazio allocato dichiarato {}, extent {} byte", r.owner, r.alloced, s.d_bytes));
        }
    }
}

// ------------------------------------------------------------- volume

/// Verifica un volume. Restituisce false se una parte non è verificabile
/// (blocchi raggiunti incompleti).
fn check_volume(ctx: &mut Ctx, idx: usize, oid: u64, comap: &mut OmapMem) -> bool {
    ctx.rep.section(&format!("Volume [{idx}]"));
    ctx.set_phase(format!("volume {idx}"));
    let c = ctx.c;
    let xid = c.xid;
    let Some(i) = comap.find(oid, xid) else {
        ctx.rep.error("volume", format!("il volume {oid:#x} non è nell'object map del container"));
        return false;
    };
    comap.seen[i] = true;
    let vp = comap.recs[i].paddr;
    ctx.claim(vp, 1, "superblocco del volume");
    let Some(vsb) = ctx.read(vp, "superblocco del volume") else { return false };
    if !checksum_ok(&vsb) {
        ctx.rep.error("checksum", format!("superblocco del volume al blocco {vp}: checksum errato"));
        return false;
    }
    if le32(&vsb, 32) != APSB_MAGIC || obj_type(&vsb) != OT_FS || le32(&vsb, 24) & ST_MASK != ST_VIRTUAL {
        ctx.rep.error("volume", format!("blocco {vp}: non è un superblocco di volume (APSB)"));
        return false;
    }
    if le64(&vsb, 8) != oid {
        ctx.rep.error("volume", format!("superblocco del volume: oid {:#x}, atteso {oid:#x}", le64(&vsb, 8)));
    }
    if obj_xid(&vsb) > xid {
        ctx.rep.error("volume", format!("superblocco del volume: xid {} più recente del checkpoint", obj_xid(&vsb)));
    }
    if le32(&vsb, 36) as usize != idx {
        ctx.rep.warn("volume", format!("indice del volume {} diverso dalla posizione {idx}", le32(&vsb, 36)));
    }
    let name = cstr(&vsb[704..960]);
    let incompat = le64(&vsb, 56);
    let encrypted = le64(&vsb, 264) & 1 == 0;
    let sealed = incompat & 0x20 != 0;
    let nsnap = le64(&vsb, 216);
    let alloc_count = le64(&vsb, 88);
    let (tot_a, tot_f) = (le64(&vsb, 224), le64(&vsb, 232));
    ctx.rep.info(format!(
        "\"{name}\": {} file, {} cartelle, {nsnap} snapshot{}{}",
        le64(&vsb, 184),
        le64(&vsb, 192),
        if encrypted { ", cifrato" } else { "" },
        if sealed { ", sigillato" } else { "" }
    ));
    if tot_f > tot_a {
        ctx.rep.error("contatore-volume", format!("blocchi liberati in totale ({tot_f}) più di quelli mai allocati ({tot_a})"));
    }
    ctx.rep.done("superblocco del volume: firma APSB, checksum, oid, xid");

    // Object map del volume.
    ctx.set_phase(format!("volume {idx}: object map"));
    let Some(mut om) = load_omap(ctx, le64(&vsb, 128), "object map del volume") else { return false };
    ctx.rep.done(format!("object map del volume: {} mappature, nodi controllati", om.recs.len()));
    let mut counted = om.blocks;
    let mut exact = nsnap == 0 && om.snap_count == 0 && !sealed && !om.broken;
    // Campi aggiunti nelle versioni recenti di APFS (oltre reserved_oid):
    // alberi non interpretati qui, quindi il conteggio dei blocchi non è esatto.
    if vsb[1056..1200].iter().any(|&x| x != 0) {
        ctx.rep.warn("non-verificabile", "superblocco del volume con campi recenti non interpretati (dopo l'offset 1056): contatore dei blocchi solo indicativo");
        exact = false;
    }
    let mut complete = true;

    // Albero degli extent fisici.
    ctx.set_phase(format!("volume {idx}: albero extent-ref"));
    let mut clones: Vec<(u64, u64)> = Vec::new();
    let mut pblocks = 0u64;
    let er = le64(&vsb, 144);
    if er != 0 {
        let spec = Spec { name: "albero extent-ref", subtype: OT_EXTENTREF, storage: le32(&vsb, 120) & ST_MASK, fixed: None, cmp: KeyCmp::Phys };
        if spec.storage != ST_PHYSICAL {
            ctx.rep.error("volume", "albero extent-ref non fisico");
        }
        let st = walk(ctx, &spec, er, &mut Res::Phys, Mode::Live, &mut |ctx, k, v| {
            let (pa, ty) = split_key(k);
            let Some(v) = v.filter(|v| v.len() >= 20 && ty == 2) else {
                ctx.rep.error("extentref", format!("extent fisico {pa}: record di tipo {ty} o valore malformato"));
                return;
            };
            let lk = le64(v, 0);
            let (len, kind, refcnt) = (lk & OID_MASK, lk >> 60, le32(v, 16) as i32);
            if len == 0 || !(1..=2).contains(&kind) || refcnt <= 0 {
                ctx.rep.error("extentref", format!("extent fisico {pa}: lunghezza {len}, tipo {kind}, refcnt {refcnt} non validi"));
                return;
            }
            if kind == 1 && ctx.claim(pa, len, &format!("extent fisico {pa}")) {
                pblocks += len;
                for b in pa..pa + len {
                    ctx.pext.set(b);
                }
                if refcnt > 1 {
                    clones.push((pa, len));
                }
            }
        });
        counted += st.nodes;
        exact &= !st.broken;
        ctx.rep.done(format!("albero extent-ref: {} nodi, {} extent fisici ({} blocchi, {} condivisi da cloni)", st.nodes, st.keys, pblocks, clones.len()));
    }
    counted += pblocks;
    clones.sort_unstable();

    // Metadati degli snapshot.
    ctx.set_phase(format!("volume {idx}: snapshot"));
    let mut snaps: Vec<(u64, u64, u64)> = Vec::new(); // (xid, superblocco, extent-ref)
    let smt = le64(&vsb, 152);
    if smt != 0 {
        let spec = Spec { name: "albero dei metadati degli snapshot", subtype: OT_SNAPMETA, storage: le32(&vsb, 124) & ST_MASK, fixed: None, cmp: KeyCmp::Fs { hashed: false } };
        let st = walk(ctx, &spec, smt, &mut Res::Phys, Mode::Live, &mut |_, k, v| {
            let (x, ty) = split_key(k);
            if let (1, Some(v)) = (ty, v) {
                if v.len() >= 16 {
                    snaps.push((x, le64(v, 8), le64(v, 0)));
                }
            }
        });
        counted += st.nodes;
        exact &= !st.broken;
        if snaps.len() as u64 != nsnap {
            ctx.rep.warn("snapshot", format!("{nsnap} snapshot dichiarati, {} nell'albero dei metadati", snaps.len()));
        }
    }
    // Extent fisici degli snapshot: prima dell'albero del file system,
    // perché i blocchi dei file possono essere descritti solo lì.
    for &(sx, _, er_s) in &snaps {
        if er_s == 0 {
            continue;
        }
        ctx.set_phase(format!("volume {idx}: extent-ref dello snapshot {sx}"));
        let spec = Spec { name: "albero extent-ref di uno snapshot", subtype: OT_EXTENTREF, storage: ST_PHYSICAL, fixed: None, cmp: KeyCmp::Phys };
        let st = walk(ctx, &spec, er_s, &mut Res::Phys, Mode::Shared, &mut |ctx, k, v| {
            let (pa, _) = split_key(k);
            if let Some(v) = v.filter(|v| v.len() >= 20) {
                let (lk, refcnt) = (le64(v, 0), le32(v, 16) as i32);
                let len = lk & OID_MASK;
                if lk >> 60 == 1 && len > 0 && ctx.in_range(pa, len) {
                    for b in pa..pa + len {
                        ctx.used.set(b);
                        ctx.pext.set(b);
                    }
                    if refcnt > 1 {
                        clones.push((pa, len));
                    }
                }
            }
        });
        counted += st.nodes;
    }
    clones.sort_unstable();
    for (o, what) in [(1000usize, "estensione dei metadati degli snapshot"), (1024, "metadati di integrità"), (976, "stato della cifratura")] {
        let v = le64(&vsb, o);
        if v == 0 {
            continue;
        }
        match om.find(v, xid) {
            Some(i) => {
                om.seen[i] = true;
                let p = om.recs[i].paddr;
                if ctx.claim(p, 1, what) {
                    counted += 1;
                }
            }
            None => ctx.rep.warn("nodo-non-mappato", format!("{what} ({v:#x}) non è nell'object map del volume: non contato")),
        }
    }

    // Albero del file system.
    ctx.set_phase(format!("volume {idx}: albero del file system"));
    let root_type = le32(&vsb, 116) & ST_MASK;
    let hashed = incompat & 0x9 != 0;
    if encrypted {
        ctx.rep.warn("non-verificabile", "volume cifrato: l'albero del file system non è leggibile; contati solo i nodi dall'object map");
        // Per ogni oid, la versione corrente: nodo dell'albero (cifrato).
        let mut i = 0;
        while i < om.recs.len() {
            let oid = om.recs[i].oid;
            let mut best = None;
            while i < om.recs.len() && om.recs[i].oid == oid {
                if om.recs[i].xid <= xid {
                    best = Some(i);
                }
                i += 1;
            }
            if let Some(b) = best.filter(|&b| om.recs[b].flags & OMAP_VAL_DELETED == 0) {
                if !om.seen[b] {
                    om.seen[b] = true;
                    if ctx.claim(om.recs[b].paddr, 1, "nodo cifrato") {
                        counted += 1;
                    }
                }
            }
        }
        exact = false;
    } else {
        let mut fs = FsCheck {
            snapshots: !snaps.is_empty() || nsnap > 0,
            bs: ctx.bs,
            hashed,
            ci: incompat & 0x1 != 0,
            next_id: le64(&vsb, 176),
            clones: &clones,
            started: false,
            g: Group::default(),
            inodes: Vec::new(),
            drecs: Vec::new(),
            streams: Vec::new(),
            refs: Vec::new(),
            counts: [0; 4],
            unknown: BTreeMap::new(),
            bad_ids: Sample::default(),
            reserved_ids: Sample::default(),
        };
        let spec = Spec { name: "albero del file system", subtype: OT_FSTREE, storage: root_type, fixed: None, cmp: KeyCmp::Fs { hashed } };
        let mut res = if root_type == ST_PHYSICAL { Res::Phys } else { Res::Virt(&mut om, xid) };
        let st = walk(ctx, &spec, le64(&vsb, 136), &mut res, Mode::Live, &mut |ctx, k, v| fs.rec(ctx, k, v));
        drop(res);
        fs.finish(ctx, st.broken);
        counted += st.nodes;
        exact &= !st.broken;
        complete &= !st.broken;
        ctx.rep.done(format!(
            "albero del file system: {} nodi, {} record, {} inode (checksum, ordine, livelli, contatori; extent, dimensioni, voci, figli, nlink)",
            st.nodes,
            st.keys,
            fs.inodes.len()
        ));
        let [nf, nd, nl, no] = fs.counts;
        let declared = [le64(&vsb, 184), le64(&vsb, 192), le64(&vsb, 200), le64(&vsb, 208)];
        if [nf, nd, nl, no] != declared {
            ctx.rep.warn(
                "contatori-file",
                format!(
                    "file/cartelle/link/altri dichiarati {}/{}/{}/{}, contati {nf}/{nd}/{nl}/{no}",
                    declared[0], declared[1], declared[2], declared[3]
                ),
            );
        }
    }

    // Albero degli extent dei volumi sigillati.
    let fext = le64(&vsb, 1032);
    if sealed && fext != 0 {
        let spec = Spec { name: "albero fext", subtype: OT_FEXT, storage: le32(&vsb, 1040) & ST_MASK, fixed: Some((16, 16)), cmp: KeyCmp::Pair };
        let mut data = 0u64;
        let bs = ctx.bs;
        let st = walk(ctx, &spec, fext, &mut Res::Phys, Mode::Live, &mut |ctx, _, v| {
            if let Some(v) = v.filter(|v| v.len() >= 16) {
                let (len, phys) = (le64(v, 0) & 0x00ff_ffff_ffff_ffff, le64(v, 8));
                if phys != 0 && len % bs == 0 && ctx.in_range(phys, len / bs) {
                    for b in phys..phys + len / bs {
                        if !ctx.used.set(b) {
                            data += 1;
                        }
                    }
                }
            }
        });
        counted += st.nodes + data;
        ctx.rep.warn("non-verificabile", "volume sigillato: verifica parziale (albero fext contato, integrità non controllata)");
    }

    // Snapshot: nodi e dati non condivisi con lo stato corrente.
    for &(sx, sb_p, _) in &snaps {
        ctx.set_phase(format!("volume {idx}: snapshot {sx}"));
        if !ctx.used.set(sb_p) {
            if let Some(b) = ctx.read(sb_p, "superblocco di uno snapshot") {
                if !checksum_ok(&b) || le32(&b, 32) != APSB_MAGIC {
                    ctx.rep.error("snapshot", format!("snapshot {sx}: superblocco al blocco {sb_p} non valido"));
                    continue;
                }
                if !encrypted {
                    let spec = Spec { name: "albero di uno snapshot", subtype: OT_FSTREE, storage: le32(&b, 116) & ST_MASK, fixed: None, cmp: KeyCmp::Fs { hashed } };
                    let bs = ctx.bs;
                    let st = walk(ctx, &spec, le64(&b, 136), &mut Res::Virt(&mut om, sx), Mode::Shared, &mut |ctx, k, v| {
                        if split_key(k).1 != 8 {
                            return;
                        }
                        if let Some(v) = v.filter(|v| v.len() >= 16) {
                            let (len, phys) = (le64(v, 0) & 0x00ff_ffff_ffff_ffff, le64(v, 8));
                            if phys != 0 && len % bs == 0 && ctx.in_range(phys, len / bs) {
                                for b in phys..phys + len / bs {
                                    ctx.used.set(b);
                                }
                            }
                        }
                    });
                    counted += st.nodes;
                }
            }
        }
    }
    if !snaps.is_empty() {
        ctx.rep.done(format!("{} snapshot: superblocchi, nodi e dati non condivisi contati come usati", snaps.len()));
    }

    // Mappature orfane dell'object map del volume.
    let un = om.unseen();
    if un.n > 0 {
        let msg = format!("{} mappature dell'object map del volume non usate da nessun albero (oid: {})", un.n, un.list());
        if exact {
            ctx.rep.error("omap-orfana", msg);
        } else {
            ctx.rep.warn("omap-orfana", format!("{msg}; con snapshot o verifica parziale può essere normale"));
        }
    } else {
        ctx.rep.done("object map del volume: ogni mappatura è usata da un albero");
    }

    // Contatore dei blocchi del volume.
    if counted != alloc_count {
        let msg = format!("il volume dichiara {alloc_count} blocchi allocati (apfs_fs_alloc_count), contati {counted}");
        if exact && complete {
            ctx.rep.error("contatore-volume", msg);
        } else {
            ctx.rep.warn("contatore-volume", format!("{msg} (conteggio non esatto: snapshot, volume sigillato o alberi danneggiati)"));
        }
    } else {
        ctx.rep.done(format!("contatore dei blocchi del volume: {alloc_count}"));
    }
    complete && !sealed
}

// ------------------------------------------------------------- confronto con le bitmap

fn compare_alloc(ctx: &mut Ctx, sp: &SpaceInfo, leaks: bool) {
    ctx.rep.section("Allocazione: blocchi raggiunti contro bitmap dello spaceman");
    ctx.set_phase("confronto con le bitmap".into());
    let (mut over, mut leak, mut fq_used, mut fq_free) = (Sample::default(), Sample::default(), Sample::default(), Sample::default());
    let mut fi = 0usize;
    let mut covered = 0u64;
    let mut block0_free = false;
    for (k, &(addr, cnt, bm)) in sp.chunks.iter().enumerate() {
        if ctx.last.elapsed() >= PROGRESS_EVERY {
            ctx.last = Instant::now();
            eprintln!("verify: confronto con le bitmap, zona {k} di {} ({} s)", sp.chunks.len(), ctx.t0.elapsed().as_secs());
        }
        let bmb = if bm == 0 { None } else { ctx.read(bm, "bitmap di zona") };
        if bm != 0 && bmb.is_none() {
            continue;
        }
        covered += cnt;
        for i in 0..cnt {
            let b = addr + i;
            let marked = bmb.as_ref().is_some_and(|x| bit(x, i as usize));
            let reached = ctx.used.get(b);
            while fi < sp.fq.len() && sp.fq[fi].0 + sp.fq[fi].1 <= b {
                fi += 1;
            }
            let in_fq = fi < sp.fq.len() && sp.fq[fi].0 <= b;
            if in_fq {
                if reached {
                    fq_used.add(b);
                }
                if !marked {
                    fq_free.add(b);
                }
            } else if reached && !marked {
                if b == 0 {
                    block0_free = true;
                } else {
                    over.add(b);
                }
            } else if !reached && marked {
                leak.add(b);
            }
        }
    }
    if covered < ctx.nb {
        ctx.rep.error("spaceman", format!("le zone coprono {covered} blocchi su {}", ctx.nb));
    }
    if block0_free {
        ctx.rep.warn("usato-ma-libero", "il blocco 0 (superblocco) è segnato libero");
    }
    if over.n > 0 {
        ctx.rep.error(
            "usato-ma-libero",
            format!("{} blocchi usati da metadati o file ma segnati LIBERI (rischio di sovrascrittura): {}", over.n, over.list()),
        );
    } else {
        ctx.rep.done("nessun blocco usato è segnato libero");
    }
    if fq_used.n > 0 {
        ctx.rep.error("free-queue", format!("{} blocchi nella free queue ma ancora usati: {}", fq_used.n, fq_used.list()));
    }
    if fq_free.n > 0 {
        ctx.rep.warn("free-queue", format!("{} blocchi nella free queue già segnati liberi: {}", fq_free.n, fq_free.list()));
    }
    if !leaks {
        ctx.rep.info("blocchi segnati usati ma non raggiunti: non controllati (verifica di un solo volume o parziale)");
    } else if leak.n > 0 {
        ctx.rep.warn(
            "segnato-usato-non-raggiunto",
            format!("{} blocchi segnati usati ma non raggiunti da nessuna struttura (spazio sprecato): {}", leak.n, leak.list()),
        );
    } else {
        ctx.rep.done("ogni blocco segnato usato è raggiunto da una struttura o è nella free queue");
    }
}

// ------------------------------------------------------------- ingresso

/// Verifica il container (tutti i volumi, o solo `only`) e stampa il
/// resoconto. Rifiuta un device aperto in scrittura.
pub fn verify(c: &Container, only: Option<usize>) -> Result<Report> {
    if c.dev.is_rw() {
        bail!("verify lavora solo in sola lettura: apri il disco senza --rw");
    }
    let nb = c.block_count;
    if nb == 0 || nb > 1 << 40 {
        bail!("numero di blocchi del container non valido: {nb}");
    }
    if let Some(i) = only {
        if i >= c.fs_oids.len() {
            bail!("il volume {i} non esiste (ce ne sono {})", c.fs_oids.len());
        }
    }
    println!(
        "Verifica in sola lettura del container ({} volumi; memoria per le bitmap: {} MB)",
        c.fs_oids.len(),
        3 * nb.div_ceil(8) / 1_000_000
    );
    let now = Instant::now();
    let mut ctx = Ctx {
        c,
        bs: c.block_size,
        nb,
        rep: Report::new(),
        used: Bits::new(nb),
        fdata: Bits::new(nb),
        pext: Bits::new(nb),
        t0: now,
        last: now,
        phase: String::new(),
        nodes: 0,
    };
    let cp = check_container(&mut ctx);
    let space = cp.as_ref().and_then(|cp| check_spaceman(&mut ctx, cp));

    ctx.rep.section("Object map del container");
    let comap = load_omap(&mut ctx, le64(&c.sb, 160), "object map del container");
    let mut all = only.is_none() && comap.is_some();
    if let Some(mut comap) = comap {
        ctx.rep.done(format!("object map del container: {} mappature", comap.recs.len()));
        for (i, &oid) in c.fs_oids.iter().enumerate() {
            if only.is_some_and(|o| o != i) {
                continue;
            }
            all &= check_volume(&mut ctx, i, oid, &mut comap);
        }
        if only.is_none() {
            let un = comap.unseen();
            if un.n > 0 {
                ctx.rep.error("omap-orfana", format!("{} mappature dell'object map del container non usate (oid: {})", un.n, un.list()));
            }
        }
    }
    match space {
        Some(sp) => compare_alloc(&mut ctx, &sp, all),
        None => ctx.rep.warn("non-verificabile", "spaceman non leggibile: confronto con le bitmap non eseguito"),
    }
    eprintln!("verify: finito in {} s ({} nodi letti)", ctx.t0.elapsed().as_secs(), ctx.nodes);
    ctx.rep.summary();
    Ok(ctx.rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Device;

    const BS: usize = 4096;
    const NB: u64 = 256;
    const X: u64 = 5;
    const VOL: u64 = 1026;
    const FSROOT: u64 = 1028;

    fn p16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn p32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn seal(b: &mut [u8]) {
        let c = fletcher64(b);
        b[0..8].copy_from_slice(&c.to_le_bytes());
    }
    fn hdr(b: &mut [u8], oid: u64, ty: u32, sub: u32) {
        p64(b, 8, oid);
        p64(b, 16, X);
        p32(b, 24, ty);
        p32(b, 28, sub);
    }
    fn blk(img: &mut [u8], p: u64) -> &mut [u8] {
        &mut img[p as usize * BS..(p as usize + 1) * BS]
    }
    fn put(img: &mut [u8], p: u64, b: &[u8]) {
        blk(img, p).copy_from_slice(b);
    }

    type E = (Vec<u8>, Vec<u8>);

    /// Nodo B-tree con le voci già ordinate. `info` = (chiavi, nodi, chiave
    /// e valore più lunghi) per il nodo radice.
    #[allow(clippy::too_many_arguments)]
    fn mk_node(oid: u64, ty: u32, sub: u32, entries: &[E], fixed: Option<(usize, usize)>, flags: u16, level: u16, info: Option<(u64, u64, usize, usize)>) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        let fx = fixed.is_some();
        let es = if fx { 4 } else { 8 };
        let toc_len = entries.len().div_ceil(8).max(1) * 8 * es;
        let ks = 56 + toc_len;
        let ve = BS - if info.is_some() { 40 } else { 0 };
        let (mut ko, mut vo) = (0usize, 0usize);
        for (i, (k, v)) in entries.iter().enumerate() {
            vo += v.len();
            assert!(ks + ko + k.len() <= ve - vo, "voci troppo grandi per un nodo di prova");
            b[ks + ko..ks + ko + k.len()].copy_from_slice(k);
            b[ve - vo..ve - vo + v.len()].copy_from_slice(v);
            let e = 56 + i * es;
            if fx {
                p16(&mut b, e, ko as u16);
                p16(&mut b, e + 2, vo as u16);
            } else {
                p16(&mut b, e, ko as u16);
                p16(&mut b, e + 2, k.len() as u16);
                p16(&mut b, e + 4, vo as u16);
                p16(&mut b, e + 6, v.len() as u16);
            }
            ko += k.len();
        }
        hdr(&mut b, oid, ty, sub);
        p16(&mut b, 32, flags | if fx { 4 } else { 0 });
        p16(&mut b, 34, level);
        p32(&mut b, 36, entries.len() as u32);
        p16(&mut b, 42, toc_len as u16);
        if let Some((keys, nodes, mk, mv)) = info {
            let i = BS - 40;
            p32(&mut b, i + 4, BS as u32);
            if let Some((k, v)) = fixed {
                p32(&mut b, i + 8, k as u32);
                p32(&mut b, i + 12, v as u32);
            }
            p32(&mut b, i + 16, mk as u32);
            p32(&mut b, i + 20, mv as u32);
            p64(&mut b, i + 24, keys);
            p64(&mut b, i + 32, nodes);
        }
        seal(&mut b);
        b
    }

    fn longest(entries: &[E]) -> (usize, usize) {
        entries.iter().fold((0, 0), |(a, b), (k, v)| (a.max(k.len()), b.max(v.len())))
    }

    /// Nodo radice e foglia con le voci ordinate.
    fn leaf_root(oid: u64, storage: u32, sub: u32, mut entries: Vec<E>, fixed: Option<(usize, usize)>, cmp: KeyCmp) -> Vec<u8> {
        entries.sort_by(|a, b| kcmp(cmp, &a.0, &b.0));
        let (mk, mv) = longest(&entries);
        mk_node(oid, storage | 2, sub, &entries, fixed, 1 | 2, 0, Some((entries.len() as u64, 1, mk, mv)))
    }

    /// Albero del file system virtuale: una radice foglia al blocco 45 se
    /// le voci entrano in un nodo, altrimenti foglie ai blocchi 60.. (oid
    /// virtuali 3000..) e una radice indice al blocco 45. Restituisce le
    /// mappature (oid, blocco) per l'object map del volume.
    fn fs_tree(img: &mut [u8], mut entries: Vec<E>) -> Vec<(u64, u64)> {
        let cmp = KeyCmp::Fs { hashed: true };
        entries.sort_by(|a, b| kcmp(cmp, &a.0, &b.0));
        let mut leaves: Vec<Vec<E>> = vec![vec![]];
        let mut bytes = 0;
        for e in entries.iter().cloned() {
            let sz = e.0.len() + e.1.len() + 8;
            if bytes + sz > 2800 {
                leaves.push(vec![]);
                bytes = 0;
            }
            bytes += sz;
            leaves.last_mut().unwrap().push(e);
        }
        if leaves.len() == 1 {
            put(img, 45, &leaf_root(FSROOT, ST_VIRTUAL, OT_FSTREE, entries, None, cmp));
            return vec![(FSROOT, 45)];
        }
        let (mk, mv) = longest(&entries);
        let mut maps = vec![(FSROOT, 45)];
        let mut index = Vec::new();
        for (i, l) in leaves.iter().enumerate() {
            let (oid, pa) = (3000 + i as u64, 60 + i as u64);
            put(img, pa, &mk_node(oid, ST_VIRTUAL | 3, OT_FSTREE, l, None, 2, 0, None));
            maps.push((oid, pa));
            index.push((l[0].0.clone(), oid.to_le_bytes().to_vec()));
        }
        let info = (entries.len() as u64, leaves.len() as u64 + 1, mk, mv);
        put(img, 45, &mk_node(FSROOT, ST_VIRTUAL | 2, OT_FSTREE, &index, None, 1, 1, Some(info)));
        maps
    }

    fn k(oid: u64, ty: u64) -> Vec<u8> {
        (oid | ty << 60).to_le_bytes().to_vec()
    }
    fn k2(oid: u64, ty: u64, x: u64) -> Vec<u8> {
        [k(oid, ty), x.to_le_bytes().to_vec()].concat()
    }
    fn pair(a: u64, b: u64) -> Vec<u8> {
        [a.to_le_bytes(), b.to_le_bytes()].concat()
    }
    fn omap_val(paddr: u64) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        p32(&mut v, 4, BS as u32);
        p64(&mut v, 8, paddr);
        v
    }
    fn inode(parent: u64, private: u64, nlink: u32, mode: u16, ds: Option<(u64, u64)>) -> Vec<u8> {
        let mut v = vec![0u8; 92];
        p64(&mut v, 0, parent);
        p64(&mut v, 8, private);
        p32(&mut v, 56, nlink);
        p16(&mut v, 80, mode);
        if let Some((size, alloced)) = ds {
            v.extend_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&44u16.to_le_bytes());
            v.extend_from_slice(&[8, 0x20]);
            v.extend_from_slice(&40u16.to_le_bytes());
            for x in [size, alloced, 0, 0, 0] {
                v.extend_from_slice(&x.to_le_bytes());
            }
        }
        v
    }
    fn drec(parent: u64, name: &str, target: u64) -> E {
        drec_t(parent, name, target, 8)
    }
    fn drec_t(parent: u64, name: &str, target: u64, dtype: u16) -> E {
        let mut key = k(parent, 9);
        let len = name.len() as u32 + 1;
        key.extend_from_slice(&((name_hash(name, true) << 10) | len).to_le_bytes());
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        let mut v = vec![0u8; 18];
        p64(&mut v, 0, target);
        p16(&mut v, 16, dtype);
        (key, v)
    }
    fn ext(oid: u64, logical: u64, len: u64, phys: u64) -> E {
        let mut v = vec![0u8; 24];
        p64(&mut v, 0, len);
        p64(&mut v, 8, phys);
        (k2(oid, 8, logical), v)
    }
    fn pext(pa: u64, len: u64, owner: u64, refcnt: u32) -> E {
        let mut v = vec![0u8; 20];
        p64(&mut v, 0, len | 1 << 60);
        p64(&mut v, 8, owner);
        p32(&mut v, 16, refcnt);
        (k(pa, 2), v)
    }

    #[derive(Default)]
    struct Opt {
        /// Mappatura in più (orfana) nell'object map del volume.
        orphan_map: bool,
        /// Blocco fisico dell'extent del file 17 (predefinito 52).
        b_phys: Option<u64>,
        /// Il file 17 è un clone dichiarato dei blocchi del file 16.
        clone: bool,
        /// File vuoti in più nella radice (albero su più livelli).
        many: u64,
        /// Free queue del dispositivo principale con questi intervalli
        /// (xid 4): albero effimero al blocco 6. Lunghezza 1 = voce fantasma.
        fq: Vec<(u64, u64)>,
        /// Il file 18 dichiara 20480 byte, oltre gli extent (12288): coda
        /// sparsa senza extent; Some(true) = con il flag INODE_IS_SPARSE.
        tail: Option<bool>,
        /// Voci del genitore speciale 1: "root" -> 2, "private-dir" -> 3
        /// (come nei volumi veri; l'inode 1 non esiste).
        root_parent: bool,
    }

    /// Container da 256 blocchi con un volume e tre file:
    /// 0 superblocco; 1..5 area descrittori (1 mappa, 2 superblocco);
    /// 5..9 area dati (5 spaceman); 9..18 pool interno (9 CIB, 10 e 11
    /// bitmap delle due zone); 18..34 anello delle bitmap del pool (slot 0
    /// in uso); 40/41 omap del container; 42 superblocco del volume; 43/44
    /// omap del volume; 45 albero del file system; 46 albero extent-ref;
    /// 47 metadati degli snapshot (vuoto); 50..52 file 16; 52 file 17;
    /// 53 file 18 (sparso: 1 blocco scritto + 2 blocchi di buco).
    fn build(o: &Opt) -> Vec<u8> {
        let mut img = vec![0u8; NB as usize * BS];

        let mut sb = vec![0u8; BS];
        hdr(&mut sb, 1, 0x8000_0001, 0);
        p32(&mut sb, 32, NX_MAGIC);
        p32(&mut sb, 36, BS as u32);
        p64(&mut sb, 40, NB);
        p64(&mut sb, 64, 2);
        for i in 0..16 {
            sb[72 + i] = 0x10 + i as u8;
        }
        p64(&mut sb, 88, 2000);
        p64(&mut sb, 96, X + 1);
        p32(&mut sb, 104, 4);
        p32(&mut sb, 108, 4);
        p64(&mut sb, 112, 1);
        p64(&mut sb, 120, 5);
        p32(&mut sb, 128, 2);
        let data_len = if o.fq.is_empty() { 1 } else { 2 };
        p32(&mut sb, 132, data_len);
        p32(&mut sb, 140, 2);
        p32(&mut sb, 148, data_len);
        p64(&mut sb, 152, 0x400);
        p64(&mut sb, 160, 40);
        p32(&mut sb, 180, 100);
        p64(&mut sb, 184, VOL);
        seal(&mut sb);
        put(&mut img, 0, &sb);
        put(&mut img, 2, &sb);

        let mut m = vec![0u8; BS];
        hdr(&mut m, 1, 0x4000_000c, 0);
        p32(&mut m, 32, 1);
        p32(&mut m, 36, data_len);
        p32(&mut m, 40, 0x8000_0005);
        p32(&mut m, 48, BS as u32);
        p64(&mut m, 64, 0x400);
        p64(&mut m, 72, 5);
        if !o.fq.is_empty() {
            p32(&mut m, 80, ST_EPHEMERAL | 2);
            p32(&mut m, 84, OT_FREE_QUEUE);
            p32(&mut m, 88, BS as u32);
            p64(&mut m, 104, 0x401);
            p64(&mut m, 112, 6);
            let es: Vec<E> = o.fq.iter().map(|&(pa, n)| (pair(4, pa), if n == 1 { vec![] } else { n.to_le_bytes().to_vec() })).collect();
            let mut t = mk_node(0x401, ST_EPHEMERAL | 2, OT_FREE_QUEUE, &es, Some((16, 8)), 1 | 2, 0, Some((es.len() as u64, 1, 16, 8)));
            for (i, &(_, n)) in o.fq.iter().enumerate() {
                if n == 1 {
                    p16(&mut t, 56 + 4 * i + 2, 0xffff);
                }
            }
            seal(&mut t);
            put(&mut img, 6, &t);
        }
        seal(&mut m);
        put(&mut img, 1, &m);

        let mut xa = k(17, 4);
        xa.extend_from_slice(&15u16.to_le_bytes());
        xa.extend_from_slice(b"com.apple.test\0");
        let xv: Vec<u8> = [2u16.to_le_bytes(), 4u16.to_le_bytes()].concat().into_iter().chain(*b"ciao").collect();
        let mut fs = vec![
            (k(2, 3), inode(1, 2, 3 + o.many as u32, 0o040755, None)),
            drec(2, "a", 16),
            drec(2, "b", 17),
            drec(2, "c", 18),
            (k(3, 3), inode(1, 3, 0, 0o040755, None)),
            (k(16, 3), inode(2, 16, 1, 0o100644, Some((8000, 8192)))),
            (k(16, 6), 1u32.to_le_bytes().to_vec()),
            ext(16, 0, 8192, 50),
            (k(17, 3), inode(2, 17, 1, 0o100644, Some((100, 4096)))),
            (xa, xv),
            (k(17, 6), 1u32.to_le_bytes().to_vec()),
            ext(17, 0, 4096, o.b_phys.unwrap_or(if o.clone { 50 } else { 52 })),
            (k(18, 3), {
                let mut v = inode(2, 18, 1, 0o100644, Some((if o.tail.is_some() { 20480 } else { 12288 }, 12288)));
                if o.tail == Some(true) {
                    p64(&mut v, 48, INODE_IS_SPARSE);
                }
                v
            }),
            (k(18, 6), 1u32.to_le_bytes().to_vec()),
            ext(18, 0, 4096, 53),
            ext(18, 4096, 8192, 0),
        ];
        if o.root_parent {
            fs.push(drec_t(1, "root", 2, 4));
            fs.push(drec_t(1, "private-dir", 3, 4));
        }
        for i in 0..o.many {
            let id = 100 + i;
            fs.push((k(id, 3), inode(2, id, 1, 0o100644, None)));
            fs.push(drec(2, &format!("file numero {i}"), id));
        }
        let fsmaps = fs_tree(&mut img, fs);
        let fs_nodes = fsmaps.len() as u64;


        // Bitmap della zona 0 dai blocchi usati; zona 1 tutta libera.
        let mut used: Vec<u64> = [0..9, 9..34, 40..48, 50..54].into_iter().flatten().collect();
        if o.clone {
            used.retain(|&b| b != 52);
        }
        if fs_nodes > 1 {
            used.extend(60..60 + fs_nodes - 1);
        }
        for &(pa, n) in &o.fq {
            for b in pa..pa + n {
                if !used.contains(&b) {
                    used.push(b);
                }
            }
        }
        let mut bm0 = vec![0u8; BS];
        for &u in &used {
            bm0[u as usize / 8] |= 1 << (u % 8);
        }
        put(&mut img, 10, &bm0);
        let free0 = 128 - used.len() as u32;

        let mut cib = vec![0u8; BS];
        hdr(&mut cib, 9, 0x4000_0007, 0);
        p32(&mut cib, 36, 2);
        for (j, (addr, free, bm)) in [(0u64, free0, 10u64), (128, 128, 11)].into_iter().enumerate() {
            let o = 40 + 32 * j;
            p64(&mut cib, o, X);
            p64(&mut cib, o + 8, addr);
            p32(&mut cib, o + 16, 128);
            p32(&mut cib, o + 20, free);
            p64(&mut cib, o + 24, bm);
        }
        seal(&mut cib);
        put(&mut img, 9, &cib);
        blk(&mut img, 18)[0] = 0b111;

        let mut sm = vec![0u8; BS];
        hdr(&mut sm, 0x400, 0x8000_0005, 0);
        p32(&mut sm, 32, BS as u32);
        p32(&mut sm, 36, 128);
        p32(&mut sm, 40, 126);
        p32(&mut sm, 44, 507);
        p64(&mut sm, 48, NB);
        p64(&mut sm, 56, 2);
        p32(&mut sm, 64, 1);
        p64(&mut sm, 72, free0 as u64 + 128);
        p32(&mut sm, 80, 600);
        p64(&mut sm, 152, 9);
        p32(&mut sm, 160, 1);
        p32(&mut sm, 164, 16);
        p64(&mut sm, 168, 18);
        p64(&mut sm, 176, 9);
        p16(&mut sm, 320, 1);
        p16(&mut sm, 322, 15);
        p32(&mut sm, 324, 400);
        p32(&mut sm, 328, 528);
        p32(&mut sm, 332, 536);
        for i in 0..16usize {
            let n = if i == 0 || i == 15 { 0xffff } else { i as u16 + 1 };
            p16(&mut sm, 536 + 2 * i, n);
        }
        p64(&mut sm, 600, 9);
        if !o.fq.is_empty() {
            p64(&mut sm, 240, o.fq.iter().map(|f| f.1).sum());
            p64(&mut sm, 248, 0x401);
            p64(&mut sm, 256, 4);
        }
        seal(&mut sm);
        put(&mut img, 5, &sm);

        let mut om = vec![0u8; BS];
        hdr(&mut om, 40, 0x4000_000b, 0);
        p32(&mut om, 40, 0x4000_0002);
        p64(&mut om, 48, 41);
        seal(&mut om);
        put(&mut img, 40, &om);
        put(&mut img, 41, &leaf_root(41, ST_PHYSICAL, OT_OMAP, vec![(pair(VOL, X), omap_val(42))], Some((16, 16)), KeyCmp::Pair));

        let mut v = vec![0u8; BS];
        hdr(&mut v, VOL, OT_FS, 0);
        p32(&mut v, 32, APSB_MAGIC);
        p64(&mut v, 56, 1);
        p64(&mut v, 88, if o.clone { 7 } else { 8 } + fs_nodes);
        p32(&mut v, 116, 2);
        p32(&mut v, 120, 0x4000_0002);
        p32(&mut v, 124, 0x4000_0002);
        p64(&mut v, 128, 43);
        p64(&mut v, 136, FSROOT);
        p64(&mut v, 144, 46);
        p64(&mut v, 152, 47);
        p64(&mut v, 176, 100 + o.many);
        p64(&mut v, 184, 3 + o.many);
        p64(&mut v, 224, 9);
        p64(&mut v, 264, 1);
        v[704..709].copy_from_slice(b"Prova");
        seal(&mut v);
        put(&mut img, 42, &v);

        let mut om = vec![0u8; BS];
        hdr(&mut om, 43, 0x4000_000b, 0);
        p32(&mut om, 40, 0x4000_0002);
        p64(&mut om, 48, 44);
        seal(&mut om);
        put(&mut img, 43, &om);
        let mut maps: Vec<E> = fsmaps.iter().map(|&(oid, pa)| (pair(oid, X), omap_val(pa))).collect();
        if o.orphan_map {
            maps.push((pair(1100, X), omap_val(60)));
        }
        put(&mut img, 44, &leaf_root(44, ST_PHYSICAL, OT_OMAP, maps, Some((16, 16)), KeyCmp::Pair));

        let pe = if o.clone {
            vec![pext(50, 2, 16, 2), pext(53, 1, 18, 1)]
        } else {
            vec![pext(50, 2, 16, 1), pext(52, 1, 17, 1), pext(53, 1, 18, 1)]
        };
        put(&mut img, 46, &leaf_root(46, ST_PHYSICAL, OT_EXTENTREF, pe, None, KeyCmp::Phys));
        put(&mut img, 47, &leaf_root(47, ST_PHYSICAL, OT_SNAPMETA, vec![], None, KeyCmp::Fs { hashed: false }));
        img
    }

    fn reseal(img: &mut [u8], p: u64) {
        seal(blk(img, p));
    }

    /// Esegue verify su una copia su file e controlla che non scriva nulla.
    fn run(img: &[u8], name: &str) -> Report {
        let path = std::env::temp_dir().join(format!("apfs_verify_{name}_{}.img", std::process::id()));
        std::fs::write(&path, img).unwrap();
        let r = {
            let c = Container::open(Device::open(path.to_str().unwrap(), 0).unwrap()).unwrap();
            assert!(!c.dev.is_rw());
            verify(&c, None).unwrap()
        };
        let after = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(after == img, "verify ha modificato l'immagine");
        r
    }

    #[test]
    fn immagine_coerente_ok() {
        let r = run(&build(&Opt::default()), "ok");
        assert_eq!(r.errors, 0, "nessun errore atteso");
        assert!(r.ok());
        for c in ["segnato-usato-non-raggiunto", "omap-orfana", "inode-orfano", "contatore-volume", "hash-nome", "stream-orfano"] {
            assert!(!r.has(c), "avviso inatteso {c}");
        }
    }

    #[test]
    fn xid_residui_negli_slot_liberi_del_pool() {
        // Come sulla chiavetta vera: valori spazzatura nella tabella degli
        // xid per gli slot liberi o mai usati (1..15) non sono errori.
        let mut img = build(&Opt::default());
        let junk = [18446744069414715393u64, 2251829878849541, 28078, u64::MAX];
        for i in 1..16usize {
            p64(blk(&mut img, 5), 400 + 8 * i, junk[i % junk.len()]);
        }
        reseal(&mut img, 5);
        let r = run(&img, "pool-xid-liberi");
        assert_eq!(r.errors, 0, "nessun errore atteso per gli slot liberi");
        assert!(!r.has("pool"));
        // Lo stesso valore nello slot in uso (0) resta un errore.
        p64(blk(&mut img, 5), 400, 2251829878849541);
        reseal(&mut img, 5);
        assert!(run(&img, "pool-xid-in-uso").has_error("pool"));
    }

    #[test]
    fn voci_del_genitore_1() {
        // "root" e "private-dir" stanno nel genitore 1, che non ha inode.
        let r = run(&build(&Opt { root_parent: true, ..Default::default() }), "genitore1");
        assert_eq!(r.errors, 0, "nessun errore atteso");
        for c in ["voci-senza-inode", "voce-senza-inode", "nlink", "tipo-voce", "figli-cartella"] {
            assert!(!r.has(c), "segnalazione inattesa {c}");
        }
    }

    #[test]
    fn albero_su_due_livelli_ok() {
        let img = build(&Opt { many: 300, ..Default::default() });
        let r = run(&img, "livelli");
        assert_eq!(r.errors, 0);
        // la radice indice dichiara un numero di nodi sbagliato
        let mut bad = img.clone();
        let n = le64(blk(&mut bad, 45), BS - 8);
        p64(blk(&mut bad, 45), BS - 8, n + 1);
        reseal(&mut bad, 45);
        assert!(run(&bad, "livelli-nodi").has_error("contatori-albero"));
        // una foglia con il livello sbagliato
        let mut bad = img.clone();
        p16(blk(&mut bad, 61), 34, 1);
        reseal(&mut bad, 61);
        assert!(run(&bad, "livelli-livello").has_error("livello"));
        // due foglie scambiate: chiavi fuori ordine rispetto all'indice
        let mut bad = img;
        let (a, b) = (blk(&mut bad, 61).to_vec(), blk(&mut bad, 62).to_vec());
        let mut a2 = b.clone();
        let mut b2 = a.clone();
        p64(&mut a2, 8, 3001);
        p64(&mut b2, 8, 3002);
        seal(&mut a2);
        seal(&mut b2);
        put(&mut bad, 61, &a2);
        put(&mut bad, 62, &b2);
        assert!(run(&bad, "livelli-ordine").has_error("ordine-chiavi"));
    }

    #[test]
    fn free_queue() {
        let fq = vec![(54, 2), (57, 1)];
        let img = build(&Opt { fq: fq.clone(), ..Default::default() });
        let r = run(&img, "fq");
        assert_eq!(r.errors, 0);
        assert!(!r.has("segnato-usato-non-raggiunto"), "i blocchi in free queue non sono spreco");
        // conteggio dichiarato sbagliato
        let mut bad = img;
        let n = le64(blk(&mut bad, 5), 240);
        p64(blk(&mut bad, 5), 240, n + 1);
        reseal(&mut bad, 5);
        assert!(run(&bad, "fq-conteggio").has_error("free-queue"));
        // un blocco in free queue ancora usato da un file
        let r = run(&build(&Opt { fq: vec![(52, 1), (57, 1)], ..Default::default() }), "fq-usato");
        assert!(r.has_error("free-queue"));
    }

    #[test]
    fn file_sparsi() {
        // coda sparsa con il flag: solo un avviso
        let r = run(&build(&Opt { tail: Some(true), ..Default::default() }), "sparso");
        assert_eq!(r.errors, 0);
        assert!(r.has("extent-mancanti"));
        // stessa situazione senza il flag: errore
        let r = run(&build(&Opt { tail: Some(false), ..Default::default() }), "nonsparso");
        assert!(r.has_error("extent-mancanti"));
    }

    #[test]
    fn clone_dichiarato_ok() {
        let r = run(&build(&Opt { clone: true, ..Default::default() }), "clone");
        assert_eq!(r.errors, 0, "un clone dichiarato non è un errore");
        assert!(!r.has("blocco-in-due-file"));
    }

    #[test]
    fn bit_spento_per_un_blocco_usato() {
        let mut img = build(&Opt::default());
        blk(&mut img, 10)[50 / 8] &= !(1 << (50 % 8));
        let c = blk(&mut img, 9);
        let f = le32(c, 40 + 20);
        p32(c, 40 + 20, f + 1);
        reseal(&mut img, 9);
        let s = blk(&mut img, 5);
        let f = le64(s, 72);
        p64(s, 72, f + 1);
        reseal(&mut img, 5);
        let r = run(&img, "bit");
        assert!(r.has_error("usato-ma-libero"));
        assert!(!r.has("zona-libera") && !r.has("spaceman-liberi"));
        assert_eq!(r.errors, 1);
    }

    #[test]
    fn mappatura_omap_orfana() {
        let r = run(&build(&Opt { orphan_map: true, ..Default::default() }), "orfana");
        assert!(r.has_error("omap-orfana"));
        assert_eq!(r.errors, 1);
    }

    #[test]
    fn checksum_errato() {
        let mut img = build(&Opt::default());
        blk(&mut img, 45)[200] ^= 0xff;
        let r = run(&img, "checksum");
        assert!(r.has_error("checksum"));
        assert!(!r.ok());
    }

    #[test]
    fn contatore_del_volume_sbagliato() {
        let mut img = build(&Opt::default());
        p64(blk(&mut img, 42), 88, 10);
        reseal(&mut img, 42);
        let r = run(&img, "contatore");
        assert!(r.has_error("contatore-volume"));
        assert_eq!(r.errors, 1);
    }

    #[test]
    fn bitmap_condivisa_da_due_zone() {
        let mut img = build(&Opt::default());
        p64(blk(&mut img, 9), 40 + 32 + 24, 10);
        reseal(&mut img, 9);
        let r = run(&img, "condivisa");
        assert!(r.has_error("bitmap-condivisa"));
    }

    #[test]
    fn blocco_usato_da_due_file() {
        let r = run(&build(&Opt { b_phys: Some(50), ..Default::default() }), "duefile");
        assert!(r.has_error("blocco-in-due-file"));
    }

    #[test]
    fn rifiuta_il_device_in_scrittura() {
        let img = build(&Opt::default());
        let path = std::env::temp_dir().join(format!("apfs_verify_rw_{}.img", std::process::id()));
        std::fs::write(&path, &img).unwrap();
        {
            let c = Container::open(Device::open_rw(path.to_str().unwrap(), 0).unwrap()).unwrap();
            assert!(verify(&c, None).is_err());
        }
        assert!(std::fs::read(&path).unwrap() == img);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bitmap_compatta() {
        let mut b = Bits::new(130);
        assert!(!b.set(129));
        assert!(b.set(129));
        assert!(b.get(129) && !b.get(128) && !b.get(500));
        assert!(in_ring(3, 3, 2, 4) && in_ring(0, 3, 2, 4) && !in_ring(1, 3, 2, 4));
    }
}
