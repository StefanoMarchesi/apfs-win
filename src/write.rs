//! Scrittura APFS: transazione copy-on-write e nuovo checkpoint.
//!
//! Tutto ciò che cambia resta in memoria finché la transazione non è
//! completa; solo allora si scrive, in quest'ordine:
//!   1. nodi degli alberi, object map e superblock del volume (blocchi liberi);
//!   2. bitmap/CIB con le sole allocazioni;
//!   3. oggetti ephemeral del checkpoint e mappa del checkpoint;
//!   4. il superblock del container (rende valido il nuovo checkpoint);
//!   5. bitmap/CIB con anche le liberazioni.
//! Se qualcosa si interrompe prima del punto 4 il vecchio checkpoint resta
//! intatto e valido.

use crate::bail;
use crate::btree::{Omap, Tree};
use crate::container::Container;
use crate::error::{Error, Result};
use crate::inspect::crc32c_raw;
use crate::obj::*;
use crate::space::Space;
use crate::volume::Volume;
use crate::wtree::{self, KeyKind, Op, TreeIo, TreeSpec};
use std::collections::{HashMap, HashSet};

/// Container su cui la scrittura è consentita senza opzioni (UUID). Vuoto di
/// proposito: ogni disco va abilitato a mano con `--allow-uuid`.
pub const ALLOWED_RW_UUIDS: &[[u8; 16]] = &[];

const NX_MAGIC: u32 = 0x4253_584e;
const OT_CHECKPOINT_MAP: u32 = 0x0c;
const OT_SPACEMAN: u32 = 0x05;

/// UUID abilitato a mano con --allow-uuid (solo per questa esecuzione).
pub static EXTRA_UUID: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
/// Oltre questa dimensione il container non si scrive mai (il disco dei progetti ha 920 GB).
const MAX_RW_BYTES: u64 = 256 << 30;

pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    if h.len() != 32 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("UUID non valido: {s}");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    Ok(out)
}

pub fn check_rw_allowed(c: &Container) -> Result<()> {
    let uuid: [u8; 16] = c.sb[72..88].try_into().unwrap();
    if c.block_count.checked_mul(c.block_size).map_or(true, |b| b > MAX_RW_BYTES) {
        bail!("scrittura rifiutata: il container è troppo grande per essere un disco di prova");
    }
    if !ALLOWED_RW_UUIDS.contains(&uuid) && EXTRA_UUID.get() != Some(&uuid) {
        bail!("scrittura rifiutata: UUID del container non abilitato (usa --allow-uuid con l'UUID mostrato da 'inspect')");
    }
    if le64(&c.sb, 64) & !0x2 != 0 {
        bail!("scrittura rifiutata: il container usa funzioni non supportate (incompat {:#x})", le64(&c.sb, 64));
    }
    Ok(())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn seal(mut b: Vec<u8>) -> Vec<u8> {
    let ck = fletcher64(&b);
    b[0..8].copy_from_slice(&ck.to_le_bytes());
    b
}

fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Transazione in corso.
pub struct Txn<'a> {
    c: &'a Container,
    vol_omap: &'a Omap,
    pub xid: u64,
    pub space: Space,
    pending: HashMap<u64, Vec<u8>>,
    new_set: HashSet<u64>,
    vmap: HashMap<u64, u64>,
    /// Nodi virtuali tolti dall'albero: vanno rimossi dall'object map.
    vdead: HashSet<u64>,
    next_oid: u64,
    err: Option<Error>,
    /// Dati dei file da scrivere (offset in byte nel container, contenuto allineato).
    data: Vec<(u64, Vec<u8>)>,
}

impl<'a> Txn<'a> {
    fn put(&mut self, paddr: u64, data: Vec<u8>) {
        self.pending.insert(paddr, data);
    }
    fn alloc_new(&mut self) -> Result<u64> {
        let p = self.space.alloc(&self.c.dev)?;
        self.new_set.insert(p);
        Ok(p)
    }
    fn free_old(&mut self, paddr: u64) -> Result<()> {
        if self.new_set.contains(&paddr) {
            bail!("liberazione di un blocco nuovo ({paddr}): errore interno");
        }
        self.space.free(&self.c.dev, paddr)
    }
}

impl TreeIo for Txn<'_> {
    fn read(&mut self, paddr: u64) -> Result<Vec<u8>> {
        if let Some(b) = self.pending.get(&paddr) {
            return Ok(b.clone());
        }
        Ok(self.c.dev.block(paddr)?.to_vec())
    }
    fn alloc(&mut self) -> Result<u64> {
        self.alloc_new()
    }
    fn free(&mut self, paddr: u64) {
        if let Err(e) = self.free_old(paddr) {
            self.err.get_or_insert(e);
        }
    }
    fn is_new(&self, paddr: u64) -> bool {
        self.new_set.contains(&paddr)
    }
    fn write(&mut self, paddr: u64, data: Vec<u8>) {
        self.put(paddr, data);
    }
    fn resolve(&mut self, virt_oid: u64) -> Result<u64> {
        if let Some(&p) = self.vmap.get(&virt_oid) {
            return Ok(p);
        }
        self.vol_omap.resolve(&self.c.dev, virt_oid, self.c.xid)
    }
    fn map(&mut self, virt_oid: u64, paddr: u64) {
        self.vmap.insert(virt_oid, paddr);
    }
    fn drop_node(&mut self, id: u64, paddr: u64, was_new: bool, virt: bool) {
        if was_new {
            self.pending.remove(&paddr);
            self.new_set.remove(&paddr);
            self.space.unalloc(paddr);
        }
        if virt {
            self.vmap.remove(&id);
            self.vdead.insert(id);
        }
    }
    fn new_virt_oid(&mut self) -> u64 {
        let o = self.next_oid;
        self.next_oid += 1;
        o
    }
    fn xid(&self) -> u64 {
        self.xid
    }
    fn block_size(&self) -> usize {
        self.c.block_size as usize
    }
}

struct Mapping {
    oid: u64,
    ty: u32,
    size: u32,
    paddr: u64,
}

/// Il checkpoint corrente: blocchi della mappa e oggetti ephemeral.
struct Checkpoint {
    desc_blocks: u64,
    desc_base: u64,
    desc_idx: u64,
    desc_len: u64,
    data_blocks: u64,
    data_base: u64,
    data_idx: u64,
    data_len: u64,
    map_paddr: u64,
    map_block: Vec<u8>,
    entries: Vec<Mapping>,
}

fn load_checkpoint(c: &Container) -> Result<Checkpoint> {
    let sb = &c.sb;
    let desc_blocks = (le32(sb, 104) & 0x7fff_ffff) as u64;
    if le32(sb, 104) & 0x8000_0000 != 0 || le32(sb, 108) & 0x8000_0000 != 0 {
        bail!("aree dei checkpoint non contigue: non supportate in scrittura");
    }
    let mut cp = Checkpoint {
        desc_blocks,
        desc_base: le64(sb, 112),
        desc_idx: le32(sb, 136) as u64,
        desc_len: le32(sb, 140) as u64,
        data_blocks: (le32(sb, 108) & 0x7fff_ffff) as u64,
        data_base: le64(sb, 120),
        data_idx: le32(sb, 144) as u64,
        data_len: le32(sb, 148) as u64,
        map_paddr: 0,
        map_block: Vec::new(),
        entries: Vec::new(),
    };
    if cp.desc_blocks == 0 || cp.data_blocks == 0 {
        bail!("aree dei checkpoint vuote: scrittura non supportata");
    }
    if cp.desc_idx >= cp.desc_blocks || cp.data_idx >= cp.data_blocks || cp.desc_len > cp.desc_blocks || cp.data_len > cp.data_blocks {
        bail!("indici dei checkpoint fuori dalle aree: scrittura non supportata");
    }
    // Il nuovo checkpoint (2 descrittori, data_len oggetti) non deve
    // sovrapporsi a quello corrente.
    if cp.desc_len + 2 > cp.desc_blocks || cp.data_len.saturating_mul(2) > cp.data_blocks {
        bail!("aree dei checkpoint troppo piccole per un nuovo checkpoint senza sovrascrivere quello corrente");
    }
    let mut maps = 0;
    for k in 0..cp.desc_len {
        let p = cp.desc_base + (cp.desc_idx + k) % desc_blocks;
        let b = c.dev.block(p)?;
        if checksum_ok(&b) && obj_type(&b) == OT_CHECKPOINT_MAP {
            maps += 1;
            cp.map_paddr = p;
            cp.map_block = b.to_vec();
            let n = le32(&b, 36) as usize;
            if 40 + n * 40 > b.len() {
                bail!("mappa del checkpoint con {n} voci: fuori dal blocco");
            }
            for i in 0..n {
                let e = 40 + i * 40;
                cp.entries.push(Mapping {
                    ty: le32(&b, e),
                    size: le32(&b, e + 8),
                    oid: le64(&b, e + 24),
                    paddr: le64(&b, e + 32),
                });
            }
        }
    }
    if maps != 1 {
        bail!("checkpoint con {maps} mappe: supportata solo una");
    }
    let total: u64 = cp.entries.iter().map(|m| (m.size as u64).div_ceil(c.block_size)).sum();
    if total != cp.data_len {
        bail!("checkpoint incoerente: oggetti {total} blocchi, area dati {}", cp.data_len);
    }
    Ok(cp)
}

/// Blocchi liberi del container (da spaceman).
pub fn free_blocks(c: &Container) -> Result<u64> {
    let cp = load_checkpoint(c)?;
    let sm_oid = le64(&c.sb, 152);
    let m = cp
        .entries
        .iter()
        .find(|m| m.ty & 0xffff == OT_SPACEMAN && m.oid == sm_oid)
        .ok_or_else(|| Error::msg("spaceman non trovato nel checkpoint"))?;
    let sm_block = c.dev.block(m.paddr)?;
    Ok(Space::load(&c.dev, &sm_block)?.free_count())
}

/// Bit incompat del volume ammessi in scrittura: CASE_INSENSITIVE (0x1) e
/// NORMALIZATION_INSENSITIVE (0x8). `drec_key` produce sempre chiavi con hash.
const VOL_INCOMPAT_RW_OK: u64 = 0x1 | 0x8;

/// Controlli sul volume prima di qualsiasi scrittura.
fn check_volume_writable(c: &Container, vol: &Volume) -> Result<()> {
    if !std::ptr::eq(vol.c, c) {
        bail!("il volume non appartiene a questo container: errore interno");
    }
    if vol.encrypted || vol.sealed {
        bail!("volume cifrato o sigillato: scrittura non supportata");
    }
    if vol.incompat & !VOL_INCOMPAT_RW_OK != 0 {
        bail!("scrittura rifiutata: il volume usa funzioni non supportate (incompat {:#x})", vol.incompat);
    }
    if !vol.hashed() {
        bail!("scrittura rifiutata: il volume usa nomi senza hash (né case- né normalization-insensitive)");
    }
    if !c.fs_oids.contains(&vol.oid) {
        bail!("volume non ritrovato nel container");
    }
    Ok(())
}

/// Lo xid più alto tra i superblock validi sul disco (blocco 0 e area dei
/// descrittori), letti senza cache: serve a scoprire se un altro processo ha
/// scritto dopo l'apertura.
fn max_xid_on_disk(c: &Container, cp: &Checkpoint) -> Result<u64> {
    let bs = c.block_size;
    let mut best = 0u64;
    let mut check = |b: &[u8]| {
        if b.len() >= 40 && le32(b, 32) == NX_MAGIC && obj_type(b) == OT_NX_SUPERBLOCK && checksum_ok(b) {
            best = best.max(obj_xid(b));
        }
    };
    check(&c.dev.read_raw(0, bs as usize)?);
    for i in 0..cp.desc_blocks {
        check(&c.dev.read_raw((cp.desc_base + i) * bs, bs as usize)?);
    }
    Ok(best)
}

/// Mutex nominato di Windows per UUID del container: due processi apfsread
/// non preparano né scrivono transazioni sullo stesso container insieme.
/// (Il controllo dello xid su disco in `run_txn` resta la difesa principale:
/// copre anche un Mac o un processo che ha aperto il container prima.)
struct TxnLock {
    #[cfg(windows)]
    h: *mut std::ffi::c_void,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(sa: *const std::ffi::c_void, owner: i32, name: *const u16) -> *mut std::ffi::c_void;
    fn WaitForSingleObject(h: *mut std::ffi::c_void, ms: u32) -> u32;
    fn ReleaseMutex(h: *mut std::ffi::c_void) -> i32;
    fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
}

impl TxnLock {
    #[cfg(windows)]
    fn acquire(uuid: &[u8]) -> Result<TxnLock> {
        let hex: String = uuid.iter().map(|b| format!("{b:02X}")).collect();
        let mut h = std::ptr::null_mut();
        for scope in ["Global", "Local"] {
            let name: Vec<u16> = format!("{scope}\\apfsread-txn-{hex}").encode_utf16().chain(Some(0)).collect();
            h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
            if !h.is_null() {
                break;
            }
        }
        if h.is_null() {
            bail!("impossibile creare il mutex della transazione");
        }
        // WAIT_OBJECT_0 = 0, WAIT_ABANDONED = 0x80 (il processo precedente è
        // terminato a metà: lo xid su disco dirà se il nostro stato è valido).
        match unsafe { WaitForSingleObject(h, 30_000) } {
            0 | 0x80 => Ok(TxnLock { h }),
            _ => {
                unsafe { CloseHandle(h) };
                bail!("un altro processo sta scrivendo sullo stesso container: riprova più tardi")
            }
        }
    }

    #[cfg(not(windows))]
    fn acquire(_uuid: &[u8]) -> Result<TxnLock> {
        Ok(TxnLock {})
    }
}

impl Drop for TxnLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            ReleaseMutex(self.h);
            CloseHandle(self.h);
        }
    }
}

/// Esegue una transazione: `edit` riceve la transazione e il superblock del
/// volume (modificabile) e prepara le modifiche all'albero del file system
/// restituendo le operazioni da applicare.
pub fn run_txn(
    c: &Container,
    vol: &Volume,
    edit: &mut dyn FnMut(&mut Txn, &mut Vec<u8>) -> Result<Vec<Op>>,
) -> Result<()> {
    check_rw_allowed(c)?;
    if !c.dev.is_rw() {
        bail!("il disco non è stato aperto in scrittura");
    }
    check_volume_writable(c, vol)?;
    let _lock = TxnLock::acquire(&c.sb[72..88])?;
    let bs = c.block_size as usize;
    let cp = load_checkpoint(c)?;
    let xid = c.xid + 1;
    if le64(&c.sb, 96) > xid {
        bail!("next_xid inatteso");
    }

    // Spaceman corrente (oggetto ephemeral nel checkpoint).
    let sm_oid = le64(&c.sb, 152);
    let sm_map = cp
        .entries
        .iter()
        .find(|m| m.ty & 0xffff == OT_SPACEMAN && m.oid == sm_oid)
        .ok_or_else(|| Error::msg("spaceman non trovato nel checkpoint"))?;
    let sm_block = c.dev.block(sm_map.paddr)?;
    let space = Space::load(&c.dev, &sm_block)?;

    let mut t = Txn {
        c,
        vol_omap: &vol.omap,
        xid,
        space,
        pending: HashMap::new(),
        new_set: HashSet::new(),
        vmap: HashMap::new(),
        vdead: HashSet::new(),
        next_oid: le64(&c.sb, 88),
        err: None,
        data: Vec::new(),
    };

    // Superblock del volume (copia da modificare).
    // Ritrovato per oid (salvato da Volume::open), non per nome: due volumi
    // possono avere lo stesso nome.
    let vol_oid = vol.oid;
    let vsb_old_paddr = c.omap.resolve(&c.dev, vol_oid, c.xid)?;
    let mut vsb = c.dev.block(vsb_old_paddr)?.to_vec();
    if vsb.len() < 1024 || le32(&vsb, 32) != 0x4253_5041 || !checksum_ok(&vsb) || le64(&vsb, 56) != vol.incompat {
        bail!("superblock del volume cambiato o non valido: scrittura annullata");
    }
    if le64(&vsb, 216) != 0 {
        bail!("il volume ha snapshot: scrittura non supportata");
    }

    // 1. alberi del file system
    let ops = edit(&mut t, &mut vsb)?;
    let fs_spec = TreeSpec { kind: KeyKind::Fs { hashed: vol.hashed() }, fixed: None, virtual_: true };
    let root = le64(&vsb, 136);
    let new_root = wtree::apply(&mut t, &fs_spec, root, &ops)?;
    if new_root != root {
        bail!("la radice virtuale è cambiata: errore interno");
    }

    // 2. object map del volume
    let vo_phys_old = le64(&vsb, 128);
    let vo_block = c.dev.block(vo_phys_old)?;
    if le32(&vo_block, 36) != 0 {
        bail!("l'object map del volume ha snapshot: non supportato");
    }
    let vo_root_old = le64(&vo_block, 48);
    let omap_spec = TreeSpec { kind: KeyKind::Omap, fixed: Some((16, 16)), virtual_: false };
    let mut vops = Vec::new();
    let mut maps: Vec<(u64, u64)> = t.vmap.iter().map(|(&o, &p)| (o, p)).collect();
    maps.sort();
    let mut dead: Vec<u64> = t.vdead.iter().copied().filter(|o| !t.vmap.contains_key(o)).collect();
    dead.sort();
    for oid in &dead {
        for k in omap_keys_of(c, vo_root_old, *oid)? {
            vops.push(Op::Remove { key: k });
        }
    }
    for (oid, paddr) in &maps {
        for k in omap_keys_of(c, vo_root_old, *oid)? {
            vops.push(Op::Remove { key: k });
        }
        let mut k = vec![0u8; 16];
        put64(&mut k, 0, *oid);
        put64(&mut k, 8, xid);
        let mut v = vec![0u8; 16];
        put32(&mut v, 4, bs as u32);
        put64(&mut v, 8, *paddr);
        vops.push(Op::Insert { key: k, val: v });
    }
    let vo_root_new = wtree::apply(&mut t, &omap_spec, vo_root_old, &vops)?;
    let vo_phys_new = t.alloc_new()?;
    let mut nb = vo_block.to_vec();
    put64(&mut nb, 8, vo_phys_new);
    put64(&mut nb, 16, xid);
    put64(&mut nb, 48, vo_root_new);
    t.put(vo_phys_new, seal(nb));
    t.free_old(vo_phys_old)?;

    // Contabilità dei blocchi del volume (alberi e object map).
    let allocs = t.space.allocated_this_txn().len() as u64;
    let frees = t.space.freed_this_txn().len() as u64;
    let alloc_count = (le64(&vsb, 88) + allocs)
        .checked_sub(frees)
        .ok_or_else(|| Error::msg("contabilità dei blocchi del volume negativa: errore interno"))?;
    put64(&mut vsb, 88, alloc_count);
    let (tot_a, tot_f) = (le64(&vsb, 224) + allocs, le64(&vsb, 232) + frees);
    put64(&mut vsb, 224, tot_a);
    put64(&mut vsb, 232, tot_f);

    // 3. nuovo superblock del volume
    put64(&mut vsb, 128, vo_phys_new);
    put64(&mut vsb, 16, xid);
    put64(&mut vsb, 256, now_ns());
    let vsb_new_paddr = t.alloc_new()?;
    t.put(vsb_new_paddr, seal(vsb));
    t.free_old(vsb_old_paddr)?;

    // 4. object map del container
    let co_phys_old = le64(&c.sb, 160);
    let co_block = c.dev.block(co_phys_old)?;
    if le32(&co_block, 36) != 0 {
        bail!("l'object map del container ha snapshot: non supportato");
    }
    let co_root_old = le64(&co_block, 48);
    let mut cops = Vec::new();
    for k in omap_keys_of(c, co_root_old, vol_oid)? {
        cops.push(Op::Remove { key: k });
    }
    let mut k = vec![0u8; 16];
    put64(&mut k, 0, vol_oid);
    put64(&mut k, 8, xid);
    let mut v = vec![0u8; 16];
    put32(&mut v, 4, bs as u32);
    put64(&mut v, 8, vsb_new_paddr);
    cops.push(Op::Insert { key: k, val: v });
    let co_root_new = wtree::apply(&mut t, &omap_spec, co_root_old, &cops)?;
    let co_phys_new = t.alloc_new()?;
    let mut nb = co_block.to_vec();
    put64(&mut nb, 8, co_phys_new);
    put64(&mut nb, 16, xid);
    put64(&mut nb, 48, co_root_new);
    t.put(co_phys_new, seal(nb));
    t.free_old(co_phys_old)?;

    if let Some(e) = t.err.take() {
        return Err(e);
    }

    // Stato dello spaceman: indirizzi definitivi (copy-on-write di bitmap e
    // CIB se possibile) e blocchi da scrivere, tutto prima di scrivere.
    let allow_cow = std::env::var_os("APFSREAD_SPACEMAN_INPLACE").is_none();
    t.space.prepare_commit(allow_cow)?;
    let (sm_before, sm_after) = t.space.commit_blocks(xid)?;
    // Difesa: i blocchi dello spaceman non devono coincidere con nodi o dati
    // scritti in questa transazione.
    for (p, _) in sm_before.iter().chain(sm_after.iter()) {
        let byte = p.saturating_mul(c.block_size);
        if t.pending.contains_key(p)
            || t.data.iter().any(|(off, d)| byte >= *off && byte < off + d.len() as u64)
        {
            bail!("blocco {p} dello spaceman coincide con dati della transazione: errore interno, niente scritto");
        }
    }

    // 5. checkpoint: nuovi oggetti ephemeral, mappa e superblock
    let new_desc_idx = (cp.desc_idx + cp.desc_len) % cp.desc_blocks;
    let new_data_idx = (cp.data_idx + cp.data_len) % cp.data_blocks;
    let map_new = cp.desc_base + new_desc_idx;
    let sb_new = cp.desc_base + (new_desc_idx + 1) % cp.desc_blocks;
    let mut eph: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut map_block = cp.map_block.clone();
    let mut k = 0u64;
    for (i, m) in cp.entries.iter().enumerate() {
        let n = (m.size as u64).div_ceil(c.block_size);
        if n != 1 {
            bail!("oggetto ephemeral da {n} blocchi: non supportato");
        }
        let dst = cp.data_base + (new_data_idx + k) % cp.data_blocks;
        k += 1;
        let blk = if m.ty & 0xffff == OT_SPACEMAN && m.oid == sm_oid {
            t.space.spaceman_block(xid)?
        } else {
            let mut b = c.dev.block(m.paddr)?.to_vec();
            put64(&mut b, 16, xid);
            seal(b)
        };
        eph.push((dst, blk));
        put64(&mut map_block, 40 + i * 40 + 32, dst);
    }
    if le64(&map_block, 8) == cp.map_paddr {
        put64(&mut map_block, 8, map_new);
    }
    put64(&mut map_block, 16, xid);
    let map_block = seal(map_block);

    let mut nsb = c.sb.clone();
    put64(&mut nsb, 16, xid);
    put64(&mut nsb, 88, t.next_oid);
    put64(&mut nsb, 96, xid + 1);
    // nx_xp_desc_next / nx_xp_data_next: primo blocco libero dopo il nuovo checkpoint.
    put32(&mut nsb, 128, ((new_desc_idx + 2) % cp.desc_blocks) as u32);
    put32(&mut nsb, 132, ((new_data_idx + cp.data_len) % cp.data_blocks) as u32);
    put32(&mut nsb, 136, new_desc_idx as u32);
    put32(&mut nsb, 140, 2);
    put32(&mut nsb, 144, new_data_idx as u32);
    put32(&mut nsb, 148, cp.data_len as u32);
    put64(&mut nsb, 160, co_phys_new);
    let nsb = seal(nsb);

    // Un altro processo (o un Mac) ha scritto dopo l'apertura? Allora il
    // nostro stato è vecchio: non si scrive nulla.
    let on_disk = max_xid_on_disk(c, &cp)?;
    if on_disk != c.xid {
        bail!("il container è cambiato dall'apertura (xid su disco {on_disk}, atteso {}): scrittura annullata", c.xid);
    }

    // Scrittura nell'ordine di sicurezza.
    let dev = &c.dev;
    let mut order: Vec<u64> = t.pending.keys().copied().collect();
    order.sort();
    for p in order {
        dev.write_block(p, &t.pending[&p])?;
    }
    for (off, d) in &t.data {
        dev.write_at_raw(*off, d)?;
    }
    dev.flush()?;
    for (p, b) in &sm_before {
        dev.write_block(*p, b)?;
    }
    dev.flush()?;
    for (p, b) in &eph {
        dev.write_block(*p, b)?;
    }
    dev.write_block(map_new, &map_block)?;
    dev.flush()?;
    dev.write_block(sb_new, &nsb)?;
    dev.flush()?;
    // Solo nel modo "sul posto": le liberazioni dopo il superblock.
    for (p, b) in &sm_after {
        dev.write_block(*p, b)?;
    }
    if !sm_after.is_empty() {
        dev.flush()?;
    }
    println!(
        "transazione {xid} completata: {} blocchi scritti, {} allocati, {} liberati, spaceman {}",
        t.pending.len(),
        t.space.allocated_this_txn().len(),
        t.space.freed_this_txn().len(),
        if t.space.is_cow() { "copy-on-write" } else { "sul posto" }
    );
    Ok(())
}

/// Chiavi (oid, xid) già presenti nell'object map per `oid`.
fn omap_keys_of(c: &Container, root: u64, oid: u64) -> Result<Vec<Vec<u8>>> {
    let tree = Tree { dev: &c.dev, root, omap: None, fixed: Some((16, 16)), xid: u64::MAX };
    let mut out = Vec::new();
    tree.scan(&|k| le64(k, 0).cmp(&oid), &mut |k, _| {
        out.push(k.to_vec());
        Ok(())
    })?;
    Ok(out)
}

// ---------------------------------------------------------------- mkdir

fn key_hdr(oid: u64, typ: u8) -> u64 {
    (oid & 0x0fff_ffff_ffff_ffff) | ((typ as u64) << 60)
}

fn drec_key(vol: &Volume, parent: u64, name: &str) -> Vec<u8> {
    let norm = vol.norm(name);
    let u32s: Vec<u8> = norm.chars().flat_map(|ch| (ch as u32).to_le_bytes()).collect();
    let hash = crc32c_raw(0xffff_ffff, &u32s) & 0x3f_ffff;
    let len = name.len() + 1;
    let mut k = Vec::with_capacity(12 + len);
    k.extend_from_slice(&key_hdr(parent, 9).to_le_bytes());
    k.extend_from_slice(&((hash << 10) | len as u32).to_le_bytes());
    k.extend_from_slice(name.as_bytes());
    k.push(0);
    k
}

fn dir_inode_value(parent: u64, id: u64, name: &str, now: u64) -> Vec<u8> {
    let mut v = vec![0u8; 92];
    put64(&mut v, 0, parent);
    put64(&mut v, 8, id);
    for o in [16, 24, 32, 40] {
        put64(&mut v, o, now);
    }
    put64(&mut v, 48, 0x8000); // INODE_NO_RSRC_FORK, come le cartelle create da macOS
    put32(&mut v, 64, 1); // write generation
    put32(&mut v, 72, 99); // uid/gid "sconosciuto", come sugli altri file del disco
    put32(&mut v, 76, 99);
    v[80..82].copy_from_slice(&0x41edu16.to_le_bytes()); // drwxr-xr-x
    // xfields: nome
    let mut nm = name.as_bytes().to_vec();
    nm.push(0);
    let padded = (nm.len() + 7) & !7;
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&(padded as u16).to_le_bytes());
    v.extend_from_slice(&[4, 2]);
    v.extend_from_slice(&(nm.len() as u16).to_le_bytes());
    let l = v.len();
    v.resize(l + padded, 0);
    v[l..l + nm.len()].copy_from_slice(&nm);
    v
}

fn file_inode_value(parent: u64, id: u64, name: &str, now: u64, size: u64, alloced: u64) -> Vec<u8> {
    let mut v = vec![0u8; 92];
    put64(&mut v, 0, parent);
    put64(&mut v, 8, id);
    for o in [16, 24, 32, 40] {
        put64(&mut v, o, now);
    }
    put64(&mut v, 48, 0x8000); // INODE_NO_RSRC_FORK
    put32(&mut v, 56, 1); // nlink
    put32(&mut v, 64, 1); // write generation
    put32(&mut v, 72, 99);
    put32(&mut v, 76, 99);
    v[80..82].copy_from_slice(&0x81a4u16.to_le_bytes()); // -rw-r--r--
    let mut nm = name.as_bytes().to_vec();
    nm.push(0);
    let padded = (nm.len() + 7) & !7;
    if size == 0 {
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&(padded as u16).to_le_bytes());
        v.extend_from_slice(&[4, 2]);
        v.extend_from_slice(&(nm.len() as u16).to_le_bytes());
        let l = v.len();
        v.resize(l + padded, 0);
        v[l..l + nm.len()].copy_from_slice(&nm);
        return v;
    }
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&((padded + 40) as u16).to_le_bytes());
    v.extend_from_slice(&[4, 2]);
    v.extend_from_slice(&(nm.len() as u16).to_le_bytes());
    v.extend_from_slice(&[8, 0x20]);
    v.extend_from_slice(&40u16.to_le_bytes());
    let l = v.len();
    v.resize(l + padded, 0);
    v[l..l + nm.len()].copy_from_slice(&nm);
    // j_dstream_t: size, alloced_size, default_crypto_id, total_bytes_written, total_bytes_read
    for x in [size, alloced, 0, size, 0] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

/// Alloca i blocchi per `data` (strisce consecutive), mette in coda la
/// scrittura e prepara i record FILE_EXTENT (`ops`, albero fs) e PHYS_EXT
/// (`pops`, albero degli extent).
fn alloc_file_data(t: &mut Txn, bs: u64, id: u64, logical0: u64, data: &[u8], ops: &mut Vec<Op>, pops: &mut Vec<Op>) -> Result<()> {
    let mut remaining = (data.len() as u64).div_ceil(bs);
    let mut logical = logical0;
    let mut off = 0usize;
    while remaining > 0 {
        let (start, got) = t.space.alloc_run(&t.c.dev, remaining)?;
        remaining -= got;
        let bytes = (got * bs) as usize;
        let end = (off + bytes).min(data.len());
        let mut chunk = data[off..end].to_vec();
        chunk.resize(bytes, 0);
        off = end;
        t.data.push((start * bs, chunk));
        let mut fk = key_hdr(id, 8).to_le_bytes().to_vec();
        fk.extend_from_slice(&logical.to_le_bytes());
        let mut fv = vec![0u8; 24];
        put64(&mut fv, 0, got * bs);
        put64(&mut fv, 8, start);
        ops.push(Op::Insert { key: fk, val: fv });
        let mut pv = vec![0u8; 20];
        put64(&mut pv, 0, got | (1u64 << 60)); // APFS_KIND_NEW
        put64(&mut pv, 8, id);
        put32(&mut pv, 16, 1);
        pops.push(Op::Insert { key: key_hdr(start, 2).to_le_bytes().to_vec(), val: pv });
        logical += got * bs;
    }
    Ok(())
}

/// Applica le operazioni all'albero degli extent fisici e aggiorna il volume.
fn apply_phys(t: &mut Txn, vsb: &mut [u8], pops: &[Op]) -> Result<()> {
    if pops.is_empty() {
        return Ok(());
    }
    let spec = TreeSpec { kind: KeyKind::Phys, fixed: None, virtual_: false };
    let new_root = wtree::apply(t, &spec, le64(vsb, 144), pops)?;
    put64(vsb, 144, new_root);
    Ok(())
}

/// Crea un file `path` con il contenuto `data`.
pub fn create_file(c: &Container, vol_idx: usize, path: &str, data: &[u8]) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let comps: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let Some((name, parents)) = comps.split_last() else { bail!("put: percorso vuoto") };
    if name.len() > 255 || name.contains(['/', '\0']) {
        bail!("nome non valido: {name}");
    }
    let parent = vol.lookup(&parents.join("/"))?;
    let pino = vol.inode(parent)?;
    if !pino.is_dir() {
        bail!("{} non è una cartella", parents.join("/"));
    }
    check_not_immutable(&pino, "cartella genitore")?;
    check_vol_dir_stats(&vol, parent, path)?;
    if vol.lookup_in(parent, name)?.is_some() {
        bail!("esiste già: {path}");
    }
    let mut parent_val: Option<Vec<u8>> = None;
    vol.records(parent, 3, &mut |_, v| {
        parent_val = Some(v.to_vec());
        Ok(())
    })?;
    let mut parent_val = parent_val.ok_or_else(|| Error::msg("inode del genitore non trovato"))?;
    if parent_val.len() < 92 {
        bail!("record dell'inode {parent} troppo corto");
    }
    let name = name.to_string();
    let bs = c.block_size;
    run_txn(c, &vol, &mut |t, vsb| {
        let now = now_ns();
        let id = le64(vsb, 176);
        put64(vsb, 176, id + 1);
        let nf = le64(vsb, 184) + 1;
        put64(vsb, 184, nf);
        let n = le32(&parent_val, 56);
        put32(&mut parent_val, 56, n + 1);
        put64(&mut parent_val, 24, now);
        put64(&mut parent_val, 32, now);
        let wg = le32(&parent_val, 64);
        put32(&mut parent_val, 64, wg + 1);

        let size = data.len() as u64;
        let nblocks = size.div_ceil(bs);
        let mut ops = Vec::new();
        let mut pops = Vec::new();
        alloc_file_data(t, bs, id, 0, data, &mut ops, &mut pops)?;
        if size > 0 {
            ops.push(Op::Insert { key: key_hdr(id, 6).to_le_bytes().to_vec(), val: 1u32.to_le_bytes().to_vec() });
        }
        apply_phys(t, vsb, &pops)?;
        let mut drec_val = vec![0u8; 18];
        put64(&mut drec_val, 0, id);
        put64(&mut drec_val, 8, now);
        drec_val[16..18].copy_from_slice(&8u16.to_le_bytes()); // DT_REG
        ops.push(Op::Insert {
            key: key_hdr(id, 3).to_le_bytes().to_vec(),
            val: file_inode_value(parent, id, &name, now, size, nblocks * bs),
        });
        ops.push(Op::Insert { key: drec_key(&vol, parent, &name), val: drec_val });
        ops.push(Op::Insert { key: key_hdr(parent, 3).to_le_bytes().to_vec(), val: parent_val.clone() });
        Ok(ops)
    })
}

// ------------------------------------------- xfield, cancella, rinomina, sovrascrivi

struct Xf {
    typ: u8,
    flags: u8,
    data: Vec<u8>,
}

fn parse_xf(v: &[u8]) -> Vec<Xf> {
    let mut out = Vec::new();
    if v.len() < 96 {
        return out;
    }
    let n = le16(v, 92) as usize;
    let (mut hdr, mut data) = (96, 96 + n * 4);
    for _ in 0..n {
        if hdr + 4 > v.len() {
            break;
        }
        let sz = le16(v, hdr + 2) as usize;
        if data + sz > v.len() {
            break;
        }
        out.push(Xf { typ: v[hdr], flags: v[hdr + 1], data: v[data..data + sz].to_vec() });
        hdr += 4;
        data += (sz + 7) & !7;
    }
    out
}

fn build_xf(base: &[u8], fields: &[Xf]) -> Vec<u8> {
    let mut v = base[..92].to_vec();
    if fields.is_empty() {
        return v;
    }
    let used: usize = fields.iter().map(|f| (f.data.len() + 7) & !7).sum();
    v.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    v.extend_from_slice(&(used as u16).to_le_bytes());
    for f in fields {
        v.push(f.typ);
        v.push(f.flags);
        v.extend_from_slice(&(f.data.len() as u16).to_le_bytes());
    }
    for f in fields {
        v.extend_from_slice(&f.data);
        let pad = ((f.data.len() + 7) & !7) - f.data.len();
        v.extend(std::iter::repeat(0).take(pad));
    }
    v
}

/// Modifica un inode: nuovo nome, nuovo data stream (Some(None) = nessuno),
/// orari e contatore di scritture.
fn edit_inode(v: &[u8], name: Option<&str>, stream: Option<Option<(u64, u64)>>, now: u64, touch_mod: bool) -> Vec<u8> {
    let mut f = parse_xf(v);
    if let Some(n) = name {
        let mut d = n.as_bytes().to_vec();
        d.push(0);
        match f.iter_mut().find(|x| x.typ == 4) {
            Some(x) => x.data = d,
            None => f.push(Xf { typ: 4, flags: 2, data: d }),
        }
    }
    match stream {
        Some(Some((size, alloced))) => match f.iter_mut().find(|x| x.typ == 8) {
            Some(x) if x.data.len() >= 40 => {
                x.data[0..8].copy_from_slice(&size.to_le_bytes());
                x.data[8..16].copy_from_slice(&alloced.to_le_bytes());
                x.data[24..32].copy_from_slice(&size.to_le_bytes());
            }
            _ => {
                f.retain(|x| x.typ != 8);
                let mut d = Vec::new();
                for x in [size, alloced, 0, size, 0] {
                    d.extend_from_slice(&x.to_le_bytes());
                }
                f.push(Xf { typ: 8, flags: 0x20, data: d });
            }
        },
        Some(None) => f.retain(|x| x.typ != 8),
        None => {}
    }
    f.sort_by_key(|x| x.typ);
    let mut out = build_xf(v, &f);
    put64(&mut out, 32, now);
    if touch_mod {
        put64(&mut out, 24, now);
    }
    let wg = le32(&out, 64);
    put32(&mut out, 64, wg + 1);
    out
}

fn touch_parent(pv: &mut [u8], delta: i32, now: u64) {
    let n = le32(pv, 56) as i64 + delta as i64;
    put32(pv, 56, n.max(0) as u32);
    put64(pv, 24, now);
    put64(pv, 32, now);
    let wg = le32(pv, 64);
    put32(pv, 64, wg + 1);
}

struct Recs {
    inode_key: Vec<u8>,
    inode: Vec<u8>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    extents: Vec<(Vec<u8>, Vec<u8>)>,
    has_dsid: bool,
}

/// Flag interni dell'inode (j_inode_val_t.internal_flags).
const INODE_WAS_CLONED: u64 = 0x10;
const INODE_BEING_TRUNCATED: u64 = 0x80;
const INODE_WAS_EVER_CLONED: u64 = 0x400;
/// Flag BSD che bloccano ogni modifica: uchg, uappnd, schg, sappnd
/// (gli stessi di `Fs::immutable` in winfsp.rs).
const BSD_NO_CHANGE: u32 = 0x2 | 0x4 | 0x2_0000 | 0x4_0000;
/// Limite ai passi quando si risale la catena delle cartelle.
const MAX_DEPTH: u32 = 4096;

/// INODE_MAINTAIN_DIR_STATS: la cartella tiene statistiche (numero di figli e
/// dimensione totale di tutto il sottoalbero) in un record DIR_STATS.
const INODE_MAINTAIN_DIR_STATS: u64 = 0x2;

fn has_dir_stats(ino: &crate::volume::Inode) -> bool {
    ino.internal_flags & INODE_MAINTAIN_DIR_STATS != 0 || ino.dir_stats_xf
}

/// Rifiuta le modifiche dentro `dir` se `dir` o una cartella che la contiene
/// tiene le statistiche di cartella (MAINTAIN_DIR_STATS): le statistiche
/// contano figli e byte di tutto il sottoalbero e non le aggiorniamo, quindi
/// resterebbero sbagliate. Le cartelle normali create dal Mac non hanno il flag.
fn check_no_dir_stats(inode_of: &dyn Fn(u64) -> Result<crate::volume::Inode>, dir: u64, what: &str) -> Result<()> {
    let mut cur = dir;
    for _ in 0..MAX_DEPTH {
        let ino = inode_of(cur)?;
        if has_dir_stats(&ino) {
            bail!(
                "{what}: la cartella (inode {cur}) mantiene le statistiche di cartella (MAINTAIN_DIR_STATS), che non so aggiornare: scrittura rifiutata"
            );
        }
        if cur == crate::volume::ROOT_DIR_ID || ino.parent == cur || ino.parent < crate::volume::ROOT_DIR_ID {
            return Ok(());
        }
        cur = ino.parent;
    }
    bail!("{what}: catena di cartelle troppo lunga o circolare: scrittura rifiutata")
}

fn check_vol_dir_stats(vol: &Volume, dir: u64, what: &str) -> Result<()> {
    check_no_dir_stats(&|id| vol.inode(id), dir, what)
}

fn check_not_immutable(ino: &crate::volume::Inode, what: &str) -> Result<()> {
    if ino.bsd_flags & BSD_NO_CHANGE != 0 {
        bail!("{what}: bloccato dal Mac (flag uchg/schg/uappnd/sappnd)");
    }
    Ok(())
}

/// Il data stream del file appartiene solo a lui? Rifiuta i file clonati
/// (private_id diverso dall'id, flag WAS_CLONED/WAS_EVER_CLONED) e quelli
/// con un DSTREAM_ID con refcnt diverso da 1: gli extent sarebbero condivisi.
fn check_stream_exclusive(vol: &Volume, ino: &crate::volume::Inode, path: &str) -> Result<()> {
    if ino.private_id != ino.id {
        bail!("{path}: data stream condiviso (clone, private_id {} diverso dall'id {}): non supportato", ino.private_id, ino.id);
    }
    if ino.internal_flags & (INODE_WAS_CLONED | INODE_WAS_EVER_CLONED | INODE_BEING_TRUNCATED) != 0 {
        bail!("{path}: file clonato o in troncamento (flag interni {:#x}): non supportato", ino.internal_flags);
    }
    let mut bad: Option<u32> = None;
    vol.records(ino.private_id, 6, &mut |_, v| {
        let r = if v.len() >= 4 { le32(v, 0) } else { 0 };
        if r != 1 {
            bad = Some(r);
        }
        Ok(())
    })?;
    if let Some(r) = bad {
        bail!("{path}: data stream con refcnt {r} (condiviso): non supportato");
    }
    Ok(())
}

fn gather(vol: &Volume, ino: &crate::volume::Inode) -> Result<Recs> {
    let id = ino.id;
    let sid = ino.private_id;
    let mut r = Recs { inode_key: vec![], inode: vec![], xattrs: vec![], extents: vec![], has_dsid: false };
    vol.records(id, 3, &mut |k, v| {
        r.inode_key = k.to_vec();
        r.inode = v.to_vec();
        Ok(())
    })?;
    if r.inode.is_empty() {
        bail!("inode {id} non trovato");
    }
    vol.records(id, 4, &mut |k, v| {
        r.xattrs.push((k.to_vec(), v.to_vec()));
        Ok(())
    })?;
    vol.records(sid, 8, &mut |k, v| {
        if k.len() < 16 || v.len() < 16 {
            return Err(Error::msg(format!("extent del file {id} malformato")));
        }
        r.extents.push((k.to_vec(), v.to_vec()));
        Ok(())
    })?;
    vol.records(sid, 6, &mut |_, _| {
        r.has_dsid = true;
        Ok(())
    })?;
    for (_, v) in &r.xattrs {
        if v.len() >= 2 && le16(v, 0) & 0x1 != 0 {
            bail!("il file ha attributi estesi su stream (es. file compresso): non supportato in scrittura");
        }
    }
    Ok(r)
}

fn find_drec(vol: &Volume, parent: u64, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let want = vol.norm(name);
    let hashed = vol.hashed();
    let mut found = None;
    vol.records(parent, 9, &mut |k, v| {
        if k.len() < if hashed { 12 } else { 10 } {
            return Ok(());
        }
        let (s, l) = if hashed { (12, (le32(k, 8) & 0x3ff) as usize) } else { (10, le16(k, 8) as usize) };
        if k.len() >= s && vol.norm(&cstr(&k[s..(s + l).min(k.len())])) == want {
            found = Some((k.to_vec(), v.to_vec()));
        }
        Ok(())
    })?;
    found.ok_or_else(|| Error::msg(format!("voce di cartella non trovata: {name}")))
}

/// Per ogni extent del file: controlla il record fisico, prepara la sua
/// rimozione e libera i blocchi.
fn release_extents(t: &mut Txn, vsb: &[u8], id: u64, recs: &Recs, pops: &mut Vec<Op>, ops: &mut Vec<Op>) -> Result<()> {
    let bs = t.c.block_size;
    let root = le64(vsb, 144);
    for (k, v) in &recs.extents {
        ops.push(Op::Remove { key: k.clone() });
        let len = le64(v, 0) & 0x00ff_ffff_ffff_ffff;
        let phys = le64(v, 8);
        if phys == 0 {
            continue;
        }
        let blocks = len / bs;
        let tree = Tree { dev: &t.c.dev, root, omap: None, fixed: None, xid: u64::MAX };
        let mut rec: Option<Vec<u8>> = None;
        tree.scan(&|k| (le64(k, 0) & 0x0fff_ffff_ffff_ffff).cmp(&phys), &mut |_, val| {
            rec = Some(val.to_vec());
            Ok(())
        })?;
        let rec = rec.ok_or_else(|| Error::msg(format!("extent fisico {phys} non trovato")))?;
        if rec.len() < 20 || le64(&rec, 0) & 0x0fff_ffff_ffff_ffff != blocks || le64(&rec, 8) != id || le32(&rec, 16) != 1 {
            bail!("extent {phys} condiviso o diverso dal previsto (clone/snapshot): non supportato");
        }
        pops.push(Op::Remove { key: key_hdr(phys, 2).to_le_bytes().to_vec() });
        for b in phys..phys + blocks {
            t.free_old(b)?;
        }
    }
    Ok(())
}

fn split_path(path: &str) -> Result<(Vec<&str>, &str)> {
    let comps: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    match comps.split_last() {
        Some((n, p)) => Ok((p.to_vec(), n)),
        None => bail!("percorso vuoto"),
    }
}

fn parent_inode_val(vol: &Volume, parent: u64) -> Result<Vec<u8>> {
    let mut pv = None;
    vol.records(parent, 3, &mut |_, v| {
        pv = Some(v.to_vec());
        Ok(())
    })?;
    let pv = pv.ok_or_else(|| Error::msg("inode del genitore non trovato"))?;
    if pv.len() < 92 {
        bail!("record dell'inode {parent} troppo corto");
    }
    Ok(pv)
}

/// Controlli e record raccolti prima di cancellare una voce.
struct DelPlan {
    recs: Recs,
    drec_k: Vec<u8>,
    is_dir: bool,
    id: u64,
}

fn plan_delete(vol: &Volume, parent: u64, entry: &crate::volume::DirEntry, path: &str) -> Result<DelPlan> {
    let ino = vol.inode(entry.id)?;
    let is_dir = ino.is_dir();
    if !is_dir && !ino.is_file() {
        bail!("{path}: solo file e cartelle si possono cancellare");
    }
    check_not_immutable(&ino, path)?;
    check_vol_dir_stats(vol, parent, path)?;
    if has_dir_stats(&ino) {
        bail!("{path}: la cartella mantiene le statistiche di cartella (MAINTAIN_DIR_STATS): cancellazione rifiutata");
    }
    if ino.is_file() && ino.nlink > 1 {
        bail!("{path}: ha più hard link, non supportato");
    }
    if ino.is_file() {
        check_stream_exclusive(vol, &ino, path)?;
    }
    if is_dir && !vol.readdir(entry.id)?.is_empty() {
        bail!("{path}: la cartella non è vuota");
    }
    let recs = gather(vol, &ino)?;
    let (drec_k, _) = find_drec(vol, parent, &entry.name)?;
    Ok(DelPlan { recs, drec_k, is_dir, id: entry.id })
}

/// Operazioni che tolgono la voce e tutti i suoi record (il genitore lo
/// aggiorna il chiamante).
fn delete_ops(t: &mut Txn, vsb: &mut [u8], d: &DelPlan, ops: &mut Vec<Op>) -> Result<()> {
    ops.push(Op::Remove { key: d.recs.inode_key.clone() });
    for (k, _) in &d.recs.xattrs {
        ops.push(Op::Remove { key: k.clone() });
    }
    let mut pops = Vec::new();
    release_extents(t, vsb, d.id, &d.recs, &mut pops, ops)?;
    if d.recs.has_dsid {
        ops.push(Op::Remove { key: key_hdr(d.id, 6).to_le_bytes().to_vec() });
    }
    ops.push(Op::Remove { key: d.drec_k.clone() });
    apply_phys(t, vsb, &pops)?;
    let o = if d.is_dir { 192 } else { 184 };
    let n = le64(vsb, o).saturating_sub(1);
    put64(vsb, o, n);
    Ok(())
}

/// Cancella un file o una cartella vuota.
pub fn delete(c: &Container, vol_idx: usize, path: &str) -> Result<()> {
    delete_expect(c, vol_idx, path, None)
}

/// Controlla che la voce trovata sia proprio l'inode atteso (handle aperti
/// da Windows: il percorso può essere cambiato da una rinomina).
fn check_expected(entry_id: u64, expect: Option<u64>, path: &str) -> Result<()> {
    match expect {
        Some(want) if want != entry_id => {
            bail!("{path}: ora è un altro elemento (inode {entry_id}, atteso {want}): scrittura annullata")
        }
        _ => Ok(()),
    }
}

/// Come `delete`; con `expect` cancella solo se la voce è quell'inode.
pub fn delete_expect(c: &Container, vol_idx: usize, path: &str, expect: Option<u64>) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let (parents, name) = split_path(path)?;
    let parent = vol.lookup(&parents.join("/"))?;
    check_not_immutable(&vol.inode(parent)?, "cartella genitore")?;
    let entry = vol.lookup_in(parent, name)?.ok_or_else(|| Error::msg(format!("non trovato: {path}")))?;
    check_expected(entry.id, expect, path)?;
    let plan = plan_delete(&vol, parent, &entry, path)?;
    let mut parent_val = parent_inode_val(&vol, parent)?;
    run_txn(c, &vol, &mut |t, vsb| {
        let now = now_ns();
        let mut ops = Vec::new();
        delete_ops(t, vsb, &plan, &mut ops)?;
        touch_parent(&mut parent_val, -1, now);
        ops.push(Op::Insert { key: key_hdr(parent, 3).to_le_bytes().to_vec(), val: parent_val.clone() });
        Ok(ops)
    })
}

/// Rinomina o sposta `from` in `to` (la destinazione non deve esistere).
pub fn rename(c: &Container, vol_idx: usize, from: &str, to: &str) -> Result<()> {
    rename_opts(c, vol_idx, from, to, false)
}

/// Rinomina o sposta `from` in `to`. Con `replace` un file già presente in
/// `to` viene cancellato nella stessa transazione (mai due transazioni).
pub fn rename_opts(c: &Container, vol_idx: usize, from: &str, to: &str, replace: bool) -> Result<()> {
    rename_opts_expect(c, vol_idx, from, to, replace, None, None)
}

/// Come `rename_opts`; con `expect_from` la voce `from` deve essere
/// quell'inode, con `expect_target` l'eventuale voce in `to` da sostituire
/// deve essere quell'inode (controlli fatti sullo stato appena riaperto).
pub fn rename_opts_expect(
    c: &Container,
    vol_idx: usize,
    from: &str,
    to: &str,
    replace: bool,
    expect_from: Option<u64>,
    expect_target: Option<u64>,
) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let (pa, na) = split_path(from)?;
    let (pb, nb) = split_path(to)?;
    if nb.len() > 255 || nb.contains(['/', '\0']) {
        bail!("nome non valido: {nb}");
    }
    let parent_a = vol.lookup(&pa.join("/"))?;
    let parent_b = vol.lookup(&pb.join("/"))?;
    let pino_b = vol.inode(parent_b)?;
    if !pino_b.is_dir() {
        bail!("la destinazione non è in una cartella");
    }
    check_not_immutable(&vol.inode(parent_a)?, "cartella di origine")?;
    check_not_immutable(&pino_b, "cartella di destinazione")?;
    let entry = vol.lookup_in(parent_a, na)?.ok_or_else(|| Error::msg(format!("non trovato: {from}")))?;
    check_expected(entry.id, expect_from, from)?;
    let ino = vol.inode(entry.id)?;
    check_not_immutable(&ino, from)?;
    check_vol_dir_stats(&vol, parent_a, from)?;
    check_vol_dir_stats(&vol, parent_b, to)?;
    if has_dir_stats(&ino) {
        bail!("{from}: la cartella mantiene le statistiche di cartella (MAINTAIN_DIR_STATS): rinomina rifiutata");
    }
    if !ino.is_dir() && ino.nlink > 1 {
        bail!("{from}: ha più hard link, rinomina non supportata");
    }
    let mut del: Option<DelPlan> = None;
    if let Some(e) = vol.lookup_in(parent_b, nb)? {
        if !(e.id == entry.id && parent_a == parent_b) {
            if e.id == entry.id {
                bail!("esiste già: {to}");
            }
            if !replace {
                bail!("esiste già: {to}");
            }
            check_expected(e.id, expect_target, to)?;
            if !vol.inode(e.id)?.is_file() {
                bail!("{to}: solo un file si può sostituire con una rinomina");
            }
            del = Some(plan_delete(&vol, parent_b, &e, to)?);
        }
    }
    if ino.is_dir() {
        // una cartella non può finire dentro se stessa
        let mut cur = parent_b;
        let mut steps = 0u32;
        while cur != crate::volume::ROOT_DIR_ID && cur != 1 {
            if cur == entry.id {
                bail!("impossibile spostare una cartella dentro se stessa");
            }
            steps += 1;
            if steps > MAX_DEPTH {
                bail!("catena di cartelle troppo lunga o circolare: rinomina rifiutata");
            }
            cur = vol.inode(cur)?.parent;
        }
        if cur == entry.id {
            bail!("impossibile spostare una cartella dentro se stessa");
        }
    }
    let recs_inode = gather_inode_only(&vol, entry.id)?;
    let (drec_k, drec_v) = find_drec(&vol, parent_a, &entry.name)?;
    let mut pva = parent_inode_val(&vol, parent_a)?;
    let mut pvb = if parent_a == parent_b { Vec::new() } else { parent_inode_val(&vol, parent_b)? };
    let nb = nb.to_string();
    let id = entry.id;
    run_txn(c, &vol, &mut |t, vsb| {
        let now = now_ns();
        let mut ops = Vec::new();
        let removed = if let Some(d) = del.as_ref() {
            delete_ops(t, vsb, d, &mut ops)?;
            1
        } else {
            0
        };
        let mut iv = edit_inode(&recs_inode, Some(&nb), None, now, false);
        put64(&mut iv, 0, parent_b);
        ops.push(Op::Remove { key: drec_k.clone() });
        ops.push(Op::Insert { key: drec_key(&vol, parent_b, &nb), val: drec_v.clone() });
        ops.push(Op::Insert { key: key_hdr(id, 3).to_le_bytes().to_vec(), val: iv });
        if parent_a == parent_b {
            touch_parent(&mut pva, -removed, now);
        } else {
            touch_parent(&mut pva, -1, now);
            touch_parent(&mut pvb, 1 - removed, now);
            ops.push(Op::Insert { key: key_hdr(parent_b, 3).to_le_bytes().to_vec(), val: pvb.clone() });
        }
        ops.push(Op::Insert { key: key_hdr(parent_a, 3).to_le_bytes().to_vec(), val: pva.clone() });
        Ok(ops)
    })
}

fn gather_inode_only(vol: &Volume, id: u64) -> Result<Vec<u8>> {
    parent_inode_val(vol, id)
}

/// Sostituisce il contenuto di un file esistente (lo crea se manca).
pub fn write_file(c: &Container, vol_idx: usize, path: &str, data: &[u8]) -> Result<()> {
    write_file_expect(c, vol_idx, path, data, None)
}

/// Tutti i controlli fatti prima di modificare il contenuto di un file
/// esistente (usati anche da winfsp.rs per rifiutare subito una Write).
pub fn check_file_writable(vol: &Volume, ino: &crate::volume::Inode, parent: u64, path: &str) -> Result<()> {
    if !ino.is_file() || ino.nlink > 1 || ino.is_compressed() {
        bail!("{path}: non è un file semplice (cartella, link o file compresso): non supportato");
    }
    check_not_immutable(ino, path)?;
    check_vol_dir_stats(vol, parent, path)?;
    check_stream_exclusive(vol, ino, path)?;
    let mut xattr_on_stream = false;
    vol.records(ino.id, 4, &mut |_, v| {
        if v.len() >= 2 && le16(v, 0) & 0x1 != 0 {
            xattr_on_stream = true;
        }
        Ok(())
    })?;
    if xattr_on_stream {
        bail!("{path}: attributi estesi su stream (es. resource fork): non supportato");
    }
    Ok(())
}

/// Come `write_file`. Con `expect` il file deve esistere ed essere
/// quell'inode: mai creato di nuovo (handle aperti da Windows).
pub fn write_file_expect(c: &Container, vol_idx: usize, path: &str, data: &[u8], expect: Option<u64>) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let (parents, name) = split_path(path)?;
    let parent = vol.lookup(&parents.join("/"))?;
    let Some(entry) = vol.lookup_in(parent, name)? else {
        if expect.is_some() {
            bail!("{path}: il file non esiste più (spostato o cancellato): scrittura annullata");
        }
        return create_file(c, vol_idx, path, data);
    };
    check_expected(entry.id, expect, path)?;
    let ino = vol.inode(entry.id)?;
    check_file_writable(&vol, &ino, parent, path)?;
    let recs = gather(&vol, &ino)?;
    let id = entry.id;
    let bs = c.block_size;
    run_txn(c, &vol, &mut |t, vsb| {
        let now = now_ns();
        let size = data.len() as u64;
        let nblocks = size.div_ceil(bs);
        let mut ops = Vec::new();
        let mut pops = Vec::new();
        release_extents(t, vsb, id, &recs, &mut pops, &mut ops)?;
        alloc_file_data(t, bs, id, 0, data, &mut ops, &mut pops)?;
        if size > 0 && !recs.has_dsid {
            ops.push(Op::Insert { key: key_hdr(id, 6).to_le_bytes().to_vec(), val: 1u32.to_le_bytes().to_vec() });
        }
        if size == 0 && recs.has_dsid {
            ops.push(Op::Remove { key: key_hdr(id, 6).to_le_bytes().to_vec() });
        }
        let stream = if size > 0 { Some((size, nblocks * bs)) } else { None };
        let iv = edit_inode(&recs.inode, None, Some(stream), now, true);
        ops.push(Op::Insert { key: recs.inode_key.clone(), val: iv });
        apply_phys(t, vsb, &pops)?;
        Ok(ops)
    })
}

/// Accoda `data` a un file esistente che su disco è lungo esattamente `offset`
/// (multiplo della dimensione del blocco): una transazione per ogni pezzo,
/// così i file enormi non devono stare in memoria.
pub fn append_file(c: &Container, vol_idx: usize, path: &str, offset: u64, data: &[u8]) -> Result<()> {
    append_file_expect(c, vol_idx, path, offset, data, None)
}

/// Come `append_file`; con `expect` la voce deve essere quell'inode.
pub fn append_file_expect(c: &Container, vol_idx: usize, path: &str, offset: u64, data: &[u8], expect: Option<u64>) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let bs = c.block_size;
    if offset % bs != 0 {
        bail!("append: l'offset {offset} non è allineato al blocco");
    }
    let (parents, name) = split_path(path)?;
    let parent = vol.lookup(&parents.join("/"))?;
    let entry = vol.lookup_in(parent, name)?.ok_or_else(|| Error::msg(format!("non trovato: {path}")))?;
    check_expected(entry.id, expect, path)?;
    let ino = vol.inode(entry.id)?;
    check_file_writable(&vol, &ino, parent, path)?;
    let disk_size = vol.file_size(&ino).unwrap_or(ino.size);
    if disk_size != offset {
        bail!("append: il file su disco è lungo {disk_size}, atteso {offset}");
    }
    let id = entry.id;
    let inode_val = parent_inode_val(&vol, id)?;
    let mut has_dsid = false;
    vol.records(ino.private_id, 6, &mut |_, _| {
        has_dsid = true;
        Ok(())
    })?;
    run_txn(c, &vol, &mut |t, vsb| {
        let now = now_ns();
        let size = offset + data.len() as u64;
        let mut ops = Vec::new();
        let mut pops = Vec::new();
        alloc_file_data(t, bs, id, offset, data, &mut ops, &mut pops)?;
        if !has_dsid {
            ops.push(Op::Insert { key: key_hdr(id, 6).to_le_bytes().to_vec(), val: 1u32.to_le_bytes().to_vec() });
        }
        let iv = edit_inode(&inode_val, None, Some(Some((size, size.div_ceil(bs) * bs))), now, true);
        ops.push(Op::Insert { key: key_hdr(id, 3).to_le_bytes().to_vec(), val: iv });
        apply_phys(t, vsb, &pops)?;
        Ok(ops)
    })
}

fn big_content(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

/// Prova di carico: molti file piccoli in una cartella (split dei nodi), un
/// file grande su più zone dello spazio, poi cancellazioni, rinomine e
/// sovrascritture, infine verifica del contenuto. Ogni operazione è una
/// transazione a sé, con il container riaperto.
pub fn stress(reopen: &dyn Fn() -> Result<Container>, vol_idx: usize, n: usize, big_mb: usize, root: &str) -> Result<()> {
    use std::collections::BTreeMap;
    let t0 = std::time::Instant::now();
    let small = |i: usize, gen: usize| -> Vec<u8> {
        let len = 20 + (i * 37) % 3000 + gen * 5000;
        (0..len).map(|j| ((i + j * (gen + 1)) % 251) as u8).collect()
    };
    let name = |i: usize| format!("file-{i:05}-nome-lungo-per-riempire-i-nodi-del-file-system.txt");
    let mut expect: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    mkdir(&reopen()?, vol_idx, root)?;
    for i in 0..n {
        create_file(&reopen()?, vol_idx, &format!("{root}/{}", name(i)), &small(i, 0))?;
        expect.insert(name(i), small(i, 0));
        if i % 100 == 99 {
            println!("[{:?}] creati {} file", t0.elapsed(), i + 1);
        }
    }
    if big_mb > 0 {
        let big = big_content(big_mb << 20);
        create_file(&reopen()?, vol_idx, &format!("{root}/grande.bin"), &big)?;
        println!("[{:?}] creato grande.bin ({big_mb} MB)", t0.elapsed());
    }
    for i in 0..n {
        let p = format!("{root}/{}", name(i));
        if i % 3 == 0 {
            delete(&reopen()?, vol_idx, &p)?;
            expect.remove(&name(i));
        } else if i % 5 == 0 {
            let nn = format!("{}-r", name(i));
            rename(&reopen()?, vol_idx, &p, &format!("{root}/{nn}"))?;
            let d = expect.remove(&name(i)).unwrap();
            expect.insert(nn, d);
        } else if i % 7 == 0 {
            write_file(&reopen()?, vol_idx, &p, &small(i, 1))?;
            expect.insert(name(i), small(i, 1));
        }
        if i % 100 == 99 {
            println!("[{:?}] modificati fino a {}", t0.elapsed(), i + 1);
        }
    }
    // verifica
    let c = reopen()?;
    let vol = c.volume(vol_idx)?;
    let dir = vol.lookup(root)?;
    let entries = vol.readdir(dir)?;
    let mut seen = 0usize;
    let mut bad = 0usize;
    for e in &entries {
        let ino = vol.inode(e.id)?;
        let data = vol.read_stream_all(ino.private_id, ino.size)?;
        if e.name == "grande.bin" {
            if data != big_content(big_mb << 20) {
                bad += 1;
                println!("ERRORE: grande.bin diverso");
            }
            continue;
        }
        match expect.get(&e.name) {
            Some(want) if *want == data => seen += 1,
            Some(_) => {
                bad += 1;
                println!("ERRORE: contenuto diverso in {}", e.name);
            }
            None => {
                bad += 1;
                println!("ERRORE: voce inattesa {}", e.name);
            }
        }
    }
    let expected = expect.len();
    println!(
        "verifica: {seen}/{expected} file piccoli corretti, {} voci in cartella, errori {bad}, tempo totale {:?}",
        entries.len(),
        t0.elapsed()
    );
    if seen != expected || bad != 0 {
        bail!("la verifica del contenuto è fallita");
    }
    Ok(())
}

// ------------------------------------------------------------ xattr

/// XATTR_DATA_EMBEDDED: il valore sta dentro il record.
const XATTR_DATA_EMBEDDED: u16 = 0x2;
/// XATTR_MAX_EMBEDDED_SIZE della specifica: oltre, APFS usa uno stream.
pub const XATTR_MAX_EMBEDDED: usize = 3804;

/// Chiave j_xattr_key_t: intestazione (oid, tipo 4), lunghezza del nome
/// compreso il NUL, nome terminato da NUL.
fn xattr_key(id: u64, name: &str) -> Vec<u8> {
    let mut k = key_hdr(id, 4).to_le_bytes().to_vec();
    k.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    k.extend_from_slice(name.as_bytes());
    k.push(0);
    k
}

/// Valore j_xattr_val_t con i dati incorporati.
fn xattr_val(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len());
    v.extend_from_slice(&XATTR_DATA_EMBEDDED.to_le_bytes());
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// Il nome è ammesso per un xattr scritto da noi? Solo il nostro spazio di
/// nomi: mai attributi di sistema di Apple.
fn check_xattr_name(name: &str) -> Result<()> {
    if !name.starts_with("com.apfsread.") || name.len() > 127 || name.contains('\0') {
        bail!("nome di attributo esteso non ammesso: {name}");
    }
    Ok(())
}

/// Scrive (o sostituisce) l'attributo esteso `name`, incorporato nel record,
/// sull'inode `id`. Rifiuta: valori oltre `max_len` (e oltre il limite di
/// APFS per i dati incorporati), elementi bloccati dal Mac, file clonati o
/// con hard link, link simbolici, un attributo esistente salvato come stream.
/// Se il valore è già quello, non scrive nulla.
pub fn set_xattr(c: &Container, vol_idx: usize, id: u64, name: &str, value: &[u8], max_len: usize) -> Result<()> {
    check_xattr_name(name)?;
    if value.len() > max_len.min(XATTR_MAX_EMBEDDED) {
        bail!("attributo {name} di {} byte: troppo grande (massimo {})", value.len(), max_len.min(XATTR_MAX_EMBEDDED));
    }
    let vol = c.volume(vol_idx)?;
    let ino = vol.inode(id)?;
    let what = format!("inode {id}");
    if !ino.is_file() && !ino.is_dir() {
        bail!("{what}: solo file e cartelle possono avere i nostri attributi");
    }
    check_not_immutable(&ino, &what)?;
    if ino.is_file() {
        if ino.nlink > 1 {
            bail!("{what}: ha più hard link: attributo non scritto");
        }
        check_stream_exclusive(&vol, &ino, &what)?;
    }
    let key = xattr_key(id, name);
    let val = xattr_val(value);
    let mut existing: Option<Vec<u8>> = None;
    vol.records(id, 4, &mut |k, v| {
        if k.len() >= 10 && k[10..] == key[10..] {
            existing = Some(v.to_vec());
        }
        Ok(())
    })?;
    if let Some(old) = &existing {
        if old.len() < 4 || le16(old, 0) & XATTR_DATA_EMBEDDED == 0 {
            bail!("{what}: l'attributo {name} esiste già in un formato non incorporato: non lo tocco");
        }
        if *old == val {
            return Ok(());
        }
    }
    run_txn(c, &vol, &mut |_t, _vsb| Ok(vec![Op::Insert { key: key.clone(), val: val.clone() }]))
}

pub fn mkdir(c: &Container, vol_idx: usize, path: &str) -> Result<()> {
    let vol = c.volume(vol_idx)?;
    let comps: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let Some((name, parents)) = comps.split_last() else { bail!("mkdir: percorso vuoto") };
    if name.len() > 255 || name.contains(['/', '\0']) {
        bail!("nome non valido: {name}");
    }
    let parent = vol.lookup(&parents.join("/"))?;
    let pino = vol.inode(parent)?;
    if !pino.is_dir() {
        bail!("{} non è una cartella", parents.join("/"));
    }
    check_not_immutable(&pino, "cartella genitore")?;
    check_vol_dir_stats(&vol, parent, path)?;
    if vol.lookup_in(parent, name)?.is_some() {
        bail!("esiste già: {path}");
    }
    let mut parent_val: Option<Vec<u8>> = None;
    vol.records(parent, 3, &mut |_, v| {
        parent_val = Some(v.to_vec());
        Ok(())
    })?;
    let mut parent_val = parent_val.ok_or_else(|| Error::msg("inode del genitore non trovato"))?;
    if parent_val.len() < 92 {
        bail!("record dell'inode {parent} troppo corto");
    }
    let name = name.to_string();
    run_txn(c, &vol, &mut |_t, vsb| {
        let now = now_ns();
        let id = le64(vsb, 176);
        put64(vsb, 176, id + 1);
        let nd = le64(vsb, 192) + 1;
        put64(vsb, 192, nd);
        // genitore: un figlio in più
        let n = le32(&parent_val, 56);
        put32(&mut parent_val, 56, n + 1);
        put64(&mut parent_val, 24, now);
        put64(&mut parent_val, 32, now);
        let wg = le32(&parent_val, 64);
        put32(&mut parent_val, 64, wg + 1);
        let mut drec_val = vec![0u8; 18];
        put64(&mut drec_val, 0, id);
        put64(&mut drec_val, 8, now);
        drec_val[16..18].copy_from_slice(&4u16.to_le_bytes());
        Ok(vec![
            Op::Insert { key: key_hdr(id, 3).to_le_bytes().to_vec(), val: dir_inode_value(parent, id, &name, now) },
            Op::Insert { key: drec_key(&vol, parent, &name), val: drec_val },
            Op::Insert { key: key_hdr(parent, 3).to_le_bytes().to_vec(), val: parent_val.clone() },
        ])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::Inode;

    #[test]
    fn flag_bsd_bloccanti() {
        for f in [0x2u32, 0x4, 0x2_0000, 0x4_0000] {
            let ino = Inode { bsd_flags: f, ..Default::default() };
            assert!(check_not_immutable(&ino, "x").is_err(), "flag {f:#x}");
        }
        let ino = Inode { bsd_flags: 0x20 | 0x8000, ..Default::default() };
        assert!(check_not_immutable(&ino, "x").is_ok());
    }

    #[test]
    fn statistiche_di_cartella_rifiutate() {
        use std::collections::HashMap;
        // radice 2 -> A 20 -> B 21 -> C 22; anello 30 <-> 31
        let mut m: HashMap<u64, Inode> = HashMap::new();
        let dir = |id, parent, fl| Inode { id, parent, internal_flags: fl, mode: 0o040755, ..Default::default() };
        m.insert(2, dir(2, 1, 0x8000));
        m.insert(20, dir(20, 2, 0x8000));
        m.insert(21, dir(21, 20, 0x8000));
        m.insert(22, dir(22, 21, 0x8000));
        m.insert(30, dir(30, 31, 0));
        m.insert(31, dir(31, 30, 0));
        let get = |m: &HashMap<u64, Inode>| {
            let m = m.clone();
            move |id: u64| m.get(&id).cloned().ok_or_else(|| Error::msg("manca"))
        };
        let f = get(&m);
        for d in [2, 20, 21, 22] {
            assert!(check_no_dir_stats(&f, d, "x").is_ok(), "{d}");
        }
        assert!(check_no_dir_stats(&f, 30, "x").is_err(), "anello");
        assert!(check_no_dir_stats(&f, 99, "x").is_err(), "inode mancante");

        // flag su un antenato: rifiutato tutto il sottoalbero, non i fratelli
        m.get_mut(&20).unwrap().internal_flags |= INODE_MAINTAIN_DIR_STATS;
        let f = get(&m);
        for d in [20, 21, 22] {
            assert!(check_no_dir_stats(&f, d, "x").is_err(), "{d}");
        }
        assert!(check_no_dir_stats(&f, 2, "x").is_ok());

        // solo l'xfield DIR_STATS_KEY, senza flag: rifiutato lo stesso
        m.get_mut(&20).unwrap().internal_flags = 0x8000;
        m.get_mut(&21).unwrap().dir_stats_xf = true;
        let f = get(&m);
        assert!(check_no_dir_stats(&f, 22, "x").is_err());
        assert!(check_no_dir_stats(&f, 20, "x").is_ok());
    }

    #[test]
    fn inode_atteso() {
        assert!(check_expected(5, None, "x").is_ok());
        assert!(check_expected(5, Some(5), "x").is_ok());
        assert!(check_expected(6, Some(5), "x").is_err());
    }

    #[test]
    fn chiave_e_valore_xattr() {
        use crate::wtree::{cmp_keys, KeyKind};
        let k = xattr_key(40, "com.apfsread.meta");
        assert_eq!(le64(&k, 0), (4u64 << 60) | 40);
        assert_eq!(le16(&k, 8) as usize, "com.apfsread.meta".len() + 1);
        assert_eq!(&k[10..], b"com.apfsread.meta\0");
        // ordinamento: dopo l'inode (tipo 3) e prima degli extent (tipo 8)
        // dello stesso oggetto; tra xattr per nome.
        let fs = KeyKind::Fs { hashed: true };
        let ino = key_hdr(40, 3).to_le_bytes().to_vec();
        let ext = [key_hdr(40, 8).to_le_bytes().to_vec(), 0u64.to_le_bytes().to_vec()].concat();
        let apple = xattr_key(40, "com.apple.quarantine");
        assert_eq!(cmp_keys(fs, &ino, &k), std::cmp::Ordering::Less);
        assert_eq!(cmp_keys(fs, &k, &ext), std::cmp::Ordering::Less);
        assert_eq!(cmp_keys(fs, &k, &apple), std::cmp::Ordering::Less); // "apf" < "app"
        assert_eq!(cmp_keys(fs, &k, &xattr_key(40, "com.apfsread.meta")), std::cmp::Ordering::Equal);
        assert_eq!(cmp_keys(fs, &k, &xattr_key(41, "com.apfsread.meta")), std::cmp::Ordering::Less);

        let v = xattr_val(b"abc");
        assert_eq!(le16(&v, 0), XATTR_DATA_EMBEDDED);
        assert_eq!(le16(&v, 2), 3);
        assert_eq!(&v[4..], b"abc");

        assert!(check_xattr_name("com.apfsread.meta").is_ok());
        assert!(check_xattr_name("com.apple.quarantine").is_err());
        assert!(check_xattr_name("com.apple.fs.symlink").is_err());
        assert!(check_xattr_name("com.apfsread.\0x").is_err());
    }

    #[test]
    fn mutex_della_transazione() {
        let u = [0x5Au8; 16];
        let a = TxnLock::acquire(&u).unwrap();
        // stesso thread: il mutex di Windows è rientrante
        let b = TxnLock::acquire(&u).unwrap();
        drop(b);
        drop(a);
        // da un altro thread si ottiene dopo il rilascio
        std::thread::spawn(move || TxnLock::acquire(&u).map(|_| ()).unwrap()).join().unwrap();
    }

    #[test]
    fn uuid_e_inode_scritti() {
        assert!(parse_uuid("00112233-4455-6677-8899-aabbccddeeff").is_ok());
        assert!(parse_uuid("0011").is_err());
        // i file creati da noi hanno private_id == id e nessun flag di clone
        let v = file_inode_value(2, 40, "a.txt", 1, 10, 4096);
        assert_eq!(le64(&v, 8), 40);
        assert_eq!(le64(&v, 48) & (INODE_WAS_CLONED | INODE_WAS_EVER_CLONED), 0);
    }
}
