//! Gestore dello spazio libero APFS (spaceman): allocazione di blocchi e
//! aggiornamento di bitmap e chunk-info.
//!
//! Layout usato (verificato su dati reali):
//! - spaceman: block_size@32, blocks_per_chunk@36, chunks_per_cib@40,
//!   cibs_per_cab@44; sm_dev[0]@48: block_count@+0, chunk_count@+8,
//!   cib_count@+16, cab_count@+20, free_count@+24, addr_offset@+32.
//! - CIB: intestazione 32 byte, cib_index@32, count@36, chunk_info da 32
//!   byte @40 (xid, addr, block_count, free_count, bitmap_addr).
//! - Bitmap: bit grezzi, LSB-first, 1 = in uso.
//!
//! Scrittura dello stato (C2). Due modi, scelti da `prepare_commit`:
//! - copy-on-write (predefinito quando possibile): ogni bitmap di zona e
//!   ogni CIB modificati vanno in blocchi NUOVI del pool interno; i vecchi
//!   si segnano liberi nella nuova versione della bitmap del pool (che a sua
//!   volta va in un nuovo slot dell'anello). Tutto si scrive prima del
//!   superblock e nessun blocco usato dal checkpoint corrente viene
//!   sovrascritto: se la scrittura si interrompe, il vecchio checkpoint resta
//!   intatto e coerente. Dopo il superblock non si scrive più nulla.
//! - sul posto (ripiego: niente pool interno, blocchi fuori dal pool, pool
//!   quasi pieno, o APFSREAD_SPACEMAN_INPLACE): bitmap e CIB riscritti nello
//!   stesso blocco; fase A (solo allocazioni) prima del superblock, fase B
//!   (stato finale) dopo.
#![allow(dead_code)]

use crate::bail;
use crate::device::Device;
use crate::error::Result;
use crate::obj::{checksum_ok, fletcher64, le32, le64};
use std::collections::{BTreeSet, HashMap, HashSet};

const SM_DEV0: usize = 48;
const CIB_HDR: usize = 40;
const CI_SIZE: usize = 32;
const OT_CIB: u32 = 0x07;

#[derive(Clone)]
struct Chunk {
    addr: u64,
    block_count: u32,
    /// Liberi nello stato "solo allocazioni" (aggiornato da alloc).
    free: u32,
    bitmap_addr: u64,
}

pub struct Space {
    sm: Vec<u8>,
    bpc: u32,
    cpc: usize,
    cib_addrs: Vec<u64>,
    /// Copia grezza di ogni CIB letto dal disco.
    cibs: Vec<Vec<u8>>,
    chunks: Vec<Chunk>,
    /// Bitmap caricati (lazy): disco + allocazioni di questa transazione.
    /// Le liberazioni NON sono applicate qui.
    bitmaps: HashMap<usize, Vec<u8>>,
    allocated: Vec<u64>,
    activated: Vec<u64>,
    freed: Vec<u64>,
    alloc_set: HashSet<u64>,
    freed_set: HashSet<u64>,
    alloc_chunks: BTreeSet<usize>,
    free_chunks: BTreeSet<usize>,
    cursor_chunk: usize,
    cursor_bit: usize,
    free_total: u64,
    pool: Option<Pool>,
    /// `prepare_commit` già eseguito (indirizzi definitivi decisi).
    prepared: bool,
    /// Copy-on-write di bitmap e CIB (vedi l'intestazione del modulo).
    cow: bool,
    /// Indirizzi in uso nel checkpoint corrente (CIB, bitmap delle zone,
    /// slot della bitmap del pool): in modo copy-on-write non si scrivono mai.
    old_addrs: HashSet<u64>,
}

/// Pool interno dello spaceman: contiene i blocchi di bitmap delle zone e i
/// CIB. La sua bitmap vive in un anello di slot (versioni successive).
struct Pool {
    ip_base: u64,
    ip_count: u64,
    bm_base: u64,
    slot0: u16,
    head0: u16,
    tail0: u16,
    next0: Vec<u16>,
    off_xid: usize,
    off_slot: usize,
    off_next: usize,
    /// Bitmap del pool: stato caricato + blocchi presi in questa transazione.
    /// I blocchi liberati (`freed`) restano segnati qui fino alla fine, così
    /// non vengono riusati nella stessa transazione.
    bits: Vec<u8>,
    dirty: bool,
    /// Blocchi del pool presi in questa transazione.
    new_blocks: HashSet<u64>,
    /// Blocchi del pool da segnare liberi nella nuova versione della bitmap.
    freed: Vec<u64>,
}

impl Pool {
    fn contains(&self, paddr: u64) -> bool {
        paddr >= self.ip_base && paddr - self.ip_base < self.ip_count && ((paddr - self.ip_base) as usize) / 8 < self.bits.len()
    }

    fn limit(&self) -> usize {
        (self.ip_count as usize).min(self.bits.len() * 8)
    }

    fn free_count(&self) -> usize {
        (0..self.limit()).filter(|&i| !bit(&self.bits, i)).count()
    }

    /// Prende un blocco libero del pool (mai uno liberato in questa transazione).
    fn alloc(&mut self) -> Result<u64> {
        let Some(i) = (0..self.limit()).find(|&i| !bit(&self.bits, i)) else {
            bail!("pool interno esaurito");
        };
        self.bits[i / 8] |= 1 << (i % 8);
        self.dirty = true;
        let b = self.ip_base + i as u64;
        self.new_blocks.insert(b);
        Ok(b)
    }

    /// Bitmap del pool da scrivere: con le liberazioni applicate.
    fn final_bits(&self) -> Vec<u8> {
        let mut b = self.bits.clone();
        for &p in &self.freed {
            let i = (p - self.ip_base) as usize;
            b[i / 8] &= !(1 << (i % 8));
        }
        b
    }
}

const SM_IP_HEAD: usize = 320;

fn seal(b: &mut [u8]) {
    let c = fletcher64(b);
    b[0..8].copy_from_slice(&c.to_le_bytes());
}

fn bit(bm: &[u8], i: usize) -> bool {
    bm[i / 8] >> (i % 8) & 1 == 1
}

fn count_free(bm: &[u8], n: usize) -> u32 {
    (0..n).filter(|&i| !bit(bm, i)).count() as u32
}

impl Space {
    pub fn load(dev: &Device, sm_block: &[u8]) -> Result<Space> {
        if sm_block.len() < 128 {
            bail!("blocco spaceman troppo corto");
        }
        let bpc = le32(sm_block, 36);
        let cpc = le32(sm_block, 40) as usize;
        if bpc == 0 || cpc == 0 {
            bail!("spaceman non valido: blocks_per_chunk o chunks_per_cib nulli");
        }
        let chunk_count = le64(sm_block, SM_DEV0 + 8) as usize;
        let cib_count = le32(sm_block, SM_DEV0 + 16) as usize;
        let cab_count = le32(sm_block, SM_DEV0 + 20);
        if cab_count > 0 {
            bail!("CAB non supportati");
        }
        let free_total = le64(sm_block, SM_DEV0 + 24);
        let off = le32(sm_block, SM_DEV0 + 32) as usize;
        if off + cib_count * 8 > sm_block.len() {
            bail!("spaceman: array degli indirizzi dei CIB fuori dal blocco");
        }
        let cib_addrs: Vec<u64> = (0..cib_count).map(|i| le64(sm_block, off + i * 8)).collect();
        let mut cibs = Vec::new();
        let mut chunks = Vec::new();
        for (i, &pa) in cib_addrs.iter().enumerate() {
            let b = dev.block(pa)?;
            if !checksum_ok(&b) {
                bail!("CIB {i} (blocco {pa}): checksum errato");
            }
            if le32(&b, 24) & 0xffff != OT_CIB {
                bail!("blocco {pa}: non è un CIB");
            }
            if le32(&b, 32) as usize != i {
                bail!("CIB {i}: indice {} inatteso", le32(&b, 32));
            }
            let n = le32(&b, 36) as usize;
            if CIB_HDR + n * CI_SIZE > b.len() {
                bail!("CIB {i}: troppe chunk-info");
            }
            for j in 0..n {
                let o = CIB_HDR + j * CI_SIZE;
                chunks.push(Chunk {
                    addr: le64(&b, o + 8),
                    block_count: le32(&b, o + 16),
                    free: le32(&b, o + 20),
                    bitmap_addr: le64(&b, o + 24),
                });
            }
            cibs.push(b.as_ref().clone());
        }
        if chunks.len() != chunk_count {
            bail!("spaceman: {} chunk-info trovate, attese {chunk_count}", chunks.len());
        }
        let pool = Self::load_pool(dev, sm_block);
        Self::check_bitmaps(&chunks, pool.as_ref())?;
        let mut old_addrs: HashSet<u64> = cib_addrs.iter().copied().collect();
        old_addrs.extend(chunks.iter().map(|c| c.bitmap_addr).filter(|&a| a != 0));
        if let Some(p) = pool.as_ref() {
            old_addrs.insert(p.bm_base + p.slot0 as u64);
        }
        Ok(Space {
            prepared: false,
            cow: false,
            old_addrs,
            sm: sm_block.to_vec(),
            bpc,
            cpc,
            cib_addrs,
            cibs,
            chunks,
            bitmaps: HashMap::new(),
            allocated: vec![],
            activated: vec![],
            freed: vec![],
            alloc_set: HashSet::new(),
            freed_set: HashSet::new(),
            alloc_chunks: BTreeSet::new(),
            free_chunks: BTreeSet::new(),
            cursor_chunk: 0,
            cursor_bit: 0,
            free_total,
            pool,
        })
    }

    /// Coerenza tra le zone e il pool interno. Se una scrittura si è
    /// interrotta dopo aver attivato una zona (CIB aggiornato) ma prima del
    /// superblock, il blocco bitmap della zona può risultare libero nel pool:
    /// riusarlo distruggerebbe la bitmap. In quel caso si rifiuta di scrivere.
    fn check_bitmaps(chunks: &[Chunk], pool: Option<&Pool>) -> Result<()> {
        let mut seen = HashSet::new();
        for (k, c) in chunks.iter().enumerate() {
            if c.bitmap_addr == 0 {
                continue;
            }
            if !seen.insert(c.bitmap_addr) {
                bail!("spaceman incoerente: due zone usano la stessa bitmap (blocco {}): scrittura rifiutata", c.bitmap_addr);
            }
            if let Some(p) = pool {
                if c.bitmap_addr >= p.ip_base && c.bitmap_addr < p.ip_base + p.ip_count {
                    let i = (c.bitmap_addr - p.ip_base) as usize;
                    if i / 8 >= p.bits.len() || !bit(&p.bits, i) {
                        bail!(
                            "spaceman incoerente: la bitmap della zona {k} (blocco {}) risulta libera nel pool interno (scrittura interrotta?): scrittura rifiutata",
                            c.bitmap_addr
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn load_pool(dev: &Device, sm: &[u8]) -> Option<Pool> {
        if sm.len() < SM_IP_HEAD + 24 {
            return None;
        }
        let (ip_count, bm_size, bm_cnt) = (le64(sm, 152), le32(sm, 160) as usize, le32(sm, 164) as usize);
        let (bm_base, ip_base) = (le64(sm, 168), le64(sm, 176));
        let head = u16::from_le_bytes([sm[SM_IP_HEAD], sm[SM_IP_HEAD + 1]]);
        let tail = u16::from_le_bytes([sm[SM_IP_HEAD + 2], sm[SM_IP_HEAD + 3]]);
        let (off_xid, off_slot, off_next) =
            (le32(sm, 324) as usize, le32(sm, 328) as usize, le32(sm, 332) as usize);
        if bm_size != 1 || bm_cnt < 2 || bm_cnt > 0xfffe || ip_count == 0 || ip_base == 0 {
            return None;
        }
        if off_xid + 8 > sm.len() || off_slot + 2 > sm.len() || off_next + bm_cnt * 2 > sm.len() {
            return None;
        }
        let slot0 = u16::from_le_bytes([sm[off_slot], sm[off_slot + 1]]);
        let next0: Vec<u16> = (0..bm_cnt).map(|i| u16::from_le_bytes([sm[off_next + i * 2], sm[off_next + i * 2 + 1]])).collect();
        if slot0 as usize >= bm_cnt || head as usize >= bm_cnt || tail as usize >= bm_cnt {
            return None;
        }
        let bits = dev.block(bm_base + slot0 as u64).ok()?.as_ref().clone();
        Some(Pool {
            ip_base,
            ip_count,
            bm_base,
            slot0,
            head0: head,
            tail0: tail,
            next0,
            off_xid,
            off_slot,
            off_next,
            bits,
            dirty: false,
            new_blocks: HashSet::new(),
            freed: Vec::new(),
        })
    }

    /// Nuovo stato dell'anello dopo aver riscritto la bitmap del pool:
    /// (nuovo slot, head, tail, tabella next).
    fn pool_plan(p: &Pool) -> (u16, u16, u16, Vec<u16>) {
        let mut next = p.next0.clone();
        next[p.tail0 as usize] = p.slot0;
        // Lo slot corrente diventa la nuova coda della lista libera.
        next[p.slot0 as usize] = 0xFFFF;
        let tail = p.slot0;
        let new = p.head0;
        let head = next[new as usize];
        next[new as usize] = 0xFFFF;
        (new, head, tail, next)
    }

    fn load_bitmap(&mut self, dev: &Device, k: usize) -> Result<()> {
        if self.bitmaps.contains_key(&k) {
            return Ok(());
        }
        let pa = self.chunks[k].bitmap_addr;
        if pa == 0 {
            bail!("chunk {k} senza bitmap");
        }
        let b = dev.block(pa)?;
        let need = (self.chunks[k].block_count as usize).div_ceil(8);
        if b.len() < need {
            bail!("bitmap del chunk {k} troppo corto");
        }
        // Il conteggio reale dei bit fa fede sul valore memorizzato.
        self.chunks[k].free = count_free(&b, self.chunks[k].block_count as usize);
        self.bitmaps.insert(k, b.as_ref().clone());
        Ok(())
    }

    fn chunk_of(&self, paddr: u64) -> Option<usize> {
        let guess = (paddr / self.bpc as u64) as usize;
        let inside = |c: &Chunk| paddr >= c.addr && paddr < c.addr + c.block_count as u64;
        if self.chunks.get(guess).is_some_and(inside) {
            return Some(guess);
        }
        self.chunks.iter().position(inside)
    }

    /// Blocchi usati come bitmap di zone attivate in questa transazione
    /// (appartengono al container, non al volume).
    pub fn activated_this_txn(&self) -> &[u64] {
        &self.activated
    }

    /// Attiva la prossima zona senza bitmap: le assegna un blocco bitmap
    /// azzerato (tutta libera) preso da una zona già attiva.
    fn activate_chunk(&mut self, _dev: &Device) -> Result<bool> {
        let n = self.chunks.len();
        let Some(k) = (0..n)
            .map(|s| (self.cursor_chunk + s) % n)
            .find(|&k| self.chunks[k].bitmap_addr == 0 && self.chunks[k].block_count > 0)
        else {
            return Ok(false);
        };
        let bm_len = le32(&self.sm, 32) as usize;
        let bm = vec![0u8; bm_len];
        // La bitmap della zona va nel pool interno (non nelle zone normali).
        let Some(pool) = self.pool.as_mut() else {
            bail!("nessun blocco libero e pool interno non disponibile");
        };
        let b = pool.alloc()?;
        let free = self.chunks[k].block_count;
        self.chunks[k].bitmap_addr = b;
        self.chunks[k].free = free;
        self.bitmaps.insert(k, bm);
        self.alloc_chunks.insert(k);
        self.activated.push(b);
        Ok(true)
    }

    fn check_not_prepared(&self) -> Result<()> {
        if self.prepared {
            bail!("spaceman: modifica dopo prepare_commit: errore interno");
        }
        Ok(())
    }

    pub fn alloc(&mut self, dev: &Device) -> Result<u64> {
        self.check_not_prepared()?;
        match self.alloc_existing(dev) {
            Ok(p) => Ok(p),
            Err(e) => {
                if self.activate_chunk(dev)? {
                    self.alloc_existing(dev)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn alloc_existing(&mut self, dev: &Device) -> Result<u64> {
        let n = self.chunks.len();
        for step in 0..n {
            let k = (self.cursor_chunk + step) % n;
            if self.chunks[k].bitmap_addr == 0 || self.chunks[k].free == 0 {
                continue;
            }
            self.load_bitmap(dev, k)?;
            if self.chunks[k].free == 0 {
                continue;
            }
            let bc = self.chunks[k].block_count as usize;
            let start = if step == 0 && k == self.cursor_chunk { self.cursor_bit.min(bc) } else { 0 };
            let bm = self.bitmaps.get_mut(&k).unwrap();
            let found = (start..bc).chain(0..start).find(|&i| !bit(bm, i));
            if let Some(i) = found {
                bm[i / 8] |= 1 << (i % 8);
                self.chunks[k].free -= 1;
                let pa = self.chunks[k].addr + i as u64;
                self.allocated.push(pa);
                self.alloc_set.insert(pa);
                self.alloc_chunks.insert(k);
                self.free_total = self.free_total.saturating_sub(1);
                self.cursor_chunk = k;
                self.cursor_bit = i + 1;
                return Ok(pa);
            }
        }
        bail!("nessun blocco libero in chunk con bitmap");
    }

    /// Alloca fino a `want` blocchi consecutivi (almeno 1, dentro un chunk con
    /// bitmap). Restituisce (primo blocco, quanti blocchi): può essere meno di
    /// `want` se non c'è una striscia libera abbastanza lunga.
    pub fn alloc_run(&mut self, dev: &Device, want: u64) -> Result<(u64, u64)> {
        self.check_not_prepared()?;
        let n = self.chunks.len();
        let mut best: Option<(usize, usize, usize)> = None; // (chunk, bit iniziale, lunghezza)
        'outer: for step in 0..n {
            let k = (self.cursor_chunk + step) % n;
            if self.chunks[k].bitmap_addr == 0 || self.chunks[k].free == 0 {
                continue;
            }
            self.load_bitmap(dev, k)?;
            if self.chunks[k].free == 0 {
                continue;
            }
            let bc = self.chunks[k].block_count as usize;
            let bm = &self.bitmaps[&k];
            let mut i = 0;
            while i < bc {
                if bit(bm, i) {
                    i += 1;
                    continue;
                }
                let s = i;
                while i < bc && !bit(bm, i) && ((i - s) as u64) < want {
                    i += 1;
                }
                let len = i - s;
                if best.map_or(true, |b| len > b.2) {
                    best = Some((k, s, len));
                }
                if len as u64 >= want {
                    break 'outer;
                }
            }
        }
        let Some((k, s, len)) = best else {
            if self.activate_chunk(dev)? {
                return self.alloc_run(dev, want);
            }
            bail!("nessun blocco libero in chunk con bitmap");
        };
        let base = self.chunks[k].addr;
        let bm = self.bitmaps.get_mut(&k).unwrap();
        for i in s..s + len {
            bm[i / 8] |= 1 << (i % 8);
            let pa = base + i as u64;
            self.allocated.push(pa);
            self.alloc_set.insert(pa);
        }
        self.chunks[k].free -= len as u32;
        self.alloc_chunks.insert(k);
        self.free_total = self.free_total.saturating_sub(len as u64);
        self.cursor_chunk = k;
        self.cursor_bit = s + len;
        Ok((base + s as u64, len as u64))
    }

    /// Restituisce un blocco allocato in questa stessa transazione (nodo nuovo
    /// poi svuotato): torna libero subito, come se non fosse mai stato preso.
    pub fn unalloc(&mut self, paddr: u64) {
        if self.prepared || !self.alloc_set.remove(&paddr) {
            return;
        }
        let Some(k) = self.chunk_of(paddr) else { return };
        let i = (paddr - self.chunks[k].addr) as usize;
        if let Some(bm) = self.bitmaps.get_mut(&k) {
            bm[i / 8] &= !(1 << (i % 8));
        }
        self.allocated.retain(|&p| p != paddr);
        self.chunks[k].free += 1;
        self.free_total += 1;
    }
    pub fn free(&mut self, dev: &Device, paddr: u64) -> Result<()> {
        self.check_not_prepared()?;
        let Some(k) = self.chunk_of(paddr) else {
            bail!("blocco {paddr} fuori da ogni chunk");
        };
        if self.chunks[k].bitmap_addr == 0 {
            bail!("blocco {paddr}: il chunk {k} non ha bitmap");
        }
        if self.alloc_set.contains(&paddr) {
            bail!("blocco {paddr} allocato in questa transazione: non si può liberare");
        }
        if self.freed_set.contains(&paddr) {
            bail!("doppia liberazione del blocco {paddr}");
        }
        self.load_bitmap(dev, k)?;
        let i = (paddr - self.chunks[k].addr) as usize;
        if !bit(&self.bitmaps[&k], i) {
            bail!("doppia liberazione: il blocco {paddr} non è in uso");
        }
        self.freed.push(paddr);
        self.freed_set.insert(paddr);
        self.free_chunks.insert(k);
        self.free_total += 1;
        Ok(())
    }

    pub fn allocated_this_txn(&self) -> &[u64] {
        &self.allocated
    }

    pub fn freed_this_txn(&self) -> &[u64] {
        &self.freed
    }

    pub fn free_count(&self) -> u64 {
        self.free_total
    }

    /// Zone toccate da questa transazione (allocazioni o liberazioni).
    fn touched(&self) -> BTreeSet<usize> {
        let mut t = self.alloc_chunks.clone();
        t.extend(self.free_chunks.iter().copied());
        t
    }

    /// Decide come scrivere lo stato (vedi l'intestazione del modulo) e, in
    /// copy-on-write, sceglie i nuovi blocchi del pool per le bitmap e i CIB
    /// toccati. Va chiamato una volta, dopo l'ultima allocazione/liberazione
    /// e prima di `commit_blocks` e `spaceman_block`.
    pub fn prepare_commit(&mut self, allow_cow: bool) -> Result<()> {
        if self.prepared {
            return Ok(());
        }
        self.prepared = true;
        self.cow = false;
        let touched = self.touched();
        let cis: BTreeSet<usize> = touched.iter().map(|k| k / self.cpc).collect();
        let Some(pool) = self.pool.as_mut() else { return Ok(()) };
        if !allow_cow {
            return Ok(());
        }
        // Bitmap da spostare: quelle delle zone toccate non attivate ora.
        let moving: Vec<usize> = touched.iter().copied().filter(|&k| !pool.new_blocks.contains(&self.chunks[k].bitmap_addr)).collect();
        let all_in_pool = moving.iter().all(|&k| pool.contains(self.chunks[k].bitmap_addr))
            && cis.iter().all(|&ci| pool.contains(self.cib_addrs[ci]));
        let need = moving.len() + cis.len();
        let fallback = if !all_in_pool {
            Some("bitmap o CIB fuori dal pool interno".to_string())
        } else if pool.free_count() < need + 8 {
            Some(format!("pool interno quasi pieno ({} liberi, servono {need})", pool.free_count()))
        } else {
            None
        };
        if let Some(why) = fallback {
            // Sul posto con una zona attivata ora si ricreerebbe il problema C2.
            if !self.activated.is_empty() {
                bail!("spaceman: {why}: impossibile il copy-on-write con una zona appena attivata: scrittura rifiutata");
            }
            eprintln!("spaceman: {why}: scrittura sul posto");
            return Ok(());
        }
        for k in moving {
            let old = self.chunks[k].bitmap_addr;
            let new = pool.alloc()?;
            pool.freed.push(old);
            self.chunks[k].bitmap_addr = new;
        }
        for ci in cis {
            let old = self.cib_addrs[ci];
            let new = pool.alloc()?;
            pool.freed.push(old);
            self.cib_addrs[ci] = new;
        }
        self.cow = true;
        Ok(())
    }

    /// Lo stato è scritto in copy-on-write?
    pub fn is_cow(&self) -> bool {
        self.cow
    }

    /// Blocchi dello spaceman da scrivere prima e dopo il superblock.
    /// In copy-on-write tutto va prima (stato finale in blocchi nuovi) e si
    /// controlla che nessun blocco del checkpoint corrente venga toccato.
    pub fn commit_blocks(&self, xid: u64) -> Result<(Vec<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>)> {
        if !self.prepared {
            bail!("spaceman: commit_blocks senza prepare_commit: errore interno");
        }
        if !self.cow {
            return Ok((self.build(xid, false)?, self.build(xid, true)?));
        }
        let out = self.build(xid, true)?;
        let mut seen = HashSet::new();
        for (p, _) in &out {
            if self.old_addrs.contains(p) || !seen.insert(*p) {
                bail!("spaceman: il blocco {p} è usato dal checkpoint corrente o scritto due volte: errore interno, niente scritto");
            }
        }
        Ok((out, Vec::new()))
    }

    pub fn blocks_alloc_only(&self, xid: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.build(xid, false)
    }

    pub fn blocks_final(&self, xid: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.build(xid, true)
    }

    fn build(&self, xid: u64, with_frees: bool) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut touched = self.alloc_chunks.clone();
        if with_frees {
            touched.extend(self.free_chunks.iter().copied());
        }
        let mut out = Vec::new();
        if let Some(p) = self.pool.as_ref().filter(|p| p.dirty) {
            let (new, ..) = Self::pool_plan(p);
            if new == p.slot0 {
                bail!("spaceman: il nuovo slot della bitmap del pool coincide con quello corrente");
            }
            out.push((p.bm_base + new as u64, p.final_bits()));
        }
        let mut cib_upd: std::collections::BTreeMap<usize, Vec<u8>> = Default::default();
        for &k in &touched {
            let mut bm = self.bitmaps[&k].clone();
            if with_frees {
                let base = self.chunks[k].addr;
                for &p in self.freed.iter().filter(|&&p| self.chunk_of(p) == Some(k)) {
                    let i = (p - base) as usize;
                    bm[i / 8] &= !(1 << (i % 8));
                }
            }
            let free = count_free(&bm, self.chunks[k].block_count as usize);
            let (ci, pos) = (k / self.cpc, k % self.cpc);
            let cib = cib_upd.entry(ci).or_insert_with(|| self.cibs[ci].clone());
            let o = CIB_HDR + pos * CI_SIZE;
            cib[o..o + 8].copy_from_slice(&xid.to_le_bytes());
            cib[o + 20..o + 24].copy_from_slice(&free.to_le_bytes());
            cib[o + 24..o + 32].copy_from_slice(&self.chunks[k].bitmap_addr.to_le_bytes());
            out.push((self.chunks[k].bitmap_addr, bm));
        }
        for (ci, mut cib) in cib_upd {
            if self.cow {
                // Oggetto fisico: l'oid è l'indirizzo del blocco.
                cib[8..16].copy_from_slice(&self.cib_addrs[ci].to_le_bytes());
            }
            cib[16..24].copy_from_slice(&xid.to_le_bytes());
            seal(&mut cib);
            out.push((self.cib_addrs[ci], cib));
        }
        Ok(out)
    }

    pub fn spaceman_block(&self, xid: u64) -> Result<Vec<u8>> {
        let mut b = self.sm.clone();
        if let Some(p) = self.pool.as_ref().filter(|p| p.dirty) {
            let (new, head, tail, next) = Self::pool_plan(p);
            b[SM_IP_HEAD..SM_IP_HEAD + 2].copy_from_slice(&head.to_le_bytes());
            b[SM_IP_HEAD + 2..SM_IP_HEAD + 4].copy_from_slice(&tail.to_le_bytes());
            b[p.off_xid..p.off_xid + 8].copy_from_slice(&xid.to_le_bytes());
            b[p.off_slot..p.off_slot + 2].copy_from_slice(&new.to_le_bytes());
            for (i, n) in next.iter().enumerate() {
                b[p.off_next + i * 2..p.off_next + i * 2 + 2].copy_from_slice(&n.to_le_bytes());
            }
        }
        if self.cow {
            // Nuovi indirizzi dei CIB (stessa posizione letta in `load`).
            let off = le32(&b, SM_DEV0 + 32) as usize;
            for (i, a) in self.cib_addrs.iter().enumerate() {
                b[off + i * 8..off + i * 8 + 8].copy_from_slice(&a.to_le_bytes());
            }
        }
        b[16..24].copy_from_slice(&xid.to_le_bytes());
        b[SM_DEV0 + 24..SM_DEV0 + 32].copy_from_slice(&self.free_total.to_le_bytes());
        seal(&mut b);
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const BS: usize = 4096;
    const BPC: u32 = 64;
    // Blocchi nel file: 1 = CIB, 2 e 3 = bitmap chunk 0 e 1.
    struct Img {
        path: PathBuf,
        sm: Vec<u8>,
        dev: Device,
    }
    impl Drop for Img {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn setbits(bm: &mut [u8], r: std::ops::Range<usize>) {
        for i in r {
            bm[i / 8] |= 1 << (i % 8);
        }
    }

    fn make(name: &str, cab: u32) -> Img {
        let path = std::env::temp_dir().join(format!("apfs_space_test_{name}_{}.img", std::process::id()));
        let mut file = vec![0u8; 8 * BS];
        // chunk 0: blocchi 0..8 e 20..30 in uso; chunk 1: 64..128 tutti tranne 3 liberi;
        // chunk 2 (parziale, 40 blocchi): senza bitmap.
        let mut bm0 = vec![0u8; BS];
        setbits(&mut bm0, 0..8);
        setbits(&mut bm0, 20..30);
        let mut bm1 = vec![0u8; BS];
        setbits(&mut bm1, 0..64);
        for i in [10usize, 11, 63] {
            bm1[i / 8] &= !(1 << (i % 8));
        }
        file[2 * BS..3 * BS].copy_from_slice(&bm0);
        file[3 * BS..4 * BS].copy_from_slice(&bm1);
        let mut cib = vec![0u8; BS];
        cib[24..28].copy_from_slice(&OT_CIB.to_le_bytes());
        cib[16..24].copy_from_slice(&5u64.to_le_bytes());
        cib[32..36].copy_from_slice(&0u32.to_le_bytes());
        cib[36..40].copy_from_slice(&3u32.to_le_bytes());
        let infos = [(0u64, 64u32, 64u32 - 18, 2u64), (64, 64, 3, 3), (128, 40, 40, 0)];
        for (j, (a, n, f, bmp)) in infos.iter().enumerate() {
            let o = CIB_HDR + j * CI_SIZE;
            cib[o..o + 8].copy_from_slice(&5u64.to_le_bytes());
            cib[o + 8..o + 16].copy_from_slice(&a.to_le_bytes());
            cib[o + 16..o + 20].copy_from_slice(&n.to_le_bytes());
            cib[o + 20..o + 24].copy_from_slice(&f.to_le_bytes());
            cib[o + 24..o + 32].copy_from_slice(&bmp.to_le_bytes());
        }
        seal(&mut cib);
        file[BS..2 * BS].copy_from_slice(&cib);
        std::fs::write(&path, &file).unwrap();

        let mut sm = vec![0u8; BS];
        sm[16..24].copy_from_slice(&5u64.to_le_bytes());
        sm[24..28].copy_from_slice(&5u32.to_le_bytes());
        sm[32..36].copy_from_slice(&(BS as u32).to_le_bytes());
        sm[36..40].copy_from_slice(&BPC.to_le_bytes());
        sm[40..44].copy_from_slice(&126u32.to_le_bytes());
        sm[44..48].copy_from_slice(&16u32.to_le_bytes());
        sm[48..56].copy_from_slice(&168u64.to_le_bytes());
        sm[56..64].copy_from_slice(&3u64.to_le_bytes());
        sm[64..68].copy_from_slice(&1u32.to_le_bytes());
        sm[68..72].copy_from_slice(&cab.to_le_bytes());
        let free: u64 = 46 + 3 + 40;
        sm[72..80].copy_from_slice(&free.to_le_bytes());
        sm[80..84].copy_from_slice(&200u32.to_le_bytes());
        sm[200..208].copy_from_slice(&1u64.to_le_bytes());
        seal(&mut sm);

        let mut dev = Device::open(path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        Img { path, sm, dev }
    }

    /// Applica i blocchi a una copia del file e ricarica da zero.
    fn reload(img: &Img, blocks: &[(u64, Vec<u8>)], sm: &[u8], name: &str) -> (Img, Space) {
        let mut data = std::fs::read(&img.path).unwrap();
        for (pa, b) in blocks {
            data[*pa as usize * BS..(*pa as usize + 1) * BS].copy_from_slice(b);
        }
        let n = make(name, 0);
        std::fs::write(&n.path, &data).unwrap();
        let mut dev = Device::open(n.path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        let sp = Space::load(&dev, sm).unwrap();
        (Img { path: n.path.clone(), sm: sm.to_vec(), dev }, sp)
    }

    fn recount(sp: &Space, dev: &Device) -> Vec<u32> {
        let mut v = vec![];
        for c in &sp.chunks {
            if c.bitmap_addr == 0 {
                v.push(c.block_count);
            } else {
                let b = dev.block(c.bitmap_addr).unwrap();
                v.push(count_free(&b, c.block_count as usize));
            }
        }
        v
    }

    #[test]
    fn alloc_distinti_e_liberi() {
        let img = make("a", 0);
        let mut sp = Space::load(&img.dev, &img.sm).unwrap();
        assert_eq!(sp.free_count(), 89);
        let mut got = HashSet::new();
        for _ in 0..49 {
            let p = sp.alloc(&img.dev).unwrap();
            assert!(got.insert(p));
            assert!(p < 128, "chunk senza bitmap non va usato");
            assert!(!(p < 8 || (20..30).contains(&p)));
        }
        assert_eq!(sp.free_count(), 40);
        assert_eq!(sp.allocated_this_txn().len(), 49);
        // esaurite le zone attive e senza pool interno: errore, nessun danno
        assert!(sp.alloc(&img.dev).is_err());
    }

    #[test]
    fn free_e_fasi() {
        let img = make("b", 0);
        let mut sp = Space::load(&img.dev, &img.sm).unwrap();
        let a = sp.alloc(&img.dev).unwrap();
        let b = sp.alloc(&img.dev).unwrap();
        assert_eq!((a, b), (8, 9));
        // free di un blocco allocato in questa transazione: rifiutato
        assert!(sp.free(&img.dev, a).is_err());
        sp.free(&img.dev, 20).unwrap();
        sp.free(&img.dev, 64).unwrap();
        assert!(sp.free(&img.dev, 20).is_err(), "doppia free");
        assert!(sp.free(&img.dev, 15).is_err(), "blocco non in uso");
        assert!(sp.free(&img.dev, 140).is_err(), "chunk senza bitmap");
        assert_eq!(sp.free_count(), 89 - 2 + 2);

        // Fase A: solo allocazioni.
        let fa = sp.blocks_alloc_only(7).unwrap();
        let addrs: Vec<u64> = fa.iter().map(|x| x.0).collect();
        assert_eq!(addrs, vec![2, 1], "solo bitmap 0 e CIB");
        let smb = sp.spaceman_block(7).unwrap();
        assert!(checksum_ok(&smb));
        assert_eq!(le64(&smb, 16), 7);
        assert_eq!(le64(&smb, 72), sp.free_count());
        let (i2, s2) = reload(&img, &fa, &smb, "b2");
        assert_eq!(recount(&s2, &i2.dev), vec![64 - 20, 3, 40]);
        assert_eq!(s2.chunks[0].free, 64 - 20);
        let cib = i2.dev.block(1).unwrap();
        assert!(checksum_ok(&cib));
        assert_eq!(le64(&cib, 16), 7);
        assert_eq!(le64(&cib, CIB_HDR), 7);
        assert_eq!(le64(&cib, CIB_HDR + CI_SIZE), 5, "chunk 1 intatto");

        // Fase B: stato finale.
        let fb = sp.blocks_final(7).unwrap();
        let addrs: Vec<u64> = fb.iter().map(|x| x.0).collect();
        assert_eq!(addrs, vec![2, 3, 1]);
        let (i3, s3) = reload(&img, &fb, &smb, "b3");
        let r = recount(&s3, &i3.dev);
        assert_eq!(r, vec![64 - 20 + 1, 4, 40]);
        let cib = i3.dev.block(1).unwrap();
        assert!(checksum_ok(&cib));
        for (j, f) in r.iter().enumerate() {
            assert_eq!(le32(&cib, CIB_HDR + j * CI_SIZE + 20), *f);
        }
        let tot: u32 = r.iter().sum();
        assert_eq!(tot as u64, sp.free_count());
        assert_eq!(le64(&s3.sm, 72), sp.free_count());
        // blocco 20 liberato, 8 e 9 in uso
        let bm0 = i3.dev.block(2).unwrap();
        assert!(!bit(&bm0, 20) && bit(&bm0, 8) && bit(&bm0, 9));
    }

    /// Aggiunge allo spaceman un pool interno: ip_base=2, due blocchi (le
    /// bitmap delle zone 0 e 1), bitmap del pool negli slot 4 e 5.
    fn with_pool(img: &Img, pool_bits: u8) -> Vec<u8> {
        let mut sm = img.sm.clone();
        sm[152..160].copy_from_slice(&2u64.to_le_bytes()); // ip_block_count
        sm[160..164].copy_from_slice(&1u32.to_le_bytes()); // ip_bm_size_in_blocks
        sm[164..168].copy_from_slice(&2u32.to_le_bytes()); // ip_bm_block_count
        sm[168..176].copy_from_slice(&4u64.to_le_bytes()); // ip_bm_base
        sm[176..184].copy_from_slice(&2u64.to_le_bytes()); // ip_base
        sm[SM_IP_HEAD..SM_IP_HEAD + 2].copy_from_slice(&1u16.to_le_bytes());
        sm[SM_IP_HEAD + 2..SM_IP_HEAD + 4].copy_from_slice(&1u16.to_le_bytes());
        sm[324..328].copy_from_slice(&400u32.to_le_bytes());
        sm[328..332].copy_from_slice(&408u32.to_le_bytes());
        sm[332..336].copy_from_slice(&416u32.to_le_bytes());
        sm[408..410].copy_from_slice(&0u16.to_le_bytes()); // slot corrente 0 -> blocco 4
        sm[416..420].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        seal(&mut sm);
        let mut data = std::fs::read(&img.path).unwrap();
        data[4 * BS] = pool_bits;
        std::fs::write(&img.path, &data).unwrap();
        sm
    }

    fn load_err(dev: &Device, sm: &[u8]) -> String {
        match Space::load(dev, sm) {
            Err(e) => e.0,
            Ok(_) => panic!("doveva fallire"),
        }
    }

    #[test]
    fn pool_bitmap_libera_rifiutata() {
        // bit del pool spenti: le bitmap delle zone 0 e 1 risultano libere
        let img = make("p1", 0);
        let sm = with_pool(&img, 0b00);
        let dev = Device::open(img.path.to_str().unwrap(), 0).unwrap();
        let mut dev = dev;
        dev.set_block_size(BS as u64);
        assert!(load_err(&dev, &sm).contains("libera nel pool"));
        // solo la zona 0 segnata: rifiutata per la zona 1
        let img = make("p2", 0);
        let sm = with_pool(&img, 0b01);
        let mut dev = Device::open(img.path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        assert!(load_err(&dev, &sm).contains("zona 1"));
        // entrambe segnate: accettato
        let img = make("p3", 0);
        let sm = with_pool(&img, 0b11);
        let mut dev = Device::open(img.path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        let sp = Space::load(&dev, &sm).unwrap();
        assert!(sp.pool.is_some());
    }

    #[test]
    fn bitmap_duplicata_rifiutata() {
        let img = make("d", 0);
        let mut data = std::fs::read(&img.path).unwrap();
        // la zona 1 punta alla stessa bitmap della zona 0
        let o = BS + CIB_HDR + CI_SIZE + 24;
        data[o..o + 8].copy_from_slice(&2u64.to_le_bytes());
        seal(&mut data[BS..2 * BS]);
        std::fs::write(&img.path, &data).unwrap();
        let mut dev = Device::open(img.path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        assert!(load_err(&dev, &img.sm).contains("stessa bitmap"));
    }

    // ------------------------------------------------ C2: copy-on-write

    /// Immagine con pool interno, due CIB e quattro zone da 64 blocchi:
    /// - slot della bitmap del pool: blocchi 4, 5, 6 (corrente 0 -> 4;
    ///   lista libera 1 -> 2);
    /// - pool interno: blocchi 8..28; CIB0 = 8 (zone 0, 1), CIB1 = 9
    ///   (zone 2, 3); bitmap: zona 0 = 10, zona 1 = 11, zona 2 = 12, zona 3
    ///   senza bitmap (da attivare);
    /// - liberi: zona 0 36, zona 1 28, zona 2 3, zona 3 64.
    fn pool_img() -> (Vec<u8>, Vec<u8>) {
        let mut file = vec![0u8; 32 * BS];
        let mut bms = [vec![0u8; BS], vec![0u8; BS], vec![0u8; BS]];
        setbits(&mut bms[0], 0..24);
        setbits(&mut bms[0], 30..34);
        setbits(&mut bms[1], 0..36);
        setbits(&mut bms[2], 0..64);
        for i in [22usize, 23, 62] {
            bms[2][i / 8] &= !(1 << (i % 8));
        }
        for (j, b) in bms.iter().enumerate() {
            file[(10 + j) * BS..(11 + j) * BS].copy_from_slice(b);
        }
        let infos = [[(0u64, 36u32, 10u64), (64, 28, 11)], [(128, 3, 12), (192, 64, 0)]];
        for (ci, pair) in infos.iter().enumerate() {
            let pa = 8 + ci;
            let mut cib = vec![0u8; BS];
            cib[8..16].copy_from_slice(&(pa as u64).to_le_bytes());
            cib[16..24].copy_from_slice(&5u64.to_le_bytes());
            cib[24..28].copy_from_slice(&OT_CIB.to_le_bytes());
            cib[32..36].copy_from_slice(&(ci as u32).to_le_bytes());
            cib[36..40].copy_from_slice(&2u32.to_le_bytes());
            for (j, (a, f, bmp)) in pair.iter().enumerate() {
                let o = CIB_HDR + j * CI_SIZE;
                cib[o..o + 8].copy_from_slice(&5u64.to_le_bytes());
                cib[o + 8..o + 16].copy_from_slice(&a.to_le_bytes());
                cib[o + 16..o + 20].copy_from_slice(&BPC.to_le_bytes());
                cib[o + 20..o + 24].copy_from_slice(&f.to_le_bytes());
                cib[o + 24..o + 32].copy_from_slice(&bmp.to_le_bytes());
            }
            seal(&mut cib);
            file[pa * BS..(pa + 1) * BS].copy_from_slice(&cib);
        }
        file[4 * BS] = 0b1_1111; // pool: blocchi 8..12 in uso

        let mut sm = vec![0u8; BS];
        sm[16..24].copy_from_slice(&5u64.to_le_bytes());
        sm[24..28].copy_from_slice(&5u32.to_le_bytes());
        sm[32..36].copy_from_slice(&(BS as u32).to_le_bytes());
        sm[36..40].copy_from_slice(&BPC.to_le_bytes());
        sm[40..44].copy_from_slice(&2u32.to_le_bytes()); // chunks_per_cib
        sm[44..48].copy_from_slice(&16u32.to_le_bytes());
        sm[48..56].copy_from_slice(&256u64.to_le_bytes());
        sm[56..64].copy_from_slice(&4u64.to_le_bytes());
        sm[64..68].copy_from_slice(&2u32.to_le_bytes());
        sm[72..80].copy_from_slice(&(36u64 + 28 + 3 + 64).to_le_bytes());
        sm[80..84].copy_from_slice(&200u32.to_le_bytes());
        sm[200..208].copy_from_slice(&8u64.to_le_bytes());
        sm[208..216].copy_from_slice(&9u64.to_le_bytes());
        sm[152..160].copy_from_slice(&20u64.to_le_bytes()); // ip_block_count: 8..28
        sm[160..164].copy_from_slice(&1u32.to_le_bytes());
        sm[164..168].copy_from_slice(&3u32.to_le_bytes()); // 3 slot
        sm[168..176].copy_from_slice(&4u64.to_le_bytes());
        sm[176..184].copy_from_slice(&8u64.to_le_bytes());
        sm[SM_IP_HEAD..SM_IP_HEAD + 2].copy_from_slice(&1u16.to_le_bytes());
        sm[SM_IP_HEAD + 2..SM_IP_HEAD + 4].copy_from_slice(&2u16.to_le_bytes());
        sm[324..328].copy_from_slice(&400u32.to_le_bytes());
        sm[328..332].copy_from_slice(&408u32.to_le_bytes());
        sm[332..336].copy_from_slice(&416u32.to_le_bytes());
        sm[408..410].copy_from_slice(&0u16.to_le_bytes());
        sm[416..422].copy_from_slice(&[0xff, 0xff, 2, 0, 0xff, 0xff]);
        seal(&mut sm);
        (file, sm)
    }

    /// Scrive `data` più `blocks` in un file temporaneo e lo apre.
    fn disk(data: &[u8], blocks: &[(u64, Vec<u8>)], name: &str) -> (Img, Vec<u8>) {
        let mut d = data.to_vec();
        for (pa, b) in blocks {
            d[*pa as usize * BS..(*pa as usize + 1) * BS].copy_from_slice(b);
        }
        let path = std::env::temp_dir().join(format!("apfs_space_cow_{name}_{}.img", std::process::id()));
        std::fs::write(&path, &d).unwrap();
        let mut dev = Device::open(path.to_str().unwrap(), 0).unwrap();
        dev.set_block_size(BS as u64);
        (Img { path, sm: vec![], dev }, d)
    }

    fn blk(d: &[u8], pa: u64) -> &[u8] {
        &d[pa as usize * BS..(pa as usize + 1) * BS]
    }

    /// Indirizzi in uso nello stato descritto da `sm` (CIB, bitmap, slot del pool).
    fn referenced(sp: &Space) -> HashSet<u64> {
        let p = sp.pool.as_ref().unwrap();
        let mut s: HashSet<u64> = sp.cib_addrs.iter().copied().collect();
        s.extend(sp.chunks.iter().map(|c| c.bitmap_addr).filter(|&a| a != 0));
        s.insert(p.bm_base + p.slot0 as u64);
        s
    }

    /// Coerenza completa di uno stato appena caricato.
    fn coerente(sp: &Space, dev: &Device, sm: &[u8], xid_cib: Option<u64>) -> Vec<u32> {
        assert!(checksum_ok(sm));
        let r = recount(sp, dev);
        for (ci, &pa) in sp.cib_addrs.iter().enumerate() {
            let cib = dev.block(pa).unwrap();
            assert!(checksum_ok(&cib), "CIB {ci}");
            assert_eq!(le64(&cib, 8), pa, "oid del CIB {ci} = indirizzo");
            if let Some(x) = xid_cib {
                assert!(le64(&cib, 16) <= x);
            }
            for j in 0..le32(&cib, 36) as usize {
                let k = ci * sp.cpc + j;
                assert_eq!(le32(&cib, CIB_HDR + j * CI_SIZE + 20), r[k], "free della zona {k} nel CIB");
            }
        }
        assert_eq!(r.iter().map(|&x| x as u64).sum::<u64>(), le64(sm, 72), "free_count dello spaceman");
        // Il pool segna in uso esattamente CIB e bitmap referenziati.
        let p = sp.pool.as_ref().unwrap();
        let mut in_use = HashSet::new();
        for i in 0..p.limit() {
            if bit(&p.bits, i) {
                in_use.insert(p.ip_base + i as u64);
            }
        }
        let mut want = referenced(sp);
        want.remove(&(p.bm_base + p.slot0 as u64));
        assert_eq!(in_use, want, "bitmap del pool");
        r
    }

    /// Una transazione in copy-on-write: `edit` alloca e libera; poi si
    /// simula l'interruzione dopo ogni blocco scritto (vecchio spaceman) e
    /// infine il commit (nuovo spaceman). Restituisce il nuovo stato.
    fn txn_cow(data: &[u8], sm: &[u8], xid: u64, name: &str, edit: &dyn Fn(&mut Space, &Device)) -> (Vec<u8>, Vec<u8>, Vec<u32>) {
        let (img, _) = disk(data, &[], &format!("{name}-0"));
        let before_counts = {
            let s = Space::load(&img.dev, sm).unwrap();
            coerente(&s, &img.dev, sm, None)
        };
        let mut sp = Space::load(&img.dev, sm).unwrap();
        let old = referenced(&sp);
        edit(&mut sp, &img.dev);
        sp.prepare_commit(true).unwrap();
        assert!(sp.is_cow());
        assert!(sp.alloc(&img.dev).is_err(), "niente allocazioni dopo prepare_commit");
        let (before, after) = sp.commit_blocks(xid).unwrap();
        assert!(after.is_empty(), "in copy-on-write niente dopo il superblock");
        let smb = sp.spaceman_block(xid).unwrap();
        for (p, _) in &before {
            assert!(!old.contains(p), "blocco {p} del checkpoint corrente sovrascritto");
        }
        // Interruzione dopo ogni blocco: col vecchio spaceman tutto è come prima.
        for n in 0..=before.len() {
            let (i, d) = disk(data, &before[..n], &format!("{name}-c{n}"));
            let s = Space::load(&i.dev, sm).expect("il vecchio checkpoint deve restare valido");
            assert_eq!(coerente(&s, &i.dev, sm, None), before_counts);
            for &a in &old {
                assert_eq!(blk(&d, a), blk(data, a), "blocco {a} cambiato");
            }
        }
        // Commit.
        let (i, d) = disk(data, &before, &format!("{name}-ok"));
        let s = Space::load(&i.dev, &smb).expect("il nuovo stato deve caricarsi");
        let r = coerente(&s, &i.dev, &smb, Some(xid));
        assert_eq!(le64(&smb, 72), sp.free_count());
        (d, smb, r)
    }

    #[test]
    fn cow_spaceman_e_interruzioni() {
        let (data, sm) = pool_img();
        // T1: allocazioni nella zona 0, liberazioni nelle zone 1 e 2 (tocca
        // entrambi i CIB).
        let (d1, sm1, r1) = txn_cow(&data, &sm, 7, "t1", &|sp, dev| {
            for _ in 0..3 {
                sp.alloc(dev).unwrap();
            }
            sp.free(dev, 70).unwrap();
            sp.free(dev, 130).unwrap();
        });
        assert_eq!(r1, vec![33, 29, 4, 64]);
        let slot1 = u16::from_le_bytes([sm1[408], sm1[409]]);
        assert_ne!(slot1, 0);

        // T2: esaurisce le zone attive e attiva la zona 3 (il caso C2: una
        // bitmap nuova nel pool e il CIB1 che la punta).
        let (d2, sm2, r2) = txn_cow(&d1, &sm1, 8, "t2", &|sp, dev| {
            let mut got = HashSet::new();
            for _ in 0..(33 + 29 + 4 + 5) {
                assert!(got.insert(sp.alloc(dev).unwrap()));
            }
            assert!(got.iter().filter(|&&p| p >= 192).count() == 5);
            sp.free(dev, 30).unwrap();
        });
        assert_eq!(r2, vec![1, 0, 0, 59]);
        assert_ne!(u16::from_le_bytes([sm2[408], sm2[409]]), slot1);

        // T3 e T4: altre transazioni, l'anello degli slot gira e i blocchi
        // del pool liberati prima si riusano.
        let (d3, sm3, _) = txn_cow(&d2, &sm2, 9, "t3", &|sp, dev| {
            sp.free(dev, 31).unwrap();
            sp.free(dev, 193).unwrap();
        });
        let (_, sm4, r4) = txn_cow(&d3, &sm3, 10, "t4", &|sp, dev| {
            sp.alloc(dev).unwrap();
            sp.free(dev, 64).unwrap();
        });
        // dopo T3: zona 0 = 2, zona 3 = 60; T4: -1 allocato, +1 liberato
        assert_eq!(r4.iter().sum::<u32>(), 62);
        assert_eq!(r4[1], 1);
        let slots: Vec<u16> = [&sm, &sm1, &sm2, &sm3, &sm4].iter().map(|s| u16::from_le_bytes([s[408], s[409]])).collect();
        for w in slots.windows(2) {
            assert_ne!(w[0], w[1], "slot del pool riusato subito: {slots:?}");
        }
    }

    #[test]
    fn sul_posto_ha_il_problema_c2_e_ripieghi() {
        // Il vecchio modo (sul posto) con attivazione di una zona: se ci si
        // ferma dopo la fase A il vecchio checkpoint non si carica più
        // (bitmap libera nel pool). È il motivo del copy-on-write.
        let (data, sm) = pool_img();
        let (img, _) = disk(&data, &[], "inplace-0");
        let mut sp = Space::load(&img.dev, &sm).unwrap();
        for _ in 0..(36 + 28 + 3 + 1) {
            sp.alloc(&img.dev).unwrap();
        }
        sp.prepare_commit(false).unwrap();
        assert!(!sp.is_cow());
        let (a, b) = sp.commit_blocks(11).unwrap();
        assert!(!b.is_empty());
        let (i, _) = disk(&data, &a, "inplace-a");
        assert!(load_err(&i.dev, &sm).contains("libera nel pool"));

        // Pool quasi pieno: ripiego sul posto anche se il copy-on-write è ammesso.
        let mut small = sm.clone();
        small[152..160].copy_from_slice(&6u64.to_le_bytes());
        seal(&mut small);
        let mut sp = Space::load(&img.dev, &small).unwrap();
        sp.alloc(&img.dev).unwrap();
        sp.prepare_commit(true).unwrap();
        assert!(!sp.is_cow());
        // ... ma con una zona appena attivata il ripiego è rifiutato.
        let mut sp = Space::load(&img.dev, &small).unwrap();
        for _ in 0..(36 + 28 + 3 + 1) {
            sp.alloc(&img.dev).unwrap();
        }
        assert!(!sp.activated_this_txn().is_empty());
        assert!(sp.prepare_commit(true).is_err());

        // La lista libera degli slot finisce sempre con 0xFFFF.
        let sp = Space::load(&img.dev, &sm).unwrap();
        let (_, head, tail, next) = Space::pool_plan(sp.pool.as_ref().unwrap());
        assert_eq!(next[tail as usize], 0xFFFF);
        assert_ne!(head, 0xFFFF);

        // Senza prepare_commit, commit_blocks rifiuta.
        let sp = Space::load(&img.dev, &sm).unwrap();
        assert!(sp.commit_blocks(12).is_err());
    }

    #[test]
    fn cab_non_supportati() {
        let img = make("c", 1);
        match Space::load(&img.dev, &img.sm) {
            Err(e) => assert_eq!(e.0, "CAB non supportati"),
            Ok(_) => panic!("doveva fallire"),
        }
    }
}
