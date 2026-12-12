//! Accesso a un disco fisico o a un file immagine.
//! `Device::open` apre il file in sola lettura e non ottiene diritti di
//! scrittura. La scrittura è possibile solo con `Device::open_rw`, che apre
//! il file in lettura+scrittura (write-through) e non tenta mai la
//! riconnessione automatica: ogni errore viene riportato subito.
//!
//! Le letture sono posizionali (senza seek condiviso), quindi più thread
//! possono leggere in parallelo senza bloccarsi a vicenda.
//!
//! Riconnessione: se una lettura fallisce (per esempio il box USB si è
//! staccato e ricollegato), il disco viene cercato di nuovo tra quelli
//! collegati riconoscendolo dall'UUID del container APFS, perché il numero
//! del disco fisico può cambiare. Se lo trova, la lettura viene ripetuta.

use crate::error::{Error, Result};
use crate::obj::le32;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Blocchi di metadati tenuti in cache (8192 x 4 KiB = 32 MiB).
const CACHE_BLOCKS: usize = 8192;
/// I dischi fisici su Windows accettano solo letture allineate al settore.
const ALIGN: u64 = 4096;
const NX_MAGIC: u32 = 0x4253_584e; // "NXSB"
/// Intervallo minimo tra due tentativi di riconnessione falliti.
const RECONNECT_PAUSE: Duration = Duration::from_secs(2);
/// Quanti dischi fisici esaminare quando si cerca il container.
const MAX_PHYSICAL_DRIVES: u32 = 32;

struct BlockCache {
    map: HashMap<u64, Arc<Vec<u8>>>,
    order: VecDeque<u64>,
}

/// La sorgente aperta: file e posizione del container al suo interno.
struct Source {
    file: File,
    path: String,
    /// Offset in byte del container APFS dentro la sorgente.
    base: u64,
}

struct Reconnect {
    /// UUID del container: serve a riconoscere il disco giusto.
    uuid: Option<[u8; 16]>,
    last_failure: Option<Instant>,
}

pub struct Device {
    src: RwLock<Arc<Source>>,
    block_size: u64,
    cache: Mutex<BlockCache>,
    reconnect: Mutex<Reconnect>,
    /// Aperto con diritti di scrittura (solo tramite `open_rw`).
    rw: bool,
    /// Primo blocco oltre il container: nessuna scrittura da qui in poi
    /// (impostato da `Container::open`; u64::MAX = non ancora noto).
    write_limit: AtomicU64,
}

#[cfg(windows)]
fn pwrite(f: &File, buf: &[u8], off: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(f, buf, off)
}

#[cfg(unix)]
fn pwrite(f: &File, buf: &[u8], off: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(f, buf, off)
}

/// Scrive tutto `data` all'offset assoluto `abs`, gestendo scritture
/// parziali e interruzioni.
fn write_all_at(file: &File, abs: u64, data: &[u8]) -> std::io::Result<()> {
    let mut done = 0;
    while done < data.len() {
        match pwrite(file, &data[done..], abs + done as u64) {
            Ok(0) => {
                return Err(std::io::Error::new(ErrorKind::WriteZero, "scrittura di 0 byte"));
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn pread(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, off)
}

#[cfg(unix)]
fn pread(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, off)
}

fn open_file(path: &str) -> Result<File> {
    open_file_mode(path, false)
}

fn open_file_mode(path: &str, rw: bool) -> Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    if rw {
        o.write(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE: necessario per i dischi fisici.
        o.share_mode(0x1 | 0x2);
        if rw {
            // FILE_FLAG_WRITE_THROUGH
            o.custom_flags(0x8000_0000);
        }
    }
    o.open(path).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            Error::msg(format!(
                "accesso negato a {path}: per leggere un disco fisico apri il terminale come amministratore"
            ))
        } else {
            Error::msg(format!("impossibile aprire {path}: {e}"))
        }
    })
}

/// Riempie `buf` dall'offset assoluto `abs` (allineato); oltre la fine
/// della sorgente lascia zeri.
fn fill(file: &File, abs: u64, buf: &mut [u8]) -> std::io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match pread(file, &mut buf[got..], abs + got as u64) {
            Ok(0) => {
                buf[got..].fill(0);
                break;
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Lettura allineata relativa all'inizio del container.
fn read_rel(src: &Source, off: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let range = || std::io::Error::new(ErrorKind::InvalidInput, "lettura fuori intervallo");
    let abs = src.base.checked_add(off).ok_or_else(range)?;
    let start = abs & !(ALIGN - 1);
    let end = abs
        .checked_add(len as u64 + ALIGN - 1)
        .ok_or_else(range)?
        & !(ALIGN - 1);
    let mut buf = vec![0u8; (end - start) as usize];
    fill(&src.file, start, &mut buf)?;
    let s = (abs - start) as usize;
    if s == 0 && buf.len() == len {
        return Ok(buf);
    }
    Ok(buf[s..s + len].to_vec())
}

impl Device {
    pub fn open(path: &str, base: u64) -> Result<Device> {
        let file = open_file(path)?;
        Ok(Device {
            src: RwLock::new(Arc::new(Source { file, path: path.to_string(), base })),
            block_size: 4096,
            cache: Mutex::new(BlockCache { map: HashMap::new(), order: VecDeque::new() }),
            reconnect: Mutex::new(Reconnect { uuid: None, last_failure: None }),
            rw: false,
            write_limit: AtomicU64::new(u64::MAX),
        })
    }

    /// Apre in lettura+scrittura. Mai riconnessione automatica.
    pub fn open_rw(path: &str, base: u64) -> Result<Device> {
        let file = open_file_mode(path, true)?;
        Ok(Device {
            src: RwLock::new(Arc::new(Source { file, path: path.to_string(), base })),
            block_size: 4096,
            cache: Mutex::new(BlockCache { map: HashMap::new(), order: VecDeque::new() }),
            reconnect: Mutex::new(Reconnect { uuid: None, last_failure: None }),
            rw: true,
            write_limit: AtomicU64::new(u64::MAX),
        })
    }

    pub fn is_rw(&self) -> bool {
        self.rw
    }

    /// Limita le scritture ai primi `blocks` blocchi (la dimensione del container).
    pub fn set_write_limit(&self, blocks: u64) {
        self.write_limit.store(blocks, Ordering::Relaxed);
    }

    /// Rifiuta le scritture che finiscono oltre il limite (offset in byte
    /// relativo al container, lunghezza in byte).
    fn check_limit(&self, off: u64, len: u64) -> Result<()> {
        let lim = self.write_limit.load(Ordering::Relaxed);
        if lim == u64::MAX {
            return Ok(());
        }
        let end = off.checked_add(len).ok_or_else(|| Error::msg("scrittura: offset fuori intervallo"))?;
        if end > lim.saturating_mul(self.block_size) {
            return Err(Error::msg(format!(
                "scrittura rifiutata: offset {off} + {len} oltre la fine del container ({lim} blocchi)"
            )));
        }
        Ok(())
    }

    /// Scrive un intero blocco (indirizzo fisico APFS) e aggiorna la cache.
    pub fn write_block(&self, paddr: u64, data: &[u8]) -> Result<()> {
        if !self.rw {
            return Err(Error::msg("scrittura rifiutata: dispositivo aperto in sola lettura"));
        }
        if data.len() as u64 != self.block_size {
            return Err(Error::msg(format!(
                "write_block: servono esattamente {} byte, ricevuti {}",
                self.block_size,
                data.len()
            )));
        }
        self.check_limit(
            paddr.checked_mul(self.block_size).ok_or_else(|| Error::msg("write_block: indirizzo fuori intervallo"))?,
            self.block_size,
        )?;
        let src = self.current();
        let abs = paddr
            .checked_mul(self.block_size)
            .and_then(|o| o.checked_add(src.base))
            .ok_or_else(|| Error::msg("write_block: indirizzo fuori intervallo"))?;
        write_all_at(&src.file, abs, data)
            .map_err(|e| Error::msg(format!("scrittura sul disco non riuscita: {e}")))?;
        let new = Arc::new(data.to_vec());
        let mut c = self.cache.lock().unwrap();
        if c.map.insert(paddr, new).is_none() {
            c.order.push_back(paddr);
            while c.order.len() > CACHE_BLOCKS {
                if let Some(old) = c.order.pop_front() {
                    c.map.remove(&old);
                }
            }
        }
        Ok(())
    }

    /// Scrive dati utente all'offset `off` (relativo al container).
    /// `off` e `data.len()` devono essere multipli di 4096.
    pub fn write_at_raw(&self, off: u64, data: &[u8]) -> Result<()> {
        if !self.rw {
            return Err(Error::msg("scrittura rifiutata: dispositivo aperto in sola lettura"));
        }
        if off % ALIGN != 0 || data.len() as u64 % ALIGN != 0 {
            return Err(Error::msg(format!(
                "write_at_raw: offset ({off}) e lunghezza ({}) devono essere multipli di {ALIGN}",
                data.len()
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        self.check_limit(off, data.len() as u64)?;
        let src = self.current();
        let abs = src
            .base
            .checked_add(off)
            .ok_or_else(|| Error::msg("write_at_raw: offset fuori intervallo"))?;
        write_all_at(&src.file, abs, data)
            .map_err(|e| Error::msg(format!("scrittura sul disco non riuscita: {e}")))?;
        // Invalida i blocchi coperti (a prescindere dalla dimensione del blocco).
        let first = off / self.block_size;
        let last = (off + data.len() as u64 - 1) / self.block_size;
        let mut c = self.cache.lock().unwrap();
        if last - first + 1 > c.map.len() as u64 {
            c.map.retain(|k, _| *k < first || *k > last);
            let BlockCache { map, order } = &mut *c;
            order.retain(|k| map.contains_key(k));
        } else {
            for k in first..=last {
                c.map.remove(&k);
            }
            let BlockCache { map, order } = &mut *c;
            order.retain(|k| map.contains_key(k));
        }
        Ok(())
    }

    /// Forza la scrittura su disco (FlushFileBuffers).
    pub fn flush(&self) -> Result<()> {
        let src = self.current();
        src.file
            .sync_all()
            .map_err(|e| Error::msg(format!("flush non riuscito: {e}")))
    }

    /// UUID del container (nx_uuid), dal blocco 0.
    #[allow(dead_code)]
    pub fn uuid_of_container(&self) -> Result<[u8; 16]> {
        let b = self.block(0)?;
        if b.len() < 88 || le32(&b, 32) != NX_MAGIC {
            return Err(Error::msg("il blocco 0 non è un superblocco APFS (NXSB)"));
        }
        let mut u = [0u8; 16];
        u.copy_from_slice(&b[72..88]);
        Ok(u)
    }

    pub fn set_block_size(&mut self, bs: u64) {
        self.block_size = bs;
        let c = self.cache.get_mut().unwrap();
        c.map.clear();
        c.order.clear();
    }

    /// Attiva la riconnessione automatica per il container con questo UUID.
    pub fn set_identity(&self, uuid: [u8; 16]) {
        if self.rw {
            return;
        }
        self.reconnect.lock().unwrap().uuid = Some(uuid);
    }

    fn current(&self) -> Arc<Source> {
        self.src.read().unwrap().clone()
    }

    /// Esegue una lettura; se fallisce prova a ricollegare il disco e la
    /// ripete una volta sola.
    fn with_retry<T>(&self, mut f: impl FnMut(&Source) -> std::io::Result<T>) -> Result<T> {
        let src = self.current();
        match f(&src) {
            Ok(v) => Ok(v),
            Err(e) => {
                if self.rw {
                    return Err(Error::msg(format!("lettura dal disco non riuscita: {e}")));
                }
                if self.try_reconnect(&src) {
                    Ok(f(&self.current())?)
                } else {
                    Err(Error::msg(format!("lettura dal disco non riuscita: {e}")))
                }
            }
        }
    }

    /// Cerca il container tra i dischi collegati e, se lo trova, sostituisce
    /// la sorgente. `failed` è la sorgente su cui la lettura è fallita.
    fn try_reconnect(&self, failed: &Arc<Source>) -> bool {
        let mut rc = self.reconnect.lock().unwrap();
        // Un altro thread l'ha già ricollegato mentre aspettavamo.
        if !Arc::ptr_eq(failed, &self.current()) {
            return true;
        }
        let Some(uuid) = rc.uuid else { return false };
        if rc.last_failure.is_some_and(|t| t.elapsed() < RECONNECT_PAUSE) {
            return false;
        }
        let candidates: Vec<String> = if failed.path.to_ascii_lowercase().starts_with(r"\\.\physicaldrive") {
            (0..MAX_PHYSICAL_DRIVES).map(|n| format!(r"\\.\PhysicalDrive{n}")).collect()
        } else {
            vec![failed.path.clone()]
        };
        for path in candidates {
            if let Some(src) = probe(&path, &uuid) {
                eprintln!("disco ricollegato: {} (container all'offset {})", src.path, src.base);
                *self.src.write().unwrap() = Arc::new(src);
                rc.last_failure = None;
                return true;
            }
        }
        eprintln!("disco non raggiungibile: riprovo alla prossima lettura");
        rc.last_failure = Some(Instant::now());
        false
    }

    /// Legge `len` byte all'offset `off` (relativo all'inizio del container).
    /// Allinea internamente la lettura a 4 KiB.
    pub fn read_raw(&self, off: u64, len: usize) -> Result<Vec<u8>> {
        self.with_retry(|s| read_rel(s, off, len))
    }

    /// Come `read_raw`, ma scrive direttamente in `out`: se offset e
    /// lunghezza sono allineati non c'è nessuna copia intermedia.
    pub fn read_into(&self, off: u64, out: &mut [u8]) -> Result<()> {
        self.with_retry(|s| {
            let abs = s.base + off;
            if abs % ALIGN == 0 && out.len() as u64 % ALIGN == 0 {
                fill(&s.file, abs, out)
            } else {
                let v = read_rel(s, off, out.len())?;
                out.copy_from_slice(&v);
                Ok(())
            }
        })
    }

    /// Legge un blocco (indirizzo fisico APFS) passando dalla cache.
    pub fn block(&self, paddr: u64) -> Result<Arc<Vec<u8>>> {
        if let Some(b) = self.cache.lock().unwrap().map.get(&paddr) {
            return Ok(b.clone());
        }
        let data = Arc::new(self.read_raw(paddr * self.block_size, self.block_size as usize)?);
        let mut c = self.cache.lock().unwrap();
        if c.map.insert(paddr, data.clone()).is_none() {
            c.order.push_back(paddr);
            while c.order.len() > CACHE_BLOCKS {
                if let Some(old) = c.order.pop_front() {
                    c.map.remove(&old);
                }
            }
        }
        Ok(data)
    }
}

/// Apre `path` e controlla se contiene il container con l'UUID cercato.
fn probe(path: &str, uuid: &[u8; 16]) -> Option<Source> {
    let base = crate::gpt::find_apfs_offset(path).ok()?;
    let file = open_file(path).ok()?;
    let src = Source { file, path: path.to_string(), base };
    let sb = read_rel(&src, 0, 4096).ok()?;
    (le32(&sb, 32) == NX_MAGIC && sb[72..88] == uuid[..]).then_some(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrittura_blocchi() {
        let mut p = std::env::temp_dir();
        p.push(format!("apfs-win-test-rw-{}.img", std::process::id()));
        let mut img = vec![0u8; 64 * 4096];
        img[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
        for i in 0..16 {
            img[72 + i] = 0xA0 + i as u8;
        }
        std::fs::write(&p, &img).unwrap();
        let ps = p.to_str().unwrap().to_string();

        let d = Device::open_rw(&ps, 0).unwrap();
        assert!(d.is_rw());
        // Popola la cache col vecchio contenuto, poi sovrascrive.
        assert_eq!(d.block(5).unwrap()[0], 0);
        let nuovo = vec![0x5Au8; 4096];
        d.write_block(5, &nuovo).unwrap();
        assert_eq!(*d.block(5).unwrap(), nuovo);
        assert!(d.write_block(5, &nuovo[..100]).is_err());
        d.flush().unwrap();

        // write_at_raw: non allineato rifiutato, allineato invalida la cache.
        assert!(d.write_at_raw(100, &nuovo).is_err());
        assert!(d.write_at_raw(4096, &nuovo[..100]).is_err());
        let altro = vec![0x77u8; 4096];
        d.write_at_raw(5 * 4096, &altro).unwrap();
        assert_eq!(*d.block(5).unwrap(), altro);
        d.write_block(5, &nuovo).unwrap();
        assert_eq!(d.uuid_of_container().unwrap()[0], 0xA0);

        // Seconda apertura in sola lettura vede i dati.
        let r = Device::open(&ps, 0).unwrap();
        assert!(!r.is_rw());
        assert_eq!(*r.block(5).unwrap(), nuovo);
        assert!(r.write_block(5, &nuovo).is_err());
        assert!(r.write_at_raw(0, &nuovo).is_err());
        assert_eq!(r.uuid_of_container().unwrap()[15], 0xAF);
        drop(d);
        drop(r);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn limite_di_scrittura() {
        let mut p = std::env::temp_dir();
        p.push(format!("apfs-win-test-lim-{}.img", std::process::id()));
        std::fs::write(&p, vec![0u8; 16 * 4096]).unwrap();
        let d = Device::open_rw(p.to_str().unwrap(), 0).unwrap();
        d.set_write_limit(8);
        let b = vec![1u8; 4096];
        d.write_block(7, &b).unwrap();
        assert!(d.write_block(8, &b).is_err());
        assert!(d.write_block(u64::MAX / 2, &b).is_err());
        d.write_at_raw(7 * 4096, &b).unwrap();
        assert!(d.write_at_raw(7 * 4096, &[b.clone(), b.clone()].concat()).is_err());
        assert!(d.write_at_raw(8 * 4096, &b).is_err());
        drop(d);
        let _ = std::fs::remove_file(&p);
    }
}
