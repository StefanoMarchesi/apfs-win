//! Mount del volume APFS come unità di Windows tramite WinFsp: in sola lettura
//! per impostazione predefinita, in lettura e scrittura (sperimentale) solo
//! sui container abilitati con --allow-uuid.
//!
//! La DLL di WinFsp (winfsp-a64.dll / winfsp-x64.dll) è caricata a runtime:
//! non servono né l'import library né gli header. Le strutture sono scritte
//! a mano seguendo inc/winfsp/fsctl.h e winfsp.h della versione 2.2.

use crate::bail;
use crate::container::Container;
use crate::copy::sanitize;
use crate::error::{Error, Result};
use crate::volume::{Inode, Volume, ROOT_DIR_ID};
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// ---------------------------------------------------------------- Win32 ----

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    sd: *mut c_void,
    inherit: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(h: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetLogicalDrives() -> u32;
    fn CreateEventW(sa: *const SecurityAttributes, manual: i32, initial: i32, name: *const u16) -> *mut c_void;
    fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> *mut c_void;
    fn SetEvent(h: *mut c_void) -> i32;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn SetConsoleCtrlHandler(f: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
    fn GetStdHandle(which: u32) -> *mut c_void;
}

#[link(name = "shell32")]
extern "system" {
    fn SHChangeNotify(event: i32, flags: u32, item1: *const c_void, item2: *const c_void);
}

const SHCNE_DRIVEREMOVED: i32 = 0x80;
const SHCNE_DRIVEADD: i32 = 0x100;
const SHCNF_PATHW: u32 = 0x5;

/// Avvisa Esplora file che un'unità è comparsa o sparita, così aggiorna
/// "Questo PC" senza dover premere F5.
fn notify_explorer(letter: char, added: bool) {
    let path = wide(&format!(r"{letter}:\"));
    let ev = if added { SHCNE_DRIVEADD } else { SHCNE_DRIVEREMOVED };
    unsafe { SHChangeNotify(ev, SHCNF_PATHW, path.as_ptr() as *const c_void, std::ptr::null()) };
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        s: *const u16,
        rev: u32,
        sd: *mut *mut c_void,
        len: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorLength(sd: *const c_void) -> u32;
    fn RegGetValueW(
        hkey: isize,
        sub: *const u16,
        val: *const u16,
        flags: u32,
        ty: *mut u32,
        data: *mut c_void,
        len: *mut u32,
    ) -> i32;
}

const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const RRF_RT_REG_SZ: u32 = 0x2;
const EVENT_MODIFY_STATE: u32 = 0x2;
const INFINITE: u32 = 0xffff_ffff;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Descrittore di sicurezza self-relative da una stringa SDDL.
fn sddl(s: &str) -> Result<Vec<u8>> {
    let w = wide(s);
    let mut p: *mut c_void = null_mut();
    let mut len = 0u32;
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut p, &mut len) == 0 {
            bail!("SDDL non valida: {s}");
        }
        let v = std::slice::from_raw_parts(p as *const u8, len as usize).to_vec();
        LocalFree(p);
        Ok(v)
    }
}

// --------------------------------------------------------------- WinFsp ----

/// FSP_FSCTL_FILE_INFO (72 byte).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileInfo {
    attributes: u32,
    reparse_tag: u32,
    allocation_size: u64,
    file_size: u64,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
    change_time: u64,
    index_number: u64,
    hard_links: u32,
    ea_size: u32,
}

/// FSP_FSCTL_VOLUME_INFO (88 byte).
#[repr(C)]
struct VolumeInfo {
    total_size: u64,
    free_size: u64,
    label_len: u16,
    label: [u16; 32],
}

const VOLUME_PARAMS_SIZE: usize = 504;
const DIR_INFO_HEADER: usize = 104;
const INTERFACE_SLOTS: usize = 64;

// Posizioni in FSP_FILE_SYSTEM_INTERFACE.
const I_GET_VOLUME_INFO: usize = 0;
const I_SET_VOLUME_LABEL: usize = 1;
const I_GET_SECURITY_BY_NAME: usize = 2;
const I_CREATE: usize = 3;
const I_OPEN: usize = 4;
const I_OVERWRITE: usize = 5;
const I_CLOSE: usize = 7;
const I_READ: usize = 8;
const I_WRITE: usize = 9;
const I_GET_FILE_INFO: usize = 11;
const I_SET_BASIC_INFO: usize = 12;
const I_SET_FILE_SIZE: usize = 13;
const I_CAN_DELETE: usize = 14;
const I_RENAME: usize = 15;
const I_GET_SECURITY: usize = 16;
const I_SET_SECURITY: usize = 17;
const I_READ_DIRECTORY: usize = 18;
/// Operazioni di modifica: WinFsp le richiede presenti anche su un volume in
/// sola lettura (senza Create e Overwrite rifiuta perfino le aperture).
const WRITE_SLOTS: [usize; 9] = [
    I_SET_VOLUME_LABEL,
    I_CREATE,
    I_OVERWRITE,
    I_WRITE,
    I_SET_BASIC_INFO,
    I_SET_FILE_SIZE,
    I_CAN_DELETE,
    I_RENAME,
    I_SET_SECURITY,
];

const STATUS_SUCCESS: i32 = 0;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010u32 as i32;
const STATUS_END_OF_FILE: i32 = 0xC000_0011u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BAu32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103u32 as i32;
const STATUS_IO_DEVICE_ERROR: i32 = 0xC000_0185u32 as i32;
const STATUS_INTERNAL_ERROR: i32 = 0xC000_00E5u32 as i32;
const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;

const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

type FnCreate = unsafe extern "system" fn(*const u16, *const u8, *const usize, *mut *mut c_void) -> i32;
type FnSetMountPoint = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
type FnStartDispatcher = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnFsVoid = unsafe extern "system" fn(*mut c_void);
type FnAddDirInfo = unsafe extern "system" fn(*const u8, *mut c_void, u32, *mut u32) -> u8;
type FnSetDebugLog = unsafe extern "system" fn(*mut c_void, u32);
type FnDebugLogSetHandle = unsafe extern "system" fn(*mut c_void);
type FnSetSd = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, *mut *mut c_void) -> i32;
type FnDeleteSd = unsafe extern "system" fn(*mut c_void, *const c_void);

struct Api {
    set_debug_log: FnSetDebugLog,
    debug_log_set_handle: FnDebugLogSetHandle,
    create: FnCreate,
    set_mount_point: FnSetMountPoint,
    start_dispatcher: FnStartDispatcher,
    stop_dispatcher: FnFsVoid,
    delete: FnFsVoid,
    add_dir_info: FnAddDirInfo,
    set_sd: FnSetSd,
    delete_sd: FnDeleteSd,
    set_sd_addr: usize,
}

fn winfsp_dll_path() -> String {
    let name = if cfg!(target_arch = "aarch64") {
        "winfsp-a64.dll"
    } else if cfg!(target_arch = "x86_64") {
        "winfsp-x64.dll"
    } else {
        "winfsp-x86.dll"
    };
    let mut buf = [0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    let ok = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(r"SOFTWARE\WOW6432Node\WinFsp").as_ptr(),
            wide("InstallDir").as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        )
    } == 0;
    let dir = if ok {
        String::from_utf16_lossy(&buf[..(len as usize / 2).saturating_sub(1)])
    } else {
        r"C:\Program Files (x86)\WinFsp\".to_string()
    };
    format!(r"{}\bin\{name}", dir.trim_end_matches('\\'))
}

fn load_api() -> Result<Api> {
    let path = winfsp_dll_path();
    unsafe {
        let h = LoadLibraryW(wide(&path).as_ptr());
        if h.is_null() {
            bail!("impossibile caricare {path}: WinFsp è installato?");
        }
        let sym = |n: &str| -> Result<*mut c_void> {
            let c = format!("{n}\0");
            let p = GetProcAddress(h, c.as_ptr());
            if p.is_null() {
                bail!("funzione {n} mancante in {path}");
            }
            Ok(p)
        };
        Ok(Api {
            set_debug_log: std::mem::transmute::<*mut c_void, FnSetDebugLog>(sym("FspFileSystemSetDebugLogF")?),
            debug_log_set_handle: std::mem::transmute::<*mut c_void, FnDebugLogSetHandle>(sym("FspDebugLogSetHandle")?),
            create: std::mem::transmute::<*mut c_void, FnCreate>(sym("FspFileSystemCreate")?),
            set_mount_point: std::mem::transmute::<*mut c_void, FnSetMountPoint>(sym("FspFileSystemSetMountPoint")?),
            start_dispatcher: std::mem::transmute::<*mut c_void, FnStartDispatcher>(sym("FspFileSystemStartDispatcher")?),
            stop_dispatcher: std::mem::transmute::<*mut c_void, FnFsVoid>(sym("FspFileSystemStopDispatcher")?),
            delete: std::mem::transmute::<*mut c_void, FnFsVoid>(sym("FspFileSystemDelete")?),
            add_dir_info: std::mem::transmute::<*mut c_void, FnAddDirInfo>(sym("FspFileSystemAddDirInfo")?),
            set_sd: std::mem::transmute::<*mut c_void, FnSetSd>(sym("FspSetSecurityDescriptor")?),
            delete_sd: std::mem::transmute::<*mut c_void, FnDeleteSd>(sym("FspDeleteSecurityDescriptor")?),
            set_sd_addr: sym("FspSetSecurityDescriptor")? as usize,
        })
    }
}

// ------------------------------------------------------- stato del mount ----

/// Contenuto di una cartella con i nomi già resi validi per Windows.
struct Listing {
    entries: Vec<(String, u64)>,
    /// Nomi reali su APFS, nello stesso ordine di `entries`.
    real: Vec<String>,
    index: HashMap<String, usize>,
}

/// Container e volume aperti. Il volume prende in prestito il container
/// (nel Box, quindi a indirizzo stabile): va sempre eliminato per primo.
struct Live {
    vol: Volume<'static>,
    c: Box<Container>,
}

impl Live {
    fn new(c: Container, vol_idx: usize) -> Result<Live> {
        let c = Box::new(c);
        let vol = c.volume(vol_idx)?;
        let vol: Volume<'static> = unsafe { std::mem::transmute::<Volume<'_>, Volume<'static>>(vol) };
        Ok(Live { vol, c })
    }
}

/// Dove riaprire il disco in scrittura dopo ogni transazione.
struct RwCfg {
    src: String,
    base: u64,
    vol_idx: usize,
}

struct VolRef<'a>(std::sync::RwLockReadGuard<'a, Option<Live>>);

impl std::ops::Deref for VolRef<'_> {
    type Target = Volume<'static>;
    fn deref(&self) -> &Volume<'static> {
        // Se anche ensure_live non è riuscito: panic catturato da `guard`
        // (STATUS_INTERNAL_ERROR) invece di dati sbagliati.
        &self.0.as_ref().expect("volume non disponibile (riapertura non riuscita)").vol
    }
}

/// Cache svuotata a ogni scrittura. Il contatore di generazione sta sotto lo
/// stesso lock della mappa: un valore letto dal disco prima di
/// un'invalidazione (generazione diversa) non viene più inserito dopo.
struct GenCache<V> {
    inner: Mutex<(u64, HashMap<u64, V>)>,
    max: usize,
}

impl<V: Clone> GenCache<V> {
    fn new(max: usize) -> Self {
        GenCache { inner: Mutex::new((0, HashMap::new())), max }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, (u64, HashMap<u64, V>)> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Generazione da leggere PRIMA di leggere il valore dal disco.
    fn gen(&self) -> u64 {
        self.lock().0
    }
    fn get(&self, k: u64) -> Option<V> {
        self.lock().1.get(&k).cloned()
    }
    /// Inserisce solo se nessuna invalidazione è avvenuta dopo `gen0`.
    fn insert(&self, gen0: u64, k: u64, v: V) -> bool {
        let mut g = self.lock();
        if g.0 != gen0 {
            return false;
        }
        if g.1.len() > self.max {
            g.1.clear();
        }
        g.1.insert(k, v);
        true
    }
    fn invalidate(&self) {
        let mut g = self.lock();
        g.0 += 1;
        g.1.clear();
    }
}

/// Quale handle tiene in memoria il buffer di scrittura di ciascun inode:
/// al massimo uno per inode, così due handle non si sovrascrivono a vicenda
/// in silenzio (il secondo riceve STATUS_SHARING_VIOLATION).
#[derive(Default)]
struct BufOwners(Mutex<HashMap<u64, usize>>);

impl BufOwners {
    fn claim(&self, id: u64, who: usize) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(&id) {
            Some(&o) if o != who => false,
            _ => {
                m.insert(id, who);
                true
            }
        }
    }
    fn held_by_other(&self, id: u64, who: usize) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_some_and(|&o| o != who)
    }
    fn release(&self, id: u64, who: usize) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.get(&id) == Some(&who) {
            m.remove(&id);
        }
    }
}

/// Oltre questa dimensione un file esistente non si carica in memoria per
/// modificarlo: si può solo accodare dalla fine o sovrascrivere per intero.
const MAX_LOAD: u64 = 256 << 20;
const TOO_BIG: &str = "file troppo grande per essere modificato";

#[derive(Debug, PartialEq)]
enum Load {
    /// Tutto il contenuto in memoria (base 0).
    All,
    /// Niente in memoria: si accoda dal byte `size` (base = size).
    Append,
}

/// Come preparare il buffer di un file esistente di `size` byte alla prima
/// modifica, che parte dall'offset `want`.
fn load_plan(size: u64, want: u64, bs: u64) -> std::result::Result<Load, String> {
    if size <= MAX_LOAD {
        Ok(Load::All)
    } else if want >= size && size % bs == 0 {
        Ok(Load::Append)
    } else {
        Err(format!(
            "{TOO_BIG}: {size} byte (oltre {MAX_LOAD} si può solo accodare dalla fine, con dimensione multipla di {bs}, o sovrascrivere per intero)"
        ))
    }
}

/// Percorso Windows di un inode risalendo i genitori. `parent_of` dà il
/// genitore, `name_in(dir, id)` il nome (già valido per Windows) di `id` in `dir`.
fn path_by_id(
    id: u64,
    parent_of: &dyn Fn(u64) -> Option<u64>,
    name_in: &dyn Fn(u64, u64) -> Option<String>,
) -> Option<String> {
    let mut comps = Vec::new();
    let mut cur = id;
    for _ in 0..4096 {
        if cur == ROOT_DIR_ID {
            comps.reverse();
            return Some(format!("\\{}", comps.join("\\")));
        }
        let parent = parent_of(cur)?;
        if parent == cur {
            return None;
        }
        comps.push(name_in(parent, cur)?);
        cur = parent;
    }
    None
}

const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043u32 as i32;
const STATUS_FILE_TOO_LARGE: i32 = 0xC000_0904u32 as i32;

struct Fs {
    live: std::sync::RwLock<Option<Live>>,
    rw: Option<RwCfg>,
    free_bytes: std::sync::atomic::AtomicU64,
    api: Api,
    sd: Vec<u8>,
    label: Vec<u16>,
    total_size: u64,
    block_size: u64,
    listings: GenCache<Arc<Listing>>,
    inodes: GenCache<Inode>,
    /// Numero di scritture completate: invalida il read-ahead degli handle.
    writes: std::sync::atomic::AtomicU64,
    buffers: BufOwners,
    /// Attributi Windows e permessi per inode, tenuti in memoria finché il
    /// volume è montato (il Cestino li pretende coerenti).
    meta: Mutex<HashMap<u64, Meta>>,
    /// Inode di cui l'xattr `META_XATTR` è già stato letto (o deciso).
    meta_checked: Mutex<std::collections::HashSet<u64>>,
    meta_path: Option<String>,
}

#[derive(Default, Clone, Debug, PartialEq)]
struct Meta {
    attrs: Option<u32>,
    sd: Option<Vec<u8>>,
    /// Salvato nel volume come xattr: non va più nel file in ProgramData.
    in_apfs: bool,
}

/// Attributo esteso con attributi Windows e security descriptor.
const META_XATTR: &str = "com.apfsread.meta";
/// Tetto alla dimensione dell'xattr (APFS ne incorpora al massimo 3804).
const META_MAX: usize = 4096;
const META_VERSION: u8 = 1;

/// Formato dell'xattr: versione (1), attributi presenti (0/1), attributi
/// (u32 LE), poi il security descriptor self-relative (se c'è).
fn encode_meta(m: &Meta) -> Vec<u8> {
    let mut v = vec![META_VERSION, m.attrs.is_some() as u8];
    v.extend_from_slice(&m.attrs.unwrap_or(0).to_le_bytes());
    if let Some(sd) = &m.sd {
        v.extend_from_slice(sd);
    }
    v
}

/// Legge l'xattr; None se il formato non è riconosciuto (allora si ignora).
fn decode_meta(b: &[u8]) -> Option<Meta> {
    if b.len() < 6 || b[0] != META_VERSION || b[1] > 1 {
        return None;
    }
    let attrs = (b[1] == 1).then(|| u32::from_le_bytes(b[2..6].try_into().unwrap()));
    let sd = &b[6..];
    // Security descriptor self-relative: revisione 1, flag SE_SELF_RELATIVE
    // (0x8000), almeno l'intestazione da 20 byte.
    let sd = if sd.is_empty() {
        None
    } else if sd.len() >= 20 && sd[0] == 1 && u16::from_le_bytes([sd[2], sd[3]]) & 0x8000 != 0 {
        Some(sd.to_vec())
    } else {
        return None;
    };
    Some(Meta { attrs, sd, in_apfs: true })
}

/// Contenuto in memoria di un file aperto in scrittura. `data` parte dal byte
/// `base` del file: i byte precedenti sono già su disco (scrittura a pezzi per
/// i file grandi, così non servono GB di RAM).
#[derive(Default)]
struct WBuf {
    data: Option<Vec<u8>>,
    dirty: bool,
    base: u64,
    /// Dimensione dichiarata da Windows (SetEndOfFile) ma non ancora scritta:
    /// i byte mancanti sono zeri, senza occupare memoria.
    eof: u64,
}

/// Oltre questa quantità di dati in memoria si scrive su disco un pezzo.
const SPILL: usize = 64 << 20;
/// Ultimi byte che restano in memoria a ogni pezzo: Windows consegna le
/// scritture da più thread, quindi arrivano leggermente fuori ordine.
const KEEP: u64 = 16 << 20;

/// Un file aperto da Windows.
struct Handle {
    ino: Inode,
    name: String,
    size: u64,
    ra: Mutex<ReadAhead>,
    path: Mutex<String>,
    wbuf: Mutex<WBuf>,
}

fn new_handle(ino: Inode, name: String, size: u64, path: String) -> Handle {
    Handle { ino, name, size, ra: Mutex::new(ReadAhead::default()), path: Mutex::new(path), wbuf: Mutex::new(WBuf::default()) }
}

impl Handle {
    /// Indirizzo dell'handle: identifica il proprietario del buffer.
    fn who(&self) -> usize {
        self as *const Handle as usize
    }

    /// Inode com'è ora sul disco (dopo eventuali scritture di altri handle).
    fn fresh(&self) -> Result<Inode> {
        fs().inode(self.ino.id)
    }

    fn cur_size(&self) -> u64 {
        let w = self.wbuf.lock().unwrap_or_else(|e| e.into_inner());
        match w.data.as_ref() {
            Some(d) => (w.base + d.len() as u64).max(w.eof),
            None => self.fresh().map(|i| fs().size_of(&i)).unwrap_or(self.size),
        }
    }

    /// Percorso APFS attuale del file di questo handle, ritrovato dall'inode
    /// se un altro handle l'ha rinominato o spostato. Errore se non esiste più.
    fn apfs_path_now(&self) -> Result<String> {
        let f = fs();
        let mut p = self.path.lock().unwrap_or_else(|e| e.into_inner());
        if f.resolve(&p).ok() != Some(self.ino.id) {
            let Some(np) = f.path_of(self.ino.id) else {
                bail!("{}: il file non esiste più (cancellato o non raggiungibile): scrittura annullata", self.name);
            };
            eprintln!("{}: il file ora si trova in {np}", *p);
            *p = np;
        }
        f.apfs_path(&p).map_err(|_| Error::msg("percorso non più valido"))
    }

    /// Prende il buffer di scrittura di questo inode (uno solo per inode).
    fn claim(&self) -> std::result::Result<(), i32> {
        if fs().buffers.claim(self.ino.id, self.who()) {
            Ok(())
        } else {
            eprintln!("{}: già in modifica da un altro handle: scrittura rifiutata", self.name);
            Err(STATUS_SHARING_VIOLATION)
        }
    }

    /// Libera il buffer (dopo una scrittura completa o alla chiusura).
    fn release(&self, w: &mut WBuf) {
        *w = WBuf::default();
        fs().buffers.release(self.ino.id, self.who());
    }

    /// Controlli di `write_file` anticipati alla prima modifica (A1): il
    /// file esiste ancora, è raggiungibile e si può scrivere.
    fn validate_write(&self) -> std::result::Result<(), i32> {
        let r = (|| -> Result<()> {
            let ino = self.fresh()?;
            self.apfs_path_now()?;
            let f = fs();
            if let Some(r) = Fs::quick_block(&ino) {
                bail!("{}: {r}", self.name);
            }
            let vol = f.vol();
            crate::write::check_file_writable(&vol, &ino, ino.parent, &self.name)
        })();
        r.map_err(|e| {
            eprintln!("scrittura rifiutata: {e}");
            STATUS_ACCESS_DENIED
        })
    }

    /// Prepara il buffer prima di una modifica che parte da `want`: prende
    /// il buffer, convalida (solo alla prima modifica) e carica il contenuto
    /// attuale se serve. Restituisce lo stato NTSTATUS in caso di errore.
    fn prepare(&self, w: &mut WBuf, want: u64) -> std::result::Result<(), i32> {
        // Prima i controlli, poi il possesso del buffer: un rifiuto non deve
        // bloccare gli altri handle.
        if !w.dirty {
            self.validate_write()?;
        }
        self.claim()?;
        self.load_buf(w, want).map_err(|e| {
            if e.0.starts_with(TOO_BIG) {
                eprintln!("{e}");
                STATUS_FILE_TOO_LARGE
            } else {
                io_err(e)
            }
        })
    }

    /// Carica in memoria il contenuto attuale (una volta sola), letto
    /// dall'inode com'è ora. I file oltre MAX_LOAD non si caricano.
    fn load_buf(&self, w: &mut WBuf, want: u64) -> Result<()> {
        if w.data.is_some() {
            return Ok(());
        }
        let f = fs();
        let ino = self.fresh()?;
        let size = f.size_of(&ino);
        match load_plan(size, want, f.block_size).map_err(Error::msg)? {
            Load::All => {
                let mut d = vec![0u8; size as usize];
                if size > 0 {
                    let vol = f.vol();
                    let n = vol.read_file(&ino, 0, &mut d)?;
                    d.truncate(n);
                }
                w.data = Some(d);
                w.base = 0;
            }
            Load::Append => {
                w.data = Some(Vec::new());
                w.base = size;
            }
        }
        Ok(())
    }

    /// Scrive su disco i blocchi interi (tutto se `last`) e li toglie dalla
    /// memoria; il primo pezzo sostituisce il contenuto del file.
    fn stream_out(&self, w: &mut WBuf, last: bool) -> Result<()> {
        let f = fs();
        let bs = f.block_size;
        let len = w.data.as_ref().map_or(0, |d| d.len()) as u64;
        let upto = if last { len } else { len.saturating_sub(KEEP) / bs * bs };
        if upto == 0 && !(last && w.base == 0) {
            return Ok(());
        }
        let ap = self.apfs_path_now()?;
        let id = Some(self.ino.id);
        let base = w.base;
        let d = w.data.as_mut().unwrap();
        let chunk = &d[..upto as usize];
        if base == 0 {
            f.with_write(|c, vi| crate::write::write_file_expect(c, vi, &ap, chunk, id))?;
        } else {
            f.with_write(|c, vi| crate::write::append_file_expect(c, vi, &ap, base, chunk, id))?;
        }
        d.drain(..upto as usize);
        w.base += upto;
        Ok(())
    }

    /// Scrive su disco il contenuto modificato.
    fn flush(&self, last: bool) -> Result<()> {
        let mut w = self.wbuf.lock().unwrap_or_else(|e| e.into_inner());
        if !w.dirty {
            return Ok(());
        }
        if last {
            // byte dichiarati ma mai scritti: zeri, a pezzi
            loop {
                let have = w.base + w.data.as_ref().map_or(0, |d| d.len() as u64);
                if have >= w.eof {
                    break;
                }
                let add = (w.eof - have).min(SPILL as u64) as usize;
                let d = w.data.get_or_insert_with(Vec::new);
                let l = d.len();
                d.resize(l + add, 0);
                if w.base + w.data.as_ref().unwrap().len() as u64 >= w.eof {
                    break;
                }
                self.stream_out(&mut w, false)?;
            }
        }
        if w.base == 0 {
            // file ancora interamente in memoria: lo riscrive tutto
            let f = fs();
            let ap = self.apfs_path_now()?;
            let id = Some(self.ino.id);
            let data = w.data.as_deref().unwrap_or(&[]);
            let dlen = data.len() as u64;
            f.with_write(|c, vi| crate::write::write_file_expect(c, vi, &ap, data, id))?;
            // Una dimensione dichiarata (SetEndOfFile) oltre i dati scritti
            // si completa solo alla scrittura finale: resta da fare.
            w.dirty = w.eof > dlen;
            return Ok(());
        }
        self.stream_out(&mut w, last)?;
        let have = w.base + w.data.as_ref().map_or(0, |d| d.len() as u64);
        w.dirty = !last && (w.data.as_ref().is_some_and(|d| !d.is_empty()) || w.eof > have);
        Ok(())
    }
}
/// Finestra minima e massima del read-ahead.
const RA_MIN: usize = 256 << 10;
const RA_MAX: usize = 8 << 20;

/// Read-ahead di un handle: quando le letture sono consecutive legge dal
/// disco blocchi sempre più grandi (fino a 8 MiB) e serve le richieste
/// successive dalla memoria. Le letture casuali vanno dirette al disco.
#[derive(Default)]
struct ReadAhead {
    start: u64,
    data: Vec<u8>,
    /// Offset atteso della prossima lettura se l'accesso è sequenziale.
    next: u64,
    window: usize,
    /// `Fs::writes` quando `data` è stato letto: dopo una scrittura i dati
    /// in memoria potrebbero essere vecchi e si scartano.
    gen: u64,
}

static FS: OnceLock<Fs> = OnceLock::new();
static STOP_EVENT: AtomicUsize = AtomicUsize::new(0);

fn fs() -> &'static Fs {
    FS.get().expect("file system non inizializzato")
}

fn io_err(e: Error) -> i32 {
    eprintln!("errore di lettura: {e}");
    STATUS_IO_DEVICE_ERROR
}

fn guard(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(STATUS_INTERNAL_ERROR)
}

/// Nanosecondi dal 1970 -> FILETIME (intervalli di 100 ns dal 1601).
fn filetime(ns: u64) -> u64 {
    ns / 100 + 116_444_736_000_000_000
}

fn meta_file(uuid: &[u8]) -> String {
    let hex: String = uuid.iter().map(|b| format!("{b:02X}")).collect();
    format!(r"C:\ProgramData\apfsread\meta-{hex}.bin")
}

fn load_meta(path: &str) -> HashMap<u64, Meta> {
    let mut m = HashMap::new();
    let Ok(b) = std::fs::read(path) else { return m };
    let mut o = 0usize;
    while o + 17 <= b.len() {
        let id = u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let has_attrs = b[o + 8] != 0;
        let attrs = u32::from_le_bytes(b[o + 9..o + 13].try_into().unwrap());
        let n = u32::from_le_bytes(b[o + 13..o + 17].try_into().unwrap()) as usize;
        o += 17;
        if o + n > b.len() {
            break;
        }
        let sd = if n > 0 { Some(b[o..o + n].to_vec()) } else { None };
        o += n;
        m.insert(id, Meta { attrs: has_attrs.then_some(attrs), sd, in_apfs: false });
    }
    m
}

impl Fs {
    /// Salva su disco (fuori dal volume) gli attributi e i permessi tenuti
    /// da Windows: il Cestino li pretende uguali a ogni montaggio.
    fn save_meta(&self) {
        let Some(path) = self.meta_path.as_ref() else { return };
        let mut out = Vec::new();
        for (id, m) in self.meta.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if m.in_apfs {
                continue; // già nel volume
            }
            out.extend_from_slice(&id.to_le_bytes());
            out.push(m.attrs.is_some() as u8);
            out.extend_from_slice(&m.attrs.unwrap_or(0).to_le_bytes());
            let sd = m.sd.as_deref().unwrap_or(&[]);
            out.extend_from_slice(&(sd.len() as u32).to_le_bytes());
            out.extend_from_slice(sd);
        }
        let _ = std::fs::create_dir_all(r"C:\ProgramData\apfsread");
        if let Err(e) = std::fs::write(path, out) {
            eprintln!("attenzione: attributi non salvati: {e}");
        }
    }

    /// Attributi e permessi salvati per un inode: prima l'xattr nel volume
    /// (letto una volta e poi tenuto in memoria), altrimenti il vecchio file
    /// in ProgramData. Solo nei mount in scrittura, come prima.
    fn meta_of(&self, id: u64) -> Option<Meta> {
        self.rw.as_ref()?;
        let checked = self.meta_checked.lock().unwrap_or_else(|e| e.into_inner()).contains(&id);
        if !checked {
            let x = self.vol().xattr(id, META_XATTR);
            let mut m = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            let mut ck = self.meta_checked.lock().unwrap_or_else(|e| e.into_inner());
            // Un set_meta concorrente ha già deciso: non sovrascrivere.
            if !ck.contains(&id) {
                match x {
                    Ok(Some(b)) => match decode_meta(&b) {
                        Some(meta) => {
                            m.insert(id, meta);
                        }
                        None => eprintln!("attenzione: {META_XATTR} dell'inode {id} non riconosciuto: ignorato"),
                    },
                    Ok(None) => {}
                    Err(e) => {
                        // Riprova alla prossima richiesta.
                        eprintln!("lettura di {META_XATTR} (inode {id}) non riuscita: {e}");
                        return m.get(&id).cloned();
                    }
                }
                ck.insert(id);
            }
        }
        self.meta.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    /// Modifica attributi/permessi di un inode, li salva nel volume come
    /// xattr quando servono (attributi oltre ARCHIVE o un security
    /// descriptor, o se erano già nel volume) e, se non si può, nel file.
    fn set_meta(&self, id: u64, update: impl FnOnce(&mut Meta)) {
        let before = self.meta_of(id).unwrap_or_default();
        let mut m = before.clone();
        update(&mut m);
        let meaningful = m.sd.is_some() || m.attrs.is_some_and(|a| a & 0x7 != 0);
        let mut in_apfs = false;
        if before.in_apfs || meaningful {
            let enc = encode_meta(&Meta { in_apfs: false, ..m.clone() });
            match self.with_write(|c, vi| crate::write::set_xattr(c, vi, id, META_XATTR, &enc, META_MAX)) {
                Ok(()) => in_apfs = true,
                Err(e) => {
                    eprintln!("attributi dell'inode {id} non salvati nel volume ({e}): uso il file in ProgramData");
                    if before.in_apfs {
                        eprintln!("attenzione: nel volume resta la versione precedente degli attributi dell'inode {id}");
                    }
                }
            }
        }
        m.in_apfs = in_apfs;
        self.meta.lock().unwrap_or_else(|e| e.into_inner()).insert(id, m);
        self.meta_checked.lock().unwrap_or_else(|e| e.into_inner()).insert(id);
        self.save_meta();
    }

    /// Flag BSD che bloccano ogni modifica (uchg, schg, uappnd, sappnd).
    fn immutable(ino: &Inode) -> bool {
        ino.bsd_flags & (0x2 | 0x4 | 0x2_0000 | 0x4_0000) != 0
    }

    /// Controlli economici: perché Windows non deve poter modificare o
    /// cancellare questo elemento (mostrato come sola lettura).
    fn quick_block(ino: &Inode) -> Option<&'static str> {
        if Self::immutable(ino) {
            return Some("bloccato dal Mac (flag uchg/schg)");
        }
        if ino.is_dir() {
            return None;
        }
        if !ino.is_file() {
            return Some("link simbolico o file speciale");
        }
        if ino.mode & 0o200 == 0 {
            return Some("permessi di sola lettura");
        }
        if ino.nlink > 1 {
            return Some("ha più hard link");
        }
        if ino.is_compressed() {
            return Some("file compresso");
        }
        None
    }

    /// Come `quick_block`, più il controllo (costoso) degli attributi estesi
    /// su stream, come la resource fork.
    fn write_block(&self, ino: &Inode) -> Option<&'static str> {
        if let Some(r) = Self::quick_block(ino) {
            return Some(r);
        }
        if ino.is_dir() {
            return None;
        }
        let mut stream = false;
        let _ = self.vol().records(ino.id, 4, &mut |_, v| {
            if v.len() >= 2 && u16::from_le_bytes([v[0], v[1]]) & 0x1 != 0 {
                stream = true;
            }
            Ok(())
        });
        stream.then_some("ha attributi estesi su stream (resource fork)")
    }

    fn vol(&self) -> VolRef<'_> {
        self.ensure_live();
        VolRef(self.live.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn invalidate(&self) {
        self.listings.invalidate();
        self.inodes.invalidate();
        self.writes.fetch_add(1, Ordering::SeqCst);
    }

    /// Esegue una modifica su disco con il container aperto in scrittura, poi
    /// riapre tutto (nuovo xid) e svuota le cache.
    fn with_write<R>(&self, f: impl FnOnce(&Container, usize) -> Result<R>) -> Result<R> {
        let cfg = self.rw.as_ref().ok_or_else(|| Error::msg("volume in sola lettura"))?;
        self.ensure_live();
        let mut g = self.live.write().unwrap_or_else(|e| e.into_inner());
        let live = g.take().ok_or_else(|| Error::msg("volume non disponibile (riapertura non riuscita)"))?;
        let r = f(&live.c, cfg.vol_idx);
        drop(live);
        let reopened = self.reopen(cfg);
        if let Ok(l) = reopened {
            *g = Some(l);
        }
        // Invalida ancora col lock esclusivo: nessuno può leggere dal volume
        // nuovo e trovare nelle cache valori di quello vecchio.
        self.invalidate();
        drop(g);
        match (r, self.live.read().unwrap_or_else(|e| e.into_inner()).is_some()) {
            (r, true) => r,
            (Ok(_), false) => Err(Error::msg("scrittura riuscita ma riapertura del volume non riuscita")),
            (Err(e), false) => Err(e),
        }
    }

    /// Riapre container e volume (fino a 3 tentativi) e aggiorna lo spazio libero.
    fn reopen(&self, cfg: &RwCfg) -> Result<Live> {
        let mut last = Error::msg("riapertura non tentata");
        for i in 0..3 {
            if i > 0 {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            let r = crate::device::Device::open_rw(&cfg.src, cfg.base)
                .and_then(Container::open)
                .and_then(|c| {
                    if let Ok(fb) = crate::write::free_blocks(&c) {
                        self.free_bytes.store(fb * c.block_size, Ordering::Relaxed);
                    }
                    Live::new(c, cfg.vol_idx)
                });
            match r {
                Ok(l) => return Ok(l),
                Err(e) => {
                    eprintln!("riapertura del volume non riuscita (tentativo {}): {e}", i + 1);
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Se una riapertura precedente è fallita, riprova prima di usare il volume.
    fn ensure_live(&self) {
        if self.live.read().unwrap_or_else(|e| e.into_inner()).is_some() {
            return;
        }
        let Some(cfg) = self.rw.as_ref() else { return };
        let mut g = self.live.write().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            if let Ok(l) = self.reopen(cfg) {
                *g = Some(l);
            }
        }
    }

    /// C'è spazio per scrivere `bytes` byte di dati (più un margine per i
    /// metadati)? Lo spazio liberato dalla vecchia versione del file non
    /// conta: si libera solo a transazione completata.
    fn has_room(&self, bytes: u64) -> bool {
        let margin = 256 * self.block_size;
        bytes.div_ceil(self.block_size) * self.block_size + margin <= self.free_bytes.load(Ordering::Relaxed)
    }

    /// Percorso Windows -> percorso APFS con i nomi reali. L'ultimo
    /// componente può non esistere (creazione); gli altri sì.
    fn apfs_path(&self, path: &str) -> std::result::Result<String, i32> {
        let comps: Vec<&str> = path.split('\\').filter(|s| !s.is_empty()).collect();
        let mut cur = ROOT_DIR_ID;
        let mut out = String::new();
        for (i, comp) in comps.iter().enumerate() {
            let last = i + 1 == comps.len();
            let l = self.listing(cur).map_err(|_| STATUS_OBJECT_PATH_NOT_FOUND)?;
            match l.index.get(&self.vol().norm(comp)) {
                Some(&k) => {
                    cur = l.entries[k].1;
                    out.push('/');
                    out.push_str(&l.real[k]);
                }
                None if last => {
                    out.push('/');
                    out.push_str(comp);
                }
                None => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
            }
        }
        Ok(out)
    }

    fn inode(&self, id: u64) -> Result<Inode> {
        if let Some(i) = self.inodes.get(id) {
            return Ok(i);
        }
        let gen0 = self.inodes.gen();
        let i = self.vol().inode(id)?;
        self.inodes.insert(gen0, id, i.clone());
        Ok(i)
    }

    /// Percorso Windows attuale di un inode (dopo rinomine fatte da altri handle).
    fn path_of(&self, id: u64) -> Option<String> {
        path_by_id(
            id,
            &|i| self.inode(i).ok().map(|n| n.parent),
            &|dir, i| self.listing(dir).ok()?.entries.iter().find(|e| e.1 == i).map(|e| e.0.clone()),
        )
    }

    fn listing(&self, dir: u64) -> Result<Arc<Listing>> {
        if let Some(l) = self.listings.get(dir) {
            return Ok(l);
        }
        let gen0 = self.listings.gen();
        let vol = self.vol();
        let mut all: Vec<(String, u64, String)> =
            vol.readdir(dir)?.into_iter().map(|e| (sanitize(&e.name).0, e.id, e.name.clone())).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let index = all.iter().enumerate().map(|(i, e)| (vol.norm(&e.0), i)).collect();
        let real = all.iter().map(|e| e.2.clone()).collect();
        let entries = all.into_iter().map(|e| (e.0, e.1)).collect();
        let l = Arc::new(Listing { entries, real, index });
        drop(vol);
        self.listings.insert(gen0, dir, l.clone());
        Ok(l)
    }

    /// Percorso Windows ("\cartella\file") -> id dell'inode.
    fn resolve(&self, path: &str) -> std::result::Result<u64, i32> {
        let comps: Vec<&str> = path.split('\\').filter(|s| !s.is_empty()).collect();
        let mut cur = ROOT_DIR_ID;
        for (i, comp) in comps.iter().enumerate() {
            let last = i + 1 == comps.len();
            let not_found = if last { STATUS_OBJECT_NAME_NOT_FOUND } else { STATUS_OBJECT_PATH_NOT_FOUND };
            let l = self.listing(cur).map_err(|_| not_found)?;
            match l.index.get(&self.vol().norm(comp)) {
                Some(&k) => cur = l.entries[k].1,
                None => return Err(not_found),
            }
        }
        Ok(cur)
    }

    fn size_of(&self, ino: &Inode) -> u64 {
        if ino.is_dir() {
            0
        } else {
            self.vol().file_size(ino).unwrap_or(ino.size)
        }
    }

    fn info(&self, ino: &Inode, name: &str, size: u64) -> FileInfo {
        let mut attrs = if ino.is_dir() {
            FILE_ATTRIBUTE_DIRECTORY
        } else if self.rw.is_some() {
            if Self::quick_block(ino).is_some() { FILE_ATTRIBUTE_READONLY } else { 0x80 }
        } else {
            FILE_ATTRIBUTE_READONLY
        };
        if name.starts_with('.') && name != "." && name != ".." {
            attrs |= FILE_ATTRIBUTE_HIDDEN;
        }
        if self.rw.is_some() && ino.is_dir() && Self::immutable(ino) {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        if let Some(a) = self.meta_of(ino.id).and_then(|m| m.attrs) {
            attrs = (attrs & FILE_ATTRIBUTE_DIRECTORY) | (a & 0x27);
            // Gli attributi salvati da Windows non tolgono mai la sola
            // lettura imposta dal Mac (flag, permessi, link, compressione).
            let blocked = if ino.is_dir() { Self::immutable(ino) } else { Self::quick_block(ino).is_some() };
            if self.rw.is_none() || blocked {
                attrs |= FILE_ATTRIBUTE_READONLY;
            }
            if attrs == 0 {
                attrs = 0x80;
            }
        }
        FileInfo {
            attributes: attrs,
            allocation_size: (size + 4095) & !4095,
            file_size: size,
            creation_time: filetime(ino.create_ns),
            last_access_time: filetime(ino.access_ns),
            last_write_time: filetime(ino.mod_ns),
            change_time: filetime(ino.change_ns),
            index_number: ino.id,
            ..Default::default()
        }
    }

    unsafe fn copy_sd(&self, id: u64, sd: *mut c_void, psize: *mut usize) -> i32 {
        if psize.is_null() {
            return STATUS_SUCCESS;
        }
        let own = self.meta_of(id).and_then(|m| m.sd);
        let src: &[u8] = own.as_deref().unwrap_or(&self.sd);
        let need = src.len();
        if *psize < need {
            *psize = need;
            return STATUS_BUFFER_OVERFLOW;
        }
        if !sd.is_null() {
            std::ptr::copy_nonoverlapping(src.as_ptr(), sd as *mut u8, need);
        }
        *psize = need;
        STATUS_SUCCESS
    }
}

fn last_name(path: &str) -> String {
    path.rsplit('\\').find(|s| !s.is_empty()).unwrap_or("").to_string()
}

// ------------------------------------------------------------- callback ----

unsafe extern "system" fn cb_get_volume_info(_fs: *mut c_void, vi: *mut VolumeInfo) -> i32 {
    guard(|| {
        let f = fs();
        let v = &mut *vi;
        v.total_size = f.total_size;
        v.free_size = f.free_bytes.load(Ordering::Relaxed);
        let n = f.label.len().min(32);
        v.label[..n].copy_from_slice(&f.label[..n]);
        v.label_len = (n * 2) as u16;
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_get_security_by_name(
    _fs: *mut c_void,
    name: *const u16,
    pattr: *mut u32,
    sd: *mut c_void,
    psize: *mut usize,
) -> i32 {
    guard(|| {
        let f = fs();
        let path = from_wide(name);
        let id = match f.resolve(&path) {
            Ok(id) => id,
            Err(s) => return s,
        };
        if !pattr.is_null() {
            match f.inode(id) {
                Ok(ino) => *pattr = f.info(&ino, &last_name(&path), 0).attributes,
                Err(e) => return io_err(e),
            }
        }
        f.copy_sd(id, sd, psize)
    })
}

unsafe extern "system" fn cb_open(
    _fs: *mut c_void,
    name: *const u16,
    create_options: u32,
    granted: u32,
    pctx: *mut *mut c_void,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let f = fs();
        let path = from_wide(name);
        let id = match f.resolve(&path) {
            Ok(id) => id,
            Err(s) => return s,
        };
        let ino = match f.inode(id) {
            Ok(i) => i,
            Err(e) => return io_err(e),
        };
        if create_options & FILE_DIRECTORY_FILE != 0 && !ino.is_dir() {
            return STATUS_NOT_A_DIRECTORY;
        }
        if create_options & FILE_NON_DIRECTORY_FILE != 0 && ino.is_dir() {
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        if f.rw.is_some() && (granted & 0x6 != 0 || create_options & 0x1000 != 0) {
            if let Some(r) = f.write_block(&ino) {
                eprintln!("rifiutato: {path} ({r})");
                return STATUS_ACCESS_DENIED;
            }
        }
        let name = last_name(&path);
        let size = f.size_of(&ino);
        *info = f.info(&ino, &name, size);
        *pctx = Box::into_raw(Box::new(new_handle(ino, name, size, path))) as *mut c_void;
        STATUS_SUCCESS
    })
}

/// Risposta a ogni tentativo di modifica. Ignora i parametri: con la
/// convenzione di chiamata C di ARM64 e x64 è il chiamante a gestirli, quindi
/// una sola funzione va bene per firme diverse.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
unsafe extern "system" fn cb_write_protected() -> i32 {
    STATUS_MEDIA_WRITE_PROTECTED
}

unsafe extern "system" fn cb_close(_fs: *mut c_void, ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let h = Box::from_raw(ctx as *mut Handle);
    let _ = guard(|| {
        if let Err(e) = h.flush(true) {
            eprintln!("errore di scrittura alla chiusura di {}: {e}", h.name);
        }
        0
    });
    // Sempre, anche se la scrittura è fallita: l'handle sparisce.
    let _ = guard(|| {
        let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
        h.release(&mut w);
        0
    });
}

// ----------------------------------------------- callback di scrittura ----

const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_CANNOT_DELETE: i32 = 0xC000_0121u32 as i32;
const STATUS_DISK_FULL: i32 = 0xC000_007Fu32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;

fn write_err(e: Error) -> i32 {
    eprintln!("errore di scrittura: {e}");
    if e.0.contains("nessun blocco libero") || e.0.contains("esaurit") {
        STATUS_DISK_FULL
    } else {
        STATUS_IO_DEVICE_ERROR
    }
}

unsafe extern "system" fn cb_create(
    _fs: *mut c_void,
    name: *const u16,
    create_options: u32,
    _granted: u32,
    attrs: u32,
    sd_in: *mut c_void,
    _alloc: u64,
    pctx: *mut *mut c_void,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let f = fs();
        let path = from_wide(name);
        if f.resolve(&path).is_ok() {
            return STATUS_OBJECT_NAME_COLLISION;
        }
        let ap = match f.apfs_path(&path) {
            Ok(p) => p,
            Err(s) => return s,
        };
        let is_dir = create_options & FILE_DIRECTORY_FILE != 0;
        if std::env::var_os("APFSREAD_TRACE").is_some() && path.to_ascii_lowercase().contains("recycle") {
            let n = if sd_in.is_null() { 0 } else { GetSecurityDescriptorLength(sd_in) };
            eprintln!("create {path} dir={is_dir} attrs={attrs:#x} sd_len={n}");
        }
        let r = f.with_write(|c, vi| {
            if is_dir {
                crate::write::mkdir(c, vi, &ap)
            } else {
                crate::write::create_file(c, vi, &ap, &[])
            }
        });
        if let Err(e) = r {
            return write_err(e);
        }
        let id = match f.resolve(&path) {
            Ok(id) => id,
            Err(s) => return s,
        };
        let ino = match f.inode(id) {
            Ok(i) => i,
            Err(e) => return io_err(e),
        };
        let in_bin = path.to_ascii_lowercase().starts_with("\\$recycle.bin");
        if attrs & 0x7 != 0 || in_bin {
            let sd = if sd_in.is_null() {
                None
            } else {
                let n = GetSecurityDescriptorLength(sd_in) as usize;
                Some(std::slice::from_raw_parts(sd_in as *const u8, n).to_vec())
            };
            f.set_meta(ino.id, |e| {
                if attrs & 0x27 != 0 {
                    e.attrs = Some(attrs & 0x27);
                }
                if sd.is_some() {
                    e.sd = sd;
                }
            });
        }
        let name = last_name(&path);
        *info = f.info(&ino, &name, 0);
        let h = Box::new(new_handle(ino, name, 0, path));
        if !is_dir && h.claim().is_ok() {
            // File appena creato e vuoto: niente da caricare.
            h.wbuf.lock().unwrap_or_else(|e| e.into_inner()).data = Some(Vec::new());
        }
        *pctx = Box::into_raw(h) as *mut c_void;
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_overwrite(
    _fs: *mut c_void,
    ctx: *mut c_void,
    _attrs: u32,
    _replace: u8,
    _alloc: u64,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if h.ino.is_dir() {
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        {
            let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
            if !w.dirty {
                if let Err(s) = h.validate_write() {
                    return s;
                }
            }
            if let Err(s) = h.claim() {
                return s;
            }
            w.data = Some(Vec::new());
            w.base = 0;
            w.eof = 0;
            w.dirty = true;
        }
        *info = fs().info(&h.ino, &h.name, 0);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_write(
    _fs: *mut c_void,
    ctx: *mut c_void,
    buf: *const c_void,
    offset: u64,
    len: u32,
    write_to_end: u8,
    constrained: u8,
    pbytes: *mut u32,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if h.ino.is_dir() {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
        let want = if write_to_end != 0 { u64::MAX } else { offset };
        if let Err(s) = h.prepare(&mut w, want) {
            return s;
        }
        let base = w.base;
        let total = (base + w.data.as_ref().unwrap().len() as u64).max(w.eof);
        let (off, n) = if write_to_end != 0 {
            (total, len as usize)
        } else if constrained != 0 {
            if offset >= total {
                *pbytes = 0;
                *info = fs().info(&h.ino, &h.name, total);
                return STATUS_SUCCESS;
            }
            (offset, (len as u64).min(total - offset) as usize)
        } else {
            (offset, len as usize)
        };
        if std::env::var_os("APFSREAD_TRACE").is_some() {
            static N: AtomicUsize = AtomicUsize::new(0);
            let k = N.fetch_add(1, Ordering::Relaxed);
            if k < 40 || k % 500 == 0 {
                eprintln!("write #{k}: offset {off} len {n} base {base} totale {total} wte {write_to_end} cons {constrained}");
            }
        }
        if off < base {
            // dati già scritti su disco: riscriverli non è supportato
            eprintln!("scrittura non sequenziale su un file già scritto a pezzi (offset {off}, base {base})");
            return STATUS_INVALID_PARAMETER;
        }
        let rel = (off - base) as usize;
        if !fs().has_room(total.max(off + n as u64) - base) {
            eprintln!("spazio esaurito: scrittura di {} rifiutata", h.name);
            return STATUS_DISK_FULL;
        }
        {
            let d = w.data.as_mut().unwrap();
            if rel + n > d.len() {
                d.resize(rel + n, 0);
            }
            d[rel..rel + n].copy_from_slice(std::slice::from_raw_parts(buf as *const u8, n));
        }
        w.dirty = true;
        if w.data.as_ref().unwrap().len() >= SPILL {
            if let Err(e) = h.stream_out(&mut w, false) {
                return write_err(e);
            }
        }
        let size = (w.base + w.data.as_ref().unwrap().len() as u64).max(w.eof);
        *pbytes = n as u32;
        *info = fs().info(&h.ino, &h.name, size);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_flush(_fs: *mut c_void, ctx: *mut c_void, info: *mut FileInfo) -> i32 {
    guard(|| {
        if ctx.is_null() {
            return STATUS_SUCCESS;
        }
        let h = &*(ctx as *const Handle);
        if let Err(e) = h.flush(false) {
            return write_err(e);
        }
        *info = fs().info(&h.ino, &h.name, h.cur_size());
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_set_basic_info(
    _fs: *mut c_void,
    ctx: *mut c_void,
    attrs: u32,
    _ct: u64,
    _at: u64,
    _wt: u64,
    _chg: u64,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if attrs != 0 && attrs != 0xFFFF_FFFF {
            let f = fs();
            if f.meta_of(h.ino.id).and_then(|m| m.attrs) != Some(attrs & 0x27) {
                f.set_meta(h.ino.id, |e| e.attrs = Some(attrs & 0x27));
            }
        }
        *info = fs().info(&h.ino, &h.name, h.cur_size());
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_set_file_size(
    _fs: *mut c_void,
    ctx: *mut c_void,
    new_size: u64,
    set_alloc: u8,
    info: *mut FileInfo,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if h.ino.is_dir() {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
        // Con set_alloc != 0 Windows chiede solo l'allocazione, ma se la nuova
        // dimensione è minore di quella attuale il file va troncato (come NTFS):
        // è così che arriva un'apertura con TRUNCATE_EXISTING.
        let truncate_alloc = set_alloc != 0 && {
            let cur = match w.data.as_ref() {
                Some(d) => (w.base + d.len() as u64).max(w.eof),
                None => h.fresh().map(|i| fs().size_of(&i)).unwrap_or(h.size),
            };
            new_size < cur
        };
        if set_alloc == 0 || truncate_alloc {
            if new_size == 0 && w.data.is_none() {
                // Troncamento a zero: non serve caricare il contenuto.
                if !w.dirty {
                    if let Err(s) = h.validate_write() {
                        return s;
                    }
                }
                if let Err(s) = h.claim() {
                    return s;
                }
                w.data = Some(Vec::new());
                w.base = 0;
            }
            if let Err(s) = h.prepare(&mut w, new_size) {
                return s;
            }
            if new_size < w.base {
                return STATUS_INVALID_PARAMETER;
            }
            if !fs().has_room(new_size - w.base) {
                eprintln!("spazio esaurito: dimensione {new_size} rifiutata per {}", h.name);
                return STATUS_DISK_FULL;
            }
            let rel = (new_size - w.base) as usize;
            let d = w.data.as_mut().unwrap();
            if rel < d.len() {
                d.truncate(rel);
            }
            w.eof = new_size;
            w.dirty = true;
        }
        let size = match w.data.as_ref() {
            Some(d) => (w.base + d.len() as u64).max(w.eof),
            None => h.fresh().map(|i| fs().size_of(&i)).unwrap_or(h.size),
        };
        *info = fs().info(&h.ino, &h.name, size);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_can_delete(_fs: *mut c_void, ctx: *mut c_void, _name: *const u16) -> i32 {
    guard(|| {
        let f = fs();
        let h = &*(ctx as *const Handle);
        let ino = match h.fresh() {
            Ok(i) => i,
            Err(e) => return io_err(e),
        };
        if let Some(r) = f.write_block(&ino) {
            eprintln!("cancellazione rifiutata: {} ({r})", h.name);
            return STATUS_CANNOT_DELETE;
        }
        if f.buffers.held_by_other(h.ino.id, h.who()) {
            eprintln!("cancellazione rifiutata: {} (in modifica da un altro handle)", h.name);
            return STATUS_SHARING_VIOLATION;
        }
        if h.ino.is_dir() {
            match f.listing(h.ino.id) {
                Ok(l) if !l.entries.is_empty() => return STATUS_DIRECTORY_NOT_EMPTY,
                Ok(_) => {}
                Err(e) => return io_err(e),
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_rename(
    _fs: *mut c_void,
    ctx: *mut c_void,
    name: *const u16,
    new_name: *const u16,
    replace: u8,
) -> i32 {
    guard(|| {
        let f = fs();
        let h = &*(ctx as *const Handle);
        let (from, to) = (from_wide(name), from_wide(new_name));
        match h.fresh() {
            Ok(i) if Fs::immutable(&i) => {
                eprintln!("rinomina rifiutata: {} (bloccato dal Mac)", h.name);
                return STATUS_ACCESS_DENIED;
            }
            Ok(_) => {}
            Err(e) => return io_err(e),
        }
        if let Err(e) = h.flush(true) {
            return write_err(e);
        }
        // `from` deve essere proprio il file di questo handle (M5).
        if f.resolve(&from).ok() != Some(h.ino.id) {
            eprintln!("rinomina rifiutata: {from} non è più il file di questo handle");
            return STATUS_ACCESS_DENIED;
        }
        let afrom = match f.apfs_path(&from) {
            Ok(p) => p,
            Err(s) => return s,
        };
        let existing = f.resolve(&to).ok();
        let ato = match f.apfs_path(&to) {
            Ok(p) => p,
            Err(s) => return s,
        };
        if let Some(tid) = existing {
            if replace == 0 {
                return STATUS_OBJECT_NAME_COLLISION;
            }
            if tid == h.ino.id {
                return STATUS_ACCESS_DENIED; // cambio di sole maiuscole: non supportato
            }
            match f.inode(tid) {
                Ok(t) if t.is_file() => {
                    if let Some(r) = f.write_block(&t) {
                        eprintln!("sostituzione rifiutata: {to} ({r})");
                        return STATUS_ACCESS_DENIED;
                    }
                    if f.buffers.held_by_other(tid, h.who()) {
                        eprintln!("sostituzione rifiutata: {to} (in modifica da un altro handle)");
                        return STATUS_SHARING_VIOLATION;
                    }
                }
                _ => return STATUS_ACCESS_DENIED,
            }
        }
        // Sostituzione e rinomina in un'unica transazione.
        let replace_target = existing.is_some();
        // Gli id si ricontrollano dentro la transazione (stato riaperto):
        // mai rinominare o sostituire un elemento diverso da quello visto qui.
        let id = Some(h.ino.id);
        if let Err(e) = f.with_write(|c, vi| crate::write::rename_opts_expect(c, vi, &afrom, &ato, replace_target, id, existing)) {
            return write_err(e);
        }
        *h.path.lock().unwrap_or_else(|e| e.into_inner()) = to;
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_cleanup(_fs: *mut c_void, ctx: *mut c_void, _name: *const u16, flags: u32) {
    let _ = guard(|| {
        if ctx.is_null() {
            return 0;
        }
        let f = fs();
        let h = &*(ctx as *const Handle);
        if flags & 1 != 0 {
            // FspCleanupDelete: si cancella l'inode di questo handle, ovunque
            // sia ora (mai un altro elemento arrivato al vecchio percorso).
            {
                let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
                h.release(&mut w);
            }
            match h.apfs_path_now() {
                Ok(ap) => {
                    let id = Some(h.ino.id);
                    if let Err(e) = f.with_write(|c, vi| crate::write::delete_expect(c, vi, &ap, id)) {
                        eprintln!("errore di cancellazione: {e}");
                    }
                }
                Err(e) => eprintln!("cancellazione non eseguita: {e}"),
            }
        } else {
            match h.flush(true) {
                Ok(()) => {
                    // Tutto su disco: il buffer non serve più e un altro
                    // handle può modificare il file.
                    let mut w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
                    if !w.dirty {
                        h.release(&mut w);
                    }
                }
                Err(e) => eprintln!("errore di scrittura di {}: {e}", h.name),
            }
        }
        0
    });
}

unsafe extern "system" fn cb_set_security(_fs: *mut c_void, ctx: *mut c_void, info: u32, modification: *mut c_void) -> i32 {
    guard(|| {
        let f = fs();
        let h = &*(ctx as *const Handle);
        let cur = f.meta_of(h.ino.id).and_then(|m| m.sd).unwrap_or_else(|| f.sd.clone());
        let mut new: *mut c_void = null_mut();
        if std::env::var_os("APFSREAD_TRACE").is_some() {
            eprintln!("set_security id={} {} info={info:#x}", h.ino.id, h.name);
        }
        let st = (f.api.set_sd)(cur.as_ptr() as *mut c_void, info, modification, &mut new);
        if std::env::var_os("APFSREAD_TRACE").is_some() {
            eprintln!("  -> status {st:#x}");
        }
        if st != 0 {
            return st;
        }
        let n = GetSecurityDescriptorLength(new) as usize;
        let v = std::slice::from_raw_parts(new as *const u8, n).to_vec();
        (f.api.delete_sd)(new, f.api.set_sd_addr as *const c_void);
        if f.meta_of(h.ino.id).and_then(|m| m.sd).as_deref() != Some(&v[..]) {
            f.set_meta(h.ino.id, |e| e.sd = Some(v));
        }
        STATUS_SUCCESS
    })
}

/// Legge per Windows passando dal read-ahead dell'handle.
/// Restituisce None a fine file. L'inode è riletto a ogni chiamata (dalla
/// cache), così dopo una scrittura di un altro handle non si leggono extent
/// vecchi.
fn read_ahead(h: &Handle, offset: u64, b: &mut [u8]) -> Result<Option<usize>> {
    let f = fs();
    // Col lock del volume in lettura nessuna scrittura è in corso: contatore,
    // cache (invalidata sotto il lock esclusivo) e volume sono coerenti.
    let vol_g = f.vol();
    let vol: &Volume = &vol_g;
    let gen = f.writes.load(Ordering::SeqCst);
    let ino = match f.inodes.get(h.ino.id) {
        Some(i) => i,
        None => {
            let g0 = f.inodes.gen();
            let i = vol.inode(h.ino.id)?;
            f.inodes.insert(g0, h.ino.id, i.clone());
            i
        }
    };
    let size = if ino.is_dir() { 0 } else { vol.file_size(&ino).unwrap_or(ino.size) };
    if offset >= size {
        return Ok(None);
    }
    let end = (offset + b.len() as u64).min(size);
    let want = (end - offset) as usize;
    let mut ra = h.ra.lock().unwrap_or_else(|e| e.into_inner());
    if ra.gen != gen {
        ra.data.clear();
        ra.start = 0;
        ra.gen = gen;
    }
    // Già in memoria.
    if offset >= ra.start && end <= ra.start + ra.data.len() as u64 {
        let s = (offset - ra.start) as usize;
        b[..want].copy_from_slice(&ra.data[s..s + want]);
        ra.next = end;
        return Ok(Some(want));
    }
    let sequential = offset == ra.next;
    ra.window = if sequential { (ra.window * 2).clamp(RA_MIN, RA_MAX) } else { 0 };
    // Accesso casuale, file compresso (già in memoria) o richiesta grande:
    // lettura diretta nel buffer di Windows.
    if ra.window <= want || ino.is_compressed() {
        let n = vol.read_file(&ino, offset, &mut b[..want])?;
        ra.next = offset + n as u64;
        return Ok(Some(n));
    }
    let chunk = (ra.window as u64).min(size - offset) as usize;
    let mut data = std::mem::take(&mut ra.data);
    data.resize(chunk, 0);
    let n = vol.read_file(&ino, offset, &mut data)?;
    data.truncate(n);
    let copied = n.min(want);
    b[..copied].copy_from_slice(&data[..copied]);
    ra.start = offset;
    ra.data = data;
    ra.next = offset + copied as u64;
    Ok(Some(copied))
}

unsafe extern "system" fn cb_read(
    _fs: *mut c_void,
    ctx: *mut c_void,
    buf: *mut c_void,
    offset: u64,
    len: u32,
    pbytes: *mut u32,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if h.ino.is_dir() {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        let b = std::slice::from_raw_parts_mut(buf as *mut u8, len as usize);
        {
            let w = h.wbuf.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(d) = w.data.as_ref() {
                let total = (w.base + d.len() as u64).max(w.eof);
                if offset >= total {
                    return STATUS_END_OF_FILE;
                }
                let mut done = 0usize;
                if offset < w.base {
                    // parte già scritta su disco
                    let n = ((w.base - offset) as usize).min(b.len());
                    let ino = match fs().inode(h.ino.id) {
                        Ok(i) => i,
                        Err(e) => return io_err(e),
                    };
                    match fs().vol().read_file(&ino, offset, &mut b[..n]) {
                        Ok(r) => done = r,
                        Err(e) => return io_err(e),
                    }
                    if done < n {
                        *pbytes = done as u32;
                        return STATUS_SUCCESS;
                    }
                }
                let from = offset + done as u64;
                if done < b.len() && from < total {
                    let s = ((from - w.base) as usize).min(d.len());
                    let n = (d.len() - s).min(b.len() - done);
                    b[done..done + n].copy_from_slice(&d[s..s + n]);
                    done += n;
                    let zeros = (total - (offset + done as u64)).min((b.len() - done) as u64) as usize;
                    b[done..done + zeros].fill(0);
                    done += zeros;
                }
                *pbytes = done as u32;
                return STATUS_SUCCESS;
            }
        }
        match read_ahead(h, offset, b) {
            Ok(Some(n)) => {
                *pbytes = n as u32;
                STATUS_SUCCESS
            }
            Ok(None) => STATUS_END_OF_FILE,
            Err(e) => io_err(e),
        }
    })
}

unsafe extern "system" fn cb_get_file_info(_fs: *mut c_void, ctx: *mut c_void, info: *mut FileInfo) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        *info = fs().info(&h.ino, &h.name, h.cur_size());
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn cb_get_security(
    _fs: *mut c_void,
    ctx: *mut c_void,
    sd: *mut c_void,
    psize: *mut usize,
) -> i32 {
    guard(|| {
        let h = &*(ctx as *const Handle);
        if std::env::var_os("APFSREAD_TRACE").is_some() && (h.name.starts_with('$') || h.name.starts_with("S-1-")) {
            eprintln!("get_security {}", h.name);
        }
        fs().copy_sd(h.ino.id, sd, psize)
    })
}

/// Aggiunge una voce (o la fine dell'elenco, se `entry` è None) al buffer.
unsafe fn add_dir_entry(f: &Fs, entry: Option<(&str, &FileInfo)>, buf: *mut c_void, len: u32, pbytes: *mut u32) -> bool {
    let Some((name, info)) = entry else {
        return (f.api.add_dir_info)(std::ptr::null(), buf, len, pbytes) != 0;
    };
    let w: Vec<u16> = name.encode_utf16().collect();
    let size = DIR_INFO_HEADER + w.len() * 2;
    let mut rec = vec![0u64; size.div_ceil(8)];
    let p = rec.as_mut_ptr() as *mut u8;
    (p as *mut u16).write(size as u16);
    (p.add(8) as *mut FileInfo).write(*info);
    std::ptr::copy_nonoverlapping(w.as_ptr(), p.add(DIR_INFO_HEADER) as *mut u16, w.len());
    (f.api.add_dir_info)(p, buf, len, pbytes) != 0
}

unsafe extern "system" fn cb_read_directory(
    _fs: *mut c_void,
    ctx: *mut c_void,
    _pattern: *const u16,
    marker: *const u16,
    buf: *mut c_void,
    len: u32,
    pbytes: *mut u32,
) -> i32 {
    guard(|| {
        let f = fs();
        let h = &*(ctx as *const Handle);
        if !h.ino.is_dir() {
            return STATUS_NOT_A_DIRECTORY;
        }
        let l = match f.listing(h.ino.id) {
            Ok(l) => l,
            Err(e) => return io_err(e),
        };
        // "." e ".." prima delle voci (ordinate), tranne che nella radice.
        let mut names: Vec<(&str, u64)> = Vec::with_capacity(l.entries.len() + 2);
        if h.ino.id != ROOT_DIR_ID {
            names.push((".", h.ino.id));
            names.push(("..", if h.ino.parent >= ROOT_DIR_ID { h.ino.parent } else { ROOT_DIR_ID }));
        }
        names.extend(l.entries.iter().map(|(n, id)| (n.as_str(), *id)));
        let dots = if h.ino.id != ROOT_DIR_ID { 2 } else { 0 };
        let start = if marker.is_null() {
            0
        } else {
            let m = from_wide(marker);
            match names.iter().position(|(n, _)| *n == m) {
                Some(i) => i + 1,
                None => dots + l.entries.partition_point(|(n, _)| n.as_str() <= m.as_str()),
            }
        };
        for &(name, id) in &names[start.min(names.len())..] {
            let Ok(ino) = f.inode(id) else { continue };
            let info = f.info(&ino, name, f.size_of(&ino));
            if !add_dir_entry(f, Some((name, &info)), buf, len, pbytes) {
                return STATUS_SUCCESS; // buffer pieno: Windows richiamerà con il marker
            }
        }
        add_dir_entry(f, None, buf, len, pbytes);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn ctrl_handler(_kind: u32) -> i32 {
    let h = STOP_EVENT.load(Ordering::SeqCst);
    if h != 0 {
        SetEvent(h as *mut c_void);
    }
    1
}

// ---------------------------------------------------------------- mount ----

fn event_name(letter: char) -> Vec<u16> {
    wide(&format!(r"Local\apfsread-mount-{}", letter.to_ascii_uppercase()))
}

fn free_letter() -> Result<char> {
    let used = unsafe { GetLogicalDrives() };
    ('D'..='Z')
        .rev()
        .find(|&c| used & (1 << (c as u32 - 'A' as u32)) == 0)
        .ok_or_else(|| Error::msg("nessuna lettera di unità libera"))
}

fn volume_params(vol: &Volume, rw: bool) -> [u8; VOLUME_PARAMS_SIZE] {
    let mut p = [0u8; VOLUME_PARAMS_SIZE];
    let put16 = |p: &mut [u8], o: usize, v: u16| p[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |p: &mut [u8], o: usize, v: u32| p[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut p, 0, VOLUME_PARAMS_SIZE as u16); // Version = sizeof
    put16(&mut p, 2, 4096); // SectorSize
    put16(&mut p, 4, 1); // SectorsPerAllocationUnit
    put16(&mut p, 6, 255); // MaxComponentLength
    put32(&mut p, 16, vol.c.xid as u32 ^ 0x4150_4653); // VolumeSerialNumber
    put32(&mut p, 32, if rw { 0 } else { 10_000 }); // FileInfoTimeout (ms)
    let mut flags = 0u32;
    if !vol.case_insensitive {
        flags |= 1 << 0; // CaseSensitiveSearch
    }
    flags |= 1 << 1; // CasePreservedNames
    flags |= 1 << 2; // UnicodeOnDisk
    flags |= 1 << 3; // PersistentAcls
    if !rw {
        flags |= 1 << 9; // ReadOnlyVolume
    }
    flags |= 1 << 10; // PostCleanupWhenModifiedOnly
    // UmFileContextIsUserContext2: un contesto per ogni handle aperto, così
    // ogni Close libera solo il proprio (senza, le aperture dello stesso file
    // condividono il contesto e Close lo libererebbe più volte).
    flags |= 1 << 16;
    put32(&mut p, 36, flags);
    // FileSystemName (WCHAR[16]) dopo Prefix (WCHAR[192]) che parte da 40.
    for (i, c) in "APFS".encode_utf16().enumerate() {
        put16(&mut p, 40 + 384 + i * 2, c);
    }
    p
}

pub fn mount(c: Container, vol_idx: usize, letter: Option<char>, debug: bool, rw: Option<(String, u64)>) -> Result<()> {
    if rw.is_some() {
        crate::write::check_rw_allowed(&c)?;
    }
    let live = Live::new(c, vol_idx)?;
    let vol = &live.vol;
    if vol.encrypted {
        bail!("il volume \"{}\" è cifrato: non ancora supportato", vol.name);
    }
    let is_rw = rw.is_some();
    let params = volume_params(vol, is_rw);
    let letter = match letter {
        Some(l) => l.to_ascii_uppercase(),
        None => free_letter()?,
    };
    let name = vol.name.clone();
    // Sola lettura per tutti; controllo completo solo per SYSTEM e amministratori.
    let sd = if is_rw {
        sddl("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")?
    } else {
        sddl("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;WD)")?
    };
    let total_size = live.c.block_size * live.c.block_count;
    let free0 = if is_rw { crate::write::free_blocks(&live.c).unwrap_or(0) * live.c.block_size } else { 0 };
    let label: Vec<u16> = vol.name.encode_utf16().take(32).collect();
    let block_size = live.c.block_size;
    let meta_path = if is_rw { Some(meta_file(&live.c.sb[72..88])) } else { None };
    let fsd = Fs {
        label,
        live: std::sync::RwLock::new(Some(live)),
        rw: rw.map(|(src, base)| RwCfg { src, base, vol_idx }),
        free_bytes: std::sync::atomic::AtomicU64::new(free0),
        api: load_api()?,
        sd,
        total_size,
        block_size,
        listings: GenCache::new(5000),
        inodes: GenCache::new(200_000),
        writes: std::sync::atomic::AtomicU64::new(0),
        buffers: BufOwners::default(),
        meta: Mutex::new(meta_path.as_deref().map(load_meta).unwrap_or_default()),
        meta_checked: Mutex::new(std::collections::HashSet::new()),
        meta_path,
    };
    if FS.set(fsd).is_err() {
        bail!("file system già montato in questo processo");
    }
    let f = fs();

    let iface: &'static mut [usize; INTERFACE_SLOTS] = Box::leak(Box::new([0usize; INTERFACE_SLOTS]));
    iface[I_GET_VOLUME_INFO] = cb_get_volume_info as *const () as usize;
    iface[I_GET_SECURITY_BY_NAME] = cb_get_security_by_name as *const () as usize;
    iface[I_OPEN] = cb_open as *const () as usize;
    iface[I_CLOSE] = cb_close as *const () as usize;
    iface[I_READ] = cb_read as *const () as usize;
    iface[I_GET_FILE_INFO] = cb_get_file_info as *const () as usize;
    iface[I_GET_SECURITY] = cb_get_security as *const () as usize;
    iface[I_READ_DIRECTORY] = cb_read_directory as *const () as usize;
    if is_rw {
        iface[I_CREATE] = cb_create as *const () as usize;
        iface[I_OVERWRITE] = cb_overwrite as *const () as usize;
        iface[6] = cb_cleanup as *const () as usize;
        iface[I_WRITE] = cb_write as *const () as usize;
        iface[10] = cb_flush as *const () as usize;
        iface[I_SET_BASIC_INFO] = cb_set_basic_info as *const () as usize;
        iface[I_SET_FILE_SIZE] = cb_set_file_size as *const () as usize;
        iface[I_CAN_DELETE] = cb_can_delete as *const () as usize;
        iface[I_RENAME] = cb_rename as *const () as usize;
        iface[I_SET_SECURITY] = cb_set_security as *const () as usize;
        iface[I_SET_VOLUME_LABEL] = cb_write_protected as *const () as usize;
    } else {
        for slot in WRITE_SLOTS {
            iface[slot] = cb_write_protected as *const () as usize;
        }
    }

    unsafe {
        let mut fsp: *mut c_void = null_mut();
        let st = (f.api.create)(wide("WinFsp.Disk").as_ptr(), params.as_ptr(), iface.as_ptr(), &mut fsp);
        if st != 0 {
            bail!("FspFileSystemCreate non riuscita (NTSTATUS {:#010x})", st as u32);
        }
        if debug {
            // Log di ogni richiesta su stderr (STD_ERROR_HANDLE = -12).
            (f.api.debug_log_set_handle)(GetStdHandle(-12i32 as u32));
            (f.api.set_debug_log)(fsp, u32::MAX);
        }
        // "\\.\X:" crea un'unità globale, visibile anche fuori dal terminale
        // da amministratore (serve per leggere il disco fisico).
        let mp = wide(&format!(r"\\.\{letter}:"));
        let st = (f.api.set_mount_point)(fsp, mp.as_ptr());
        if st != 0 {
            (f.api.delete)(fsp);
            bail!("impossibile montare su {letter}: (NTSTATUS {:#010x})", st as u32);
        }
        let st = (f.api.start_dispatcher)(fsp, 0);
        if st != 0 {
            (f.api.delete)(fsp);
            bail!("avvio del dispatcher non riuscito (NTSTATUS {:#010x})", st as u32);
        }

        // Evento per smontare da un altro terminale ('apfsread unmount X'),
        // accessibile anche dai processi non amministratori.
        let ev_sd = sddl("D:(A;;0x1F0003;;;WD)S:(ML;;NW;;;LW)")?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            sd: ev_sd.as_ptr() as *mut c_void,
            inherit: 0,
        };
        let ev = CreateEventW(&sa, 1, 0, event_name(letter).as_ptr());
        if ev.is_null() {
            eprintln!("attenzione: evento di smontaggio non creato, usa Ctrl+C");
        } else {
            STOP_EVENT.store(ev as usize, Ordering::SeqCst);
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }

        notify_explorer(letter, true);
        println!("Volume \"{name}\" montato su {letter}: {}.", if is_rw { "LETTURA E SCRITTURA" } else { "in sola lettura" });
        println!("Per smontare: Ctrl+C qui, oppure 'apfsread unmount {letter}' da un altro terminale.");
        if ev.is_null() {
            loop {
                std::thread::park();
            }
        }
        WaitForSingleObject(ev, INFINITE);
        (f.api.stop_dispatcher)(fsp);
        (f.api.delete)(fsp);
        notify_explorer(letter, false);
        println!("Smontato {letter}:.");
    }
    Ok(())
}

pub fn unmount(letter: char) -> Result<()> {
    unsafe {
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, event_name(letter).as_ptr());
        if ev.is_null() {
            bail!("nessun volume montato da apfsread su {}:", letter.to_ascii_uppercase());
        }
        SetEvent(ev);
    }
    println!("Richiesta di smontaggio inviata per {}:.", letter.to_ascii_uppercase());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_con_generazione() {
        let c: GenCache<u32> = GenCache::new(10);
        let g = c.gen();
        assert!(c.insert(g, 1, 10));
        assert_eq!(c.get(1), Some(10));
        // Lettura iniziata prima di un'invalidazione: non va inserita dopo.
        let g_vecchia = c.gen();
        c.invalidate();
        assert_eq!(c.get(1), None);
        assert!(!c.insert(g_vecchia, 1, 99));
        assert_eq!(c.get(1), None);
        let g = c.gen();
        assert!(c.insert(g, 1, 11));
        assert_eq!(c.get(1), Some(11));
        // Oltre il massimo la cache si svuota invece di crescere.
        for k in 0..30 {
            c.insert(g, k, 0);
        }
        assert!(c.lock().1.len() <= 11);
    }

    #[test]
    fn cache_concorrente_mai_valori_vecchi() {
        // Un "disco" con una versione: chi legge prende la generazione,
        // legge la versione, poi inserisce. Chi scrive aumenta la versione e
        // invalida. Dopo ogni invalidazione la cache non deve mai contenere
        // una versione più vecchia di quella corrente.
        use std::sync::atomic::AtomicU64;
        let c = Arc::new(GenCache::<u64>::new(100));
        let ver = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut th = Vec::new();
        for _ in 0..4 {
            let (c, ver, stop) = (c.clone(), ver.clone(), stop.clone());
            th.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if c.get(7).is_none() {
                        let g = c.gen();
                        let v = ver.load(Ordering::SeqCst);
                        std::thread::yield_now();
                        c.insert(g, 7, v);
                    }
                }
            }));
        }
        for _ in 0..2000 {
            ver.fetch_add(1, Ordering::SeqCst);
            c.invalidate();
            let now = ver.load(Ordering::SeqCst);
            if let Some(v) = c.get(7) {
                assert_eq!(v, now, "valore vecchio in cache dopo l'invalidazione");
            }
        }
        stop.store(true, Ordering::Relaxed);
        for t in th {
            t.join().unwrap();
        }
    }

    #[test]
    fn un_solo_buffer_per_inode() {
        let o = BufOwners::default();
        assert!(o.claim(5, 1));
        assert!(o.claim(5, 1), "stesso handle: di nuovo ok");
        assert!(!o.claim(5, 2), "secondo handle: rifiutato");
        assert!(o.held_by_other(5, 2));
        assert!(!o.held_by_other(5, 1));
        assert!(o.claim(6, 2), "altro inode: ok");
        o.release(5, 2); // non è il proprietario: niente
        assert!(!o.claim(5, 2));
        o.release(5, 1);
        assert!(o.claim(5, 2));
    }

    #[test]
    fn piano_di_caricamento() {
        let bs = 4096;
        assert_eq!(load_plan(0, 0, bs), Ok(Load::All));
        assert_eq!(load_plan(MAX_LOAD, 0, bs), Ok(Load::All));
        let big = MAX_LOAD + 10 * bs;
        // accodare dalla fine (o oltre) a un file grande allineato: niente RAM
        assert_eq!(load_plan(big, big, bs), Ok(Load::Append));
        assert_eq!(load_plan(big, u64::MAX, bs), Ok(Load::Append));
        // scrivere in mezzo, o file non allineato: rifiutato con errore chiaro
        assert!(load_plan(big, 0, bs).unwrap_err().starts_with(TOO_BIG));
        assert!(load_plan(big, big - 1, bs).is_err());
        assert!(load_plan(big + 1, big + 1, bs).is_err());
    }

    #[test]
    fn meta_in_xattr() {
        // SD self-relative minimo (revisione 1, SE_SELF_RELATIVE).
        let mut sd = vec![0u8; 20];
        sd[0] = 1;
        sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
        for m in [
            Meta { attrs: Some(0x6), sd: Some(sd.clone()), in_apfs: false },
            Meta { attrs: None, sd: Some(sd.clone()), in_apfs: false },
            Meta { attrs: Some(0x21), sd: None, in_apfs: false },
            Meta::default(),
        ] {
            let enc = encode_meta(&m);
            assert!(enc.len() <= META_MAX);
            let dec = decode_meta(&enc).unwrap();
            assert_eq!(dec, Meta { in_apfs: true, ..m });
        }
        // versioni sconosciute, dati corti o SD non valido: ignorati
        assert!(decode_meta(&[]).is_none());
        assert!(decode_meta(&[2, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_meta(&[1, 7, 0, 0, 0, 0]).is_none());
        assert!(decode_meta(&[1, 0, 0, 0, 0, 0, 1, 2, 3]).is_none());
        let mut bad = sd.clone();
        bad[2] = 0;
        bad[3] = 0;
        assert!(decode_meta(&[&[1u8, 0, 0, 0, 0, 0][..], &bad].concat()).is_none());
        // il tetto è sotto il limite APFS dei dati incorporati
        assert!(META_MAX.min(crate::write::XATTR_MAX_EMBEDDED) == crate::write::XATTR_MAX_EMBEDDED);
    }

    #[test]
    fn percorso_dall_inode() {
        // radice 2 -> "Docs" 20 -> "a.txt" 30 ; 40 orfano ; 50 <-> 51 anello
        let parent = |i: u64| match i {
            20 => Some(2),
            30 => Some(20),
            40 => None,
            50 => Some(51),
            51 => Some(50),
            _ => None,
        };
        let name = |d: u64, i: u64| match (d, i) {
            (2, 20) => Some("Docs".to_string()),
            (20, 30) => Some("a.txt".to_string()),
            (51, 50) | (50, 51) => Some("x".to_string()),
            _ => None,
        };
        assert_eq!(path_by_id(30, &parent, &name).as_deref(), Some("\\Docs\\a.txt"));
        assert_eq!(path_by_id(2, &parent, &name).as_deref(), Some("\\"));
        assert_eq!(path_by_id(40, &parent, &name), None);
        assert_eq!(path_by_id(50, &parent, &name), None);
        // il genitore non contiene più il file (spostato o cancellato)
        assert_eq!(path_by_id(30, &parent, &|d, i| if d == 2 { name(d, i) } else { None }), None);
    }
}
