//! Ispezione in sola lettura della struttura interna del container:
//! checkpoint, gestore dello spazio e volumi. Serve per capire cosa dovrà
//! gestire la scrittura; non modifica nulla.

use crate::container::Container;
use crate::error::Result;
use crate::obj::*;
use crate::volume::Volume;

const OT_CHECKPOINT_MAP: u32 = 0x0c;
const OT_SPACEMAN: u32 = 0x05;

fn uuid(b: &[u8]) -> String {
    let h: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

pub fn inspect(c: &Container) -> Result<()> {
    let sb = &c.sb;
    println!("== Container ==");
    println!("UUID: {}", uuid(&sb[72..88]));
    println!("blocchi: {} da {} byte, transazione (xid) {}", c.block_count, c.block_size, c.xid);
    println!(
        "features: {:#x}  readonly-compat: {:#x}  incompat: {:#x}  flags: {:#x}",
        le64(sb, 48),
        le64(sb, 56),
        le64(sb, 64),
        le64(sb, 1264)
    );
    println!("next_oid: {}  next_xid: {}", le64(sb, 88), le64(sb, 96));
    let desc_blocks = le32(sb, 104) & 0x7fff_ffff;
    let data_blocks = le32(sb, 108) & 0x7fff_ffff;
    let (desc_base, data_base) = (le64(sb, 112), le64(sb, 120));
    let (desc_idx, desc_len) = (le32(sb, 136), le32(sb, 140));
    let (data_idx, data_len) = (le32(sb, 144), le32(sb, 148));
    println!(
        "area descrittori: {desc_blocks} blocchi dal {desc_base} (indice {desc_idx}, in uso {desc_len}){}",
        if le32(sb, 104) & 0x8000_0000 != 0 { "  [NON CONTIGUA]" } else { "" }
    );
    println!("area dati:        {data_blocks} blocchi dal {data_base} (indice {data_idx}, in uso {data_len})");
    let (spaceman_oid, omap_oid, reaper_oid) = (le64(sb, 152), le64(sb, 160), le64(sb, 168));
    println!("oid: spaceman {spaceman_oid}, omap {omap_oid}, reaper {reaper_oid}");
    println!("fusion: {}", if le64(sb, 64) & 0x100 != 0 { "sì" } else { "no" });

    println!("\n== Checkpoint ==");
    let mut spaceman_paddr = None;
    if desc_blocks > 0 && le32(sb, 104) & 0x8000_0000 == 0 {
        for k in 0..desc_len {
            let blk = desc_base + ((desc_idx + k) % desc_blocks) as u64;
            let Ok(b) = c.dev.block(blk) else { continue };
            if !checksum_ok(&b) {
                println!("blocco {blk}: checksum errato");
                continue;
            }
            match obj_type(&b) {
                OT_CHECKPOINT_MAP => {
                    let n = le32(&b, 36) as usize;
                    println!("blocco {blk}: mappa checkpoint, xid {}, {n} voci", obj_xid(&b));
                    for i in 0..n {
                        let e = 40 + i * 40;
                        if e + 40 > b.len() {
                            break;
                        }
                        let (ty, sz, oid, pa) = (le32(&b, e) & 0xffff, le32(&b, e + 8), le64(&b, e + 24), le64(&b, e + 32));
                        println!("    tipo {ty:#x}  dimensione {sz}  oid {oid}  paddr {pa}");
                        if oid == spaceman_oid && ty == OT_SPACEMAN {
                            spaceman_paddr = Some(pa);
                        }
                    }
                }
                OT_NX_SUPERBLOCK => println!("blocco {blk}: superblock, xid {}", obj_xid(&b)),
                t => println!("blocco {blk}: tipo {t:#x}, xid {}", obj_xid(&b)),
            }
        }
    }

    println!("\n== Gestore dello spazio (spaceman) ==");
    match spaceman_paddr.and_then(|p| c.dev.block(p).ok().map(|b| (p, b))) {
        Some((p, b)) => {
            println!("blocco {p}, checksum {}", if checksum_ok(&b) { "ok" } else { "ERRATO" });
            println!(
                "block_size {}  blocchi per chunk {}  chunk per CIB {}  CIB per CAB {}",
                le32(&b, 32),
                le32(&b, 36),
                le32(&b, 40),
                le32(&b, 44)
            );
            println!(
                "pool interno: mult {} ip_block_count {} bm_size {} bm_block_count {} bm_base {} ip_base {} free_head {} free_tail {} xid_off {} bitmap_off {} next_off {} version {} struct_size {}",
                le32(&b, 148), le64(&b, 152), le32(&b, 160), le32(&b, 164), le64(&b, 168), le64(&b, 176),
                le16(&b, 272), le16(&b, 274), le32(&b, 276), le32(&b, 280), le32(&b, 284), le32(&b, 288), le32(&b, 292)
            );
            for (i, name) in ["principale", "veloce (fusion)"].iter().enumerate() {
                let o = 48 + i * 48;
                if le64(&b, o) == 0 {
                    continue;
                }
                let (tot, free) = (le64(&b, o), le64(&b, o + 24));
                println!(
                    "dispositivo {name}: {tot} blocchi, {} chunk, {} CIB, {} CAB, liberi {free} ({:.1}%), offset indirizzi {}",
                    le64(&b, o + 8),
                    le32(&b, o + 16),
                    le32(&b, o + 20),
                    free as f64 * 100.0 / tot as f64,
                    le32(&b, o + 32)
                );
            }
        }
        None => println!("non trovato nelle mappe del checkpoint"),
    }

    println!("\n== Volumi ==");
    for i in 0..c.fs_oids.len() {
        let paddr = c.omap.resolve(&c.dev, c.fs_oids[i], c.xid)?;
        let b = c.dev.block(paddr)?;
        let v = Volume::open(c, c.fs_oids[i])?;
        println!("[{i}] \"{}\"  (blocco {paddr})", v.name);
        println!(
            "    features {:#x}  readonly-compat {:#x}  incompat {:#x}  fs_flags {:#x}",
            le64(&b, 40),
            le64(&b, 48),
            le64(&b, 56),
            le64(&b, 264)
        );
        println!(
            "    snapshot: {}  file: {}  cartelle: {}  link: {}  altri: {}",
            le64(&b, 216),
            le64(&b, 184),
            le64(&b, 192),
            le64(&b, 200),
            le64(&b, 208)
        );
        println!(
            "    blocchi allocati: {}  liberati: {}  next_obj_id: {}",
            le64(&b, 224),
            le64(&b, 232),
            le64(&b, 176)
        );
        println!(
            "    albero extent-ref oid {} (tipo {:#x})  albero snapshot oid {} (tipo {:#x})",
            le64(&b, 144),
            le32(&b, 120),
            le64(&b, 152),
            le32(&b, 124)
        );
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join("")
}

/// CRC-32C (Castagnoli), senza inversioni iniziali/finali.
pub fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82f6_3b78 } else { crc >> 1 };
        }
    }
    crc
}

/// Mostra l'intestazione di un blocco come nodo B-tree (e come omap).
pub fn blk(c: &Container, n: u64) -> Result<()> {
    let b = c.dev.block(n)?;
    println!(
        "blocco {n}: checksum {} oid {} xid {} tipo {:#x} sub {:#x}",
        if checksum_ok(&b) { "ok" } else { "ERRATO" },
        le64(&b, 8),
        obj_xid(&b),
        le32(&b, 24),
        le32(&b, 28)
    );
    if obj_type(&b) == OT_OMAP {
        println!("  omap: flags {:#x} snap {} tree_oid {}", le32(&b, 32), le32(&b, 36), le64(&b, 48));
    } else {
        let root = le16(&b, 32) & 1 != 0;
        println!(
            "  nodo: flags {:#x} livello {} nkeys {} toc ({},{}) free ({},{}) kfl ({:#x},{}) vfl ({:#x},{})",
            le16(&b, 32), le16(&b, 34), le32(&b, 36), le16(&b, 40), le16(&b, 42), le16(&b, 44), le16(&b, 46),
            le16(&b, 48), le16(&b, 50), le16(&b, 52), le16(&b, 54)
        );
        if root {
            println!("  info: {}", hex(&b[b.len() - 40..]));
        }
    }
    Ok(())
}

/// Mostra i record reali del volume 0: serve a copiare il formato esatto.
pub fn dump(c: &Container) -> Result<()> {
    use crate::volume::split_key;
    let v = c.volume(0)?;
    let paddr = c.omap.resolve(&c.dev, c.fs_oids[0], c.xid)?;
    let sb = c.dev.block(paddr)?;
    println!("alloc_count(88)={} alloced(224)={} freed(232)={} next_obj_id(176)={}", le64(&sb, 88), le64(&sb, 224), le64(&sb, 232), le64(&sb, 176));
    println!("tipi: root {:#x} extref {:#x} snap {:#x}  omap_oid {}  root_oid {}", le32(&sb, 116), le32(&sb, 120), le32(&sb, 124), le64(&sb, 128), le64(&sb, 136));
    println!("omap vol: snap_count {}", {
        let ob = c.dev.block(le64(&sb, 128))?;
        le32(&ob, 36)
    });
    let rp = v.omap.resolve(&c.dev, v.root_tree, c.xid)?;
    let rb = c.dev.block(rp)?;
    println!(
        "radice fs-tree: virt {} -> blocco {}  tipo {:#x}/{:#x} flags {:#x} livello {} nkeys {} toc {:?} free {:?} kfl {:#x} vfl {:#x}",
        v.root_tree, rp, le32(&rb, 24), le32(&rb, 28), le16(&rb, 32), le16(&rb, 34), le32(&rb, 36),
        (le16(&rb, 40), le16(&rb, 42)), (le16(&rb, 44), le16(&rb, 46)), le32(&rb, 48), le32(&rb, 52)
    );
    println!("info radice: {}", hex(&rb[rb.len() - 40..]));
    let mut dirs = vec![2u64];
    let mut n = 0;
    while let Some(d) = dirs.pop() {
        if n > 6 {
            break;
        }
        n += 1;
        v.records(d, 3, &mut |k, val| {
            println!("INODE {d}: chiave {} valore({}) {}", hex(k), val.len(), hex(val));
            Ok(())
        })?;
        v.records(d, 0xa, &mut |k, val| {
            println!("DIRSTATS {d}: chiave {} valore {}", hex(k), hex(val));
            Ok(())
        })?;
        v.records(d, 9, &mut |k, val| {
            let nl = le32(k, 8);
            let len = (nl & 0x3ff) as usize;
            let name = cstr(&k[12..12 + len]);
            // prova varie formule di hash sul nome normalizzato
            let norm: String = v.norm(&name);
            let u32s: Vec<u8> = norm.chars().flat_map(|ch| (ch as u32).to_le_bytes()).collect();
            let c0 = crc32c_raw(0xffff_ffff, &u32s);
            println!(
                "DREC {d}/{name}: chiave {} valore {}  hash_chiave {:#x} len {}  | crc {:#x} ~crc {:#x} -> {:#x} {:#x}",
                hex(k), hex(val), nl >> 10, len, c0, !c0, (c0 & 0x3fffff), (!c0 & 0x3fffff)
            );
            if le16(val, 16) & 0xf == 4 {
                dirs.push(le64(val, 0));
            }
            Ok(())
        })?;
    }
    // un file con data stream
    let mut shown = 0;
    for e in v.readdir(2)? {
        if e.dtype == 8 && shown < 1 {
            shown += 1;
            v.records(e.id, 3, &mut |k, val| {
                println!("INODE file {}: chiave {} valore {}", e.id, hex(k), hex(val));
                Ok(())
            })?;
            v.records(e.id, 4, &mut |k, val| {
                println!("XATTR file {}: chiave {} valore {}", e.id, hex(k), hex(val));
                Ok(())
            })?;
            let mut phys = Vec::new();
            v.records(e.id, 8, &mut |k, val| {
                println!("EXTENT file {}: chiave {} valore {}", e.id, hex(k), hex(val));
                phys.push(le64(val, 8));
                Ok(())
            })?;
            v.records(e.id, 6, &mut |k, val| {
                println!("DSTREAM_ID file {}: chiave {} valore {}", e.id, hex(k), hex(val));
                Ok(())
            })?;
            let root = le64(&sb, 144);
            for p in phys {
                let t = crate::btree::Tree { dev: &c.dev, root, omap: None, fixed: None, xid: u64::MAX };
                t.scan(&|k| (le64(k, 0) & 0x0fff_ffff_ffff_ffff).cmp(&p), &mut |k, val| {
                    println!("PHYS_EXT {p}: chiave {} valore {}", hex(k), hex(val));
                    Ok(())
                })?;
            }
            let _ = split_key;
        }
    }
    Ok(())
}

/// Controllo di coerenza dei file sotto `path`: la dimensione dichiarata
/// deve essere coperta dagli extent, senza buchi e senza extent oltre la fine.
pub fn check_files(vol: &Volume, path: &str) -> Result<()> {
    let bs = vol.c.block_size;
    let root = vol.lookup(path)?;
    let mut stack = vec![(root, path.trim_end_matches('/').to_string())];
    let (mut files, mut bad, mut bytes) = (0u64, 0u64, 0u64);
    while let Some((dir, dp)) = stack.pop() {
        for e in vol.readdir(dir)? {
            let ino = vol.inode(e.id)?;
            let p = format!("{dp}/{}", e.name);
            if ino.is_dir() {
                stack.push((e.id, p));
                continue;
            }
            if !ino.is_file() {
                continue;
            }
            files += 1;
            let size = vol.file_size(&ino).unwrap_or(ino.size);
            bytes += size;
            let mut ext: Vec<(u64, u64, u64)> = Vec::new();
            vol.records(e.id, 8, &mut |k, v| {
                ext.push((le64(k, 8), le64(v, 0) & 0x00ff_ffff_ffff_ffff, le64(v, 8)));
                Ok(())
            })?;
            ext.sort();
            let need = size.div_ceil(bs) * bs;
            let mut pos = 0u64;
            let mut problem = String::new();
            for (log, len, phys) in &ext {
                if *log != pos {
                    problem = format!("buco o sovrapposizione a {pos} (extent a {log})");
                    break;
                }
                if *phys == 0 {
                    problem = format!("extent senza blocchi fisici a {log}");
                    break;
                }
                pos += len;
            }
            if problem.is_empty() && pos < need {
                problem = format!("extent coprono {pos} byte su {need} (mancano {})", need - pos);
            }
            if problem.is_empty() && pos > need {
                problem = format!("extent oltre la fine: {pos} byte per un file di {size}");
            }
            if !problem.is_empty() {
                bad += 1;
                println!("PROBLEMA {p}: dimensione {size}, {} extent: {problem}", ext.len());
            }
        }
    }
    println!("controllati {files} file ({:.2} GB): {bad} con problemi", bytes as f64 / 1e9);
    Ok(())
}
/// Mostra permessi, flag, link e attributi estesi di un file o cartella.
pub fn stat(vol: &Volume, path: &str) -> Result<()> {
    let id = vol.lookup(path)?;
    let mut inode: Vec<u8> = Vec::new();
    vol.records(id, 3, &mut |_, v| {
        inode = v.to_vec();
        Ok(())
    })?;
    if inode.len() < 92 {
        println!("{path}: inode non trovato");
        return Ok(());
    }
    let mode = le16(&inode, 80);
    let kind = match mode & 0o170000 {
        0o040000 => "cartella",
        0o100000 => "file",
        0o120000 => "link simbolico",
        _ => "altro",
    };
    println!("{path}  (inode {id}, {kind})");
    println!(
        "  permessi {:04o}  uid {}  gid {}  nlink/figli {}  bsd_flags {:#x}  internal_flags {:#x}  protection {}",
        mode & 0o7777,
        le32(&inode, 72),
        le32(&inode, 76),
        le32(&inode, 56),
        le32(&inode, 68),
        le64(&inode, 48),
        le32(&inode, 60)
    );
    vol.records(id, 4, &mut |k, v| {
        let nl = le16(k, 8) as usize;
        let name = String::from_utf8_lossy(&k[10..(10 + nl).min(k.len())]).trim_end_matches('\0').to_string();
        let flags = le16(v, 0);
        let len = le16(v, 2);
        let tipo = if flags & 0x1 != 0 { "su stream (resource fork / grande)" } else { "incorporato" };
        println!("  xattr {name:40} {len:6} byte  {tipo}  flags {flags:#x}");
        Ok(())
    })?;
    Ok(())
}