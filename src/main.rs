mod btree;
mod casefold;
mod compress;
mod container;
mod copy;
mod device;
mod error;
mod gpt;
mod inspect;
mod obj;
mod space;
mod verify;
mod volume;
mod write;
mod wtree;
#[cfg(windows)]
mod winfsp;

use container::Container;
use error::{Error, Result};
use std::io::Write;
use std::path::Path;
use volume::{Inode, Volume};

const USAGE: &str = "\
apfsread - lettore APFS per Windows: in sola lettura per impostazione
predefinita; scrittura sperimentale solo con --rw e --allow-uuid

Uso:
  apfsread <sorgente> info
  apfsread <sorgente> ls  [percorso]                      [-v N]
  apfsread <sorgente> cat <percorso>                      [-v N]
  apfsread <sorgente> cp  <percorso> <cartella-di-destinazione> [-v N]
  apfsread <sorgente> mount [X:]                          [-v N]
  apfsread <sorgente> verify                              [-v N]
  apfsread unmount X:

Scrittura (sperimentale, richiede --rw --allow-uuid <UUID del container>):
  apfsread <sorgente> mkdir <percorso>
  apfsread <sorgente> put   <file-di-windows> <percorso-apfs>
  apfsread <sorgente> write <file-di-windows> <percorso-apfs>
  apfsread <sorgente> rm    <percorso>
  apfsread <sorgente> mv    <da> <a>

mount   monta il volume come unità di Windows (serve WinFsp): in sola lettura,
        oppure in lettura e scrittura con --rw --allow-uuid <UUID>;
        senza lettera usa la prima libera partendo da Z:.

verify  controllo di coerenza in sola lettura (checkpoint, spaceman, object
        map, B-tree, file system, blocchi usati contro bitmap); senza -v
        controlla tutti i volumi. Esce con 0 solo se il risultato è OK.
        Il giudizio di riferimento resta fsck_apfs -n su un Mac.

<sorgente>  diskN (es. disk1 = \\\\.\\PhysicalDrive1, serve un terminale da amministratore)
            oppure il percorso di un'immagine del disco o della sola partizione.

Opzioni:
  -v, --volume N   volume da usare (l'elenco è in 'info'); predefinito 0
  --offset BYTE    offset del container APFS; predefinito: letto dalla tabella GPT
  --rw             apre il disco in scrittura (solo con --allow-uuid)
  --allow-uuid U   UUID del container su cui la scrittura è permessa (una volta sola)
";

fn main() {
    if let Err(e) = run() {
        eprintln!("errore: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut offset = None;
    let mut vol_idx = 0usize;
    let mut vol_given = false;
    let mut debug = false;
    let mut rw = false;
    let mut pos: Vec<String> = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            "--debug" => debug = true,
            "--rw" => rw = true,
            "--allow-uuid" => {
                let v = it.next().ok_or_else(|| Error::msg("--allow-uuid richiede un UUID"))?;
                if write::EXTRA_UUID.set(write::parse_uuid(&v)?).is_err() {
                    bail!("--allow-uuid si può indicare una volta sola");
                }
            }
            "--offset" => {
                let v = it.next().ok_or_else(|| Error::msg("--offset richiede un valore"))?;
                offset = Some(parse_num(&v)?);
            }
            "-v" | "--volume" => {
                let v = it.next().ok_or_else(|| Error::msg("-v richiede un numero"))?;
                vol_idx = v.parse().map_err(|_| Error::msg("numero di volume non valido"))?;
                vol_given = true;
            }
            _ => pos.push(a),
        }
    }
    #[cfg(windows)]
    if pos.first().map(String::as_str) == Some("unmount") {
        let l = pos.get(1).and_then(|s| s.chars().next()).ok_or_else(|| Error::msg("unmount: manca la lettera"))?;
        return winfsp::unmount(l);
    }
    if pos.len() < 2 {
        eprint!("{USAGE}");
        std::process::exit(2);
    }
    let src = resolve_source(&pos[0]);
    if pos[1] == "verify" {
        // Sempre in sola lettura: Device::open non chiede diritti di scrittura.
        if rw {
            bail!("verify lavora solo in sola lettura: togli --rw");
        }
        let c = match open_container(&src, offset) {
            Ok((c, _)) => c,
            Err(e) => {
                println!("ERRORE: container non apribile: {e}");
                println!("PROBLEMI: 1");
                std::process::exit(1);
            }
        };
        let r = verify::verify(&c, vol_given.then_some(vol_idx))?;
        std::process::exit(if r.ok() { 0 } else { 1 });
    }
    // Il mount aspetta che il disco venga collegato; gli altri comandi no.
    let (c, base) = if pos[1] == "mount" && !rw {
        wait_for_container(&src, offset)?
    } else if rw {
        let base = match offset {
            Some(o) => o,
            None => gpt::find_apfs_offset(&src)?,
        };
        (Container::open(device::Device::open_rw(&src, base)?)?, base)
    } else {
        open_container(&src, offset)?
    };
    match pos[1].as_str() {
        "put" => {
            if !rw {
                bail!("put richiede --rw");
            }
            if pos.len() < 4 {
                bail!("put: servono <file-di-windows> <percorso-apfs>");
            }
            let data = std::fs::read(&pos[2]).map_err(|e| Error::msg(format!("lettura di {}: {e}", pos[2])))?;
            write::create_file(&c, vol_idx, &pos[3], &data)
        }
        "putstream" => {
            // file grande scritto a pezzi come fa il mount (un extent per pezzo)
            if !rw || pos.len() < 4 {
                bail!("putstream richiede --rw <file-di-windows> <percorso-apfs>");
            }
            let reopen = || -> Result<Container> { Container::open(device::Device::open_rw(&src, base)?) };
            write::create_file(&reopen()?, vol_idx, &pos[3], &[])?;
            let mut f = std::fs::File::open(&pos[2]).map_err(|e| Error::msg(format!("apertura di {}: {e}", pos[2])))?;
            use std::io::Read;
            let chunk = 64usize << 20;
            let mut off = 0u64;
            loop {
                let mut buf = vec![0u8; chunk];
                let mut got = 0;
                while got < chunk {
                    let n = f.read(&mut buf[got..]).map_err(|e| Error::msg(format!("lettura: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                if got == 0 {
                    break;
                }
                buf.truncate(got);
                write::append_file(&reopen()?, vol_idx, &pos[3], off, &buf)?;
                off += got as u64;
                if got < chunk {
                    break;
                }
            }
            println!("scritti {off} byte a pezzi");
            Ok(())
        }
        "rmall" => {
            // cancella ogni file e sottocartella di una cartella, poi la cartella
            if !rw || pos.len() < 3 {
                bail!("rmall richiede --rw <cartella>");
            }
            let reopen = || -> Result<Container> { Container::open(device::Device::open_rw(&src, base)?) };
            let mut items: Vec<(String, bool)> = Vec::new();
            {
                let c = reopen()?;
                let v = c.volume(vol_idx)?;
                let mut stack = vec![pos[2].trim_end_matches('/').to_string()];
                let mut seen = std::collections::HashSet::new();
                while let Some(dir) = stack.pop() {
                    let id = v.lookup(&dir)?;
                    if !seen.insert(id) || items.len() > 1_000_000 {
                        bail!("rmall: cartelle circolari o troppi elementi: annullato prima di cancellare");
                    }
                    for e in v.readdir(id)? {
                        let p = format!("{dir}/{}", e.name);
                        let is_dir = v.inode(e.id)?.is_dir();
                        items.push((p.clone(), is_dir));
                        if is_dir {
                            stack.push(p);
                        }
                    }
                }
            }
            // figli prima dei genitori
            items.reverse();
            let n = items.len();
            for (p, _) in &items {
                write::delete(&reopen()?, vol_idx, p)?;
            }
            write::delete(&reopen()?, vol_idx, &pos[2])?;
            println!("cancellati {n} elementi e la cartella {}", pos[2]);
            Ok(())
        }
        "stress" => {
            if !rw {
                bail!("stress richiede --rw");
            }
            let n: usize = pos.get(2).and_then(|s| s.parse().ok()).unwrap_or(600);
            let mb: usize = pos.get(3).and_then(|s| s.parse().ok()).unwrap_or(300);
            let reopen = || -> Result<Container> { Container::open(device::Device::open_rw(&src, base)?) };
            write::stress(&reopen, vol_idx, n, mb, pos.get(4).map(String::as_str).unwrap_or("/Stress"))
        }
        "rm" | "mv" | "write" => {
            if !rw {
                bail!("{} richiede --rw", pos[1]);
            }
            match pos[1].as_str() {
                "rm" => write::delete(&c, vol_idx, pos.get(2).ok_or_else(|| Error::msg("rm: manca il percorso"))?),
                "mv" => {
                    if pos.len() < 4 {
                        bail!("mv: servono <da> <a>");
                    }
                    write::rename(&c, vol_idx, &pos[2], &pos[3])
                }
                _ => {
                    if pos.len() < 4 {
                        bail!("write: servono <file-di-windows> <percorso-apfs>");
                    }
                    let data = std::fs::read(&pos[2]).map_err(|e| Error::msg(format!("lettura di {}: {e}", pos[2])))?;
                    write::write_file(&c, vol_idx, &pos[3], &data)
                }
            }
        }
        "mkdir" => {
            if !rw {
                bail!("mkdir richiede --rw");
            }
            let p = pos.get(2).ok_or_else(|| Error::msg("mkdir: manca il percorso"))?;
            write::mkdir(&c, vol_idx, p)
        }
        "info" => cmd_info(&c, base),
        "inspect" => inspect::inspect(&c),
        "dump" => inspect::dump(&c),
        "blk" => {
            for p in &pos[2..] {
                inspect::blk(&c, parse_num(p)?)?;
            }
            Ok(())
        }
        "stat" => inspect::stat(&c.volume(vol_idx)?, pos.get(2).map(String::as_str).unwrap_or("/")),
        "check" => inspect::check_files(&c.volume(vol_idx)?, pos.get(2).map(String::as_str).unwrap_or("/")),
        "hex" => {
            let p = parse_num(pos.get(2).ok_or_else(|| Error::msg("hex: manca il blocco"))?)?;
            let from = pos.get(3).map(|s| s.parse::<usize>().unwrap_or(0)).unwrap_or(0);
            let len = pos.get(4).map(|s| s.parse::<usize>().unwrap_or(256)).unwrap_or(256);
            let b = c.dev.block(p)?;
            for (i, ch) in b[from..(from + len).min(b.len())].chunks(32).enumerate() {
                let s: Vec<String> = ch.chunks(8).map(|w| w.iter().map(|x| format!("{x:02x}")).collect::<String>()).collect();
                println!("{:5}: {}", from + i * 32, s.join(" "));
            }
            Ok(())
        }
        "ls" => cmd_ls(&c.volume(vol_idx)?, pos.get(2).map(String::as_str).unwrap_or("/")),
        "cat" => {
            let p = pos.get(2).ok_or_else(|| Error::msg("cat: manca il percorso"))?;
            cmd_cat(&c.volume(vol_idx)?, p)
        }
        "cp" => {
            if pos.len() < 4 {
                bail!("cp: servono <percorso> e <cartella-di-destinazione>");
            }
            cmd_cp(&c.volume(vol_idx)?, &pos[2], Path::new(&pos[3]))
        }
        #[cfg(windows)]
        "mount" => {
            let letter = match pos.get(2) {
                Some(s) => {
                    let ch = s.chars().next().filter(|ch| ch.is_ascii_alphabetic());
                    Some(ch.ok_or_else(|| Error::msg(format!("lettera di unità non valida: {s}")))?)
                }
                None => None,
            };
            winfsp::mount(c, vol_idx, letter, debug, if rw { Some((src.clone(), base)) } else { None })
        }
        other => bail!("comando sconosciuto: {other}"),
    }
}

fn open_container(src: &str, offset: Option<u64>) -> Result<(Container, u64)> {
    let base = match offset {
        Some(o) => o,
        None => gpt::find_apfs_offset(src)?,
    };
    Ok((Container::open(device::Device::open(src, base)?)?, base))
}

/// Apre il container; se il disco non è collegato lo cerca ogni 2 secondi su
/// tutti i dischi fisici finché non compare (il numero può essere cambiato).
fn wait_for_container(src: &str, offset: Option<u64>) -> Result<(Container, u64)> {
    let physical = src.to_ascii_lowercase().starts_with(r"\\.\physicaldrive");
    let mut waiting = false;
    loop {
        match open_container(src, offset) {
            Ok(r) => return Ok(r),
            // Senza permessi di amministratore aspettare non serve.
            Err(e) if e.0.contains("accesso negato") => return Err(e),
            Err(e) if !physical => return Err(e),
            Err(_) => {}
        }
        for n in 0..32 {
            let p = format!(r"\\.\PhysicalDrive{n}");
            if p.eq_ignore_ascii_case(src) {
                continue;
            }
            if let Ok(r) = open_container(&p, None) {
                println!("Container APFS trovato su {p}.");
                return Ok(r);
            }
        }
        if !waiting {
            println!("Disco APFS non collegato: attendo che venga collegato (Ctrl+C per annullare)...");
            waiting = true;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

fn parse_num(s: &str) -> Result<u64> {
    let r = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| Error::msg(format!("numero non valido: {s}")))
}

/// "disk1" diventa \\.\PhysicalDrive1; il resto è un percorso di file.
fn resolve_source(s: &str) -> String {
    let l = s.to_ascii_lowercase();
    if let Some(n) = l.strip_prefix("disk") {
        if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
            return format!(r"\\.\PhysicalDrive{n}");
        }
    }
    s.to_string()
}

fn cmd_info(c: &Container, base: u64) -> Result<()> {
    println!(
        "Container APFS all'offset {base}: blocchi da {} byte, {} blocchi ({:.1} GB), transazione {}",
        c.block_size,
        c.block_count,
        (c.block_size * c.block_count) as f64 / 1e9,
        c.xid
    );
    println!("Volumi:");
    for i in 0..c.fs_oids.len() {
        match c.volume(i) {
            Ok(v) => println!(
                "  [{i}] {:<30} ruolo: {:<9} cifrato: {:<2}  maiuscole: {:<12} sigillato: {:<2}  file: {}  cartelle: {}",
                format!("\"{}\"", v.name),
                volume::role_name(v.role),
                if v.encrypted { "sì" } else { "no" },
                if v.case_insensitive { "indifferenti" } else { "distinte" },
                if v.sealed { "sì" } else { "no" },
                v.num_files,
                v.num_dirs
            ),
            Err(e) => println!("  [{i}] errore: {e}"),
        }
    }
    Ok(())
}

fn print_entry(vol: &Volume, ino: &Inode, name: &str) {
    let kind = if ino.is_dir() {
        'd'
    } else if ino.is_symlink() {
        'l'
    } else if ino.is_file() {
        '-'
    } else {
        '?'
    };
    let size = if ino.is_dir() {
        String::new()
    } else {
        match vol.file_size(ino) {
            Ok(s) => s.to_string(),
            Err(_) => "?".into(),
        }
    };
    let comp = if ino.is_compressed() { "c" } else { " " };
    let mut line = format!("{kind}{comp} {size:>12}  {}  {name}", fmt_time(ino.mod_ns));
    if ino.is_symlink() {
        if let Ok(t) = vol.symlink_target(ino.id) {
            line += &format!(" -> {t}");
        }
    }
    println!("{line}");
}

fn cmd_ls(vol: &Volume, path: &str) -> Result<()> {
    let id = vol.lookup(path)?;
    let ino = vol.inode(id)?;
    if !ino.is_dir() {
        print_entry(vol, &ino, path);
        return Ok(());
    }
    let mut entries = vol.readdir(id)?;
    entries.sort_by_key(|e| e.name.to_lowercase());
    for e in entries {
        match vol.inode(e.id) {
            Ok(i) => print_entry(vol, &i, &e.name),
            Err(err) => println!("?  {}  ({err})", e.name),
        }
    }
    Ok(())
}

fn cmd_cat(vol: &Volume, path: &str) -> Result<()> {
    let ino = vol.inode(vol.lookup(path)?)?;
    if ino.is_dir() {
        bail!("{path} è una cartella");
    }
    let size = vol.file_size(&ino)?;
    let mut out = std::io::stdout().lock();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < size {
        let n = vol.read_file(&ino, off, &mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        off += n as u64;
    }
    Ok(())
}

fn cmd_cp(vol: &Volume, path: &str, dest_dir: &Path) -> Result<()> {
    let id = vol.lookup(path)?;
    std::fs::create_dir_all(dest_dir)?;
    let base = path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or("");
    let dest = if base.is_empty() { dest_dir.to_path_buf() } else { dest_dir.join(copy::sanitize(base).0) };
    let mut st = copy::Stats::default();
    copy::copy_tree(vol, id, path, &dest, &mut st)?;
    println!(
        "Copiati {} file ({:.1} MB) in {} cartelle verso {}; {} già presenti e invariati.",
        st.files,
        st.bytes as f64 / 1e6,
        st.dirs,
        dest.display(),
        st.unchanged
    );
    if !st.renamed.is_empty() {
        println!("\nNomi cambiati per compatibilità con Windows ({}):", st.renamed.len());
        for (a, b) in &st.renamed {
            println!("  {a}  ->  {b}");
        }
    }
    if !st.skipped.is_empty() {
        println!("\nNon copiati ({}):", st.skipped.len());
        for (a, why) in &st.skipped {
            println!("  {a}: {why}");
        }
    }
    Ok(())
}

/// Data e ora UTC da nanosecondi dal 1970.
fn fmt_time(ns: u64) -> String {
    let secs = (ns / 1_000_000_000) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Conversione giorni -> data civile (algoritmo di H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}
