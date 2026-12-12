//! Copia ricorsiva da APFS a una cartella di Windows.

use crate::bail;
use crate::error::Result;
use crate::volume::Volume;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

#[derive(Default)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// File già presenti con la stessa dimensione (non ricopiati).
    pub unchanged: u64,
    /// (percorso APFS, nome usato su Windows)
    pub renamed: Vec<(String, String)>,
    /// (percorso APFS, motivo)
    pub skipped: Vec<(String, String)>,
}

/// Rende un nome valido per Windows: sostituisce i caratteri vietati,
/// i punti o spazi finali e i nomi riservati (CON, NUL, COM1...).
pub fn sanitize(name: &str) -> (String, bool) {
    let mut s: String = name
        .chars()
        .map(|c| if c < ' ' || "<>:\"/\\|?*".contains(c) { '_' } else { c })
        .collect();
    if s.ends_with('.') || s.ends_with(' ') {
        s.pop();
        s.push('_');
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        s.insert(0, '_');
    }
    if s.is_empty() {
        s.push('_');
    }
    let changed = s != name;
    (s, changed)
}

pub fn copy_tree(vol: &Volume, id: u64, src: &str, dest: &Path, st: &mut Stats) -> Result<()> {
    // Limite alla profondità: protegge da cartelle circolari (volume corrotto).
    if src.matches('/').count() > 1024 {
        return Err(crate::error::Error::msg(format!("{src}: cartelle troppo annidate o circolari")));
    }
    let ino = vol.inode(id)?;
    if ino.is_dir() {
        fs::create_dir_all(dest)?;
        st.dirs += 1;
        for e in vol.readdir(id)? {
            let child = format!("{}/{}", src.trim_end_matches('/'), e.name);
            let (safe, changed) = sanitize(&e.name);
            if changed {
                st.renamed.push((child.clone(), safe.clone()));
            }
            if let Err(err) = copy_tree(vol, e.id, &child, &dest.join(&safe), st) {
                st.skipped.push((child, err.to_string()));
            }
        }
        Ok(())
    } else if ino.is_file() {
        let size = vol.file_size(&ino)?;
        if let Ok(m) = fs::metadata(dest) {
            if m.is_file() && m.len() == size {
                st.unchanged += 1;
                return Ok(());
            }
        }
        let mut f = fs::File::create(dest)?;
        let mut buf = vec![0u8; 4 << 20];
        let mut off = 0u64;
        while off < size {
            let n = vol.read_file(&ino, off, &mut buf)?;
            if n == 0 {
                break;
            }
            f.write_all(&buf[..n])?;
            off += n as u64;
        }
        if off != size {
            bail!("letti solo {off} byte su {size}");
        }
        let _ = f.set_modified(UNIX_EPOCH + Duration::from_nanos(ino.mod_ns));
        st.files += 1;
        st.bytes += size;
        Ok(())
    } else if ino.is_symlink() {
        let t = vol.symlink_target(id).unwrap_or_else(|_| "?".into());
        st.skipped.push((src.to_string(), format!("link simbolico verso {t}: non copiato")));
        Ok(())
    } else {
        st.skipped.push((src.to_string(), "file speciale (socket, FIFO o device): non copiato".into()));
        Ok(())
    }
}
