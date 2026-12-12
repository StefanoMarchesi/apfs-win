//! Case folding Unicode per i nomi sui volumi APFS che non distinguono le
//! maiuscole.
//!
//! APFS calcola l'hash dei nomi (e li confronta) dopo la decomposizione
//! canonica (NFD) e il case folding "completo" di CaseFolding.txt (stati C+F,
//! non T): per esempio ß diventa "ss". Qui si usa la forma del caseless
//! matching canonico di Unicode (D145): NFD(fold(NFD(s))).
//!
//! Dopo la NFD i caratteri precomposti sono già scomposti (É -> E + U+0301,
//! İ -> I + U+0307, le lettere greche con iota sottoscritto -> ... + U+0345),
//! quindi basta piegare un carattere alla volta: per quasi tutti il folding
//! coincide con `char::to_lowercase`; le eccezioni (caratteri senza
//! decomposizione canonica il cui folding è diverso dal minuscolo) sono
//! nella tabella qui sotto, presa da CaseFolding.txt.

use unicode_normalization::UnicodeNormalization;

/// Eccezioni: carattere -> folding (stato C o F di CaseFolding.txt).
const SPECIAL: &[(char, &str)] = &[
    ('\u{00B5}', "\u{03BC}"),        // µ MICRO SIGN -> μ
    ('\u{00DF}', "ss"),              // ß
    ('\u{0149}', "\u{02BC}n"),       // ŉ
    ('\u{017F}', "s"),               // ſ LONG S
    ('\u{0345}', "\u{03B9}"),        // iota sottoscritto -> ι
    ('\u{03C2}', "\u{03C3}"),        // ς sigma finale -> σ
    ('\u{03D0}', "\u{03B2}"),        // ϐ -> β
    ('\u{03D1}', "\u{03B8}"),        // ϑ -> θ
    ('\u{03D5}', "\u{03C6}"),        // ϕ -> φ
    ('\u{03D6}', "\u{03C0}"),        // ϖ -> π
    ('\u{03F0}', "\u{03BA}"),        // ϰ -> κ
    ('\u{03F1}', "\u{03C1}"),        // ϱ -> ρ
    ('\u{03F5}', "\u{03B5}"),        // ϵ -> ε
    ('\u{0587}', "\u{0565}\u{0582}"), // և
    ('\u{1C80}', "\u{0432}"),
    ('\u{1C81}', "\u{0434}"),
    ('\u{1C82}', "\u{043E}"),
    ('\u{1C83}', "\u{0441}"),
    ('\u{1C84}', "\u{0442}"),
    ('\u{1C85}', "\u{0442}"),
    ('\u{1C86}', "\u{044A}"),
    ('\u{1C87}', "\u{0463}"),
    ('\u{1C88}', "\u{A64B}"),
    ('\u{1E9A}', "a\u{02BE}"),       // ẚ
    ('\u{1E9E}', "ss"),              // ẞ maiuscola
    ('\u{FB00}', "ff"),
    ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"),
    ('\u{FB03}', "ffi"),
    ('\u{FB04}', "ffl"),
    ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
    ('\u{FB13}', "\u{0574}\u{0576}"),
    ('\u{FB14}', "\u{0574}\u{0565}"),
    ('\u{FB15}', "\u{0574}\u{056B}"),
    ('\u{FB16}', "\u{057E}\u{0576}"),
    ('\u{FB17}', "\u{0574}\u{056D}"),
];

/// Folding di un carattere già in NFD.
fn fold_char(c: char, out: &mut String) {
    if c.is_ascii() {
        out.push(c.to_ascii_lowercase());
        return;
    }
    let u = c as u32;
    // Cherokee: il folding va verso le MAIUSCOLE (U+13A0..13F5), al
    // contrario di to_lowercase.
    if (0x13A0..=0x13F5).contains(&u) {
        out.push(c);
        return;
    }
    if (0x13F8..=0x13FD).contains(&u) {
        out.push(char::from_u32(u - 8).unwrap());
        return;
    }
    if (0xAB70..=0xABBF).contains(&u) {
        out.push(char::from_u32(u - 0xAB70 + 0x13A0).unwrap());
        return;
    }
    if let Ok(i) = SPECIAL.binary_search_by_key(&c, |e| e.0) {
        out.push_str(SPECIAL[i].1);
        return;
    }
    out.extend(c.to_lowercase());
}

/// NFD + case folding completo, per confronti e hash dei nomi.
pub fn fold_nfd(s: &str) -> String {
    let mut f = String::with_capacity(s.len());
    for c in s.nfd() {
        fold_char(c, &mut f);
    }
    if f.is_ascii() {
        return f;
    }
    f.nfd().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabella_ordinata() {
        assert!(SPECIAL.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn folding_unicode() {
        // ASCII: come prima.
        assert_eq!(fold_nfd("Read Me.TXT"), "read me.txt");
        for (a, b) in [
            ("Straße", "STRASSE"),
            ("ẞ", "ss"),
            ("ΟΔΟΣ", "οδος"),
            ("ὁδός", "ὉΔΌΣ"),
            ("Maſs", "mass"),
            ("İ", "i\u{307}"),
            ("É", "e\u{301}"),
            ("é", "E\u{301}"),
            ("Àèìòù", "àÈÌÒÙ"),
            ("µ", "μ"),
            ("ﬁle", "FILE"),
            ("ᾈ", "ἀι"),
            ("ᾼ", "αι"),
            ("Ꭰ", "ꭰ"),
            ("ᏸ", "Ᏸ"),
        ] {
            assert_eq!(fold_nfd(a), fold_nfd(b), "{a} / {b}");
        }
        assert_eq!(fold_nfd("ß"), "ss");
        assert_eq!(fold_nfd("ς"), "σ");
        assert_eq!(fold_nfd("İ"), "i\u{307}");
        assert_eq!(fold_nfd("ꭰ"), "Ꭰ");
        // ı (i senza punto) non si piega in i (niente regole turche).
        assert_ne!(fold_nfd("ı"), fold_nfd("i"));
    }

    #[test]
    fn compatibile_col_minuscolo_dove_coincide() {
        // Per i caratteri latini, greci e cirillici comuni il risultato deve
        // restare quello di prima (NFD + to_lowercase), tranne le eccezioni
        // note: così hash e confronti dei dischi già scritti non cambiano.
        use unicode_normalization::UnicodeNormalization;
        let eccezioni = ['\u{00B5}', '\u{00DF}', '\u{0149}', '\u{017F}', '\u{0345}', '\u{0390}', '\u{03B0}', '\u{03C2}'];
        for u in (0x20u32..0x0530).chain(0x1E00..0x1F00) {
            let Some(c) = char::from_u32(u) else { continue };
            if eccezioni.contains(&c) || ('\u{03D0}'..='\u{03F5}').contains(&c) || u == 0x1E9A || u == 0x1E9B || u == 0x1E9E {
                continue;
            }
            let s = c.to_string();
            let vecchio: String = s.nfd().collect::<String>().to_lowercase();
            assert_eq!(fold_nfd(&s), vecchio.nfd().collect::<String>(), "U+{u:04X}");
        }
    }
}
