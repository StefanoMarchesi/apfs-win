# apfs-win

*[English version](README.md)*

**Leggere (e, con cautela, scrivere) dischi APFS su Windows, anche ARM64.** Scritto in Rust, senza driver del kernel: usa [WinFsp](https://winfsp.dev/) per mostrare il volume come una normale unità di Windows.

> *English in short:* a from-scratch APFS implementation for Windows (incl. ARM64). Read-only mount by default; an experimental, heavily restricted write mode exists for test disks only. Read the disclaimers below before pointing it at anything you care about.

---

## ⚠️ Disclaimer, da leggere prima di tutto

**Questo è software sperimentale, non un prodotto.** Non è affiliato né approvato da Apple, né da WinFsp.

- **La modalità lettura è sicura per costruzione:** non scrive mai sul disco. È la modalità predefinita.
- **La modalità scrittura (`--rw`) è sperimentale.** Può corrompere un volume APFS. È stata verificata solo su una chiavetta di prova, con il controllo `fsck_apfs -n` di Apple, e solo sui casi elencati sotto. **Non usarla su dischi con dati che non puoi perdere.** Fai prima un backup completo.
- **Nessuna garanzia.** Il software è fornito "così com'è" (licenza MIT): l'autore non risponde di perdite di dati, danni a dischi o computer, o altro.
- **APFS non è un formato documentato per intero.** Questo progetto segue la documentazione pubblica di Apple e il comportamento osservato; può esserci qualcosa che non conosco. Un disco APFS toccato da un programma non Apple può restare in uno stato che macOS considera da riparare.
- **Il disco deve restare scollegato "con le buone maniere".** La scrittura è fatta con transazioni copy-on-write e un test di scollegamento a metà copia è passato, ma non è una garanzia per ogni caso.
- **Non è un backup.** Se un disco ti serve, tienine una copia altrove.

### Protezioni integrate nella scrittura

Anche con `--rw`, il programma rifiuta di scrivere se:

- il container supera **256 GiB** (pensato per dischi di prova, non per dischi veri);
- l'**UUID del container non è stato abilitato a mano** con `--allow-uuid <UUID>` (nessun disco è abilitato in partenza);
- il container usa funzioni non supportate (cifratura, snapshot, volumi sigillati, ecc.).

Queste protezioni **non sono un sostituto del backup**: aggirarle significa cambiare il codice a proprio rischio.

---

## Cosa fa

### Lettura (affidabile)

- Legge container e volumi APFS da un disco fisico (`diskN`) o da un'immagine.
- Elenca cartelle, legge file, copia verso Windows.
- Supporta file compressi (zlib/deflate dentro APFS), nomi Unicode, grandi file sparsi.
- `mount` mostra il volume come unità di Windows (in sola lettura), per aprirlo da Esplora risorse.

### Scrittura (sperimentale, solo dischi di prova)

Verificata con `fsck_apfs -n` su una chiavetta da 128 GB:

- creare, scrivere, rinominare, spostare e cancellare file e cartelle;
- copie di file molto grandi da Esplora risorse (scrittura a pezzi, memoria bassa);
- cartelle con centinaia di file, cancellazioni di massa;
- Cestino di Windows funzionante, anche dopo un nuovo montaggio;
- scollegamento brusco del cavo durante una copia: il disco resta coerente.

I file che Windows non può toccare senza rischio (flag `uchg`/`schg` del Mac, hard link, link simbolici, file compressi, file con resource fork) vengono mostrati in sola lettura e le modifiche sono **rifiutate**. Permessi, tag Finder e attributi di quarantena restano intatti dopo le modifiche da Windows.

### Cosa non fa (ancora)

- Non scrive su volumi cifrati, con snapshot o sigillati.
- Non crea né modifica hard link, link simbolici, resource fork, file compressi.
- Le impostazioni del Cestino di Windows sono salvate sul disco come attributo esteso (com.apfsread.meta), con un file di ripiego sul PC per le voci più vecchie.
- Nessun supporto per `.Trashes` del Mac, per ACL avanzate, per volumi Fusion.
- Non è stato provato su dischi grandi (centinaia di GB) in scrittura.

---

## Requisiti

- Windows 10/11, x64 oppure **ARM64**
- [WinFsp](https://winfsp.dev/) installato (solo per `mount`)
- Un terminale **da amministratore** per leggere un disco fisico (`diskN`)
- [Rust](https://www.rust-lang.org/tools/install) per compilare

## Compilare

```powershell
cargo build --release
```

L'eseguibile è `target\release\apfsread.exe`.

## Uso

```text
apfsread <sorgente> info
apfsread <sorgente> ls  [percorso]                      [-v N]
apfsread <sorgente> cat <percorso>                      [-v N]
apfsread <sorgente> cp  <percorso> <cartella-di-destinazione> [-v N]
apfsread <sorgente> mount [X:]                          [-v N]
apfsread <sorgente> verify                              [-v N]
apfsread unmount X:
```

`<sorgente>` è `diskN` (per esempio `disk1`, equivale a `\\.\PhysicalDrive1`) oppure il percorso di un'immagine del disco.

`verify` è un controllo di coerenza **in sola lettura** (checkpoint, spaceman, object map, B-tree, file system, blocchi usati contro le bitmap): stampa ogni problema come ERRORE o AVVISO e termina con `OK` (codice di uscita 0) oppure `PROBLEMI: N`. Senza `-v` controlla tutti i volumi. Non sostituisce `fsck_apfs -n` di Apple, che resta il giudice di riferimento.

### Esempi

Vedere cosa c'è su un disco APFS (terminale da amministratore):

```powershell
.\apfsread.exe disk1 info
.\apfsread.exe disk1 ls /
```

Montare in **sola lettura** come unità `S:`:

```powershell
.\apfsread.exe disk1 mount S
```

Copiare una cartella:

```powershell
.\apfsread.exe disk1 cp /Documenti C:\Backup
```

### Scrittura (solo dischi di prova, a tuo rischio)

1. Fai un backup. Usa un disco **di cui puoi perdere tutto**.
2. Ricava l'UUID del container: `.\apfsread.exe disk1 inspect`.
3. Monta in lettura e scrittura abilitando quell'UUID:

```powershell
.\apfsread.exe disk1 --rw --allow-uuid 00000000-0000-0000-0000-000000000000 mount S
```

4. Dopo ogni sessione di prova, **controlla il disco da un Mac** con Apple:

```bash
sudo fsck_apfs -n /dev/diskNsM
```

Se segnala errori, non usare più il disco in scrittura e apri una segnalazione con l'output.

## Come funziona, in breve

- Un lettore APFS scritto da zero (container, spaceman, mappe di oggetti, B-tree, estensioni, compressione).
- La scrittura segue il modello copy-on-write di APFS: ogni modifica crea nuove versioni dei nodi, aggiorna checkpoint e superblocco per ultimo, e libera i blocchi vecchi solo alla fine. Un'interruzione lascia il disco all'ultimo stato coerente.
- WinFsp (caricata a runtime, non serve a compilare) espone il volume a Windows.
- Il codice è senza dipendenze di sistema oltre alla DLL di WinFsp.

## Contribuire

Segnalazioni e proposte sono benvenute. Se riporti un problema di scrittura, allega **sempre** l'output di `fsck_apfs -n` e dimmi esattamente cosa avevi fatto. Non allegare mai dati personali dal disco.

## Licenza

MIT, vedi [LICENSE](LICENSE). Nessuna garanzia: vedi i disclaimer in cima.

*APFS e macOS sono marchi di Apple Inc. WinFsp è un progetto di Bill Zissimopoulos. Questo progetto non è affiliato a nessuno dei due.*
