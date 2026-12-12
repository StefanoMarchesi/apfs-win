# Da fare (dalla revisione del codice, ramo `revisione`)

## Da provare con `fsck_apfs -n` sulla chiavetta prima di fidarsi
Vedi l'elenco nel messaggio del commit e nel resoconto: nx_xp_desc_next /
nx_xp_data_next (offset 128/132), rinomina con sostituzione in una sola
transazione, controlli del pool interno in `Space::load`.

## Rimandati

- **C2 completo**: copy-on-write di CIB e bitmap delle zone. Oggi CIB e
  bitmap si scrivono sul posto (fase A prima del superblock, fase B dopo).
  Se la scrittura si interrompe dopo l'attivazione di una zona ma prima del
  superblock, il CIB può puntare a una bitmap che nel pool risulta libera.
  Ora `Space::load` se ne accorge e rifiuta la scrittura (fail-closed), ma
  non ripara: serve un vero COW (nuovi blocchi per CIB/bitmap, indirizzi
  aggiornati nello spaceman del nuovo checkpoint, vecchi liberati in fase B).
- **A1 (resto)**: gli errori di scrittura in Cleanup/Close sono ancora solo
  scritti nel log (WinFsp non permette di restituirli). Lo spazio libero
  ora è controllato in Write/SetFileSize; mancano le altre validazioni di
  `write_file` anticipate in Write/Flush (percorso ancora valido, file
  ancora non clonato/non bloccato al momento della scrittura).
- **M4**: l'hash dei nomi usa `to_lowercase` invece del case folding Unicode
  completo di APFS: per alcuni caratteri (es. ß, lettere greche con forme
  finali) l'hash può differire da quello di macOS.
- **M5**: gli handle scrivono per percorso e non per inode: una rinomina da
  un altro handle tra apertura e scrittura può far scrivere sul file
  sbagliato (o fallire).
- **M6**: corsa nella cache degli inode (`inodes`/`listings`) tra
  `invalidate` e letture concorrenti.
- **M8**: i file aperti in scrittura sono caricati interi in RAM
  (`load_buf`) se non scritti a pezzi.
- **Attributi del Cestino**: salvare attributi Windows e security descriptor
  dentro APFS come xattr (es. `com.apfsread.meta`) invece che in
  `C:\ProgramData\apfsread\meta-<UUID>.bin`, con ripiego in lettura sul file
  attuale.
- **Parent con MAINTAIN_DIR_STATS (0x2)**: creare/cancellare in cartelle con
  statistiche di cartella non aggiorna l'xfield DIR_STATS. Valutare se
  rifiutare la scrittura in quelle cartelle.
- Tetto in `gpt.rs` (citato dalla revisione a ~116): il file attuale ha 50
  righe e nessuna allocazione da intestazione; da ricontrollare.
