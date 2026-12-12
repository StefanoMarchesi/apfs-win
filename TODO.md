# Da fare

## Da provare con `fsck_apfs -n` sulla chiavetta prima di fidarsi

Dalla revisione precedente: nx_xp_desc_next / nx_xp_data_next (offset
128/132), rinomina con sostituzione in una sola transazione, controlli del
pool interno in `Space::load`.

Dal ramo `todo` (un commit per punto, vedi i messaggi dei commit):

- **C2, copy-on-write dello spaceman** (`space.rs`, `write.rs::run_txn`):
  cambia il percorso di scrittura di OGNI transazione. Bitmap delle zone e
  CIB toccati vanno in blocchi nuovi del pool interno, i vecchi si liberano
  nella nuova versione della bitmap del pool, e la bitmap del pool cambia
  slot dell'anello a ogni transazione (prima solo quando si attivava una
  zona). Il resoconto di ogni transazione dice "spaceman copy-on-write" o
  "sul posto". Con `APFSREAD_SPACEMAN_INPLACE=1` si torna al vecchio modo.
- **Xattr `com.apfsread.meta`** (`write.rs::set_xattr`, `winfsp.rs`): nuovo
  tipo di record scritto (xattr incorporato, tipo 4) su file e cartelle,
  soprattutto nel Cestino.
- **M4, case folding completo**: cambia l'hash delle chiavi DREC solo per i
  nomi con ß, ẞ, ς, ſ, µ, iota sottoscritto, legature ﬀ..ﬆ, Cherokee e pochi
  altri (ASCII e lettere accentate comuni invariati).
- **Mount (M5/M6/M8/A1)**: nessun cambiamento al formato, ma cambiano quali
  transazioni fa il mount (ricerca del percorso per inode, rifiuti
  anticipati, accodamento ai file oltre 256 MB).
- **DIR_STATS**: solo rifiuti in più; se la radice del volume avesse il flag
  0x2, ogni scrittura sarebbe rifiutata (controllare con `inspect`).

## Rimandati

- **A1 (resto)**: gli errori di scrittura in Cleanup/Close sono ancora solo
  scritti nel log (WinFsp non permette di restituirli). Ora però i controlli
  di `write_file` (file presente e raggiungibile, non bloccato, non clonato,
  niente hard link, attributi su stream o statistiche di cartella) si fanno
  alla prima Write/SetFileSize/Overwrite, che fallisce subito; Flush
  restituisce già l'errore della scrittura.
- **Statistiche di cartella (MAINTAIN_DIR_STATS 0x2 / xfield DIR_STATS_KEY)**:
  oggi le modifiche dentro (o di) una cartella con le statistiche, o con un
  antenato che le ha, sono rifiutate. Supportarle vorrebbe dire aggiornare il
  record DIR_STATS (figli e byte dell'intero sottoalbero, catena chained_key
  verso le cartelle superiori, gen_count): da fare solo con un disco di prova
  che le abbia, per verificare il formato con fsck_apfs.
- **M8 (resto)**: un file esistente oltre 256 MB si può solo sovrascrivere
  per intero o allungare dalla fine (dimensione multipla del blocco); una
  modifica in mezzo fallisce con STATUS_FILE_TOO_LARGE. Servirebbe la
  riscrittura dei soli extent toccati.
- **Spaceman**: le liberazioni (blocchi delle zone e del pool) vanno subito
  nelle bitmap invece che nelle free queue come fa macOS; i checkpoint più
  vecchi di quello corrente non restano utilizzabili.
- README: la frase "The Windows Recycle Bin metadata is stored on the PC"
  va aggiornata dopo la prova dell'xattr `com.apfsread.meta`.
