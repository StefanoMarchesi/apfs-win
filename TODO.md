# Da fare

Stato: il ramo `todo` (copy-on-write dello spaceman, xattr del Cestino, case
folding, handle per inode, DIR_STATS, gpt) e' stato provato sulla chiavetta
con `fsck_apfs -n` (OK a xid 2387, 2594 e 2867, incluso uno strappo del cavo
durante una copia da 6 GB).

## Ancora da provare

- Cestino del Mac (`.Trashes`) e controllo con `xattr -l` dal Mac degli xattr
  `com.apfsread.meta` (verificati solo dal PC con `stat`).
- File con flag `uchg` creato dal Mac: rifiuto di scrittura/cancellazione
  (provato solo su hard link, symlink e resource fork).
- Notepad e Office veri (provati solo salvataggi in stile editor da
  PowerShell), e file mappati in memoria: con "un solo handle in scrittura
  per file" il secondo e' rifiutato (possibile "Delayed Write Failed").
- Mutex tra due processi in scrittura (testato solo il singolo processo).
- Prova su disco piu' grande della chiavetta (oggi il limite e' 256 GiB).

## Limiti noti

- Accodare dati a un file esistente oltre 256 MiB la cui dimensione non e' un
  multiplo del blocco (4096) e' rifiutato con "file troppo grande" (si
  accoda solo da una dimensione allineata).
- Errori di scrittura in Cleanup/Close restano solo nel log (WinFsp non
  permette di restituirli): i controlli sono anticipati alla prima Write.
- Cartelle con statistiche (MAINTAIN_DIR_STATS / DIR_STATS): scrittura
  rifiutata; supportarle richiede di aggiornare l'xfield lungo tutta la
  catena degli antenati.
- Le liberazioni di blocchi vanno subito nelle bitmap, non nelle free queue
  come fa macOS.
- Case folding: coincide con macOS sui casi provati (ß, ς, ﬁ), non verificato
  per versioni Unicode piu' recenti (es. georgiano Mtavruli).