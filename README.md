# apfs-win

*[Versione italiana](README.it.md)*

**Read (and, with great care, write) APFS disks on Windows, including ARM64.** Written in Rust, with no kernel driver of its own: it uses [WinFsp](https://winfsp.dev/) to present the volume as a regular Windows drive.

---

## ⚠️ Disclaimer — read this first

**This is experimental software, not a product.** It is not affiliated with or endorsed by Apple or by WinFsp.

- **Read mode is safe by construction:** it never writes to the disk. It is the default.
- **Write mode (`--rw`) is experimental.** It can corrupt an APFS volume. It has only been verified on a sacrificial USB stick, with Apple's `fsck_apfs -n`, and only for the cases listed below. **Do not use it on disks holding data you cannot afford to lose.** Make a full backup first.
- **No warranty.** The software is provided "as is" (MIT license): the author is not liable for data loss, damage to disks or computers, or anything else.
- **APFS is not fully documented.** This project follows Apple's public documentation and observed behavior; there may be things it does not know. An APFS disk touched by a non-Apple program may be left in a state macOS wants to repair.
- **Unplugging a disk mid-write is not a guarantee.** Writes are copy-on-write transactions and an abrupt-unplug test during a large copy passed, but that does not cover every case.
- **This is not a backup tool.** If you need a disk, keep another copy elsewhere.

### Built-in write safeguards

Even with `--rw`, the program refuses to write when:

- the container is larger than **256 GiB** (meant for test disks, not real ones);
- the container's **UUID has not been enabled by hand** with `--allow-uuid <UUID>` (no disk is enabled by default);
- the container or volume uses unsupported features (encryption, snapshots, sealed volumes, unknown incompatible flags, volumes without hashed names);
- another writer advanced the disk since it was opened (the on-disk transaction ID changed), or another instance holds the per-container transaction lock;
- the target is a cloned file, a hard-linked file, a symlink, a compressed file, a file with a resource fork, or something flagged immutable on macOS (`uchg`/`schg`/append-only);
- the internal space-manager state looks inconsistent (for example a bitmap block shared between two zones).

These safeguards **are not a substitute for a backup**: bypassing them means changing the code, at your own risk.

---

## What it does

### Reading (reliable)

- Reads APFS containers and volumes from a physical disk (`diskN`) or from an image.
- Lists folders, reads files, copies them to Windows.
- Handles compressed files (zlib/deflate inside APFS), Unicode names and large sparse files.
- `mount` presents the volume as a Windows drive (read-only by default), usable from File Explorer.

### Writing (experimental, test disks only)

Verified with `fsck_apfs -n` on a 128 GB USB stick:

- create, write, rename, move and delete files and folders;
- very large copies from File Explorer (streamed in 64 MB chunks, low memory use);
- folders with hundreds of files, mass deletions;
- rename-with-replace within and across folders;
- a working Windows Recycle Bin, also after remounting;
- abrupt cable removal during a large copy: the disk stayed consistent;
- permissions, Finder tags and quarantine attributes are preserved when Windows edits a file.

Files Windows cannot safely touch (macOS `uchg`/`schg` flags, hard links, symlinks, compressed files, files with a resource fork) are shown as read-only and writes to them are **refused**.

### What it does not do (yet)

- No writing to encrypted, snapshotted or sealed volumes.
- No creating or modifying hard links, symlinks, resource forks or compressed files.
- Windows Recycle Bin settings are stored on the disk as an extended attribute (com.apfsread.meta), with a fallback file on the PC for older entries.
- No support for the Mac `.Trashes` folder, advanced ACLs or Fusion volumes.
- Not tested for writing on large disks (hundreds of GB).
- See [TODO.md](TODO.md) for known open points (written in Italian).
- Appending to an existing file larger than 256 MiB is refused unless its size is a multiple of the block size.

---

## Requirements

- Windows 10/11, x64 or **ARM64**
- [WinFsp](https://winfsp.dev/) installed (only needed for `mount`)
- An **Administrator** terminal to read a physical disk (`diskN`)
- [Rust](https://www.rust-lang.org/tools/install) to build

## Build

```powershell
cargo build --release
```

The executable is `target\release\apfsread.exe`.

## Usage

```text
apfsread <source> info
apfsread <source> ls  [path]                      [-v N]
apfsread <source> cat <path>                      [-v N]
apfsread <source> cp  <path> <destination-folder> [-v N]
apfsread <source> mount [X:]                      [-v N]
apfsread <source> verify                          [-v N]
apfsread unmount X:
```

`<source>` is `diskN` (for example `disk1`, equivalent to `\\.\PhysicalDrive1`) or the path to a disk image. Run `apfsread --help` for the full list of commands and options (the help text is currently in Italian).

`verify` is a **read-only** consistency check (checkpoint, space manager, object maps, B-trees, file system, used blocks against the allocation bitmaps). It prints each problem as ERRORE (error) or AVVISO (warning) and ends with `OK` (exit code 0) or `PROBLEMI: N`; output is in Italian. Without `-v` it checks every volume. It does not replace Apple's `fsck_apfs -n`, which remains the reference.

### Examples

See what is on an APFS disk (Administrator terminal):

```powershell
.\apfsread.exe disk1 info
.\apfsread.exe disk1 ls /
```

Mount **read-only** as drive `S:`:

```powershell
.\apfsread.exe disk1 mount S
```

Copy a folder:

```powershell
.\apfsread.exe disk1 cp /Documents C:\Backup
```

### Writing (test disks only, at your own risk)

1. Make a backup. Use a disk **you can afford to lose entirely**.
2. Get the container UUID: `.\apfsread.exe disk1 inspect`.
3. Mount read-write, enabling that UUID:

```powershell
.\apfsread.exe disk1 --rw --allow-uuid 00000000-0000-0000-0000-000000000000 mount S
```

4. After each test session, **check the disk from a Mac** with Apple's tool:

```bash
sudo fsck_apfs -n /dev/diskNsM
```

If it reports errors, stop writing to that disk and open an issue with the output.

## How it works, briefly

- An APFS reader written from scratch (container, space manager, object maps, B-trees, extents, compression).
- Writing follows APFS's copy-on-write model: each change creates new versions of the nodes, updates the checkpoint, and writes the superblock last, freeing old blocks only at the end. An interruption leaves the disk at the last consistent state.
- WinFsp (loaded at runtime, not needed to build) exposes the volume to Windows.
- No system dependencies beyond the WinFsp DLL.

## Contributing

Reports and suggestions are welcome. If you report a write problem, **always** attach the output of `fsck_apfs -n` and describe exactly what you did. Never attach personal data from the disk.

## License

MIT, see [LICENSE](LICENSE). No warranty: see the disclaimers above.

*APFS and macOS are trademarks of Apple Inc. WinFsp is a project by Bill Zissimopoulos. This project is not affiliated with either.*
