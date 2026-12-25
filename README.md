# atlas-xfs

[![crates.io](https://img.shields.io/crates/v/atlas-xfs.svg)](https://crates.io/crates/atlas-xfs) [![docs](https://img.shields.io/badge/docs-disk--atlas.julianloy.com-blue)](https://disk-atlas.julianloy.com/docs) [![CI](https://github.com/05Narwhal/atlas-xfs/actions/workflows/ci.yml/badge.svg)](https://github.com/05Narwhal/atlas-xfs/actions/workflows/ci.yml) ![License](https://img.shields.io/crates/l/atlas-xfs.svg)

**An XFS reader for versions 4 and 5, and a writer for version 5.**

`atlas-xfs` mounts an XFS volume from any `BlockSource` and implements `atlas_fs_core::fs::FileSystem`, so folders, names, file content and allocation come through the same trait as every other `atlas-*` crate. On a `BlockTarget` it also mounts for writing (`FileSystemWrite`), with no driver and no mount through the host.

## Features

- XFS **versions 4 and 5**; version 5 **superblock, block and inode checksums are verified**, along with the owner and number each block records.
- **Shortform, block, leaf and node** directories.
- **Extent-list and B-tree** data forks.
- Big timestamps.

Writing (version 5):

- Files and folders: create, overwrite, rename, move, remove; hard links, symbolic links, extended attributes, POSIX ACLs (`system.posix_acl_access` and `_default`, with the mode kept in step; a new file or folder inherits its folder's default list, as measured against Linux 7.2.15), mode, owner and times.
- **Every operation is one logged transaction** in the volume's own log, which Linux replays after a cut; the writer replays what it logged itself.
- Reference-counted (reflink) and reverse-mapped volumes, free inode trees, sparse inode chunks, big timestamps, large extent counts and parent pointers are kept right.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_xfs::mount(source)?;
println!("{}", volume.info().name);

let mut stream = volume.read_dir(volume.root())?;
let mut batch = DirBatch::new();
while stream.next_batch(&mut batch, 256)? == DirProgress::More {}
for entry in batch.iter() {
    println!("{}", entry.name);
}
```

## Writing

```rust,no_run
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::file::FileTarget;

let target = Arc::new(FileTarget::open(Path::new("volume.img"))?);
let volume = atlas_xfs::mount_writable(target, atlas_xfs::WriteOptions::default())?;
let writer = volume.writer().expect("mounted writable");
let data = b"hello";
writer.create_file(
    volume.root(),
    "greeting.txt",
    &mut &data[..],
    data.len() as u64,
    &NewTimes::default(),
    &mut |_| ControlFlow::Continue(()),
)?;
writer.close()?;
```

Repair inside a write: one fault only, stale free block and inode counts in the superblock (XFS keeps them lazily, so an unclean stop leaves them behind the allocation group headers; `xfs_repair` counts them again). Every change writes the right counts; with `WriteOptions::with_repair`, the first change of such a volume also gives the `RepairJournal` the old superblock sector first and notes one line. When the journal cannot keep the sector, a line says so; the change writes the counts all the same. Nothing else is repaired: the writer refuses what it cannot trust.

## How it works

A node id is the inode number. Metadata read from the disk is checked before use: every length, offset and count, the checksum of version 5 blocks and inodes, and the owner and number each one records.

## Limits

Reading: `mount` looks at the log and reports it in `VolumeInfo::journal`. A log never closed, this crate's own (a cut during a write) or the one Linux wrote (a crash, version 5), is taken in, in memory, and nothing is written: the volume reads as it will after Linux has replayed it (checked against the kernel's own recovery). Cut and half-written records at the end of the log are left out as Linux leaves them out (only among the last eight: a log damaged further back is one Linux refuses to mount, and is reported as damaged). Free space is summed from the allocation group headers, as Linux sums it after a crash. An unfinished block mapping, attribute or exchange intent, which only Linux can finish, is reported as `Partial`. A version 4 or external log, or a damaged one, is reported (`NotReplayed`) and not applied, so the volume may show the state before its last changes. Extended attributes are read in every form (in the inode, one leaf block, a tree of leaves, large values), and POSIX ACLs come out as `system.posix_acl_access` and `system.posix_acl_default`, as Linux shows them. A volume with a realtime section keeps its realtime files on a second device: `mount_with_realtime(data, Some(rt))` reads them (holes, unwritten extents and extents across the device all read as the kernel shows them); `mount` alone reads every other file and refuses a realtime file by name. Not supported: writing such a volume, the free-space map, and the metadata directory feature of the newest kernels. Lookups scan the directory rather than using the hash index.

Writing is refused, with the reason, for: version 4 volumes, quotas, a realtime section, an external log, features the writer does not know, volumes without file types or with case-insensitive names, and a log that holds changes only Linux can replay (mount it on Linux once). A folder block stored in pieces and a change too large for the log are refused for that operation. Attribute lists are written in every form, so a file may have thousands of hard links or attributes. Holes and compression in new files are not written. File data is written once, to free blocks; blocks shared by reflink are never written in place.

The writer does not check the immutable and append-only inode flags: it changes such items like any other, where Linux would refuse.

The writer keeps back about 1/32 of every allocation group for the volume's own trees.

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is validated before use. Damage is returned as an error, never a panic, an unchecked index or an unbounded loop.
- **Lints enforce it.** Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are on for the library code.
- **Writes only when asked.** `mount` never writes. `mount_writable` writes nothing to a volume it refuses; the one thing it writes unasked is the replay of its own log after a cut.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` run the reader on arbitrary bytes and the writer on damaged volumes and logs.

## Feature flags

- `test-util`: exposes the synthetic test image builders and fuzz seed inputs this crate's own tests use, for tests of crates built on it. It is not part of the stable API.

## Install

```toml
[dependencies]
atlas-xfs = "26.2.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

Minimum supported Rust version: 1.88 (edition 2024).

## Documentation

Guides and reference live at [disk-atlas.julianloy.com/docs](https://disk-atlas.julianloy.com/docs).

## Licence

MPL-2.0 (see [LICENSE](LICENSE)). Releases before 26.1.1-a were published under MIT OR Apache-2.0 and stay under it.

<!-- atlas-family -->
## The atlas family

`atlas-xfs` is one of the `atlas-*` crates: safe-Rust readers, and for many formats writers, for disks and disk images, built for [Disk Atlas](https://github.com/05Narwhal/DiskAtlas), a fast cross-platform file explorer that reads disks the host OS cannot. Most share the traits in [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core).

| Crate | What it does |
|---|---|
| [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core) | Core traits and types for reading filesystems and disk images: BlockSource, FileSystem, DirStream and one error type |
| [`atlas-affs`](https://github.com/05Narwhal/atlas-affs) | Read and write Amiga OFS and FFS volumes (ADF floppies and HDF hard disk images): hash-table folders, extension blocks, bitmaps, international mode and long names |
| [`atlas-apfs`](https://github.com/05Narwhal/atlas-apfs) | Read and write APFS containers: checkpoints, object maps, volumes, snapshots, sealed volumes, extended attributes and decmpfs compression |
| [`atlas-archive`](https://github.com/05Narwhal/atlas-archive) | Read-only parsers for cpio, ar, CAB, LHA and StuffIt archives, with their decompressors, in safe Rust |
| [`atlas-bitlocker`](https://github.com/05Narwhal/atlas-bitlocker) | Read and write BitLocker encrypted volumes: FVE metadata, password and recovery-password unlock, AES-XTS and AES-CBC sector decryption |
| [`atlas-btrfs`](https://github.com/05Narwhal/atlas-btrfs) | Read and write Btrfs volumes: copy-on-write transactions, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd read and written, four checksum kinds |
| [`atlas-casefold`](https://github.com/05Narwhal/atlas-casefold) | The case-insensitive name fold of Linux casefold folders (ext4 and F2FS, Unicode 12.1): canonical decomposition, full case folding, default ignorables removed |
| [`atlas-corestorage`](https://github.com/05Narwhal/atlas-corestorage) | Read and write Apple Core Storage volumes: FileVault 2 and Mac OS Extended (Journaled, Encrypted) unlock by passphrase or recovery key, the logical-to-physical map, and a decrypting block source for the HFS+ volume inside |
| [`atlas-cramfs`](https://github.com/05Narwhal/atlas-cramfs) | Read cramfs images (both byte orders, any block size, explicit holes, the padded boot-sector form) and rebuild one with changes |
| [`atlas-dc42`](https://github.com/05Narwhal/atlas-dc42) | Read DiskCopy 4.2 floppy disk images |
| [`atlas-dmg`](https://github.com/05Narwhal/atlas-dmg) | Read and write Apple disk images (UDIF .dmg): zlib, bzip2, LZFSE, LZMA and ADC chunks, plus a bounded property list parser |
| [`atlas-dsstore`](https://github.com/05Narwhal/atlas-dsstore) | Read and write the macOS Finder .DS_Store file: its buddy allocator and B-tree, every record kept, and the Trash put-back records |
| [`atlas-erofs`](https://github.com/05Narwhal/atlas-erofs) | Read EROFS images (Android and container read-only filesystem): uncompressed, chunked, LZ4, LZMA, DEFLATE and Zstandard compressed files, xattrs |
| [`atlas-exfat`](https://github.com/05Narwhal/atlas-exfat) | Read and write exFAT volumes: boot sector, allocation bitmap, entry sets, contiguous and chained files |
| [`atlas-ext`](https://github.com/05Narwhal/atlas-ext) | Read and write ext2, ext3 and ext4 volumes: extents and block maps, htree and casefold folders, inline data, extended attributes, metadata checksums and journal replay |
| [`atlas-f2fs`](https://github.com/05Narwhal/atlas-f2fs) | Read and write F2FS volumes straight on the volume (checkpoints, roll-forward recovery, POSIX ACLs, compressed clusters) without a driver or a mount |
| [`atlas-fat`](https://github.com/05Narwhal/atlas-fat) | Read and write FAT12, FAT16 and FAT32 volumes: boot sector, cluster chains, 8.3 and long names |
| [`atlas-hfs`](https://github.com/05Narwhal/atlas-hfs) | Read and write classic HFS (Mac OS Standard) volumes: master directory block, catalog and extents B-trees, forks, Mac text encodings |
| [`atlas-hfsplus`](https://github.com/05Narwhal/atlas-hfsplus) | Read and write HFS+ and HFSX volumes: catalog and extents B-trees, hard links, decmpfs compression, extended attributes and journal replay |
| [`atlas-hop`](https://github.com/05Narwhal/atlas-hop) | Hop: encrypted, resumable peer-to-peer file transfer over QUIC. Pinned mutual TLS, chunk hashes, a resume journal, hardened manifest and name parsing |
| [`atlas-iso9660`](https://github.com/05Narwhal/atlas-iso9660) | Read ISO 9660 (ECMA-119) discs with Joliet and Rock Ridge extensions |
| [`atlas-ldm`](https://github.com/05Narwhal/atlas-ldm) | Windows Dynamic Disks (LDM): read the database, build simple, spanned, striped, mirrored and RAID-5 volumes, write through to the first three |
| [`atlas-littlefs`](https://github.com/05Narwhal/atlas-littlefs) | Read and write littlefs 2.0 and 2.1 images: metadata pairs with their commit logs, CTZ skip-lists, inline files and user attributes |
| [`atlas-luks`](https://github.com/05Narwhal/atlas-luks) | Read and write LUKS1 and LUKS2 encrypted volumes: keyslot unlock with PBKDF2 or Argon2, AES-XTS and AES-CBC sector decryption and encryption |
| [`atlas-lvm`](https://github.com/05Narwhal/atlas-lvm) | Read LVM2 physical volumes and volume groups: labels, metadata areas, the text metadata, linear, striped and mirrored logical volumes; write through linear and striped ones |
| [`atlas-ntfs`](https://github.com/05Narwhal/atlas-ntfs) | Read and write NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points |
| [`atlas-optical`](https://github.com/05Narwhal/atlas-optical) | Talk to CD, DVD and Blu-ray drives with MMC commands over SCSI pass-through (Windows, Linux): drive and media discovery, reading, sequential and random writing, closing; with an emulated drive for tests |
| [`atlas-partition`](https://github.com/05Narwhal/atlas-partition) | Read GPT, MBR and Apple Partition Map partition tables, with damage reported instead of hidden |
| [`atlas-picker`](https://github.com/05Narwhal/atlas-picker) | Show Disk Atlas as your app's open, save and folder dialog on Windows, macOS and Linux, with the system dialog as the fallback |
| [`atlas-qcow2`](https://github.com/05Narwhal/atlas-qcow2) | Read and write QEMU qcow2 disk images (versions 2 and 3): backing files, compressed and zero clusters, internal snapshots, allocate-on-write with crash-safe ordering |
| [`atlas-raid`](https://github.com/05Narwhal/atlas-raid) | Read and write Linux MD RAID (mdadm) arrays: superblocks 0.90 and 1.x, RAID 0, 1, 4, 5, 6 and 10 read, degraded too, RAID 0, 1 and 10 written through |
| [`atlas-simg`](https://github.com/05Narwhal/atlas-simg) | Read Android sparse images (simg) as a plain BlockSource: raw, fill and don't-care chunks |
| [`atlas-spaces`](https://github.com/05Narwhal/atlas-spaces) | Windows Storage Spaces: read the pool database and the simple, mirrored, single and dual parity, tiered and thin spaces on its member disks |
| [`atlas-sparsebundle`](https://github.com/05Narwhal/atlas-sparsebundle) | Read and write Apple sparse bundle and sparse image disk images |
| [`atlas-squashfs`](https://github.com/05Narwhal/atlas-squashfs) | Read SquashFS 4 images (gzip, lzma, lzo, xz, lz4, zstd; fragments, xattrs, export table) and rebuild one with changes |
| [`atlas-udf`](https://github.com/05Narwhal/atlas-udf) | Read and write UDF (ECMA-167, OSTA UDF 1.02 to 2.60) discs and images: in-place writing, write-once appending, formatting blank discs |
| [`atlas-vdi`](https://github.com/05Narwhal/atlas-vdi) | Read VirtualBox VDI virtual disks: dynamic and fixed images |
| [`atlas-veracrypt`](https://github.com/05Narwhal/atlas-veracrypt) | Read and write VeraCrypt and TrueCrypt volumes: header unlock (password, PIM, keyfiles), every PRF, cipher and cascade in XTS mode, hidden volumes, and a decrypting block device for the file system inside |
| [`atlas-vhd`](https://github.com/05Narwhal/atlas-vhd) | Read Microsoft VHD and VHDX virtual disks (fixed, dynamic and differencing) and write fixed VHDs |
| [`atlas-vmdk`](https://github.com/05Narwhal/atlas-vmdk) | Read VMware VMDK virtual disks: monolithic sparse, stream-optimized and descriptor-based images |
| [`atlas-wim`](https://github.com/05Narwhal/atlas-wim) | Read Windows Imaging (WIM) files: images, file trees and the XPRESS and LZX decompressors, in safe Rust |
| [`atlas-xfs`](https://github.com/05Narwhal/atlas-xfs) | Read XFS volumes, versions 4 and 5, and write version 5 through its own log: no driver, no mount |
| [`atlas-zfs`](https://github.com/05Narwhal/atlas-zfs) | Find ZFS pools: the vdev labels, the uberblock ring and the vdev tree, with each pool's layout and the devices that are missing. Datasets are not read |

Made by Julian A. Loy · [julianloy.com](https://julianloy.com) · [Documentation](https://disk-atlas.julianloy.com/docs)
## Capabilities

<!-- capabilities:xfs -->
**XFS** (filesystem)

| Feature | Read | Write |
|---|---|---|
| Browse | generated images (`release:XFS`) | - |
| Read data | generated images (`release:XFS`) | - |
| Journal | generated images (`test:a_linux_log_reads_as_the_kernel_recovers_it`): an unclosed log is taken in on every mount, in memory: this crate's own and one Linux wrote on a version 5 volume; an unfinished block mapping, attribute or exchange intent makes the state partial; version 4 and external logs are reported, not replayed | generated images (`release:XFS`): every operation is one logged transaction; the writer replays what it logged itself |
| Extended attributes | generated images (`test:attributes_and_acls_the_kernel_wrote_read_as_getfattr_shows_them`) | generated images (`release:XFS`): every form is written; a list too large for one leaf block (hundreds of attributes, or about 140 hard links on a volume with parent pointers) goes into the node form, checked by xfs_repair -n and Linux 7.2.15 |
| ACLs | generated images (`test:attributes_and_acls_the_kernel_wrote_read_as_getfattr_shows_them`) | generated images (`test:an_access_list_and_the_mode_stay_in_step`): set, removed and followed by chmod; a new file or folder inherits its folder's default list, as measured against Linux 7.2.15 |
| Multi-device | generated images (`test:realtime_files_read_through_the_realtime_device`): a volume with a realtime section keeps its realtime files on a second device: mount_with_realtime reads them (holes and unwritten extents too); without it the volume mounts and those files are refused by name. Disk Atlas asks for that device in the volume menu | not supported (`test:a_volume_with_a_realtime_section_is_refused_for_writing_and_left_untouched`): a volume with a realtime section is never written |
| Compression | n/a | n/a |
| Encryption | n/a: XFS has no encryption feature; an encrypted volume is a layer below it (LUKS) | n/a |
| Create | - | generated images (`release:XFS`): xfs_repair -n and the kernel mount |
| Rename and move | - | generated images (`release:XFS`) |
| Remove | - | generated images (`release:XFS`) |
| Overwrite | - | generated images (`release:XFS`) |
| Hard links | - | generated images (`release:XFS`) |
| Symbolic links | - | generated images (`release:XFS`) |
| Times, mode, owner | - | generated images (`release:XFS`) |
| Check | - | generated images (`release:XFS`) |
| Crash safety | - | generated images (`release:XFS`): 144 kernel-replayed cut images |
| Verify after write | - | implemented (`test:a_copy_that_reads_back_wrong_stops_and_names_the_file`): every file copied in is read back after the commit and compared with the source (done by Disk Atlas, not by this crate); a difference stops the job and names the file; on by default except NTFS on Windows |
| Repair inside a write | - | generated images (`test:stale_counts_are_saved_and_put_right_at_the_first_change`): stale free block and inode counts in the superblock, with a repair journal that keeps the old sector first; xfs_repair judged |

Limits and unsupported features:

- Writing opens version 5 volumes without quotas, a realtime section or an external log; the others stay read-only.
- Realtime files are read when the volume is opened with its realtime device (`mount_with_realtime`; without it they are refused by name) and have no extents to report; the free-space map and the metadata directory feature of the newest kernels are not supported.
<!-- /capabilities:xfs -->
