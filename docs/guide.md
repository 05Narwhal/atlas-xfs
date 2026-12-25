## Opening a volume

[`mount`] opens the XFS volume in a [`BlockSource`](atlas_fs_core::io::block::BlockSource). The source is the volume itself: a partition of a disk, or an image of one file system. To find the partition in a whole disk image, read its partition table with `atlas-partition` first. `mount` never writes.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_xfs::mount(source)?;
let info = volume.info();
println!("{}: {:?} bytes free", info.name, info.free_bytes);
println!("log: {:?}", info.journal);
if !volume.superblock_checksum_ok() {
    println!("the superblock checksum does not match");
}
# Ok(())
# }
```

### What is read

- XFS versions 4 and 5. Version 4 volumes need version 2 directories.
- Shortform, block, leaf and node directories.
- File data in extent lists and in extent B-trees.
- Extended attributes in every form: in the inode, in one leaf block, in a tree of leaves, with large values in their own blocks.
- Big timestamps, large extent counts and case-insensitive (ASCII) directory names.

On version 5, the checksums of metadata blocks and inodes are verified, along with the owner and number each block records. A superblock with a wrong checksum still mounts, and [`Xfs::superblock_checksum_ok`] says so.

### What is refused

A version other than 4 or 5 is not opened, nor is a volume with an incompatible feature this crate does not know (the metadata directory tree of the newest kernels, for one). A volume that `mkfs.xfs` did not finish is refused.

## Reading files and folders

[`Xfs`] implements [`FileSystem`](atlas_fs_core::fs::FileSystem). A node id is the inode number. Folders are read in batches, and a file's content is a [`BlockSource`](atlas_fs_core::io::block::BlockSource) you read at any offset.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeKind, Stream};
use atlas_fs_core::io::block::BlockSource;

fn print_root(fs: &dyn FileSystem) -> Result<()> {
    let mut listing = fs.read_dir(fs.root())?;
    let mut batch = DirBatch::new();
    loop {
        batch.clear();
        let progress = listing.next_batch(&mut batch, 256)?;
        for entry in batch.iter() {
            println!("{} {:?}", entry.name, entry.size);
            if entry.kind == NodeKind::File {
                let content = fs.open(entry.node, Stream::Data)?;
                let mut head = vec![0; content.len().min(16) as usize];
                content.read_at(0, &mut head)?;
            }
        }
        if progress == DirProgress::Done {
            return Ok(());
        }
    }
}
```

| Question | Call |
|---|---|
| Find one name in a folder | `lookup` |
| Size, dates, owner, mode and link target | `metadata` |
| Extended attributes and POSIX ACLs | `xattrs`, `read_xattr` |
| Where a file's blocks are on the volume | `extents` |
| Every entry of the volume, for an index | `scan` |
| The UUID and a change marker | `identity` |
| How many names a file has | [`Xfs::link_count`] |

### Names

Names are case-sensitive, except on a volume made with case-insensitive names ([`Xfs::case_insensitive`]), where ASCII case is ignored. XFS names are bytes, not text. A name that is not valid UTF-8 is listed with replacement characters; `lookup` on a read-only mount does not find it by that form, so use the node id from the listing. `lookup` scans the folder and does not use its hash index.

### Links and attributes

A symbolic link is listed as a link. `open` gives the target's bytes. `read_dir` follows a link to a folder; `lookup` does not.

POSIX ACLs are returned as `system.posix_acl_access` and `system.posix_acl_default`, as Linux shows them.

### Not reported

This reader does not give the free-space map, so `allocation_map` is not available. The trait calls `holes` and `link_count` are not implemented: use [`Xfs::link_count`] on the volume itself for link counts. Sparse files and unwritten extents read as zeros.

## The log

A volume that was not cleanly unmounted has changes in its log that are not yet in place. [`mount`] takes the log in **in memory**: the volume reads as it will after Linux has replayed it, and the disk is not touched. `info().journal` says what happened.

```rust,no_run
use atlas_fs_core::fs::{FileSystem, JournalState};

fn report(volume: &atlas_xfs::Xfs) {
    match volume.info().journal {
        Some(JournalState::Clean) => println!("nothing to replay"),
        Some(JournalState::Replayed { transactions, .. }) => println!("{transactions} transactions"),
        Some(JournalState::Partial { reason, .. }) => println!("partly replayed: {reason}"),
        Some(JournalState::NotReplayed { reason }) => println!("read as it lies: {reason}"),
        _ => println!("no information"),
    }
}
```

Both kinds of unclosed log are replayed:

- this crate's own, left by a write that was cut off;
- on version 5, the one Linux wrote before a crash. The replay is checked against the kernel's own recovery.

Cut or half-written records at the end of the log are left out, as Linux leaves them out. That is allowed only among the last eight records; a log damaged further back is reported as damaged, and Linux does not mount it either.

The result is `Partial` when an unfinished block mapping, attribute or exchange intent is left, which only Linux can finish. It is `NotReplayed` for a log on another device, a version 4 log that is not closed, a damaged log, and a log too large to hold in memory. The volume may then show the state before its last changes.

After a replay, the free space is summed from the allocation group headers, as Linux sums it after a crash.

## Realtime volumes

A volume with a realtime section keeps the data of its realtime files on a second device (`mkfs.xfs -r rtdev=`). Give both to [`mount_with_realtime`]. The realtime device is only read.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let data = Arc::new(FileSource::open(Path::new("data.img"))?);
let realtime = Arc::new(FileSource::open(Path::new("realtime.img"))?);
let volume = atlas_xfs::mount_with_realtime(data, Some(realtime))?;
println!("realtime section: {:?} bytes", volume.realtime_bytes());
println!("attached: {}", volume.realtime_attached());
# Ok(())
# }
```

[`mount`] alone opens such a volume too. Every other file reads, and a realtime file is refused by name. Realtime files have no `extents` to report, because their blocks are on the other device. The second device is refused when the volume has no realtime section, or when the device is smaller than that section.

A volume with a realtime section is never written.

## Writing

[`mount_writable`] opens a [`BlockTarget`](atlas_fs_core::io::block::BlockTarget) holding a version 5 volume. It returns [`XfsWrite`], which reads and also implements [`FileSystemWrite`](atlas_fs_core::fs::FileSystemWrite).

```rust,no_run
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::file::FileTarget;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("volume.img"))?);
let volume = atlas_xfs::mount_writable(target, atlas_xfs::WriteOptions::default())?;
let times = NewTimes::default();
let folder = volume.create_dir(volume.root(), "Reports", &times)?;
let text = b"Hello from atlas-xfs\n";
let file = volume.create_file(folder, "hello.txt", &mut &text[..], text.len() as u64, &times, &mut |_| {
    ControlFlow::Continue(())
})?;
volume.rename(file, volume.root(), "hello.txt")?;
volume.close()?;
# Ok(())
# }
```

### When changes reach the disk

**Every operation is one logged transaction.** File data is written to free blocks and flushed. Then the changed metadata is written to the volume's own log with a commit record, written in place, and the log is marked clean. When the call returns, the change is on the disk. A cut anywhere leaves the volume as it was before the operation or as it is after it, once the log is replayed, by the next `mount_writable` or by Linux.

A change too large for the log is refused, with nothing written. If a commit fails part way, the volume takes no more writes until it is opened again.

### What is refused

`mount_writable` fails with a reason, before anything is written, for:

- version 4 volumes;
- quotas, a realtime section or an external log;
- features the writer does not know, including a volume marked as needing repair;
- a superblock whose checksum does not match;
- volumes without file types, or with case-insensitive names;
- blocks under 1 KiB, and some log stripe units and log sector sizes;
- a log that holds changes only Linux can replay (mount it on Linux once).

The one thing a mount writes on its own is the replay of a log this crate left behind after a cut.

### Flags that are not checked

The writer **does not check the immutable and append-only flags** of an inode (`chattr +i`, `+a`). It changes such items like any other, where Linux would refuse. A program that must respect those flags has to check them itself.

## Files, folders, links and attributes

| Operation | Call | Notes |
|---|---|---|
| New folder | `create_dir`, `create_dir_as` | |
| New file | `create_file`, `create_file_with` | the data and the name appear together |
| Replace a file's content | `overwrite` | files only; new blocks, then the old are freed |
| Rename and move | `rename`, `rename_name` | an existing name is never replaced |
| Remove | `remove`, `remove_name` | folders must be empty |
| Hard link | `link` | not for folders |
| Symbolic link | `create_link` | target of 1 to 1,024 bytes |
| Extended attributes and ACLs | `write_xattr`, `remove_xattr` | values up to 64 KiB |
| Dates | `set_times` | |
| Mode and owner | `set_mode`, `set_owner` | |
| Check a name before using it | `check_name` | |

Names are up to 255 bytes, without `/` or NUL.

Not available: sparse files (`create_file_with` refuses holes), compression, clones (`clone_file`), junctions, security descriptors and `set_attributes`. Folder blocks over 64 KiB are not written.

### Finding an item again

`rename` and `remove` take a node id, but XFS has to know which name to change. The writer remembers the names it has listed or looked up, and uses the parent pointers of the volume where it has them. For a file it has not seen, it says to open the folder that holds the item first. `rename_name` and `remove_name` take the folder and the name directly.

### Owners, modes and ACLs

A new item with no owner given takes the owner and group of its folder, with mode 0644 for a file and 0755 for a folder. In a set-group-id folder it takes the folder's group. A folder's default ACL is passed on to new items. Changing the mode also changes the access ACL, and writing an ACL also changes the mode, as on Linux. Changing the owner of a file clears its set-id bits.

Attribute names must start with `user.`, `trusted.` or `security.`, or be one of the two POSIX ACL names. Large attribute lists are written in the node form, so a file can have thousands of attributes or hard links.

### Shared blocks and free space

On reflink and reverse-mapped volumes, the reference counts and reverse maps are kept right. Blocks shared between files are never written in place. The writer also keeps back about 1/32 of every allocation group for the volume's own trees, so file data stops a little before the volume is full.

### Stale counts

XFS keeps the free block and inode counts of the superblock lazily, so they can lag behind after an unclean stop. Every change writes correct counts. With [`WriteOptions::with_repair`] and a [`RepairJournal`](atlas_fs_core::repair::RepairJournal), the first change also keeps a copy of the old superblock and notes what was wrong. Nothing else is repaired.

## Checking a volume

[`FileSystemWrite::check`](atlas_fs_core::fs::FileSystemWrite::check) on a writable volume reads the volume from the disk and reports what it finds wrong. It checks every allocation group's headers, free space trees, inode trees, reverse map and reference counts against each other, then walks the folder tree: entries, hash index, `..`, link counts, parent pointers, and inodes without a name. It changes nothing.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::FileSystemWrite;
use atlas_fs_core::io::file::FileTarget;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("volume.img"))?);
let volume = atlas_xfs::mount_writable(target, atlas_xfs::WriteOptions::default())?;
let report = volume.check()?;
for problem in &report.problems {
    println!("{problem:?}");
}
println!("{} things checked, clean: {}", report.checked, report.is_clean());
volume.close()?;
# Ok(())
# }
```

The check is part of the writer, so it needs a volume that can be opened for writing. It does not repair, and it is not a replacement for `xfs_repair`.

The crate does not create or format volumes (use `mkfs.xfs`), and does not resize them.

## Safety and limits

- **No `unsafe`.** The crate forbids it.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is checked before use. Damage is an error, never a panic, and walks are bounded.
- **Tested on generated images.** Volumes are made with `mkfs.xfs` and Linux; writes are judged by `xfs_repair -n` and by the kernel, including kernel-replayed images cut during a write. Real disks are not part of that testing.
- **Fuzzed.** `fuzz/` has `cargo-fuzz` targets for the reader on arbitrary bytes and the writer on damaged volumes and logs.

[`CAPABILITIES`] is the same information as data: each feature, read and write, and how it is known.
