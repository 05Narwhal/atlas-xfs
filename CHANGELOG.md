# Changelog

## Unreleased

- Writing: attribute lists too large for one leaf block are written in the node form (leaves under a root), so a file can have more than about 140 hard links, or hundreds of attributes; before, adding to such a list was refused. Unchanged blocks of the tree are not written again. `xfs_repair -n` is clean and Linux 7.2.15 reads and changes the result.
- New: a new file or folder takes its folder's default ACL, cut to the mode it is made with, in the same transaction as the create (it took none before). A symbolic link takes none.
- Repair inside a write: with a `RepairJournal` (`WriteOptions::with_repair`), the first change of a volume whose superblock counts are stale keeps the old superblock sector first and notes it; changes write the right counts, as they always have, also when the journal could not keep the old sector. `WriteOptions` is no longer `Copy`.
- Reading: `mount_with_realtime(data, rt)` opens a volume with a realtime section together with its realtime device; realtime files read through it (made by the kernel with `mkfs.xfs -r rtdev=` and `chattr +r`; `xfs_repair -n` clean). `mount` alone still opens such a volume and refuses a realtime file by name (before, every realtime file was refused). `Xfs::realtime_bytes` and `realtime_attached` say what a volume needs. A realtime file has no `extents` (they are not places on the data device). The superblock's realtime extent count must be `rblocks / rextsize` (a last partial extent is allowed, as mkfs leaves it), a realtime flag on a volume without a realtime section or on anything but a regular file is refused, and an extent past the end of the realtime section is refused.

- Reading: version 5 blocks are checked against where they are and which volume they belong to, not only by checksum: inodes, extent B-tree blocks, remote symbolic link blocks, folder data blocks, attribute blocks and remote attribute value blocks must carry the volume's UUID (its `meta_uuid` after a UUID change), and every block but the inode its own disk address.
- `mount` reads extended attributes and POSIX ACLs (`xattrs`, `read_xattr`), version 4 and 5. A value longer than the caller takes is refused, never cut.
- `mount` reports the volume's log in `VolumeInfo::journal` and takes in, in memory, an unclosed log this crate wrote, or one Linux wrote on a version 5 volume (buffer, inode, inode chunk and intent items, buffers freed later left out, the newer object on disk kept). Records at the head that are not whole are left out as Linux leaves them out (among the last eight; damage further back is reported); free space after a replay comes from the group headers; an unfinished block mapping, attribute or exchange intent is `Partial`. Version 4, external and damaged logs are `NotReplayed`. The writer still refuses a log Linux wrote.
- Writing: POSIX ACLs are set and removed as `system.posix_acl_access` and `_default`; the mode follows an access list and `chmod` updates it. The writable mount shows them under those names, as the reader does, and refuses XFS's own `trusted.SGI_ACL_*` names (before, it showed and wrote the raw form).
- Fixed: the writable mount's `read_xattr` cut a value longer than `max` to `max` bytes; it is refused now, as on every other format.
- Writing: a log record that fails its checksum before the head of the log is now refused (`ReadOnly`) and the volume is left untouched; before, a damaged log was closed over.
- Tests: a log only Linux can replay is refused for writing; logs closed by a real unmount read as clean (version 4 and 5, 512 B and 4 KiB blocks, log stripe).

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.
- Writing XFS version 5 (`mount_writable`): files, folders, hard and symbolic links, extended attributes, mode, owner and times, each operation one logged transaction.
- The volume identity changes with every write, renames included.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas: XFS volumes, versions 4 and 5: shortform, block, leaf and node directories, extent and B-tree data forks.
