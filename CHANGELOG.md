# Changelog

## Unreleased

- Reading: version 5 blocks are checked against where they are and which volume they belong to, not only by checksum: inodes, extent B-tree blocks, remote symbolic link blocks, folder data blocks, attribute blocks and remote attribute value blocks must carry the volume's UUID (its `meta_uuid` after a UUID change), and every block but the inode its own disk address.
- `mount` reads extended attributes and POSIX ACLs (`xattrs`, `read_xattr`), version 4 and 5. A value longer than the caller takes is refused, never cut.
- `mount` reports the volume's log in `VolumeInfo::journal` and takes in, in memory, an unclosed log this crate wrote. A log the kernel wrote is reported as `NotReplayed`.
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
