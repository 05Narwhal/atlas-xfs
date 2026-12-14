# Changelog

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.
- Writing XFS version 5 (`mount_writable`): files, folders, hard and symbolic links, extended attributes, mode, owner and times, each operation one logged transaction.
- The volume identity changes with every write, renames included.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas: XFS volumes, versions 4 and 5: shortform, block, leaf and node directories, extent and B-tree data forks.
