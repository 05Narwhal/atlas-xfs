// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A volume with a realtime section: the data of its realtime files is on a
//! second device. The fixtures are the kernel's (`make_rt_fixtures.sh`:
//! `mkfs.xfs -r rtdev=`, files made realtime with `chattr +r`, a clean
//! unmount, `xfs_repair -n` clean); the oracle for the contents is the
//! patterns the script wrote, which its sha256 list covers.

use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, NodeId, Stream};
use atlas_fs_core::io::block::BlockSource;

use super::test_image::{Patched, Sparse, load, load_packed};
use super::tests::retag;
use super::*;

fn data() -> Arc<Sparse> {
    load_packed(include_bytes!("fixtures/rt_data.pack.zst"))
}

fn device() -> Arc<Sparse> {
    load_packed(include_bytes!("fixtures/rt_dev.pack.zst"))
}

/// `make_rt_fixtures.sh`'s `pattern`.
fn pattern(n: usize, k: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * k + 3) % 251) as u8).collect()
}

fn mounted() -> Xfs {
    mount_with_realtime(data(), Some(device())).unwrap()
}

fn node(fs: &Xfs, path: &str) -> NodeId {
    let mut at = fs.root();
    for part in path.split('/') {
        at = fs
            .lookup(at, part)
            .unwrap()
            .unwrap_or_else(|| panic!("{path}: no {part}"));
    }
    at
}

fn read_all(fs: &Xfs, path: &str) -> Vec<u8> {
    let source = fs.open(node(fs, path), Stream::Data).unwrap();
    let mut buf = vec![0u8; usize::try_from(source.len()).unwrap()];
    source.read_at(0, &mut buf).unwrap();
    buf
}

/// The realtime files read as what the script wrote: whole, in pieces across
/// extents, across a hole and across an unwritten extent.
#[test]
fn realtime_files_read_through_the_realtime_device() {
    let fs = mounted();
    assert_eq!(fs.realtime_bytes(), Some(64 << 20));
    assert!(fs.realtime_attached());
    assert_eq!(read_all(&fs, "small.txt"), b"hello realtime\n");
    assert_eq!(read_all(&fs, "big.bin"), pattern(200_000, 11));
    assert_eq!(read_all(&fs, "pat.bin"), pattern(1_000_000, 7));
    assert_eq!(read_all(&fs, "empty"), b"");
    // 5 MiB with a hole of 4 MiB, then the file's own four bytes.
    let mut sparse = vec![0u8; 5 << 20];
    sparse[4 << 20..(4 << 20) + 4].copy_from_slice(b"tail");
    let got = read_all(&fs, "sparse.bin");
    assert!(got == sparse, "sparse.bin");
    // 1 MiB preallocated, four bytes written: the rest is unwritten.
    let mut unwritten = vec![0u8; 1 << 20];
    unwritten[..4].copy_from_slice(b"head");
    assert!(read_all(&fs, "unwritten.bin") == unwritten, "unwritten.bin");
    // The files that are not on the realtime device read as they did.
    assert_eq!(read_all(&fs, "plain.txt"), b"plain data\n");
    assert_eq!(read_all(&fs, "sub/n.txt"), b"nested\n");
    // A read that starts inside one extent and ends in the next.
    let pat = fs.open(node(&fs, "pat.bin"), Stream::Data).unwrap();
    let mut piece = vec![0u8; 20_000];
    pat.read_at(990_000 - 10_000, &mut piece).unwrap();
    assert_eq!(piece, pattern(1_000_000, 7)[980_000..1_000_000]);
    let edge = fs.open(node(&fs, "sparse.bin"), Stream::Data).unwrap();
    let mut across = [0u8; 8];
    edge.read_at((4 << 20) - 4, &mut across).unwrap();
    assert_eq!(&across, b"\0\0\0\0tail");
}

/// Without the device the volume mounts and every other file reads; a
/// realtime file is refused by name, never read from the data device.
#[test]
fn without_its_realtime_device_the_other_files_read_and_a_realtime_file_is_refused() {
    let fs = mount(data()).unwrap();
    assert_eq!(fs.realtime_bytes(), Some(64 << 20));
    assert!(!fs.realtime_attached());
    assert_eq!(read_all(&fs, "plain.txt"), b"plain data\n");
    for name in ["pat.bin", "small.txt", "sparse.bin"] {
        match fs.open(node(&fs, name), Stream::Data) {
            Err(Error::Unsupported(why)) => {
                assert!(why.contains("realtime device"), "{why}")
            }
            other => panic!("{name}: {:?}", other.map(|_| ())),
        }
    }
    // Sizes and listings do not need the device.
    assert_eq!(
        fs.metadata(node(&fs, "pat.bin")).unwrap().size,
        Some(1_000_000)
    );
}

/// The extents of a file say places on the data device; those of a realtime
/// file are elsewhere, so they are not reported as if they were.
#[test]
fn a_realtime_file_has_no_extents_on_the_data_device() {
    let fs = mounted();
    assert!(matches!(
        fs.extents(node(&fs, "pat.bin"), Stream::Data),
        Err(Error::Unsupported(_))
    ));
    assert!(
        !fs.extents(node(&fs, "plain.txt"), Stream::Data)
            .unwrap()
            .is_empty()
    );
}

/// A device that is too small, or one given to a volume without a realtime
/// section, is refused at the mount.
#[test]
fn a_wrong_realtime_device_is_refused() {
    let short = Arc::new(Patched {
        base: device(),
        patches: Vec::new(),
        len: (64 << 20) - 4096,
    });
    for (volume, device) in [
        (data(), short as Arc<dyn BlockSource>),
        (load("v5_main"), device()),
    ] {
        assert!(matches!(
            mount_with_realtime(volume, Some(device)),
            Err(Error::Unsupported(_))
        ));
    }
    assert!(mount_with_realtime(load("v5_main"), None).is_ok());
}

/// The inode of `path` in a copy of `base` with `edits` and a right checksum.
fn with_inode(base: &Arc<Sparse>, path: &str, edits: &[(usize, &[u8])]) -> Arc<Patched> {
    let fs = mount(base.clone()).unwrap();
    let at = fs.inner.geo.inode_offset(node(&fs, path).0).unwrap();
    let len = usize::try_from(fs.inner.geo.inode_size).unwrap();
    Arc::new(Patched {
        base: base.clone(),
        patches: retag(base, at, len, 100, edits),
        len: base.len(),
    })
}

/// Hostile bytes: an extent past the end of the realtime device, the
/// realtime flag on a volume that has no realtime section, and a superblock
/// whose realtime size does not add up.
#[test]
fn hostile_realtime_metadata_is_refused() {
    // The first extent of pat.bin starts beyond the device (the high bits of
    // the start block are the low 9 bits of the first record word, which sits
    // at 176 in a version 5 inode with a 512 byte inode and no attribute fork).
    let high = with_inode(&data(), "pat.bin", &[(183, &[0xFF])]);
    let fs = mount_with_realtime(high, Some(device())).unwrap();
    let error = fs
        .open(node(&fs, "pat.bin"), Stream::Data)
        .map(|_| ())
        .expect_err("an extent past the realtime device");
    assert!(error.to_string().contains("realtime blocks"), "{error}");
    // The flag on a file of a volume with no realtime section: di_flags at 90.
    let base = load("v5_main");
    let flagged = with_inode(&base, "hello.txt", &[(90, &[0, 1])]);
    let fs = mount(flagged).unwrap();
    let error = fs
        .open(node(&fs, "hello.txt"), Stream::Data)
        .map(|_| ())
        .expect_err("a flag without a realtime section");
    assert!(error.to_string().contains("di_flags"), "{error}");
    // rextsize 4 -> 5: rextents * rextsize is no longer rblocks.
    let skew = Arc::new(Patched {
        base: data(),
        patches: retag(&data(), 0, 512, 224, &[(83, &[5])]),
        len: data().len(),
    });
    let error = mount_with_realtime(skew, Some(device()))
        .map(|_| ())
        .expect_err("a size that does not add up");
    assert!(error.to_string().contains("sb_rblocks"), "{error}");
}

/// mkfs leaves a realtime section that is not a whole number of extents
/// (rblocks 16385 for extents of 4 blocks on a 64 MiB + 4 KiB device) and the
/// kernel mounts it: the volume mounts and reads here, not refused as damaged.
#[test]
fn a_realtime_section_that_ends_in_a_partial_extent_still_mounts() {
    let odd = Arc::new(Patched {
        base: data(),
        patches: retag(&data(), 0, 512, 224, &[(22, &[0x40, 0x03])]),
        len: data().len(),
    });
    let fs = mount(odd).unwrap();
    assert_eq!(fs.realtime_bytes(), Some(16387 * 4096));
    assert_eq!(read_all(&fs, "plain.txt"), b"plain data\n");
}
