// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replay of logs the kernel wrote, against volumes a kernel (7.2) made and
//! crashed, and what that kernel showed when it mounted them afterwards. One
//! line of a manifest is one file or folder, as `stat`, `readlink`,
//! `sha256sum` and `getfattr` report it.

use std::fmt::Write as _;
use std::sync::Arc;

use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, JournalState, NodeId, NodeKind, Stream,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::io::file::FileSource;
use sha2::{Digest, Sha256};

use super::geo::Geo;
use super::tests::Overlay;
use crate::test_image::load_packed;
use crate::{Xfs, mount};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// type, size (not of folders), mode, uid, gid, links, inode, mtime, path,
/// link target, sha256, attributes.
fn line(fs: &Xfs, node: NodeId, path: &str) -> String {
    let meta = fs.metadata(node).unwrap();
    let owner = meta.owner.unwrap();
    let (mut size, mut target, mut hash) = (String::new(), String::new(), String::new());
    let kind = match meta.kind {
        NodeKind::Directory => "directory",
        NodeKind::Symlink => "symbolic link",
        NodeKind::File if meta.size == Some(0) => "regular empty file",
        _ => "regular file",
    };
    if meta.kind == NodeKind::Symlink {
        target = meta.link_target.clone().unwrap_or_default();
        size = target.len().to_string();
    } else if meta.kind == NodeKind::File {
        let source = fs.open(node, Stream::Data).unwrap();
        let mut data = vec![0u8; usize::try_from(source.len()).unwrap()];
        source.read_at(0, &mut data).unwrap();
        size = data.len().to_string();
        hash = hex(&Sha256::digest(&data));
    }
    let mut attrs: Vec<String> = fs
        .xattrs(node)
        .unwrap()
        .into_iter()
        .map(|x| {
            let value = fs.read_xattr(node, &x.name, 1 << 16).unwrap().unwrap();
            format!("{}=0x{},", x.name, hex(&value))
        })
        .collect();
    attrs.sort();
    format!(
        "{kind}|{size}|{:x}|{}|{}|{}|{}|{}|{path}|{target}|{hash}|{}",
        owner.mode,
        owner.user,
        owner.group,
        fs.link_count(node).unwrap(),
        node.0,
        meta.modified.unwrap().unix_seconds(),
        attrs.concat()
    )
}

fn walk(fs: &Xfs, dir: NodeId, path: &str, out: &mut Vec<String>) {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::new();
    while stream.next_batch(&mut batch, 256).unwrap() == DirProgress::More {}
    for entry in batch.iter() {
        let path = format!("{path}/{}", entry.name);
        out.push(line(fs, entry.node, &path));
        if entry.kind == NodeKind::Directory {
            walk(fs, entry.node, &path, out);
        }
    }
}

/// A manifest as the kernel printed it, in the form of [`line`].
fn expected(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            let mut f: Vec<String> = l.split('|').map(str::to_owned).collect();
            if f.first().is_some_and(|k| k == "directory") {
                f[1].clear();
            }
            f.join("|")
        })
        .collect();
    out.sort();
    out
}

/// Mounts `source` and compares what it shows with the kernel's manifest;
/// `Err` says how they differ.
fn check(source: Arc<dyn BlockSource>, manifest: &str) -> Result<JournalState, String> {
    let fs = mount(source).map_err(|e| e.to_string())?;
    let state = fs.info().journal.clone().unwrap();
    let mut got = Vec::new();
    walk(&fs, fs.root(), ".", &mut got);
    got.sort();
    let want = expected(manifest);
    let missing: Vec<_> = want.iter().filter(|l| !got.contains(l)).take(6).collect();
    let extra: Vec<_> = got.iter().filter(|l| !want.contains(l)).take(6).collect();
    if missing.is_empty() && extra.is_empty() {
        Ok(state)
    } else {
        Err(format!(
            "{state:?}\nthe kernel shows {} lines, we show {}\nkernel only: {missing:#?}\nours only: {extra:#?}",
            want.len(),
            got.len()
        ))
    }
}

/// The crash images kept with the crate, packed by `disk-atlas-testing/y5-l/xfs-log/pack.sh`.
fn replayed(pack: &[u8], manifest: &[u8]) {
    let text = String::from_utf8(zstd::stream::decode_all(manifest).unwrap()).unwrap();
    let state = check(load_packed(pack), &text).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(state, JournalState::Replayed { .. }), "{state:?}");
}

macro_rules! replayed {
    ($name:ident, $file:literal) => {
        #[test]
        fn $name() {
            replayed(
                include_bytes!(concat!("../fixtures/replay/", $file, ".pack.zst")),
                include_bytes!(concat!("../fixtures/replay/", $file, ".manifest.zst")),
            );
        }
    };
}

/// Files made, changed, renamed and removed, new inode chunks. Written out,
/// not made by the macro: an application's capability list names it as its
/// proof and looks for the function.
#[test]
fn a_linux_log_reads_as_the_kernel_recovers_it() {
    replayed(
        include_bytes!("../fixtures/replay/basic.pack.zst"),
        include_bytes!("../fixtures/replay/basic.manifest.zst"),
    );
}
// A file's extent list turned into a tree, with its root in the inode.
replayed!(
    a_logged_extent_tree_root_reads_as_the_kernel_recovers_it,
    "frag"
);
// A thousand files made and removed: folder blocks freed and taken again,
// and inode chunks whose blocks were freed.
replayed!(freed_blocks_in_a_linux_log_are_not_replayed, "many");
// Reflinked files cut and removed, with mapping, reference count and extent
// free intents in the log.
replayed!(intents_in_a_linux_log_do_not_change_what_is_read, "intents");
// 256 KiB log buffers (extended record headers), the last record half
// written.
replayed!(a_half_written_last_record_is_left_out, "big-torn");

/// The first record header of `log` whose data holds `needle`, and the byte
/// offset of the needle in the log.
fn find_in_record(log: &[u8], needle: impl Fn(&[u8]) -> bool) -> Option<(usize, usize)> {
    let mut header = 0;
    for (i, sector) in log.chunks(512).enumerate() {
        if sector.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) {
            header = i * 512;
            continue;
        }
        if let Some(at) = (0..480).step_by(4).find(|&at| needle(&sector[at..])) {
            return Some((header, i * 512 + at));
        }
    }
    None
}

/// The l_dirty volume as an overlay, with `change` made to its log, record
/// checksums put right.
fn changed_log(change: impl Fn(&[u8]) -> Option<(usize, usize, Vec<u8>)>) -> Arc<Overlay> {
    let image = Overlay::new(load_packed(include_bytes!("../fixtures/l_dirty.pack.zst")));
    let mut head = vec![0u8; 4096];
    image.read_at(0, &mut head).unwrap();
    let geo = Geo::for_log(&head).unwrap();
    let mut log = vec![0u8; 1 << 20];
    image.read_at(geo.log_start, &mut log).unwrap();
    let (header, at, bytes) = change(&log).expect("the place to change");
    log[at..at + bytes.len()].copy_from_slice(&bytes);
    let (start, rest) = log.split_at_mut(header + 512);
    let span = crate::fuzz_seeds::record_span(&start[header..]) * 512;
    crate::fuzz_seeds::reseal_record(&mut start[header..], &rest[..span]);
    image.write_at(geo.log_start, &log).unwrap();
    image
}

#[test]
fn a_log_item_that_points_outside_the_volume_is_not_replayed() {
    // A buffer item of one region: type, two regions, then the block address.
    let image = changed_log(|log| {
        let (header, at) = find_in_record(log, |b| b.starts_with(&[0x3C, 0x12, 2, 0]))?;
        Some((header, at + 8, u64::MAX.to_le_bytes().to_vec()))
    });
    let fs = mount(image).unwrap();
    assert!(
        matches!(&fs.info().journal, Some(JournalState::NotReplayed { reason }) if reason.contains("log item block")),
        "{:?}",
        fs.info().journal
    );
    // Nothing of the log is taken in: the volume reads as it is on the disk.
    assert!(fs.read_dir(fs.root()).is_ok());
}

#[test]
fn an_inode_newer_than_the_log_is_not_overwritten() {
    let image = Overlay::new(load_packed(include_bytes!("../fixtures/l_dirty.pack.zst")));
    let mut head = vec![0u8; 4096];
    image.read_at(0, &mut head).unwrap();
    let geo = Geo::for_log(&head).unwrap();
    let (agno, agino) = geo.split_ino(geo.root_ino).unwrap();
    let block = agino >> geo.inop_log;
    let within = agino & ((1 << geo.inop_log) - 1);
    let at = geo.offset(agno, block).unwrap() + u64::from(within * geo.inode_size);
    let mut inode = vec![0u8; geo.inode_size as usize];
    image.read_at(at, &mut inode).unwrap();
    // A mode and a sequence number the log does not have.
    inode[2..4].copy_from_slice(&0o40711u16.to_be_bytes());
    inode[112..120].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
    let crc = crate::crc::crc32c_zeroed(&inode, 100).unwrap();
    inode[100..104].copy_from_slice(&crc.to_le_bytes());
    image.write_at(at, &inode).unwrap();

    let fs = mount(image).unwrap();
    assert!(matches!(
        fs.info().journal,
        Some(JournalState::Replayed { .. })
    ));
    let root = fs.metadata(fs.root()).unwrap();
    assert_eq!(root.owner.unwrap().mode, 0o40711);
    // The root as it was on the disk, before the logged folders.
    let mut stream = fs.read_dir(fs.root()).unwrap();
    let mut batch = DirBatch::new();
    while stream.next_batch(&mut batch, 64).unwrap() == DirProgress::More {}
    assert_eq!(batch.iter().count(), 0);
}

/// Linux puts the superblock's counts right only when it mounts, so two
/// states of a crashed volume can hold the same ones: the identity, which
/// says whether a saved search index is still good, tells them apart by what
/// was replayed.
#[test]
fn a_replay_that_ends_elsewhere_is_another_identity() {
    let base = load_packed(include_bytes!("../fixtures/replay/big-torn.pack.zst"));
    let mut head = vec![0u8; 4096];
    base.read_at(0, &mut head).unwrap();
    let geo = Geo::for_log(&head).unwrap();
    let whole = mount(base.clone()).unwrap();
    // The same volume with the last whole record of its log lost as well (the
    // very last one is half written already).
    let mut log = vec![0u8; 4 << 20];
    base.read_at(geo.log_start, &mut log).unwrap();
    let mut records: Vec<(u64, u64)> = log
        .chunks(512)
        .enumerate()
        .filter(|(i, s)| {
            s.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) && s[20..24] == (*i as u32).to_be_bytes()
        })
        .map(|(i, s)| (u64::from_be_bytes(s[16..24].try_into().unwrap()), i as u64))
        .collect();
    records.sort_unstable();
    let last = records[records.len() - 2].1;
    let image = Overlay::new(base.clone());
    image
        .write_at(geo.log_start + last * 512, &[0; 512])
        .unwrap();
    let shorter = mount(image).unwrap();
    assert_ne!(
        whole.identity().unwrap().change,
        shorter.identity().unwrap().change
    );
}

/// The figures are `sb_fdblocks` of the same volumes after Linux recovered
/// and unmounted them; the crashed superblocks still say otherwise. On `frag`
/// the kernel also trimmed 2 blocks a file held past its end before it
/// unmounted, which is not part of recovery.
#[test]
fn free_space_after_a_replay_is_the_kernels() {
    let basic: &[u8] = include_bytes!("../fixtures/replay/basic.pack.zst");
    let frag: &[u8] = include_bytes!("../fixtures/replay/frag.pack.zst");
    for (packed, blocks) in [(basic, 114_202u64), (frag, 112_849 - 2)] {
        let fs = mount(load_packed(packed)).unwrap();
        assert_eq!(fs.info().free_bytes, Some(blocks * 4096));
    }
}

/// Linux trims a damaged record only among the last eight and refuses to
/// mount with one further back (measured on kernel 7.2): so does the replay,
/// which must not drop the rest of a log and call the volume replayed.
#[test]
fn a_damaged_record_is_trimmed_only_where_linux_trims_it() {
    let base = load_packed(include_bytes!("../fixtures/replay/intents.pack.zst"));
    let mut head = vec![0u8; 4096];
    base.read_at(0, &mut head).unwrap();
    let geo = Geo::for_log(&head).unwrap();
    let blocks = u32::from_be_bytes(head[96..100].try_into().unwrap());
    let mut log = vec![0u8; blocks as usize * geo.block_size as usize];
    base.read_at(geo.log_start, &mut log).unwrap();
    let mut records: Vec<(u64, u64)> = log
        .chunks(512)
        .enumerate()
        .filter(|(i, s)| {
            s.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) && s[20..24] == (*i as u32).to_be_bytes()
        })
        .map(|(i, s)| (u64::from_be_bytes(s[16..24].try_into().unwrap()), i as u64))
        .collect();
    records.sort_unstable();
    let damaged = |from_the_end: usize| {
        let at = geo.log_start + (records[records.len() - from_the_end].1 + 1) * 512;
        let mut sector = [0u8; 512];
        base.read_at(at, &mut sector).unwrap();
        sector[100] ^= 0xFF;
        let image = Overlay::new(base.clone());
        image.write_at(at, &sector).unwrap();
        mount(image).unwrap().info().journal.clone().unwrap()
    };
    let eighth = damaged(8);
    assert!(
        matches!(
            eighth,
            JournalState::Replayed {
                stopped_early: true,
                ..
            }
        ),
        "{eighth:?}"
    );
    let ninth = damaged(9);
    assert!(
        matches!(ninth, JournalState::NotReplayed { .. }),
        "{ninth:?}"
    );
}

/// Every `<name>.crash.img` of `ATLAS_XFS_LOG_DIR` against `<name>.manifest`
/// (the harness in `disk-atlas-testing/y5-l/xfs-log`).
#[test]
#[ignore = "needs crash images made under QEMU"]
#[allow(clippy::print_stdout)]
fn crash_images_read_as_the_kernel_shows_them() {
    let dir = std::path::PathBuf::from(std::env::var("ATLAS_XFS_LOG_DIR").unwrap());
    let mut failed = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".manifest"))
        else {
            continue;
        };
        let manifest = std::fs::read_to_string(&path).unwrap();
        let image = Arc::new(FileSource::open(&dir.join(format!("{name}.crash.img"))).unwrap());
        match std::panic::catch_unwind(|| check(image, &manifest)) {
            Ok(Ok(state)) => println!("{name}: equal, {state:?}"),
            Ok(Err(e)) => {
                println!("{name}: DIFFERS {e}");
                failed.push(name.to_owned());
            }
            Err(_) => {
                println!("{name}: PANICKED");
                failed.push(name.to_owned());
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}
