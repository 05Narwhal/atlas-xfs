// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seed inputs for the XFS fuzz target in `fuzz/`.

use super::test_image::load;

/// The largest input the fuzz run accepts (`-max_len=1048576`).
const MAX_SEED: usize = 1 << 20;

/// The two small fixtures and the two with extended attributes, cut to the
/// first mebibyte: the superblock, the allocation group headers, the first
/// inode chunk and the first directory and attribute blocks sit there. Disk
/// Atlas writes the head of each as a `probe` seed too.
pub fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("xfs-v4-tiny", load("v4_tiny").head(MAX_SEED)),
        ("xfs-v5-tiny", load("v5_tiny").head(MAX_SEED)),
        (
            "xfs-v4-attr",
            super::test_image::load_packed(include_bytes!("fixtures/x_attr4.pack.zst"))
                .head(MAX_SEED),
        ),
        (
            "xfs-v5-attr",
            super::test_image::load_packed(include_bytes!("fixtures/x_attr5.pack.zst"))
                .head(MAX_SEED),
        ),
        (
            "xfs-v5-realtime",
            super::test_image::load_packed(include_bytes!("fixtures/rt_data.pack.zst"))
                .head(MAX_SEED),
        ),
    ]
}

/// The writer's small volumes (version 5): `mkfs.xfs` defaults, without
/// reverse mappings and reflink, and with 4 KiB sectors.
pub fn writable_volumes() -> [std::sync::Arc<super::test_image::Sparse>; 3] {
    use super::test_image::load_packed;
    [
        load_packed(include_bytes!("fixtures/w_default.pack.zst")),
        load_packed(include_bytes!("fixtures/w_plain.pack.zst")),
        load_packed(include_bytes!("fixtures/w_sect4k.pack.zst")),
    ]
}

/// Where the internal log of the volume whose first sector is `superblock`
/// lies: the byte offset and the length.
pub fn log_range(superblock: &[u8]) -> Option<(u64, u64)> {
    let geo = crate::write::geo::Geo::parse(superblock).ok()?;
    Some((geo.log_start, geo.log_bb.checked_mul(512)?))
}

/// A volume to damage the log of.
pub struct LogBase {
    /// What the seed file is called.
    pub name: &'static str,
    volume: std::sync::Arc<super::test_image::Sparse>,
    changes: super::test_image::Pieces,
    /// The byte offset of the log.
    pub log_at: u64,
    /// The length of the log in bytes.
    pub log_len: u64,
}

impl LogBase {
    /// The volume with its log as it is, or all zeros when `blank`.
    pub fn overlay(&self, blank: bool) -> std::sync::Arc<super::test_image::Overlay> {
        let range = if blank {
            self.log_at..self.log_at + self.log_len
        } else {
            0..0
        };
        super::test_image::Overlay::new(self.volume.clone(), self.changes.clone(), range)
    }
}

/// The volumes whose log the `xfs_log` target damages: the log the kernel
/// wrote and never closed (`l_dirty`), two writable volumes with an unclosed
/// log of this crate's own (512 byte and 4 KiB sectors), and a kernel log of
/// 256 KiB log buffers (extended record headers).
pub fn log_bases() -> [LogBase; 4] {
    use super::test_image::{Overlay, Pieces, load_packed};
    use super::write::inode::{S_IFDIR, S_IFREG, Time};
    use super::write::space::Space;
    use atlas_fs_core::io::block::{BlockSource, BlockTarget};

    let base = |name, volume: std::sync::Arc<super::test_image::Sparse>, changes| {
        // A whole block: the geometry is checked against more than a sector.
        let mut head = [0u8; 4096];
        volume.read_at(0, &mut head).expect("the superblock");
        let (log_at, log_len) = log_range(&head).expect("a log");
        LogBase {
            name,
            volume,
            changes,
            log_at,
            log_len,
        }
    };
    let own = |volume: std::sync::Arc<super::test_image::Sparse>| {
        let overlay = Overlay::new(volume, Pieces::new(), 0..0);
        let target: std::sync::Arc<dyn BlockTarget> = overlay.clone();
        let now = Time {
            sec: 1_700_000_000,
            nsec: 5,
        };
        let mut space = Space::open(target).expect("open");
        space.recover().expect("a clean log");
        let top = space.geo.root_ino;
        let dir = space
            .create_node(top, b"logged", S_IFDIR | 0o755, now)
            .expect("a folder");
        for n in 0..5 {
            space
                .create_node(dir, format!("file{n}").as_bytes(), S_IFREG | 0o644, now)
                .expect("a file");
        }
        space.commit_stage(1).expect("a logged transaction");
        overlay.pieces()
    };
    let [first, _, sector4k] = writable_volumes();
    let (first_changes, sector4k_changes) = (own(first.clone()), own(sector4k.clone()));
    [
        base(
            "kernel",
            load_packed(include_bytes!("fixtures/l_dirty.pack.zst")),
            Pieces::new(),
        ),
        base("own", first, first_changes),
        base("own-4k", sector4k, sector4k_changes),
        base(
            "kernel-big",
            load_packed(include_bytes!("fixtures/replay/big-torn.pack.zst")),
            Pieces::new(),
        ),
    ]
}

fn seal_at(piece: &mut [u8], at: usize) {
    if let Some(crc) = crate::crc::crc32c_zeroed(piece, at)
        && let Some(field) = piece.get_mut(at..at.saturating_add(4))
    {
        field.copy_from_slice(&crc.to_le_bytes());
    }
}

/// Puts the checksums of a damaged metadata block right again, by what its
/// magic numbers say it is, so that a fuzzer's damage reaches the parsers
/// behind them. `block` is one file system block; `sector` the sector size.
pub fn reseal(block: &mut [u8], sector: usize) {
    const INODE: usize = 512;
    if block.starts_with(b"IN") {
        let (inodes, _) = block.as_chunks_mut::<INODE>();
        inodes.iter_mut().for_each(|i| seal_at(i, 100));
        return;
    }
    let whole = match block.get(..4) {
        Some(b"AB3B" | b"AB3C" | b"RMB3" | b"R3FC" | b"IAB3" | b"FIB3") => Some(52),
        Some(b"BMA3") => Some(64),
        Some(b"XDB3" | b"XDD3" | b"XDF3") => Some(4),
        Some(b"XARM" | b"XSLM") => Some(12),
        _ => match block.get(8..10) {
            Some([0x3D, 0xF1 | 0xFF] | [0x3E, 0xBE] | [0x3B, 0xEE]) => Some(12),
            _ => None,
        },
    };
    if let Some(at) = whole {
        seal_at(block, at);
        return;
    }
    for piece in block.chunks_exact_mut(sector.max(512)) {
        let at = match piece.get(..4) {
            Some(b"XFSB") => 224,
            Some(b"XAGF") => 216,
            Some(b"XAGI") => 312,
            Some(b"XAFL") => 32,
            _ => continue,
        };
        seal_at(piece, at);
    }
}

/// Header blocks of a record whose log buffer is `size` bytes: one for every
/// 32 KiB, eight at most.
fn record_headers(header: &[u8]) -> (usize, usize) {
    let field = |at: usize| {
        header
            .get(at..at.saturating_add(4))
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, u32::from_be_bytes)
    };
    let size = field(320).min(256 * 1024);
    let len = field(12).min(256 * 1024);
    (
        size.div_ceil(32 * 1024).max(1) as usize,
        usize::try_from(len).unwrap_or(0),
    )
}

/// The 512 byte blocks after a record header that its checksum reads: the
/// extended headers and the data.
pub fn record_span(header: &[u8]) -> usize {
    let (headers, len) = record_headers(header);
    headers.saturating_sub(1).saturating_add(len.div_ceil(512))
}

/// Puts the checksum of a log record right: `header` is its first 512 bytes,
/// `following` the [`record_span`] blocks after it.
pub fn reseal_record(header: &mut [u8], following: &[u8]) {
    let (headers, len) = record_headers(header);
    let split = headers.saturating_sub(1).saturating_mul(512);
    let (ext, data) = following.split_at(split.min(following.len()));
    let mut crc = crate::crc::Crc::new();
    let mut zeroed = header.get(..328).unwrap_or(&[]).to_vec();
    if let Some(field) = zeroed.get_mut(32..36) {
        field.fill(0);
    }
    crc.add(&zeroed);
    // The extended headers the data needs: their cycle and saved words.
    for h in ext
        .chunks(512)
        .take(len.div_ceil(32 * 1024).saturating_sub(1))
    {
        crc.add(h.get(..260).unwrap_or(h));
    }
    crc.add(data.get(..len).unwrap_or(data));
    if let Some(field) = header.get_mut(32..36) {
        field.copy_from_slice(&crc.finish().to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use atlas_fs_core::fs::{FileSystem, JournalState};
    use atlas_fs_core::io::block::{BlockSource, MemSource};

    use super::{LogBase, MAX_SEED, log_bases, volumes};

    /// Writes the seeds into `$ATLAS_FUZZ_SEEDS/xfs_mount`, with an `xfs-`
    /// prefix so other seeds in that folder stay. Run it with
    /// `cargo test --lib write_fuzz_seeds -- --ignored`.
    #[test]
    #[ignore = "writes files; run by the fuzz CI job"]
    fn write_fuzz_seeds() {
        let Some(root) = std::env::var_os("ATLAS_FUZZ_SEEDS") else {
            return;
        };
        let mount_dir = Path::new(&root).join("xfs_mount");
        fs::create_dir_all(&mount_dir).expect("create seed directory");
        for (name, image) in volumes() {
            fs::write(mount_dir.join(name), &image).expect("write mount seed");
        }
        // The log of each base as `xfs_log` reads it: a byte of flags that
        // picks the base, then the log up to its head.
        let log_dir = Path::new(&root).join("xfs_log");
        fs::create_dir_all(&log_dir).expect("create seed directory");
        for (index, base) in log_bases().iter().enumerate() {
            let seed = log_seed(index, base);
            fs::write(log_dir.join(base.name), seed).expect("write log seed");
        }
    }

    fn log_seed(index: usize, base: &LogBase) -> Vec<u8> {
        let mut log = vec![0u8; (MAX_SEED - 1).min(base.log_len as usize)];
        base.overlay(false)
            .read_at(base.log_at, &mut log)
            .expect("the log");
        // Every written sector starts with its cycle number, or with the
        // header magic and then the number: the head is the first of cycle
        // zero. What the kernel leaves behind it (empty headers of cycle
        // zero) stays on the base.
        let head = log
            .as_chunks::<512>()
            .0
            .iter()
            .position(|s| {
                let cycle = if s.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) {
                    &s[4..8]
                } else {
                    &s[..4]
                };
                cycle == [0; 4]
            })
            .expect("a head");
        log.truncate(head * 512);
        let mut seed = vec![index as u8];
        seed.extend_from_slice(&log);
        seed
    }

    /// Every base has a log its seed holds whole, and the reader takes each of
    /// them in, the kernel's and this crate's own.
    #[test]
    fn log_seeds_are_whole_and_dirty() {
        for (index, base) in log_bases().iter().enumerate() {
            let seed = log_seed(index, base);
            assert!(
                seed.len() > 512 && seed.len() < MAX_SEED,
                "{}: {}",
                base.name,
                seed.len()
            );
            let volume = crate::mount(base.overlay(false)).expect("mounts");
            let journal = volume.info().journal.clone();
            assert!(
                matches!(journal, Some(JournalState::Replayed { .. })),
                "{}: {journal:?}",
                base.name
            );
        }
    }

    /// Every seed fits the run's input limit, mounts and lists its root, so the
    /// target starts on the valid path.
    #[test]
    fn mount_seeds_are_valid_and_small() {
        for (name, image) in volumes() {
            assert!(image.len() <= MAX_SEED, "{name}: {} bytes", image.len());
            let volume = crate::mount(Arc::new(MemSource::new(image)))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(volume.read_dir(volume.root()).is_ok(), "{name}");
        }
    }
}
