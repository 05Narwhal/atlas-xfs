// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seed inputs for the XFS fuzz target in `fuzz/`.

use super::test_image::load;

/// The largest input the fuzz run accepts (`-max_len=1048576`).
const MAX_SEED: usize = 1 << 20;

/// The two small fixtures, cut to the first mebibyte: the superblock, the
/// allocation group headers, the first inode chunk and the first directory
/// blocks sit there. Disk Atlas writes the head of each as a `probe` seed too.
pub fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("xfs-v4-tiny", load("v4_tiny").head(MAX_SEED)),
        ("xfs-v5-tiny", load("v5_tiny").head(MAX_SEED)),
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

/// Puts the checksum of a log record right: `header` is its first 512 bytes,
/// `data` what follows.
pub fn reseal_record(header: &mut [u8], data: &[u8]) {
    let Some(len) = header
        .get(12..16)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
    else {
        return;
    };
    let mut crc = crate::crc::Crc::new();
    let mut zeroed = header.get(..328).unwrap_or(&[]).to_vec();
    if let Some(field) = zeroed.get_mut(32..36) {
        field.fill(0);
    }
    crc.add(&zeroed);
    crc.add(
        data.get(..usize::try_from(len).unwrap_or(0))
            .unwrap_or(data),
    );
    if let Some(field) = header.get_mut(32..36) {
        field.copy_from_slice(&crc.finish().to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use atlas_fs_core::fs::FileSystem;
    use atlas_fs_core::io::block::MemSource;

    use super::{MAX_SEED, volumes};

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
