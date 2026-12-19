// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the log of an XFS volume.
//!
//! The first byte picks the volume and the flags, the rest is laid over its
//! log. The volume is then mounted for reading (which looks at the log and
//! takes in this crate's own) and for writing (which replays, checks and
//! closes). Errors are fine; a panic or a run that never ends is the bug.
//!
//! Flags: bits 0-1 the volume (the kernel's unclosed log, or one of this
//! crate's own), 0x10 the second half of the input lies at the end of the log,
//! 0x20 check the volume after mounting, 0x40 the log is zeroed before the
//! input is laid over it, 0x80 leave the record checksums as they are.

#![no_main]

use std::sync::OnceLock;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, FileSystemWrite};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_xfs::fuzz_seeds::{LogBase, log_bases, reseal_record};
use atlas_xfs::test_image::Overlay;
use atlas_xfs::{WriteOptions, mount_writable};
use libfuzzer_sys::fuzz_target;

const SECTOR: usize = 512;
/// A record's data is at most this many sectors (32 KiB), which is what the
/// replay takes.
const MAX_RECORD_SECTORS: u64 = 64;

/// Puts the checksum of every record header in `from..from + len` right.
fn reseal(volume: &Overlay, base: &LogBase, from: u64, len: usize) {
    let sectors = base.log_len / SECTOR as u64;
    for i in 0..len / SECTOR {
        let at = from + (i * SECTOR) as u64;
        let mut head = [0u8; SECTOR];
        if volume.read_at(at, &mut head).is_err() || !head.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) {
            continue;
        }
        let len = u64::from(u32::from_be_bytes([head[12], head[13], head[14], head[15]]));
        let count = len.div_ceil(SECTOR as u64).min(MAX_RECORD_SECTORS);
        let mut data = vec![0u8; count as usize * SECTOR];
        let first = (at - base.log_at) / SECTOR as u64 + 1;
        // The data may go round to the start of the log.
        for (n, sector) in data.chunks_mut(SECTOR).enumerate() {
            let block = (first + n as u64) % sectors;
            if volume
                .read_at(base.log_at + block * SECTOR as u64, sector)
                .is_err()
            {
                return;
            }
        }
        reseal_record(&mut head, &data);
        let _ = volume.write_at(at, &head);
    }
}

/// The root folder and what its first entries say of themselves.
fn look(fs: &dyn FileSystem) {
    let _ = fs.info();
    let Ok(mut stream) = fs.read_dir(fs.root()) else {
        return;
    };
    let mut batch = DirBatch::new();
    for _ in 0..4 {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 32);
        for entry in batch.iter() {
            let _ = fs.metadata(entry.node);
        }
        if !matches!(progress, Ok(DirProgress::More)) {
            break;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    static BASES: OnceLock<[LogBase; 3]> = OnceLock::new();
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let base = &BASES.get_or_init(log_bases)[usize::from(flags & 3) % 3];
    let volume = base.overlay(flags & 0x40 != 0);

    let at_end = if flags & 0x10 != 0 {
        rest.len() / (2 * SECTOR) * SECTOR
    } else {
        0
    };
    let at_start = rest.len() - at_end;
    let end = base.log_at + base.log_len - at_end as u64;
    if volume.write_at(base.log_at, &rest[..at_start]).is_err()
        || volume.write_at(end, &rest[at_start..]).is_err()
    {
        return;
    }
    if flags & 0x80 == 0 {
        reseal(&volume, base, base.log_at, at_start);
        reseal(&volume, base, end, at_end);
    }

    if let Ok(read) = atlas_xfs::mount(volume.clone()) {
        look(&read);
    }
    let Ok(fs) = mount_writable(volume, WriteOptions::default()) else {
        return;
    };
    look(&fs);
    if flags & 0x20 != 0 {
        let _ = fs.check();
    }
    if let Some(writer) = fs.writer() {
        let _ = writer.close();
    }
});
