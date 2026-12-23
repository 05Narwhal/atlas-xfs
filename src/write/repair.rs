// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Repair inside a write: the one fault this writer puts right on its own.
//!
//! The superblock's free block and inode counts are sums of what the AG
//! headers hold. XFS keeps them lazily, so after an unclean stop they may lag;
//! `xfs_repair` counts them again and rewrites them. The writer does the same
//! with every change ([`Space::sync_super`]), so all a repair adds is to keep
//! the old superblock first and to say what was wrong.

use atlas_fs_core::error::Result;
use atlas_fs_core::repair::{RepairJournal, Saved};

use super::buf::Kind;
use super::geo::sb_at;
use super::space::Space;
use crate::bytes::be64;

impl Space {
    /// When the superblock's counts are stale, gives `journal` the superblock
    /// as it is and notes it. The next commit writes the right counts.
    pub fn keep_stale_counts(&mut self, journal: &dyn RepairJournal) -> Result<()> {
        let free = self.free_blocks()?;
        let (inodes, free_inodes) = self.inode_counts()?;
        let len = self.geo.sect_size as usize;
        let sector = self.bufs.read(0, len, Kind::Super)?.to_vec();
        let held = (
            be64(&sector, sb_at::FDBLOCKS)?,
            be64(&sector, sb_at::ICOUNT)?,
            be64(&sector, sb_at::IFREE)?,
        );
        if held == (free, inodes, free_inodes) {
            return Ok(());
        }
        let [a, b, c, d, ..] = self.geo.uuid;
        let name = format!("xfs-{a:02x}{b:02x}{c:02x}{d:02x}");
        let (held_free, held_inodes, held_free_inodes) = held;
        let fault = format!(
            "the superblock counted {held_free} free blocks and {held_inodes} inodes with \
             {held_free_inodes} free, its allocation groups {free}, {inodes} and {free_inodes}"
        );
        let saved = [Saved {
            offset: 0,
            bytes: sector,
        }];
        match journal.save(&name, &saved) {
            Ok(()) => journal.note(
                &name,
                &format!("{fault}; the next change written corrects them"),
            ),
            Err(e) => journal.note(
                &name,
                &format!("{fault}; the superblock could not be saved before this change: {e}"),
            ),
        }
        Ok(())
    }
}
