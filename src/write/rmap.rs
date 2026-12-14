// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reverse mapping: every used block of an AG has a record of what owns
//! it. Records of one owner that touch (and continue at the next file offset)
//! are one record. With reflink, records of different files may cover the same
//! blocks.
//!
//! Volumes without the tree skip all of it.

use atlas_fs_core::error::Result;

use super::ag::Ag;
use super::shapes::{Map, OFF_FLAGS, OFF_MASK, Rmap, Shape};
use crate::invalid;
#[cfg(test)]
use crate::other;

/// True when `b` continues `a`, so that they are one record.
fn joins(a: &Map, b: &Map) -> bool {
    a.end() == b.start
        && a.owner == b.owner
        && a.offset & OFF_FLAGS == b.offset & OFF_FLAGS
        && (!a.linear()
            || (a.offset & OFF_MASK).checked_add(u64::from(a.count)) == Some(b.offset & OFF_MASK))
}

/// True when the record `r` holds all of the mapping `m`.
fn holds(r: &Map, m: &Map) -> bool {
    r.owner == m.owner
        && r.offset & OFF_FLAGS == m.offset & OFF_FLAGS
        && r.start <= m.start
        && r.end() >= m.end()
        && (!r.linear()
            || (r.offset & OFF_MASK).checked_add(u64::from(m.start.saturating_sub(r.start)))
                == Some(m.offset & OFF_MASK))
}

impl Ag<'_> {
    /// Records that `map.owner` now uses these blocks.
    pub fn rmap_add(&mut self, map: Map) -> Result<()> {
        if !self.geo.rmap {
            return Ok(());
        }
        Rmap::check(&map, self.len)?;
        let left = match map.start.checked_sub(1) {
            Some(before) => self
                .overlapping::<Rmap>(before, before)?
                .into_iter()
                .find(|l| joins(l, &map)),
            None => None,
        };
        let right = if map.end() < self.len {
            self.overlapping::<Rmap>(map.end(), map.end())?
                .into_iter()
                .find(|r| joins(&map, r))
        } else {
            None
        };
        match (left, right) {
            (Some(l), Some(r)) => {
                self.delete::<Rmap>(Rmap::key(&r))?;
                let count = l.count.saturating_add(map.count).saturating_add(r.count);
                self.replace::<Rmap>(Rmap::key(&l), Map { count, ..l })
            }
            (Some(l), None) => {
                let count = l.count.saturating_add(map.count);
                self.replace::<Rmap>(Rmap::key(&l), Map { count, ..l })
            }
            (None, Some(r)) => {
                self.delete::<Rmap>(Rmap::key(&r))?;
                let count = map.count.saturating_add(r.count);
                self.insert::<Rmap>(Map { count, ..map })
            }
            (None, None) => self.insert::<Rmap>(map),
        }
    }

    /// Records that `map.owner` stopped using these blocks. The mapping must
    /// be there.
    pub fn rmap_remove(&mut self, map: Map) -> Result<()> {
        if !self.geo.rmap {
            return Ok(());
        }
        Rmap::check(&map, self.len)?;
        let found = self
            .overlapping::<Rmap>(map.start, map.start)?
            .into_iter()
            .find(|r| holds(r, &map));
        let Some(r) = found else {
            return Err(invalid(
                "a reverse mapping that is missing",
                u64::from(map.start),
            ));
        };
        let head = map.start.saturating_sub(r.start);
        let tail = r.end().saturating_sub(map.end());
        let after = (tail > 0).then(|| r.part(r.count.saturating_sub(tail), tail));
        if head > 0 {
            self.replace::<Rmap>(Rmap::key(&r), r.part(0, head))?;
        } else {
            self.delete::<Rmap>(Rmap::key(&r))?;
        }
        match after {
            Some(after) => self.insert::<Rmap>(after),
            None => Ok(()),
        }
    }

    /// True when every block of `start..start + count` belongs to some
    /// file's data.
    #[cfg(test)]
    pub fn rmap_covers_data(&mut self, start: u32, count: u32) -> Result<bool> {
        let end = start
            .checked_add(count)
            .filter(|&e| count > 0 && e <= self.len)
            .ok_or_else(|| other("an empty range"))?;
        let mut at = start;
        // In key order, so by first block.
        for r in self.overlapping::<Rmap>(start, end.saturating_sub(1))? {
            if r.file_data() && r.start <= at {
                at = at.max(r.end());
            }
        }
        Ok(at >= end)
    }
}
