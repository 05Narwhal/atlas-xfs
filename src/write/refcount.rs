// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reference counts of shared blocks (reflink). A record covers blocks
//! with two or more owners; records that touch and count the same are one.
//! A block with one owner has no record.
//!
//! Copy-on-write staging records, which sort after all others, are left as
//! they are and never made.

use atlas_fs_core::error::{Error, Result};

use super::ag::Ag;
use super::shapes::{REFC_COW, Refc, Shape, Shared};
use crate::{other, out_of_range};

/// Runs of blocks as (first, count).
pub(crate) type Runs = Vec<(u32, u32)>;

/// Appends a run, joined to the last when it continues it.
fn push_run(runs: &mut Vec<(u32, u32)>, start: u32, count: u32) {
    match runs.last_mut() {
        Some(last) if last.0.saturating_add(last.1) == start => {
            last.1 = last.1.saturating_add(count);
        }
        _ => runs.push((start, count)),
    }
}

fn push_record(list: &mut Vec<Shared>, rec: Shared) {
    match list.last_mut() {
        Some(last)
            if last.refs == rec.refs && last.start.saturating_add(last.count) == rec.start =>
        {
            last.count = last.count.saturating_add(rec.count);
        }
        _ => list.push(rec),
    }
}

/// What the records become when `start..end` gains (`add`) or loses one
/// reference, and the blocks that lose their last one. `old` holds every
/// record that overlaps or touches the range, in order.
pub(crate) fn adjusted(
    old: &[Shared],
    start: u32,
    end: u32,
    add: bool,
) -> Result<(Vec<Shared>, Runs)> {
    let mut edges = vec![start, end];
    for r in old {
        edges.push(r.start);
        edges.push(r.start.saturating_add(r.count));
    }
    edges.sort_unstable();
    edges.dedup();
    let mut records = Vec::new();
    let mut freed = Vec::new();
    // `old` is in order and without overlaps, so one cursor walks it.
    let mut at = old.iter().peekable();
    for (&a, &b) in edges.iter().zip(edges.iter().skip(1)) {
        let count = b.saturating_sub(a);
        let inside = a >= start && b <= end;
        while at
            .next_if(|r| r.start.saturating_add(r.count) <= a)
            .is_some()
        {}
        let found = at
            .peek()
            .copied()
            .filter(|r| r.start <= a && r.start.saturating_add(r.count) >= b);
        let refs = match (found, inside, add) {
            (Some(r), false, _) => r.refs,
            (Some(r), true, true) => r.refs.checked_add(1).ok_or(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "too many links",
            })?,
            (Some(r), true, false) => r.refs.saturating_sub(1),
            (None, true, true) => 2,
            (None, true, false) => {
                push_run(&mut freed, a, count);
                continue;
            }
            (None, false, _) => continue,
        };
        if refs >= 2 {
            push_record(
                &mut records,
                Shared {
                    start: a,
                    count,
                    refs,
                },
            );
        }
    }
    Ok((records, freed))
}

impl Ag<'_> {
    /// The shared records that overlap `first..=last`.
    pub fn shared_in(&mut self, first: u32, last: u32) -> Result<Vec<Shared>> {
        let mut found = self.overlapping::<Refc>(first, last)?;
        found.retain(|r| r.start & REFC_COW == 0);
        Ok(found)
    }

    /// Adds (`add`) or removes one reference to `start..start + count`.
    /// Returns the runs that have no owner left.
    pub fn refc_adjust(&mut self, start: u32, count: u32, add: bool) -> Result<Vec<(u32, u32)>> {
        let end = start
            .checked_add(count)
            .filter(|&e| count > 0 && e <= self.len)
            .ok_or_else(|| {
                out_of_range(
                    "shared block",
                    u64::from(start),
                    "AG blocks",
                    u64::from(self.len),
                )
            })?;
        let last = end.min(self.len.saturating_sub(1));
        let old = self.shared_in(start.saturating_sub(1), last)?;
        if old
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.start.saturating_add(a.count) > b.start))
        {
            return Err(other("reference count records that overlap"));
        }
        if old.iter().any(|r| r.refs < 2) {
            return Err(other("a reference count record for one owner"));
        }
        let (new, freed) = adjusted(&old, start, end, add)?;
        // Both lists are in block order.
        let among = |list: &[Shared], r: &Shared| {
            list.binary_search_by_key(&r.start, |x| x.start)
                .ok()
                .and_then(|i| list.get(i))
                == Some(r)
        };
        for r in old.iter().filter(|r| !among(&new, r)) {
            self.delete::<Refc>(Refc::key(r))?;
        }
        for r in new.iter().filter(|r| !among(&old, r)) {
            self.insert::<Refc>(*r)?;
        }
        Ok(freed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u32, count: u32, refs: u32) -> Shared {
        Shared { start, count, refs }
    }

    #[test]
    fn counts_split_and_join() {
        // Sharing the middle of nothing, then the whole: one record per count.
        let (a, freed) = adjusted(&[], 10, 20, true).unwrap();
        assert_eq!((a.as_slice(), freed.len()), ([r(10, 10, 2)].as_slice(), 0));
        let (b, _) = adjusted(&a, 12, 14, true).unwrap();
        assert_eq!(b, [r(10, 2, 2), r(12, 2, 3), r(14, 6, 2)]);
        let (c, freed) = adjusted(&b, 12, 14, false).unwrap();
        assert_eq!((c.as_slice(), freed.len()), ([r(10, 10, 2)].as_slice(), 0));
        // Releasing past the shared part frees what had one owner.
        let (d, freed) = adjusted(&c, 5, 22, false).unwrap();
        assert_eq!(d, []);
        assert_eq!(freed, [(5, 5), (20, 2)]);
        // Neighbours with the same count join the range.
        let (e, _) = adjusted(&[r(0, 4, 2), r(8, 4, 2)], 4, 8, true).unwrap();
        assert_eq!(e, [r(0, 12, 2)]);
        assert!(adjusted(&[r(0, 4, u32::MAX)], 0, 4, true).is_err());
    }
}
