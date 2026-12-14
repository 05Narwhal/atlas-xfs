// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Blocks freed in the transaction that is open. File data must not be put
//! there before the commit: data is written in place first, and a cut would
//! leave the old owner with the new bytes.

use std::collections::BTreeMap;

/// Disjoint, non-touching runs of freed blocks: (AG, start) to end.
#[derive(Debug, Default)]
pub(crate) struct Busy {
    runs: BTreeMap<(u32, u32), u32>,
}

impl Busy {
    pub fn insert(&mut self, agno: u32, start: u32, count: u32) {
        let mut start = start;
        let mut end = start.saturating_add(count);
        if let Some((&(a, s), &e)) = self.runs.range(..=(agno, start)).next_back()
            && a == agno
            && e >= start
        {
            start = s;
            end = end.max(e);
        }
        while let Some((&key, &e)) = self.runs.range((agno, start)..=(agno, end)).next() {
            end = end.max(e);
            self.runs.remove(&key);
        }
        self.runs.insert((agno, start), end);
    }

    /// The longest run of blocks in `start..end` that holds no busy block,
    /// as (first, count); count 0 when there is none.
    pub fn largest_clear(&self, agno: u32, start: u32, end: u32) -> (u32, u32) {
        let mut best = (start, 0u32);
        let mut at = start;
        let mut consider = |from: u32, to: u32| {
            let n = to.saturating_sub(from);
            if n > best.1 {
                best = (from, n);
            }
        };
        if let Some((&(a, s), &e)) = self.runs.range(..(agno, start)).next_back()
            && a == agno
            && s < start
        {
            at = at.max(e);
        }
        for (&(_, s), &e) in self.runs.range((agno, start)..(agno, end)) {
            consider(at, s);
            at = at.max(e);
        }
        consider(at, end);
        best
    }

    /// True when `block` is busy.
    #[cfg(test)]
    pub fn contains(&self, agno: u32, block: u32) -> bool {
        self.runs
            .range(..=(agno, block))
            .next_back()
            .is_some_and(|(&(a, _), &e)| a == agno && e > block)
    }

    pub fn clear(&mut self) {
        self.runs.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_merge_and_leave_gaps() {
        let mut b = Busy::default();
        b.insert(0, 10, 5);
        b.insert(0, 20, 2);
        b.insert(0, 15, 5);
        assert_eq!(b.largest_clear(0, 0, 40), (22, 18));
        assert_eq!(b.largest_clear(0, 12, 30), (22, 8));
        assert_eq!(b.largest_clear(0, 5, 21), (5, 5));
        assert_eq!(b.largest_clear(0, 11, 20).1, 0);
        assert_eq!(b.largest_clear(1, 0, 40), (0, 40));
        assert!(b.contains(0, 21) && !b.contains(0, 22) && !b.contains(1, 12));
    }
}
