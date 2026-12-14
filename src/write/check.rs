// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer's own check of the space structures: what the outside checker
//! cross-checks between them. It never writes.

use atlas_fs_core::error::Result;

use super::ag::{Ag, agf, agi};
use super::geo::sb_at;
use super::ialloc::{Finobt, Inobt};
use super::shapes::{Bno, Cnt, Free, Map, OWN_AG, OWN_FS, OWN_REFC, REFC_COW, Refc, Rmap, Shared};
use super::space::Space;
use crate::bytes::be64;

/// Problems found, at most this many.
const MAX_PROBLEMS: usize = 64;

/// What the check saw.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub problems: Vec<String>,
    /// Records and blocks looked at.
    pub checked: u64,
}

impl Report {
    fn add(&mut self, agno: u32, what: impl std::fmt::Display) {
        self.problem(format!("AG {agno}: {what}"));
    }

    pub fn problem(&mut self, what: String) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(what);
        }
    }
}

/// The union of runs sorted by start, as disjoint, non-touching runs.
fn union(runs: impl IntoIterator<Item = (u32, u32)>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (start, count) in runs {
        let end = start.saturating_add(count);
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// The shared records the file data mappings imply: the runs two or more of
/// them cover, joined where the number is the same.
fn implied_shares(maps: &[Map]) -> Vec<Shared> {
    let mut edges: Vec<(u32, i64)> = Vec::new();
    for m in maps.iter().filter(|m| m.file_data()) {
        edges.push((m.start, 1));
        edges.push((m.end(), -1));
    }
    edges.sort_unstable();
    let mut out: Vec<Shared> = Vec::new();
    let mut depth = 0i64;
    let mut from = 0u32;
    for (at, step) in edges {
        if at > from && depth >= 2 {
            let refs = u32::try_from(depth).unwrap_or(u32::MAX);
            match out.last_mut() {
                Some(l) if l.refs == refs && l.start.saturating_add(l.count) == from => {
                    l.count = l.count.saturating_add(at.saturating_sub(from));
                }
                _ => out.push(Shared {
                    start: from,
                    count: at.saturating_sub(from),
                    refs,
                }),
            }
        }
        from = at;
        depth = depth.saturating_add(step);
    }
    out
}

/// The inode trees against each other, the AGI and the reverse mappings.
fn check_inode_trees(ag: &mut Ag<'_>, report: &mut Report) -> Result<()> {
    let agno = ag.agno;
    let (chunks, nodes) = ag.audit::<Inobt>()?;
    report.checked = report.checked.saturating_add(chunks.len() as u64);
    let count: u64 = chunks.iter().map(|c| u64::from(c.count)).sum();
    let free: u64 = chunks.iter().map(|c| u64::from(c.free_count)).sum();
    for (what, field, want) in [
        ("agi_count", agi::COUNT, count),
        ("agi_freecount", agi::FREECOUNT, free),
    ] {
        let got = u64::from(ag.agi_u32(field)?);
        if got != want {
            report.add(agno, format!("{what} {got}, counted {want}"));
        }
    }
    let mut free_nodes = 0;
    if ag.geo.finobt {
        let (listed, nodes) = ag.audit::<Finobt>()?;
        free_nodes = nodes.len();
        let with_room: Vec<_> = chunks
            .iter()
            .filter(|c| c.free_count > 0)
            .copied()
            .collect();
        if listed != with_room {
            report.add(agno, "the free inode tree disagrees with the inode tree");
        }
    }
    if ag.geo.inobtcnt {
        for (what, field, want) in [
            ("agi_iblocks", agi::IBLOCKS, nodes.len()),
            ("agi_fblocks", agi::FBLOCKS, free_nodes),
        ] {
            let got = ag.agi_u32(field)? as usize;
            if got != want {
                report.add(agno, format!("{what} {got}, counted {want}"));
            }
        }
    }
    Ok(())
}

impl Space {
    /// Checks the space structures of every AG. With `counters`, also the
    /// superblock's free block count, which is only right on a closed volume.
    pub fn check(&mut self, counters: bool) -> Result<Report> {
        let mut report = Report::default();
        for agno in 0..self.geo.ag_count {
            if let Err(e) = self.check_ag(agno, &mut report) {
                report.add(agno, e);
            }
        }
        if counters && report.problems.is_empty() {
            let total = self.free_blocks()?;
            let len = self.geo.sect_size as usize;
            let sb = self.bufs.read(0, len, super::buf::Kind::Super)?;
            let stored = be64(sb, sb_at::FDBLOCKS)?;
            if stored != total {
                report.add(0, format!("sb_fdblocks {stored}, counted {total}"));
            }
        }
        Ok(report)
    }

    fn check_ag(&mut self, agno: u32, report: &mut Report) -> Result<()> {
        let mut ag = self.ag(agno)?;
        let (len, has_rmap, has_refc, header) =
            (ag.len, ag.geo.rmap, ag.geo.reflink, ag.geo.header_blocks);
        ag.agi_sector()?;
        check_inode_trees(&mut ag, report)?;
        let (free, bno_blocks) = ag.audit::<Bno>()?;
        let (by_size, cnt_blocks) = ag.audit::<Cnt>()?;
        for w in free.windows(2) {
            if let [a, b] = w
                && a.end() >= b.start
            {
                report.add(agno, format!("free extents {a:?} and {b:?} touch"));
            }
        }
        let mut sorted: Vec<Free> = by_size;
        sorted.sort_unstable_by_key(|r| r.start);
        if sorted != free {
            report.add(agno, "the two free space trees disagree");
        }
        let sum: u64 = free.iter().map(|r| u64::from(r.count)).sum();
        let longest = free.iter().map(|r| r.count).max().unwrap_or(0);
        for (what, field, want) in [
            ("agf_freeblks", agf::FREEBLKS, sum),
            ("agf_longest", agf::LONGEST, u64::from(longest)),
        ] {
            let got = u64::from(ag.agf_u32(field)?);
            if got != want {
                report.add(agno, format!("{what} {got}, counted {want}"));
            }
        }
        let list = ag.agfl_blocks()?;
        let mut tree_blocks = bno_blocks
            .len()
            .saturating_add(cnt_blocks.len())
            .saturating_sub(2);
        let mut own_ag: Vec<u32> = list.clone();
        own_ag.extend(&bno_blocks);
        own_ag.extend(&cnt_blocks);
        let mut maps = Vec::new();
        if has_rmap {
            let (records, blocks) = ag.audit::<Rmap>()?;
            tree_blocks = tree_blocks.saturating_add(blocks.len().saturating_sub(1));
            let got = ag.agf_u32(agf::RMAP_BLOCKS)?;
            if got as usize != blocks.len() {
                report.add(
                    agno,
                    format!("agf_rmap_blocks {got}, counted {}", blocks.len()),
                );
            }
            own_ag.extend(&blocks);
            maps = records;
        }
        let got = ag.agf_u32(agf::BTREEBLKS)?;
        if got as usize != tree_blocks {
            report.add(agno, format!("agf_btreeblks {got}, counted {tree_blocks}"));
        }
        let mut refc_blocks = Vec::new();
        let mut shares = Vec::new();
        if has_refc {
            let (records, blocks) = ag.audit::<Refc>()?;
            let got = ag.agf_u32(agf::REFC_BLOCKS)?;
            if got as usize != blocks.len() {
                report.add(
                    agno,
                    format!("agf_refcount_blocks {got}, counted {}", blocks.len()),
                );
            }
            refc_blocks = blocks;
            shares = records
                .into_iter()
                .filter(|r| r.start & REFC_COW == 0)
                .collect();
        }
        own_ag.sort_unstable();
        if own_ag.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            report.add(
                agno,
                "a block is used twice by the free list and the free space trees",
            );
        }
        report.checked = [free.len(), maps.len(), shares.len(), own_ag.len()]
            .into_iter()
            .fold(report.checked, |sum, n| sum.saturating_add(n as u64));
        let free_runs: Vec<(u32, u32)> = free.iter().map(|r| (r.start, r.end())).collect();
        let is_free = |block: u32| {
            let i = free_runs.partition_point(|r| r.0 <= block);
            i.checked_sub(1)
                .and_then(|i| free_runs.get(i))
                .is_some_and(|r| block < r.1)
        };
        for &b in own_ag.iter().chain(&refc_blocks) {
            if is_free(b) || b < header {
                report.add(agno, format!("block {b} is both metadata and free"));
            }
        }
        if !has_rmap {
            return Ok(());
        }
        // Every block is free or owned, and never both.
        let owned = union(maps.iter().map(|m| (m.start, m.count)));
        let mut all: Vec<(u32, u32)> = owned.iter().chain(&free_runs).copied().collect();
        all.sort_unstable();
        let mut at = 0u32;
        for (start, end) in all {
            if start > at {
                report.add(
                    agno,
                    format!("blocks {at}..{start} have no owner and are not free"),
                );
            } else if start < at {
                report.add(
                    agno,
                    format!("blocks {start}..{} are both free and owned", at.min(end)),
                );
            }
            at = at.max(end);
        }
        if at != len {
            report.add(
                agno,
                format!("blocks {at}..{len} have no owner and are not free"),
            );
        }
        // Only file data may be shared.
        let mut covered = 0u32;
        let mut covered_by_others = 0u32;
        for m in &maps {
            let bad = if m.file_data() {
                m.start < covered_by_others || (!has_refc && m.start < covered)
            } else {
                m.start < covered
            };
            if bad {
                report.add(agno, format!("{m:?} overlaps another owner"));
            }
            covered = covered.max(m.end());
            if !m.file_data() {
                covered_by_others = covered_by_others.max(m.end());
            }
        }
        for (owner, blocks, what) in [
            (OWN_AG, &own_ag, "the free list and free space trees"),
            (OWN_REFC, &refc_blocks, "the reference count tree"),
        ] {
            let mut have: Vec<u32> = blocks.clone();
            have.sort_unstable();
            let theirs = || maps.iter().filter(|m| m.owner == owner);
            // The sizes first: a damaged record may claim the whole AG.
            let total: u64 = theirs().map(|m| u64::from(m.count)).sum();
            if total != have.len() as u64
                || !theirs()
                    .flat_map(|m| m.start..m.end())
                    .eq(have.iter().copied())
            {
                report.add(
                    agno,
                    format!("{total} blocks mapped to {what}, {} used", have.len()),
                );
            }
        }
        if !maps
            .first()
            .is_some_and(|m| m.start == 0 && m.owner == OWN_FS && m.count >= header)
        {
            report.add(agno, "the AG headers have no mapping");
        }
        if has_refc && implied_shares(&maps) != shares {
            report.add(
                agno,
                "the reference counts do not match the reverse mapping",
            );
        }
        Ok(())
    }
}
