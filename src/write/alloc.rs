// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Free space inside one AG: the two free space trees kept as one, the free
//! list kept long enough for the trees to grow, and the blocks of the trees
//! themselves.
//!
//! The free list is topped up before an operation, never during one: a tree
//! that splits takes from the list, which changes no tree.

use atlas_fs_core::error::{Error, Result};

use super::ag::{Ag, MAX_LEVELS, agf, agi};
use super::shapes::{
    Bno, Cnt, Free, KEY_MAX, Map, OWN_AG, OWN_INOBT, OWN_REFC, Refc, Rmap, Shape, Tree,
};
use crate::{invalid, other};

/// Blocks the free list may hold above what it needs before some are given
/// back.
const TRIM_SLACK: u32 = 6;
/// Free extents looked at for a fit that avoids busy blocks.
const FIT_TRIES: u32 = 64;
/// Free extents looked at, largest first, before giving up on an AG.
const LARGEST_TRIES: u32 = 4096;

/// What to allocate inside an AG.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Want {
    /// Where the blocks would best start.
    pub hint: Option<u32>,
    pub min: u32,
    pub max: u32,
    /// The reverse mapping's owner.
    pub owner: u64,
    /// The reverse mapping's file offset and flags.
    pub offset: u64,
}

impl Want {
    /// File data: it is written in place before the commit, so it must keep
    /// off blocks freed in this transaction.
    fn is_data(&self) -> bool {
        Map {
            start: 0,
            count: 1,
            owner: self.owner,
            offset: self.offset,
        }
        .file_data()
    }
}

impl Ag<'_> {
    /// Blocks the free list must hold so that every tree can split once at
    /// every level (the by-size tree twice) during one operation.
    fn freelist_need(&mut self) -> Result<u32> {
        let grow = |level: u32| level.saturating_add(1).min(MAX_LEVELS);
        let bno = grow(self.agf_u32(agf::BNO_LEVEL)?);
        let cnt = grow(self.agf_u32(agf::CNT_LEVEL)?);
        let mut need = bno.saturating_add(cnt.saturating_mul(2));
        if self.geo.rmap {
            need = need.saturating_add(grow(self.agf_u32(agf::RMAP_LEVEL)?));
        }
        Ok(need.min(self.geo.agfl_slots / 2))
    }

    /// Tops the free list up, or gives its surplus back.
    pub fn fix_freelist(&mut self) -> Result<()> {
        // Each turn moves at least one block, and the need is small.
        for _ in 0..self.geo.agfl_slots {
            let need = self.freelist_need()?;
            let count = self.agf_u32(agf::FLCOUNT)?;
            if count >= need {
                break;
            }
            let want = need.saturating_sub(count);
            let rec = match self.lookup_ge::<Cnt>([u64::from(want), 0, 0])? {
                Some(rec) => Some(rec),
                None => self.lookup_le::<Cnt>(KEY_MAX)?,
            };
            let Some(rec) = rec else {
                if count == 0 {
                    return Err(Error::NoSpace {
                        needed: u64::from(want),
                        free: 0,
                        what: "volume full",
                    });
                }
                break;
            };
            self.move_to_freelist(rec, want.min(rec.count))?;
        }
        for _ in 0..self.geo.agfl_slots {
            let need = self.freelist_need()?;
            if self.agf_u32(agf::FLCOUNT)? <= need.saturating_add(TRIM_SLACK) {
                break;
            }
            let block = self.agfl_take()?;
            self.rmap_remove(Map {
                start: block,
                count: 1,
                owner: OWN_AG,
                offset: 0,
            })?;
            self.free_extent(block, 1)?;
        }
        Ok(())
    }

    /// Moves the first `n` blocks of the free extent `rec` to the free list.
    fn move_to_freelist(&mut self, rec: Free, n: u32) -> Result<()> {
        if n == 0 || n > rec.count {
            return Err(other("an empty free extent"));
        }
        self.delete::<Bno>(Bno::key(&rec))?;
        self.delete::<Cnt>(Cnt::key(&rec))?;
        for i in 0..n {
            self.agfl_put(rec.start.saturating_add(i))?;
        }
        let rest = Free {
            start: rec.start.saturating_add(n),
            count: rec.count.saturating_sub(n),
        };
        if rest.count > 0 {
            self.insert::<Bno>(rest)?;
            self.insert::<Cnt>(rest)?;
        }
        self.add_agf_u32(agf::FREEBLKS, i64::from(n).saturating_neg())?;
        self.rmap_add(Map {
            start: rec.start,
            count: n,
            owner: OWN_AG,
            offset: 0,
        })?;
        self.update_longest()
    }

    /// A block for a new node of `tree`.
    pub fn take_tree_block(&mut self, tree: Tree) -> Result<u32> {
        match tree {
            Tree::Bno | Tree::Cnt | Tree::Rmap => {
                let block = self.agfl_take()?;
                self.add_agf_u32(agf::BTREEBLKS, 1)?;
                if tree == Tree::Rmap {
                    self.add_agf_u32(agf::RMAP_BLOCKS, 1)?;
                }
                Ok(block)
            }
            Tree::Refc => {
                let got = self.alloc_here(Want {
                    hint: None,
                    min: 1,
                    max: 1,
                    owner: OWN_REFC,
                    offset: 0,
                })?;
                let Some((block, _)) = got else {
                    return Err(Error::NoSpace {
                        needed: 1,
                        free: 0,
                        what: "volume full",
                    });
                };
                self.add_agf_u32(agf::REFC_BLOCKS, 1)?;
                Ok(block)
            }
            Tree::Ino => self.take_inode_tree_block(agi::IBLOCKS),
            Tree::Fino => self.take_inode_tree_block(agi::FBLOCKS),
        }
    }

    /// A block for an inode tree: an ordinary allocation the AGI counts.
    fn take_inode_tree_block(&mut self, field: usize) -> Result<u32> {
        let got = self.alloc_here(Want {
            hint: None,
            min: 1,
            max: 1,
            owner: OWN_INOBT,
            offset: 0,
        })?;
        let Some((block, _)) = got else {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "volume full",
            });
        };
        if self.geo.inobtcnt {
            self.add_agi_u32(field, 1)?;
        }
        Ok(block)
    }

    fn put_inode_tree_block(&mut self, field: usize, block: u32) -> Result<()> {
        if self.geo.inobtcnt {
            self.add_agi_u32(field, -1)?;
        }
        self.free_mapped(Map {
            start: block,
            count: 1,
            owner: OWN_INOBT,
            offset: 0,
        })
    }

    /// Allocates exactly `len` blocks starting on a multiple of `align` and
    /// records their owner. `None` when this AG has no such run.
    pub fn alloc_aligned(&mut self, len: u32, align: u32, owner: u64) -> Result<Option<u32>> {
        if len == 0 {
            return Err(other("an allocation of nothing"));
        }
        let align = align.max(1);
        self.fix_freelist()?;
        let mut next = self.lookup_ge::<Cnt>([u64::from(len), 0, 0])?;
        for _ in 0..LARGEST_TRIES {
            let Some(rec) = next else {
                break;
            };
            let start = rec.start.checked_next_multiple_of(align);
            let fits = start.filter(|s| s.checked_add(len).is_some_and(|e| e <= rec.end()));
            if let Some(start) = fits {
                self.check_block(start)?;
                let last = start.saturating_add(len.saturating_sub(1));
                if self.geo.rmap && !self.overlapping::<Rmap>(start, last)?.is_empty() {
                    return Err(invalid("a free block that has an owner", u64::from(start)));
                }
                self.remove_free(rec, start, len)?;
                self.rmap_add(Map {
                    start,
                    count: len,
                    owner,
                    offset: 0,
                })?;
                return Ok(Some(start));
            }
            next = self.lookup_gt::<Cnt>(Cnt::key(&rec))?;
        }
        Ok(None)
    }

    /// Takes back a node of `tree` that is not used any more.
    pub fn put_tree_block(&mut self, tree: Tree, block: u32) -> Result<()> {
        match tree {
            Tree::Bno | Tree::Cnt | Tree::Rmap => {
                self.agfl_put(block)?;
                self.add_agf_u32(agf::BTREEBLKS, -1)?;
                if tree == Tree::Rmap {
                    self.add_agf_u32(agf::RMAP_BLOCKS, -1)?;
                }
                self.busy.insert(self.agno, block, 1);
                Ok(())
            }
            Tree::Refc => {
                self.add_agf_u32(agf::REFC_BLOCKS, -1)?;
                self.free_mapped(Map {
                    start: block,
                    count: 1,
                    owner: OWN_REFC,
                    offset: 0,
                })
            }
            Tree::Ino => self.put_inode_tree_block(agi::IBLOCKS, block),
            Tree::Fino => self.put_inode_tree_block(agi::FBLOCKS, block),
        }
    }

    /// Records the longest free extent in the AGF.
    fn update_longest(&mut self) -> Result<()> {
        let longest = self.lookup_le::<Cnt>(KEY_MAX)?.map_or(0, |r| r.count);
        if self.agf_u32(agf::LONGEST)? != longest {
            self.set_agf_u32(agf::LONGEST, longest)?;
        }
        Ok(())
    }

    /// The free extent that holds `block`, if it is free.
    pub fn free_extent_at(&mut self, block: u32) -> Result<Option<Free>> {
        let found = self.lookup_le::<Bno>([u64::from(block), u64::MAX, u64::MAX])?;
        Ok(found.filter(|r| r.end() > block))
    }

    /// Takes `start..start + count` out of the free extent `rec`.
    fn remove_free(&mut self, rec: Free, start: u32, count: u32) -> Result<()> {
        let end = start
            .checked_add(count)
            .filter(|&e| count > 0 && start >= rec.start && e <= rec.end())
            .ok_or_else(|| other("an allocation outside its free extent"))?;
        self.delete::<Bno>(Bno::key(&rec))?;
        self.delete::<Cnt>(Cnt::key(&rec))?;
        let before = Free {
            start: rec.start,
            count: start.saturating_sub(rec.start),
        };
        let after = Free {
            start: end,
            count: rec.end().saturating_sub(end),
        };
        for part in [before, after] {
            if part.count > 0 {
                self.insert::<Bno>(part)?;
                self.insert::<Cnt>(part)?;
            }
        }
        self.add_agf_u32(agf::FREEBLKS, i64::from(count).saturating_neg())?;
        self.update_longest()
    }

    /// Puts blocks into the free space trees, joined with their neighbours.
    /// The reverse mapping is the caller's business.
    pub fn free_extent(&mut self, start: u32, count: u32) -> Result<()> {
        let rec = Free { start, count };
        Bno::check(&rec, self.len)?;
        self.check_block(start)?;
        let mut whole = rec;
        let at = [u64::from(start), u64::MAX, u64::MAX];
        let left = self.lookup_le::<Bno>(at)?;
        let right = self.lookup_gt::<Bno>(at)?;
        if left.is_some_and(|l| l.end() > start) || right.is_some_and(|r| r.start < rec.end()) {
            return Err(invalid("free of a free block", u64::from(start)));
        }
        if let Some(l) = left.filter(|l| l.end() == start) {
            self.delete::<Bno>(Bno::key(&l))?;
            self.delete::<Cnt>(Cnt::key(&l))?;
            whole.start = l.start;
            whole.count = whole.count.saturating_add(l.count);
        }
        if let Some(r) = right.filter(|r| r.start == rec.end()) {
            self.delete::<Bno>(Bno::key(&r))?;
            self.delete::<Cnt>(Cnt::key(&r))?;
            whole.count = whole.count.saturating_add(r.count);
        }
        self.insert::<Bno>(whole)?;
        self.insert::<Cnt>(whole)?;
        self.add_agf_u32(agf::FREEBLKS, i64::from(count))?;
        self.update_longest()
    }

    /// Allocates up to `want.max` blocks in one run of at least `want.min`
    /// and records their owner. `None` when this AG has no such run.
    pub fn alloc_here(&mut self, want: Want) -> Result<Option<(u32, u32)>> {
        if want.min == 0 || want.max < want.min {
            return Err(other("an allocation of nothing"));
        }
        self.fix_freelist()?;
        let Some((rec, start, count)) = self.find_free(&want)? else {
            return Ok(None);
        };
        self.check_block(start)?;
        let last = start.saturating_add(count.saturating_sub(1));
        // A damaged free space tree must not hand out blocks that are used.
        if self.geo.rmap && !self.overlapping::<Rmap>(start, last)?.is_empty() {
            return Err(invalid("a free block that has an owner", u64::from(start)));
        }
        if self.geo.reflink && want.is_data() && !self.overlapping::<Refc>(start, last)?.is_empty()
        {
            return Err(invalid("a free block that is shared", u64::from(start)));
        }
        self.remove_free(rec, start, count)?;
        self.rmap_add(Map {
            start,
            count,
            owner: want.owner,
            offset: want.offset,
        })?;
        Ok(Some((start, count)))
    }

    /// The part of a free extent an allocation may use.
    fn usable(&self, data: bool, from: u32, end: u32) -> (u32, u32) {
        if data {
            self.busy.largest_clear(self.agno, from, end)
        } else {
            (from, end.saturating_sub(from))
        }
    }

    /// Where an allocation goes: at the hint when that is free, else in the
    /// smallest extent that holds all of it, else in a large one.
    fn find_free(&mut self, want: &Want) -> Result<Option<(Free, u32, u32)>> {
        let data = want.is_data();
        if let Some(hint) = want.hint
            && let Some(rec) = self.free_extent_at(hint)?
        {
            let (start, n) = self.usable(data, hint, rec.end());
            if start == hint && n >= want.min {
                return Ok(Some((rec, start, n.min(want.max))));
            }
        }
        let mut next = self.lookup_ge::<Cnt>([u64::from(want.max), 0, 0])?;
        for _ in 0..FIT_TRIES {
            let Some(rec) = next else { break };
            let (start, n) = self.usable(data, rec.start, rec.end());
            if n >= want.max {
                return Ok(Some((rec, start, want.max)));
            }
            next = self.lookup_gt::<Cnt>(Cnt::key(&rec))?;
        }
        let mut next = self.lookup_le::<Cnt>(KEY_MAX)?;
        let mut best: Option<(Free, u32, u32)> = None;
        for _ in 0..LARGEST_TRIES {
            let Some(rec) = next else { break };
            if rec.count < want.min || best.is_some_and(|b| rec.count <= b.2) {
                break;
            }
            let (start, n) = self.usable(data, rec.start, rec.end());
            if n >= want.min && best.is_none_or(|b| n > b.2) {
                best = Some((rec, start, n.min(want.max)));
                if n >= want.max {
                    break;
                }
            }
            next = self.lookup_lt::<Cnt>(Cnt::key(&rec))?;
        }
        Ok(best)
    }

    /// Frees blocks whose reverse mapping is `map` and which only that owner
    /// uses.
    pub fn free_mapped(&mut self, map: Map) -> Result<()> {
        self.fix_freelist()?;
        self.rmap_remove(map)?;
        self.free_extent(map.start, map.count)?;
        self.busy.insert(self.agno, map.start, map.count);
        Ok(())
    }

    /// Takes the mapping `map` away: its blocks become free, except those
    /// another file still shares.
    pub fn unmap(&mut self, map: Map) -> Result<()> {
        if !(self.geo.reflink && map.file_data()) {
            return self.free_mapped(map);
        }
        self.fix_freelist()?;
        self.rmap_remove(map)?;
        for (start, count) in self.refc_adjust(map.start, map.count, false)? {
            self.fix_freelist()?;
            self.free_extent(start, count)?;
            self.busy.insert(self.agno, start, count);
        }
        Ok(())
    }
}
