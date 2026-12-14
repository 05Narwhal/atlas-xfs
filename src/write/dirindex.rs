// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The hash index of a node form folder: a B+tree of (name hash, entry
//! address) pairs in the folder's leaf space, rooted at its first block.
//! Several entries may have one hash. A node lists each child with the
//! highest hash under it.

use atlas_fs_core::error::Result;

use super::bmap::{Mapping, Which};
use super::da::INFO;
use super::space::Space;
use super::{put16, put32};
use crate::bytes::{be16, be32};
use crate::{invalid, limit, other};

pub(crate) const LEAFN: u32 = 0x3DFF;
pub(crate) const NODE: u32 = 0x3EBE;
const HDR: usize = 64;
const MAX_DEPTH: u16 = 8;
/// Index blocks one lookup may visit.
const MAX_VISITS: usize = 4096;

/// The folder whose index is walked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tree {
    pub owner: u64,
    /// The root's file block: the start of the leaf space.
    pub root: u64,
    /// The end of the leaf space.
    pub end: u64,
    /// Fs blocks in a folder block.
    pub count: u32,
}

/// One index block. Level 0 holds (hash, address); above it (highest hash,
/// child's file block).
#[derive(Debug, Clone)]
pub(crate) struct Index {
    pub forw: u32,
    pub back: u32,
    pub level: u16,
    pub entries: Vec<(u32, u32)>,
}

impl Index {
    fn highest(&self) -> u32 {
        self.entries.last().map_or(0, |e| e.0)
    }
}

/// Reads the (hash, value) pairs of an index or leaf block, skipping stale
/// ones (address 0) in leaves.
pub(crate) fn pairs(b: &[u8], at: usize, count: usize, leaf: bool) -> Result<Vec<(u32, u32)>> {
    let mut out = Vec::with_capacity(count.min(b.len() / 8));
    let mut last = 0u32;
    for i in 0..count {
        let spot = at.saturating_add(i.saturating_mul(8));
        let hash = be32(b, spot)?;
        let value = be32(b, spot.saturating_add(4))?;
        if hash < last {
            return Err(invalid("hash index order", u64::from(hash)));
        }
        last = hash;
        if !leaf || value != 0 {
            out.push((hash, value));
        }
    }
    Ok(out)
}

pub(crate) fn put_pairs(b: &mut [u8], at: usize, entries: &[(u32, u32)]) -> Result<()> {
    for (i, &(hash, value)) in entries.iter().enumerate() {
        let spot = at.saturating_add(i.saturating_mul(8));
        put32(b, spot, hash)?;
        put32(b, spot.saturating_add(4), value)?;
    }
    Ok(())
}

type Path = Vec<(u64, usize)>;

impl Space {
    fn index_capacity(&self, t: &Tree) -> usize {
        (self.geo.block_size as usize)
            .saturating_mul(t.count as usize)
            .saturating_sub(HDR)
            / 8
    }

    pub(crate) fn read_index(&mut self, t: &Tree, map: &Mapping, off: u64) -> Result<Index> {
        if off < t.root || off >= t.end {
            return Err(invalid("folder index block", off));
        }
        let b = self.meta_block(t.owner, map, off, t.count, INFO)?;
        let magic = INFO.magic(&b)?;
        let count = usize::from(be16(&b, 56)?);
        let level = match magic {
            LEAFN => 0,
            NODE => be16(&b, 58)?,
            _ => return Err(invalid("folder index magic", u64::from(magic))),
        };
        if level > MAX_DEPTH || (magic == NODE && level == 0) || count > self.index_capacity(t) {
            return Err(invalid("folder index header", u64::from(level)));
        }
        Ok(Index {
            forw: be32(&b, 0)?,
            back: be32(&b, 4)?,
            level,
            entries: pairs(&b, HDR, count, level == 0)?,
        })
    }

    pub(crate) fn write_index(
        &mut self,
        t: &Tree,
        map: &Mapping,
        off: u64,
        index: &Index,
    ) -> Result<()> {
        if index.entries.len() > self.index_capacity(t) {
            return Err(other("a folder index block too full"));
        }
        let mut b = vec![0u8; (self.geo.block_size as usize).saturating_mul(t.count as usize)];
        put32(&mut b, 0, index.forw)?;
        put32(&mut b, 4, index.back)?;
        INFO.set_magic(&mut b, if index.level == 0 { LEAFN } else { NODE })?;
        let count = u16::try_from(index.entries.len()).map_err(|_| other("too many entries"))?;
        put16(&mut b, 56, count)?;
        put16(&mut b, 58, index.level)?;
        put_pairs(&mut b, HDR, &index.entries)?;
        self.put_meta_block(t.owner, map, off, t.count, INFO, b)
    }

    /// The leaf block a new entry of `hash` goes into, with the way to it.
    fn descend(&mut self, t: &Tree, map: &Mapping, hash: u32) -> Result<(Path, u64, Index)> {
        let mut path = Path::new();
        let mut off = t.root;
        let mut index = self.read_index(t, map, off)?;
        while index.level > 0 {
            let at = index
                .entries
                .partition_point(|e| e.0 < hash)
                .min(index.entries.len().saturating_sub(1));
            let &(_, child) = index
                .entries
                .get(at)
                .ok_or_else(|| invalid("an empty folder index node", off))?;
            path.push((off, at));
            off = u64::from(child);
            let level = index.level;
            index = self.read_index(t, map, off)?;
            if index.level != level.saturating_sub(1) {
                return Err(invalid("folder index levels", off));
            }
        }
        Ok((path, off, index))
    }

    /// Every (way, leaf block, position) of an entry with `hash`.
    fn matches(
        &mut self,
        t: &Tree,
        map: &Mapping,
        hash: u32,
    ) -> Result<Vec<(Path, u64, usize, u32)>> {
        let mut found = Vec::new();
        let mut visits = 0usize;
        let mut stack: Vec<(Path, u64, Option<u16>)> = vec![(Path::new(), t.root, None)];
        while let Some((path, off, level)) = stack.pop() {
            visits = visits.saturating_add(1);
            if visits > MAX_VISITS {
                return Err(limit("folder index blocks of one hash", MAX_VISITS as u64));
            }
            let index = self.read_index(t, map, off)?;
            if level.is_some_and(|l| l != index.level) {
                return Err(invalid("folder index levels", off));
            }
            let from = index.entries.partition_point(|e| e.0 < hash);
            for (i, &(h, value)) in index.entries.iter().enumerate().skip(from) {
                if index.level == 0 {
                    if h != hash {
                        break;
                    }
                    found.push((path.clone(), off, i, value));
                } else {
                    let mut down = path.clone();
                    down.push((off, i));
                    stack.push((down, u64::from(value), Some(index.level.saturating_sub(1))));
                    // A child whose highest is above the hash is the last
                    // that can hold it.
                    if h > hash {
                        break;
                    }
                }
            }
        }
        Ok(found)
    }

    /// The addresses of the entries with `hash`.
    pub(crate) fn index_lookup(&mut self, t: &Tree, map: &Mapping, hash: u32) -> Result<Vec<u32>> {
        Ok(self
            .matches(t, map, hash)?
            .into_iter()
            .map(|m| m.3)
            .collect())
    }

    pub(crate) fn index_insert(
        &mut self,
        t: &Tree,
        map: &mut Mapping,
        hash: u32,
        address: u32,
    ) -> Result<()> {
        let (path, off, mut leaf) = self.descend(t, map, hash)?;
        let at = leaf.entries.partition_point(|e| e.0 <= hash);
        leaf.entries.insert(at, (hash, address));
        self.store_index(t, map, path, off, leaf)
    }

    fn new_index_block(&mut self, t: &Tree, map: &mut Mapping) -> Result<(u64, u32)> {
        let off = map.hole(t.root.saturating_add(u64::from(t.count)), t.count);
        if off >= t.end {
            return Err(limit("folder index size", t.end));
        }
        self.map_new(t.owner, Which::Data, map, off, t.count)?;
        let short = u32::try_from(off).map_err(|_| other("a folder index block out of range"))?;
        Ok((off, short))
    }

    /// Writes a changed block, splitting it when it holds too much, and puts
    /// the ways to it right.
    fn store_index(
        &mut self,
        t: &Tree,
        map: &mut Mapping,
        mut path: Path,
        off: u64,
        mut block: Index,
    ) -> Result<()> {
        if block.entries.len() <= self.index_capacity(t) {
            self.write_index(t, map, off, &block)?;
            return self.fix_highest(t, map, &path, block.highest());
        }
        let mut right = Index {
            forw: block.forw,
            back: 0,
            level: block.level,
            entries: block.entries.split_off(block.entries.len() / 2),
        };
        let here = u32::try_from(off).map_err(|_| other("a folder index block out of range"))?;
        let Some((parent, at)) = path.pop() else {
            // The root stays where it is: both halves move below it.
            if block.level >= MAX_DEPTH {
                return Err(limit("folder index depth", u64::from(MAX_DEPTH)));
            }
            let (left_off, left_ptr) = self.new_index_block(t, map)?;
            let (right_off, right_ptr) = self.new_index_block(t, map)?;
            block.forw = right_ptr;
            block.back = 0;
            right.back = left_ptr;
            right.forw = 0;
            self.write_index(t, map, left_off, &block)?;
            self.write_index(t, map, right_off, &right)?;
            let root = Index {
                forw: 0,
                back: 0,
                level: block.level.saturating_add(1),
                entries: vec![(block.highest(), left_ptr), (right.highest(), right_ptr)],
            };
            return self.write_index(t, map, off, &root);
        };
        let (right_off, right_ptr) = self.new_index_block(t, map)?;
        right.back = here;
        if right.forw != 0 {
            let mut next = self.read_index(t, map, u64::from(right.forw))?;
            next.back = right_ptr;
            self.write_index(t, map, u64::from(right.forw), &next)?;
        }
        block.forw = right_ptr;
        self.write_index(t, map, off, &block)?;
        self.write_index(t, map, right_off, &right)?;
        let mut above = self.read_index(t, map, parent)?;
        *above
            .entries
            .get_mut(at)
            .ok_or_else(|| other("a folder index entry missing"))? = (block.highest(), here);
        above
            .entries
            .insert(at.saturating_add(1), (right.highest(), right_ptr));
        self.store_index(t, map, path, parent, above)
    }

    /// Records a block's highest hash in the nodes above it.
    fn fix_highest(
        &mut self,
        t: &Tree,
        map: &Mapping,
        path: &[(u64, usize)],
        highest: u32,
    ) -> Result<()> {
        for &(off, at) in path.iter().rev() {
            let mut node = self.read_index(t, map, off)?;
            let entry = node
                .entries
                .get_mut(at)
                .ok_or_else(|| other("a folder index entry missing"))?;
            if entry.0 == highest {
                break;
            }
            entry.0 = highest;
            self.write_index(t, map, off, &node)?;
            if at.saturating_add(1) != node.entries.len() {
                break;
            }
        }
        Ok(())
    }

    /// Takes the entry (`hash`, `address`) out, dropping blocks it empties.
    pub(crate) fn index_remove(
        &mut self,
        t: &Tree,
        map: &mut Mapping,
        hash: u32,
        address: u32,
    ) -> Result<()> {
        let (path, off, at, _) = self
            .matches(t, map, hash)?
            .into_iter()
            .find(|m| m.3 == address)
            .ok_or_else(|| invalid("a name missing from its hash index", u64::from(hash)))?;
        let mut leaf = self.read_index(t, map, off)?;
        if at >= leaf.entries.len() {
            return Err(other("a folder index entry missing"));
        }
        leaf.entries.remove(at);
        self.shrink_index(t, map, path, off, leaf)
    }

    fn shrink_index(
        &mut self,
        t: &Tree,
        map: &mut Mapping,
        mut path: Path,
        off: u64,
        block: Index,
    ) -> Result<()> {
        if !block.entries.is_empty() {
            self.write_index(t, map, off, &block)?;
            return self.fix_highest(t, map, &path, block.highest());
        }
        let Some((parent, at)) = path.pop() else {
            // "." and ".." keep the root from emptying.
            return Err(other("a folder index without entries"));
        };
        if block.back != 0 {
            let mut before = self.read_index(t, map, u64::from(block.back))?;
            before.forw = block.forw;
            self.write_index(t, map, u64::from(block.back), &before)?;
        }
        if block.forw != 0 {
            let mut after = self.read_index(t, map, u64::from(block.forw))?;
            after.back = block.back;
            self.write_index(t, map, u64::from(block.forw), &after)?;
        }
        self.unmap_blocks(t.owner, Which::Data, map, off, u64::from(t.count))?;
        let mut above = self.read_index(t, map, parent)?;
        if at >= above.entries.len() {
            return Err(other("a folder index entry missing"));
        }
        above.entries.remove(at);
        self.shrink_index(t, map, path, parent, above)
    }
}
