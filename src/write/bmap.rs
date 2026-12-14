// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A fork's extents: packed in the fork, or in a B+tree with long block
//! headers whose root sits in the fork.
//!
//! The tree is built whole from the extent list whenever the list changes,
//! with the blocks it had before reused in order, so the log sees only the
//! blocks whose contents really differ.

use atlas_fs_core::error::Result;

use super::buf::Kind;
use super::geo::Geo;
use super::shapes::{OFF_ATTR, OFF_BMBT, OFF_UNWRITTEN};
use super::space::{Request, Space};
use super::{put16, put32, put64};
use crate::bytes::{be16, be32, be64, slice};
use crate::{invalid, limit, other};

const BMA3: u32 = 0x424D_4133;
/// Bytes of a version 5 extent tree block header.
const HDR: usize = 72;
const NULL: u64 = u64::MAX;
/// The root in a fork needs room for its header and one key and pointer.
pub(crate) const MIN_ROOT: usize = 20;
const MAX_LEVEL: u16 = 9;
const MAX_EXTENTS: usize = 1 << 21;
const MAX_TREE: usize = 1 << 16;
/// Blocks one extent record can map.
pub(crate) const MAX_LEN: u32 = (1 << 21) - 1;

/// Which fork of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    Data,
    Attr,
}

impl Which {
    /// The reverse mapping flags of this fork's blocks.
    pub fn flags(self) -> u64 {
        match self {
            Self::Data => 0,
            Self::Attr => OFF_ATTR,
        }
    }
}

/// One extent of a fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ext {
    /// The first block in the file.
    pub off: u64,
    /// The first block on the volume (packed AG and block).
    pub start: u64,
    pub len: u32,
    pub unwritten: bool,
}

impl Ext {
    /// The reverse mapping's offset word.
    pub fn rmap_offset(&self, which: Which) -> u64 {
        let unwritten = if self.unwritten { OFF_UNWRITTEN } else { 0 };
        self.off | which.flags() | unwritten
    }

    pub fn end(&self) -> u64 {
        self.off.saturating_add(u64::from(self.len))
    }
}

/// A fork's extents in file order, and the blocks of its tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Mapping {
    pub extents: Vec<Ext>,
    /// Blocks of the extent tree, leaves first.
    pub tree: Vec<u64>,
}

impl Mapping {
    /// Blocks the fork owns.
    pub fn blocks(&self) -> u64 {
        self.extents.iter().fold(self.tree.len() as u64, |n, e| {
            n.saturating_add(u64::from(e.len))
        })
    }

    /// The volume block holding file block `off`.
    pub fn block(&self, off: u64) -> Option<u64> {
        let at = self.extents.partition_point(|e| e.off <= off);
        let e = self.extents.get(at.checked_sub(1)?)?;
        let within = off.checked_sub(e.off)?;
        (within < u64::from(e.len)).then(|| e.start.saturating_add(within))
    }

    /// The first file block at or after `from` with nothing mapped in
    /// `count` blocks, aligned to `count`.
    pub fn hole(&self, from: u64, count: u32) -> u64 {
        let count = u64::from(count.max(1));
        let mut at = from.next_multiple_of(count);
        for e in &self.extents {
            if e.end() <= at {
                continue;
            }
            if e.off >= at.saturating_add(count) {
                break;
            }
            at = e.end().next_multiple_of(count);
        }
        at
    }

    /// Adds an extent, joined with a neighbour it continues. The range must
    /// be a hole.
    pub fn insert(&mut self, new: Ext) -> Result<()> {
        let at = self.extents.partition_point(|e| e.off < new.off);
        if self.extents.get(at).is_some_and(|e| e.off < new.end()) {
            return Err(other("an extent over another"));
        }
        let before = at.checked_sub(1).and_then(|i| self.extents.get_mut(i));
        if let Some(b) = before {
            if b.end() > new.off {
                return Err(other("an extent over another"));
            }
            let joins = b.end() == new.off
                && b.start.saturating_add(u64::from(b.len)) == new.start
                && b.unwritten == new.unwritten
                && b.len.saturating_add(new.len) <= MAX_LEN;
            if joins {
                b.len = b.len.saturating_add(new.len);
                return Ok(());
            }
        }
        self.extents.insert(at, new);
        Ok(())
    }

    /// Takes the file blocks `off..off + count` out and returns the volume
    /// runs that were mapped there.
    pub fn remove(&mut self, off: u64, count: u64) -> Result<Vec<Ext>> {
        let end = off.saturating_add(count);
        let mut kept = Vec::with_capacity(self.extents.len().saturating_add(1));
        let mut gone = Vec::new();
        for e in self.extents.drain(..) {
            if e.end() <= off || e.off >= end {
                kept.push(e);
                continue;
            }
            let from = e.off.max(off);
            let to = e.end().min(end);
            let part = |a: u64, b: u64| -> Result<Ext> {
                let skip = a.saturating_sub(e.off);
                Ok(Ext {
                    off: a,
                    start: e.start.saturating_add(skip),
                    len: u32::try_from(b.saturating_sub(a))
                        .map_err(|_| other("an extent too long"))?,
                    unwritten: e.unwritten,
                })
            };
            if e.off < from {
                kept.push(part(e.off, from)?);
            }
            gone.push(part(from, to)?);
            if to < e.end() {
                kept.push(part(to, e.end())?);
            }
        }
        self.extents = kept;
        Ok(gone)
    }
}

fn decode(b: &[u8]) -> Result<Ext> {
    let high = be64(b, 0)?;
    let low = be64(b, 8)?;
    Ok(Ext {
        unwritten: high >> 63 != 0,
        off: (high >> 9) & ((1 << 54) - 1),
        start: ((high & 0x1FF) << 43) | (low >> 21),
        len: u32::try_from(low & u64::from(MAX_LEN)).map_err(|_| other("an extent too long"))?,
    })
}

fn encode(e: &Ext, b: &mut [u8]) -> Result<()> {
    if e.len == 0 || e.len > MAX_LEN || e.off >> 54 != 0 || e.start >> 52 != 0 {
        return Err(invalid("extent", e.off));
    }
    let flag = if e.unwritten { 1u64 << 63 } else { 0 };
    put64(b, 0, flag | (e.off << 9) | (e.start >> 43))?;
    put64(b, 8, (e.start << 21) | u64::from(e.len))
}

/// Checks that the runs are inside the volume and in file order.
fn check(geo: &Geo, extents: &[Ext]) -> Result<()> {
    let mut from = 0u64;
    for e in extents {
        if e.len == 0 || e.off < from {
            return Err(invalid("extent out of order", e.off));
        }
        from = e.end();
        let (agno, agbno) = geo.split(e.start)?;
        let end = agbno.checked_add(e.len);
        if agbno < geo.header_blocks || !end.is_some_and(|v| geo.ag_len(agno).is_ok_and(|l| v <= l))
        {
            return Err(invalid("extent block", e.start));
        }
    }
    Ok(())
}

/// The extents listed in a fork.
pub(crate) fn read_list(geo: &Geo, fork: &[u8], count: u64) -> Result<Mapping> {
    let count = usize::try_from(count).map_err(|_| invalid("extent count", count))?;
    if count > fork.len() / 16 {
        return Err(invalid("extent count", count as u64));
    }
    let mut extents = Vec::with_capacity(count);
    for i in 0..count {
        extents.push(decode(slice(fork, i.saturating_mul(16), 16)?)?);
    }
    check(geo, &extents)?;
    Ok(Mapping {
        extents,
        tree: Vec::new(),
    })
}

pub(crate) fn write_list(m: &Mapping, out: &mut [u8]) -> Result<()> {
    for (i, e) in m.extents.iter().enumerate() {
        let at = i.saturating_mul(16);
        let piece = out
            .get_mut(at..at.saturating_add(16))
            .ok_or_else(|| other("extents past their fork"))?;
        encode(e, piece)?;
    }
    Ok(())
}

impl Space {
    fn bmbt_capacity(&self) -> usize {
        (self.geo.block_size as usize).saturating_sub(HDR) / 16
    }

    fn fsb_offset(&self, fsb: u64) -> Result<u64> {
        let (agno, agbno) = self.geo.split(fsb)?;
        self.geo.offset(agno, agbno)
    }

    /// One extent tree block of inode `ino`, checked.
    fn bmbt_block(&mut self, ino: u64, fsb: u64, level: u16) -> Result<Vec<u8>> {
        let offset = self.fsb_offset(fsb)?;
        let (agno, agbno) = self.geo.split(fsb)?;
        let daddr = self.geo.daddr(agno, agbno)?;
        let len = self.geo.block_size as usize;
        let uuid = self.geo.uuid;
        let capacity = self.bmbt_capacity();
        let b = self.bufs.read(offset, len, Kind::Bmbt)?;
        if be32(b, 0)? != BMA3
            || be16(b, 4)? != level
            || be64(b, 24)? != daddr
            || slice(b, 40, 16)? != uuid
            || be64(b, 56)? != ino
        {
            return Err(invalid("extent tree block", fsb));
        }
        if usize::from(be16(b, 6)?) > capacity {
            return Err(invalid("extent tree records", u64::from(be16(b, 6)?)));
        }
        Ok(b.to_vec())
    }

    /// The extents and tree blocks of a fork whose root is `fork`.
    pub(crate) fn read_bmbt(
        &mut self,
        ino: u64,
        _which: Which,
        fork: &[u8],
        count: u64,
    ) -> Result<Mapping> {
        let level = be16(fork, 0)?;
        let records = usize::from(be16(fork, 2)?);
        let max = fork.len().saturating_sub(4) / 16;
        if level == 0 || level > MAX_LEVEL || records == 0 || records > max {
            return Err(invalid("extent tree root", u64::from(level)));
        }
        let ptrs = 4usize.saturating_add(max.saturating_mul(8));
        let mut nodes = Vec::new();
        for i in 0..records {
            nodes.push(be64(fork, ptrs.saturating_add(i.saturating_mul(8)))?);
        }
        let mut upper = Vec::new();
        let mut level = level;
        // Level by level, so no walk can loop: each step goes one down.
        while level > 0 {
            level = level.saturating_sub(1);
            let mut next = Vec::new();
            let mut extents = Vec::new();
            for &fsb in &nodes {
                let block = self.bmbt_block(ino, fsb, level)?;
                let n = usize::from(be16(&block, 6)?);
                for i in 0..n {
                    if level == 0 {
                        let at = HDR.saturating_add(i.saturating_mul(16));
                        extents.push(decode(slice(&block, at, 16)?)?);
                    } else {
                        let at = HDR
                            .saturating_add(self.bmbt_capacity().saturating_mul(8))
                            .saturating_add(i.saturating_mul(8));
                        next.push(be64(&block, at)?);
                    }
                }
                if next.len().saturating_add(upper.len()) > MAX_TREE || extents.len() > MAX_EXTENTS
                {
                    return Err(limit("extent tree size", MAX_TREE as u64));
                }
            }
            if level == 0 {
                if extents.len() as u64 != count {
                    return Err(invalid("extent count", count));
                }
                check(&self.geo, &extents)?;
                let mut tree = nodes;
                tree.append(&mut upper);
                return Ok(Mapping { extents, tree });
            }
            // Keep the lower levels first.
            let mut above = nodes;
            above.append(&mut upper);
            upper = above;
            nodes = next;
        }
        Err(other("an extent tree without leaves"))
    }

    /// Frees the blocks of a fork's tree, for a fork that no longer needs one.
    pub(crate) fn drop_bmbt(&mut self, ino: u64, which: Which, m: &mut Mapping) -> Result<()> {
        for fsb in std::mem::take(&mut m.tree) {
            self.free_bmbt_block(ino, which, fsb)?;
        }
        Ok(())
    }

    fn free_bmbt_block(&mut self, ino: u64, which: Which, fsb: u64) -> Result<()> {
        let offset = self.fsb_offset(fsb)?;
        self.bufs.forget(offset);
        self.free(fsb, 1, ino, which.flags() | OFF_BMBT)
    }

    /// Builds the tree of a fork's extents, root into `root`.
    pub(crate) fn build_bmbt(
        &mut self,
        ino: u64,
        which: Which,
        m: &mut Mapping,
        root: &mut [u8],
    ) -> Result<()> {
        let capacity = self.bmbt_capacity();
        let root_max = root.len().saturating_sub(4) / 16;
        if root_max == 0 || capacity < 4 || m.extents.len() > MAX_EXTENTS {
            return Err(other("no room for an extent tree"));
        }
        // How many blocks each level needs.
        let mut counts = vec![m.extents.len().div_ceil(capacity).max(1)];
        while let Some(&top) = counts.last() {
            if top <= root_max {
                break;
            }
            counts.push(top.div_ceil(capacity));
        }
        let height = u16::try_from(counts.len()).map_err(|_| other("an extent tree too tall"))?;
        let needed = counts.iter().sum::<usize>();
        let mut have = std::mem::take(&mut m.tree);
        for fsb in have.split_off(needed.min(have.len())) {
            self.free_bmbt_block(ino, which, fsb)?;
        }
        let near = m.extents.first().map(|e| e.start);
        while have.len() < needed {
            let (fsb, _) = self.allocate(Request {
                hint: have.last().copied().or(near),
                min: 1,
                max: 1,
                owner: ino,
                offset: which.flags() | OFF_BMBT,
            })?;
            have.push(fsb);
        }
        // Keys and pointers of the level being listed; first the extents.
        let mut below: Vec<(u64, u64)> = Vec::new();
        let mut first = 0usize;
        let mut total = m.extents.len();
        for (level, &count) in counts.iter().enumerate() {
            let blocks = have
                .get(first..first.saturating_add(count))
                .ok_or_else(|| other("extent tree blocks missing"))?
                .to_vec();
            first = first.saturating_add(count);
            let mut listed = Vec::with_capacity(count);
            let mut at = 0usize;
            for (i, &fsb) in blocks.iter().enumerate() {
                // Spread evenly, so every block is at least half full.
                let left = count.saturating_sub(i);
                let n = total.saturating_sub(at).div_ceil(left.max(1));
                let (agno, agbno) = self.geo.split(fsb)?;
                let daddr = self.geo.daddr(agno, agbno)?;
                let lsn = self.ag(agno)?.agf_lsn()?;
                let mut b = vec![0u8; self.geo.block_size as usize];
                put32(&mut b, 0, BMA3)?;
                put16(&mut b, 4, u16::try_from(level).unwrap_or(0))?;
                put16(
                    &mut b,
                    6,
                    u16::try_from(n).map_err(|_| other("too many records"))?,
                )?;
                let left_sib = i.checked_sub(1).and_then(|j| blocks.get(j)).copied();
                put64(&mut b, 8, left_sib.unwrap_or(NULL))?;
                put64(
                    &mut b,
                    16,
                    blocks.get(i.saturating_add(1)).copied().unwrap_or(NULL),
                )?;
                put64(&mut b, 24, daddr)?;
                put64(&mut b, 32, lsn)?;
                let uuid = self.geo.uuid;
                b.get_mut(40..56)
                    .ok_or_else(|| other("a short block"))?
                    .copy_from_slice(&uuid);
                put64(&mut b, 56, ino)?;
                let mut key = 0;
                for j in 0..n {
                    let index = at.saturating_add(j);
                    if level == 0 {
                        let e = m
                            .extents
                            .get(index)
                            .ok_or_else(|| other("an extent missing"))?;
                        let spot = HDR.saturating_add(j.saturating_mul(16));
                        let piece = b
                            .get_mut(spot..spot.saturating_add(16))
                            .ok_or_else(|| other("a short block"))?;
                        encode(e, piece)?;
                        if j == 0 {
                            key = e.off;
                        }
                    } else {
                        let &(k, p) = below.get(index).ok_or_else(|| other("an entry missing"))?;
                        put64(&mut b, HDR.saturating_add(j.saturating_mul(8)), k)?;
                        let spot = HDR
                            .saturating_add(capacity.saturating_mul(8))
                            .saturating_add(j.saturating_mul(8));
                        put64(&mut b, spot, p)?;
                        if j == 0 {
                            key = k;
                        }
                    }
                }
                at = at.saturating_add(n);
                listed.push((key, fsb));
                let offset = self.fsb_offset(fsb)?;
                self.bufs.create(offset, Kind::Bmbt, b);
            }
            below = listed;
            total = below.len();
        }
        m.tree = have;
        root.fill(0);
        put16(root, 0, height)?;
        put16(
            root,
            2,
            u16::try_from(below.len()).map_err(|_| other("root too full"))?,
        )?;
        let ptrs = 4usize.saturating_add(root_max.saturating_mul(8));
        for (i, &(key, fsb)) in below.iter().enumerate() {
            put64(root, 4usize.saturating_add(i.saturating_mul(8)), key)?;
            put64(root, ptrs.saturating_add(i.saturating_mul(8)), fsb)?;
        }
        Ok(())
    }
}
