// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Inode allocation: the inode B+tree of each AG, the free inode B+tree, and
//! new inode chunks, whole or sparse (half).
//!
//! A chunk, once made, stays: its inodes are handed out again when free.

use atlas_fs_core::error::{Error, Result};

use super::ag::{Ag, agi};
use super::buf::Kind;
use super::inode;
use super::shapes::{Key, OWN_INODES, Shape, Tree};
use super::space::{Space, reserve};
use super::{put32, put64};
use crate::bytes::{be32, be64, u8_at};
use crate::{invalid, other};

/// Inodes an inode record covers.
pub(crate) const CHUNK: u32 = 64;
/// Inodes one bit of a record's hole mask covers.
const PER_HOLE_BIT: u32 = 4;
/// Records looked at in an AG without a free inode tree.
const SCAN_LIMIT: u32 = 1 << 20;

/// One inode record: a chunk of up to 64 inodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Chunk {
    /// The first inode's number inside the AG.
    pub start: u32,
    /// Each bit set: four inodes that do not exist (sparse chunks).
    pub holes: u16,
    /// Inodes that exist.
    pub count: u8,
    pub free_count: u8,
    /// Each bit set: a free inode. Bits of holes are set too.
    pub free: u64,
    /// The record has the sparse layout (hole mask and count).
    pub sparse: bool,
}

impl Chunk {
    /// The bits of inodes that do not exist.
    pub fn hole_bits(&self) -> u64 {
        let mut bits = 0u64;
        for i in 0..16u32 {
            if self.holes & (1u16.checked_shl(i).unwrap_or(0)) != 0 {
                bits |= 0xFu64
                    .checked_shl(i.saturating_mul(PER_HOLE_BIT))
                    .unwrap_or(0);
            }
        }
        bits
    }

    /// The first free inode that exists, as an offset into the chunk.
    pub fn first_free(&self) -> Option<u32> {
        let usable = self.free & !self.hole_bits();
        (usable != 0).then(|| usable.trailing_zeros())
    }

    fn checked(self) -> Result<Self> {
        let existing = !self.hole_bits();
        let free = (self.free & existing).count_ones();
        if u32::from(self.count) != existing.count_ones()
            || u32::from(self.free_count) != free
            || self.free_count > self.count
        {
            return Err(invalid("inode record counts", u64::from(self.start)));
        }
        Ok(self)
    }
}

fn read_chunk(b: &[u8]) -> Result<Chunk> {
    let start = be32(b, 0)?;
    let word = be32(b, 4)?;
    let free = be64(b, 8)?;
    let holes = u16::try_from(word >> 16).unwrap_or(0);
    let count = u8_at(b, 6)?;
    // The old layout holds a 32 bit free count there: its third byte is 0.
    let sparse = count != 0 || holes != 0;
    Chunk {
        start,
        holes,
        count: if sparse { count } else { 64 },
        free_count: u8_at(b, 7)?,
        free,
        sparse,
    }
    .checked()
}

fn write_chunk(r: &Chunk, b: &mut [u8]) -> Result<()> {
    put32(b, 0, r.start)?;
    let word = if r.sparse {
        (u32::from(r.holes) << 16) | (u32::from(r.count) << 8) | u32::from(r.free_count)
    } else {
        u32::from(r.free_count)
    };
    put32(b, 4, word)?;
    put64(b, 8, r.free)
}

macro_rules! inode_tree {
    ($name:ident, $magic:expr, $tree:expr) => {
        pub(crate) struct $name;

        impl Shape for $name {
            const MAGIC: u32 = $magic;
            const TREE: Tree = $tree;
            const REC_LEN: usize = 16;
            const KEY_LEN: usize = 4;
            const OVERLAP: bool = false;
            type Rec = Chunk;

            fn read_rec(b: &[u8]) -> Result<Chunk> {
                read_chunk(b)
            }
            fn write_rec(r: &Chunk, b: &mut [u8]) -> Result<()> {
                write_chunk(r, b)
            }
            fn key(r: &Chunk) -> Key {
                [u64::from(r.start), 0, 0]
            }
            fn read_key(b: &[u8]) -> Result<Key> {
                Ok([u64::from(be32(b, 0)?), 0, 0])
            }
            fn write_key(k: &Key, b: &mut [u8]) -> Result<()> {
                let v = u32::try_from(k[0]).map_err(|_| other("an inode key too large"))?;
                put32(b, 0, v)
            }
            fn blocks(r: &Chunk) -> (u32, u32) {
                (r.start, CHUNK)
            }
            /// Inode numbers, not blocks: [`Ag::inode_block`] bounds them.
            fn check(r: &Chunk, _ag_len: u32) -> Result<()> {
                r.checked().map(|_| ())
            }
        }
    };
}

inode_tree!(Inobt, 0x4941_4233, Tree::Ino); // "IAB3"
inode_tree!(Finobt, 0x4649_4233, Tree::Fino); // "FIB3"

impl Ag<'_> {
    /// The record of the chunk that holds AG inode `agino`.
    pub fn chunk_of(&mut self, agino: u32) -> Result<Option<Chunk>> {
        let found = self.lookup_le::<Inobt>([u64::from(agino), 0, 0])?;
        Ok(found.filter(|c| agino.checked_sub(c.start).is_some_and(|d| d < CHUNK)))
    }

    fn replace_chunk(&mut self, old: &Chunk, new: Chunk) -> Result<()> {
        self.delete::<Inobt>(Inobt::key(old))?;
        self.insert::<Inobt>(new)?;
        if self.geo.finobt {
            if old.free_count > 0 {
                self.delete::<Finobt>(Finobt::key(old))?;
            }
            if new.free_count > 0 {
                self.insert::<Finobt>(new)?;
            }
        }
        Ok(())
    }

    /// A chunk with a free inode, at or after `near` when one is.
    fn chunk_with_room(&mut self, near: u32) -> Result<Option<Chunk>> {
        if self.agi_u32(agi::FREECOUNT)? == 0 {
            return Ok(None);
        }
        let at = [u64::from(near), 0, 0];
        if self.geo.finobt {
            return match self.lookup_ge::<Finobt>(at)? {
                Some(c) => Ok(Some(c)),
                None => self.lookup_le::<Finobt>(at),
            };
        }
        // The newest chunk first: it is the likeliest to have room.
        let newest = self.agi_u32(agi::NEWINO)?;
        if let Some(c) = self.chunk_of(newest)?.filter(|c| c.free_count > 0) {
            return Ok(Some(c));
        }
        let mut next = self.lookup_ge::<Inobt>([0, 0, 0])?;
        for _ in 0..SCAN_LIMIT {
            match next {
                Some(c) if c.free_count > 0 => return Ok(Some(c)),
                Some(c) => next = self.lookup_gt::<Inobt>(Inobt::key(&c))?,
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Hands out a free inode of the chunks there are. Returns its number in
    /// the AG.
    fn take_free_inode(&mut self, near: u32) -> Result<Option<u32>> {
        let Some(chunk) = self.chunk_with_room(near)? else {
            return Ok(None);
        };
        let offset = chunk
            .first_free()
            .ok_or_else(|| invalid("inode record without a free inode", u64::from(chunk.start)))?;
        let mut new = chunk;
        new.free &= !(1u64.checked_shl(offset).unwrap_or(0));
        new.free_count = chunk.free_count.saturating_sub(1);
        self.replace_chunk(&chunk, new)?;
        self.add_agi_u32(agi::FREECOUNT, -1)?;
        Ok(chunk.start.checked_add(offset))
    }

    /// Makes a new chunk of free inodes: a whole one, or a half where the
    /// volume has sparse inodes and no whole run is free. `false` when this
    /// AG has no room.
    fn new_chunk(&mut self) -> Result<bool> {
        let blocks = (CHUNK >> u32::from(self.geo.inop_log)).max(1);
        let align = self.geo.ino_align.max(blocks);
        let spare = self
            .agf_u32(super::ag::agf::FREEBLKS)?
            .saturating_sub(reserve(self.len, false));
        let mut got = None;
        if spare >= blocks {
            got = self
                .alloc_aligned(blocks, align, OWN_INODES)?
                .map(|start| (start, blocks));
        }
        let half = blocks / 2;
        if got.is_none() && self.geo.sparse && spare >= half && half >= self.geo.spino_align.max(1)
        {
            // The low half of an aligned chunk place, where no chunk is yet.
            got = self
                .alloc_aligned(half, align, OWN_INODES)?
                .map(|start| (start, half));
        }
        let Some((block, len)) = got else {
            return Ok(false);
        };
        let first = block
            .checked_shl(u32::from(self.geo.inop_log))
            .ok_or_else(|| invalid("inode chunk block", u64::from(block)))?;
        let inodes = len.saturating_mul(1u32 << self.geo.inop_log.min(16));
        let made = u8::try_from(inodes.min(CHUNK)).unwrap_or(64);
        for i in 0..len {
            self.init_inode_block(block.saturating_add(i))?;
        }
        match self.chunk_of(first)? {
            // The other half of a sparse chunk is there already.
            Some(old) => {
                if old.start != first || u32::from(old.count).saturating_add(inodes) > CHUNK {
                    return Err(invalid("overlapping inode chunk", u64::from(first)));
                }
                let mut new = old;
                new.holes = 0;
                new.count = old.count.saturating_add(made);
                new.free_count = old.free_count.saturating_add(made);
                new.checked()?;
                self.replace_chunk(&old, new)?;
            }
            None => {
                let missing = CHUNK.saturating_sub(inodes) / PER_HOLE_BIT;
                let holes = if missing == 0 {
                    0
                } else {
                    // The upper half is the one that is not there.
                    0xFF00
                };
                let new = Chunk {
                    start: first,
                    holes,
                    count: made,
                    free_count: made,
                    free: u64::MAX,
                    sparse: self.geo.sparse,
                }
                .checked()?;
                self.insert::<Inobt>(new)?;
                if self.geo.finobt {
                    self.insert::<Finobt>(new)?;
                }
            }
        }
        self.add_agi_u32(agi::COUNT, i64::from(made))?;
        self.add_agi_u32(agi::FREECOUNT, i64::from(made))?;
        self.set_agi_u32(agi::NEWINO, first)?;
        Ok(true)
    }

    /// Writes empty inodes into a new block of a chunk.
    fn init_inode_block(&mut self, agbno: u32) -> Result<()> {
        let offset = self.block_offset(agbno)?;
        let mut data = vec![0u8; self.geo.block_size as usize];
        let per = 1u32.checked_shl(u32::from(self.geo.inop_log)).unwrap_or(0);
        let lsn = self.agf_lsn()?;
        for i in 0..per {
            let agino = agbno
                .checked_shl(u32::from(self.geo.inop_log))
                .and_then(|v| v.checked_add(i))
                .ok_or_else(|| invalid("inode number", u64::from(agbno)))?;
            let ino = self.geo.ino(self.agno, agino);
            let at = (i as usize).saturating_mul(self.geo.inode_size as usize);
            let end = at.saturating_add(self.geo.inode_size as usize);
            let piece = data
                .get_mut(at..end)
                .ok_or_else(|| other("an inode outside its block"))?;
            inode::empty(self.geo, ino, lsn, piece)?;
        }
        let kind = Kind::Inodes(
            u16::try_from(self.geo.inode_size).map_err(|_| other("inodes too large"))?,
        );
        self.bufs.create(offset, kind, data);
        Ok(())
    }
}

impl Space {
    /// Allocates an inode, in AG `near_ag` when it can. Its contents are
    /// still those of a free inode: write it before committing.
    pub fn alloc_inode(&mut self, near_ag: u32, near_ino: u32) -> Result<u64> {
        let count = self.geo.ag_count;
        let order = |i: u32| {
            near_ag
                .checked_add(i)
                .and_then(|v| v.checked_rem(count))
                .ok_or_else(|| other("no AG"))
        };
        // A free inode of any AG before a new chunk: looking for room for a
        // chunk in a fragmented AG costs far more than the nearness is worth.
        for i in 0..count {
            let agno = order(i)?;
            let near = if i == 0 { near_ino } else { 0 };
            let mut ag = self.ag(agno)?;
            if let Some(agino) = ag.take_free_inode(near)? {
                return Ok(ag.geo.ino(agno, agino));
            }
        }
        for i in 0..count {
            let agno = order(i)?;
            let mut ag = self.ag(agno)?;
            if ag.new_chunk()? {
                let agino = ag
                    .take_free_inode(0)?
                    .ok_or_else(|| other("a new inode chunk without a free inode"))?;
                return Ok(ag.geo.ino(agno, agino));
            }
        }
        Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "no room for an inode",
        })
    }

    /// Marks inode `ino` free. The caller has written it empty.
    pub fn free_inode(&mut self, ino: u64) -> Result<()> {
        let (agno, agino) = self.geo.split_ino(ino)?;
        let mut ag = self.ag(agno)?;
        let chunk = ag
            .chunk_of(agino)?
            .ok_or_else(|| invalid("inode number", ino))?;
        let offset = agino.saturating_sub(chunk.start);
        let bit = 1u64.checked_shl(offset).unwrap_or(0);
        if chunk.free & bit != 0 || chunk.hole_bits() & bit != 0 {
            return Err(invalid("free of a free inode", ino));
        }
        let mut new = chunk;
        new.free |= bit;
        new.free_count = chunk.free_count.saturating_add(1);
        ag.replace_chunk(&chunk, new)?;
        ag.add_agi_u32(agi::FREECOUNT, 1)
    }

    /// Whether inode `ino` is allocated.
    pub fn inode_used(&mut self, ino: u64) -> Result<bool> {
        let (agno, agino) = self.geo.split_ino(ino)?;
        let Some(chunk) = self.ag(agno)?.chunk_of(agino)? else {
            return Ok(false);
        };
        let bit = 1u64
            .checked_shl(agino.saturating_sub(chunk.start))
            .unwrap_or(0);
        Ok(chunk.free & bit == 0)
    }
}
