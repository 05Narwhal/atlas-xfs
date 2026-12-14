// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One allocation group as the writer sees it: its free space header (AGF),
//! free list (AGFL) and inode header (AGI), and the places its blocks are.
//!
//! The header fields are read from and written into the sector buffers, so
//! nothing is cached that could fall behind them.

use atlas_fs_core::error::Result;

use super::buf::{Buffers, Kind};
use super::busy::Busy;
use super::geo::Geo;
use super::shapes::Tree;
use super::{put32, put64};
use crate::bytes::{be32, be64, slice};
use crate::{invalid, other, out_of_range};

const AGF_MAGIC: u32 = 0x5841_4746; // "XAGF"
const AGI_MAGIC: u32 = 0x5841_4749; // "XAGI"
const AGFL_MAGIC: u32 = 0x5841_464C; // "XAFL"

/// AGF fields.
pub(crate) mod agf {
    pub const SEQNO: usize = 8;
    pub const LENGTH: usize = 12;
    pub const BNO_ROOT: usize = 16;
    pub const CNT_ROOT: usize = 20;
    pub const RMAP_ROOT: usize = 24;
    pub const BNO_LEVEL: usize = 28;
    pub const CNT_LEVEL: usize = 32;
    pub const RMAP_LEVEL: usize = 36;
    pub const FLFIRST: usize = 40;
    pub const FLLAST: usize = 44;
    pub const FLCOUNT: usize = 48;
    pub const FREEBLKS: usize = 52;
    pub const LONGEST: usize = 56;
    pub const BTREEBLKS: usize = 60;
    pub const UUID: usize = 64;
    pub const RMAP_BLOCKS: usize = 80;
    pub const REFC_BLOCKS: usize = 84;
    pub const REFC_ROOT: usize = 88;
    pub const REFC_LEVEL: usize = 92;
    pub const LSN: usize = 208;
}

/// AGI fields.
pub(crate) mod agi {
    pub const SEQNO: usize = 8;
    pub const LENGTH: usize = 12;
    pub const COUNT: usize = 16;
    pub const ROOT: usize = 20;
    pub const LEVEL: usize = 24;
    pub const FREECOUNT: usize = 28;
    pub const UUID: usize = 296;
    pub const FREE_ROOT: usize = 328;
    pub const FREE_LEVEL: usize = 332;
    pub const NEWINO: usize = 32;
    pub const IBLOCKS: usize = 336;
    pub const FBLOCKS: usize = 340;
}

/// AGFL header: magic, sequence, UUID, LSN, CRC; then the block numbers.
const AGFL_SEQNO: usize = 4;
const AGFL_UUID: usize = 8;
pub(crate) const AGFL_HDR: usize = 36;

/// The deepest space B+tree the format can need for 2^31 blocks.
pub(crate) const MAX_LEVELS: u32 = 9;

/// The sector of the AG each header is in.
const AGF_SECTOR: u64 = 1;
const AGI_SECTOR: u64 = 2;
const AGFL_SECTOR: u64 = 3;

/// One AG of a volume, inside a transaction.
pub(crate) struct Ag<'a> {
    pub geo: &'a Geo,
    pub bufs: &'a mut Buffers,
    /// Blocks freed in this transaction that data must not reuse.
    pub busy: &'a mut Busy,
    pub agno: u32,
    /// Blocks in this AG (the last may be short).
    pub len: u32,
}

impl<'a> Ag<'a> {
    /// Opens AG `agno` and checks its headers.
    pub fn open(
        geo: &'a Geo,
        bufs: &'a mut Buffers,
        busy: &'a mut Busy,
        agno: u32,
    ) -> Result<Self> {
        let len = geo.ag_len(agno)?;
        let mut ag = Self {
            geo,
            bufs,
            busy,
            agno,
            len,
        };
        ag.check_agf()?;
        Ag::check_agfl(&mut ag)?;
        Ok(ag)
    }

    /// Byte offset of block `agbno` of this AG.
    pub fn block_offset(&self, agbno: u32) -> Result<u64> {
        if agbno >= self.len {
            return Err(out_of_range(
                "block in AG",
                u64::from(agbno),
                "AG blocks",
                u64::from(self.len),
            ));
        }
        self.geo.offset(self.agno, agbno)
    }

    /// A block number a tree or the free list may point at: inside the AG
    /// and past the headers.
    pub fn check_block(&self, agbno: u32) -> Result<()> {
        if agbno < self.geo.header_blocks || agbno >= self.len {
            return Err(out_of_range(
                "block pointer",
                u64::from(agbno),
                "AG blocks",
                u64::from(self.len),
            ));
        }
        Ok(())
    }

    fn sector_offset(&self, sector: u64) -> Result<u64> {
        let base = self.geo.offset(self.agno, 0)?;
        sector
            .checked_mul(u64::from(self.geo.sect_size))
            .and_then(|s| base.checked_add(s))
            .ok_or_else(|| other("an AG header past the end of the volume"))
    }

    fn sector_len(&self) -> usize {
        self.geo.sect_size as usize
    }

    fn header(&mut self, sector: u64, kind: Kind) -> Result<&[u8]> {
        let at = self.sector_offset(sector)?;
        let len = self.sector_len();
        self.bufs.read(at, len, kind)
    }

    fn header_mut(&mut self, sector: u64, kind: Kind) -> Result<&mut [u8]> {
        let at = self.sector_offset(sector)?;
        let len = self.sector_len();
        self.bufs.change(at, len, kind)
    }

    /// The AGI sector, checked.
    pub fn agi_sector(&mut self) -> Result<&[u8]> {
        let (agno, len, uuid) = (self.agno, self.len, self.geo.uuid);
        let b = self.header(AGI_SECTOR, Kind::Agi)?;
        check_magic(b, AGI_MAGIC, agno, agi::SEQNO, agi::UUID, &uuid)?;
        if be32(b, agi::LENGTH)? != len {
            return Err(invalid("agi_length", u64::from(be32(b, agi::LENGTH)?)));
        }
        Ok(b)
    }

    pub fn agi_u32(&mut self, field: usize) -> Result<u32> {
        be32(self.agi_sector()?, field)
    }

    pub fn set_agi_u32(&mut self, field: usize, value: u32) -> Result<()> {
        self.agi_sector()?;
        put32(self.header_mut(AGI_SECTOR, Kind::Agi)?, field, value)
    }

    pub fn add_agi_u32(&mut self, field: usize, delta: i64) -> Result<()> {
        let old = self.agi_u32(field)?;
        let new = i64::from(old)
            .checked_add(delta)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| invalid("AGI counter", u64::from(old)))?;
        self.set_agi_u32(field, new)
    }

    pub fn agf_u32(&mut self, field: usize) -> Result<u32> {
        let b = self.header(AGF_SECTOR, Kind::Agf)?;
        be32(b, field)
    }

    pub fn set_agf_u32(&mut self, field: usize, value: u32) -> Result<()> {
        let b = self.header_mut(AGF_SECTOR, Kind::Agf)?;
        put32(b, field, value)
    }

    pub fn add_agf_u32(&mut self, field: usize, delta: i64) -> Result<()> {
        let old = self.agf_u32(field)?;
        let new = i64::from(old)
            .checked_add(delta)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| invalid("AGF counter", u64::from(old)))?;
        self.set_agf_u32(field, new)
    }

    /// The log sequence number the AGF carries.
    pub fn agf_lsn(&mut self) -> Result<u64> {
        let b = self.header(AGF_SECTOR, Kind::Agf)?;
        be64(b, agf::LSN)
    }

    fn check_agf(&mut self) -> Result<()> {
        let (agno, len, uuid) = (self.agno, self.len, self.geo.uuid);
        let (rmap, reflink, slots) = (self.geo.rmap, self.geo.reflink, self.geo.agfl_slots);
        let b = self.header(AGF_SECTOR, Kind::Agf)?;
        check_magic(b, AGF_MAGIC, agno, agf::SEQNO, agf::UUID, &uuid)?;
        if be32(b, agf::LENGTH)? != len {
            return Err(invalid("agf_length", u64::from(be32(b, agf::LENGTH)?)));
        }
        let mut trees = vec![
            (agf::BNO_ROOT, agf::BNO_LEVEL),
            (agf::CNT_ROOT, agf::CNT_LEVEL),
        ];
        if rmap {
            trees.push((agf::RMAP_ROOT, agf::RMAP_LEVEL));
        }
        if reflink {
            trees.push((agf::REFC_ROOT, agf::REFC_LEVEL));
        }
        for (root_at, level_at) in trees {
            let root = be32(b, root_at)?;
            let level = be32(b, level_at)?;
            if root >= len || root == 0 {
                return Err(invalid("AGF tree root", u64::from(root)));
            }
            if level == 0 || level > MAX_LEVELS {
                return Err(invalid("AGF tree level", u64::from(level)));
            }
        }
        let first = be32(b, agf::FLFIRST)?;
        let last = be32(b, agf::FLLAST)?;
        let count = be32(b, agf::FLCOUNT)?;
        if first >= slots || last >= slots || count > slots {
            return Err(invalid("agf_flcount", u64::from(count)));
        }
        // The list runs from first to last and may wrap past the last slot.
        let active = if count == 0 {
            0
        } else if last >= first {
            last.saturating_sub(first).saturating_add(1)
        } else {
            slots
                .saturating_sub(first)
                .saturating_add(last)
                .saturating_add(1)
        };
        if active != count {
            return Err(invalid("agf_flcount", u64::from(count)));
        }
        if be32(b, agf::FREEBLKS)? > len || be32(b, agf::LONGEST)? > len {
            return Err(invalid("agf_freeblks", u64::from(be32(b, agf::FREEBLKS)?)));
        }
        Ok(())
    }

    fn check_agfl(&mut self) -> Result<()> {
        let (agno, uuid) = (self.agno, self.geo.uuid);
        let b = self.header(AGFL_SECTOR, Kind::Agfl)?;
        check_magic(b, AGFL_MAGIC, agno, AGFL_SEQNO, AGFL_UUID, &uuid)
    }

    fn slot_offset(&self, slot: u32) -> Result<usize> {
        (slot as usize)
            .checked_mul(4)
            .and_then(|v| v.checked_add(AGFL_HDR))
            .ok_or_else(|| invalid("free list slot", u64::from(slot)))
    }

    /// The blocks on the free list, first to last.
    pub fn agfl_blocks(&mut self) -> Result<Vec<u32>> {
        let first = self.agf_u32(agf::FLFIRST)?;
        let count = self.agf_u32(agf::FLCOUNT)?;
        let slots = self.geo.agfl_slots;
        let mut out = Vec::new();
        for i in 0..count {
            let slot = first
                .checked_add(i)
                .and_then(|v| v.checked_rem(slots))
                .ok_or_else(|| invalid("free list slot", u64::from(i)))?;
            let at = self.slot_offset(slot)?;
            let block = be32(self.header(AGFL_SECTOR, Kind::Agfl)?, at)?;
            self.check_block(block)?;
            out.push(block);
        }
        Ok(out)
    }

    /// Takes the first block off the free list.
    pub fn agfl_take(&mut self) -> Result<u32> {
        let first = self.agf_u32(agf::FLFIRST)?;
        let count = self.agf_u32(agf::FLCOUNT)?;
        let Some(left) = count.checked_sub(1) else {
            return Err(atlas_fs_core::error::Error::NoSpace {
                needed: 1,
                free: 0,
                what: "free list empty",
            });
        };
        let at = self.slot_offset(first)?;
        let block = be32(self.header(AGFL_SECTOR, Kind::Agfl)?, at)?;
        self.check_block(block)?;
        let next = first
            .checked_add(1)
            .and_then(|v| v.checked_rem(self.geo.agfl_slots))
            .ok_or_else(|| invalid("agf_flfirst", u64::from(first)))?;
        self.set_agf_u32(agf::FLFIRST, next)?;
        self.set_agf_u32(agf::FLCOUNT, left)?;
        Ok(block)
    }

    /// Puts a block at the end of the free list.
    pub fn agfl_put(&mut self, block: u32) -> Result<()> {
        self.check_block(block)?;
        let last = self.agf_u32(agf::FLLAST)?;
        let count = self.agf_u32(agf::FLCOUNT)?;
        let slots = self.geo.agfl_slots;
        if count >= slots {
            return Err(other("the free list is full"));
        }
        let next = last
            .checked_add(1)
            .and_then(|v| v.checked_rem(slots))
            .ok_or_else(|| invalid("agf_fllast", u64::from(last)))?;
        let at = self.slot_offset(next)?;
        put32(self.header_mut(AGFL_SECTOR, Kind::Agfl)?, at, block)?;
        self.set_agf_u32(agf::FLLAST, next)?;
        let more = count.saturating_add(1);
        self.set_agf_u32(agf::FLCOUNT, more)
    }

    /// Where the root and the height of `tree` are recorded in the AGF.
    fn root_fields(tree: Tree) -> (usize, usize) {
        match tree {
            Tree::Bno => (agf::BNO_ROOT, agf::BNO_LEVEL),
            Tree::Cnt => (agf::CNT_ROOT, agf::CNT_LEVEL),
            Tree::Rmap => (agf::RMAP_ROOT, agf::RMAP_LEVEL),
            Tree::Refc => (agf::REFC_ROOT, agf::REFC_LEVEL),
            Tree::Ino => (agi::ROOT, agi::LEVEL),
            Tree::Fino => (agi::FREE_ROOT, agi::FREE_LEVEL),
        }
    }

    /// The root block and height of `tree`.
    pub fn root(&mut self, tree: Tree) -> Result<(u32, u32)> {
        if (tree == Tree::Rmap && !self.geo.rmap)
            || (tree == Tree::Refc && !self.geo.reflink)
            || (tree == Tree::Fino && !self.geo.finobt)
        {
            return Err(other("the volume has no such tree"));
        }
        let (root_at, level_at) = Self::root_fields(tree);
        let (root, level) = if matches!(tree, Tree::Ino | Tree::Fino) {
            (self.agi_u32(root_at)?, self.agi_u32(level_at)?)
        } else {
            (self.agf_u32(root_at)?, self.agf_u32(level_at)?)
        };
        self.check_block(root)?;
        if level == 0 || level > MAX_LEVELS {
            return Err(invalid("AGF tree level", u64::from(level)));
        }
        Ok((root, level))
    }

    pub fn set_root(&mut self, tree: Tree, root: u32, level: u32) -> Result<()> {
        if level == 0 || level > MAX_LEVELS {
            return Err(atlas_fs_core::error::Error::NoSpace {
                needed: u64::from(level),
                free: u64::from(MAX_LEVELS),
                what: "B+tree too tall",
            });
        }
        let (root_at, level_at) = Self::root_fields(tree);
        if matches!(tree, Tree::Ino | Tree::Fino) {
            self.set_agi_u32(root_at, root)?;
            return self.set_agi_u32(level_at, level);
        }
        self.set_agf_u32(root_at, root)?;
        self.set_agf_u32(level_at, level)
    }

    /// The metadata UUID, owner and position a new block of this AG carries,
    /// written into the 56 byte header of a space B+tree block.
    pub fn stamp_btree_header(&mut self, agbno: u32, block: &mut [u8]) -> Result<()> {
        let daddr = self.geo.daddr(self.agno, agbno)?;
        // No log record is written for it yet, so it carries a number the
        // volume already used, never one ahead of the log.
        let lsn = self.agf_lsn()?;
        put64(block, 16, daddr)?;
        put64(block, 24, lsn)?;
        block
            .get_mut(32..48)
            .ok_or_else(|| other("a block shorter than its header"))?
            .copy_from_slice(&self.geo.uuid);
        put32(block, 48, self.agno)
    }
}

fn check_magic(
    b: &[u8],
    magic: u32,
    agno: u32,
    seq_at: usize,
    uuid_at: usize,
    uuid: &[u8; 16],
) -> Result<()> {
    if be32(b, 0)? != magic {
        return Err(invalid("AG header magic", u64::from(be32(b, 0)?)));
    }
    if be32(b, seq_at)? != agno {
        return Err(invalid("AG header sequence", u64::from(be32(b, seq_at)?)));
    }
    if slice(b, uuid_at, 16)? != uuid {
        return Err(other("an AG header of another volume"));
    }
    Ok(())
}
