// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The records and keys of the four per-AG space B+trees: free space by
//! block and by size, the reverse mapping and the reference counts.

use atlas_fs_core::error::Result;

use super::put32;
use super::put64;
use crate::bytes::{be32, be64};
use crate::{invalid, other, out_of_range};

/// A key as the three numbers a tree compares, most significant first.
pub(crate) type Key = [u64; 3];

/// Above every key.
pub(crate) const KEY_MAX: Key = [u64::MAX; 3];

/// Which tree of an AG: where its root is recorded and where its blocks come
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tree {
    /// Free space by block number.
    Bno,
    /// Free space by size.
    Cnt,
    /// What owns each used block.
    Rmap,
    /// How many files share a block.
    Refc,
    /// The inode chunks.
    Ino,
    /// The inode chunks with a free inode.
    Fino,
}

/// One kind of tree.
pub(crate) trait Shape {
    /// The block magic of version 5.
    const MAGIC: u32;
    const TREE: Tree;
    const REC_LEN: usize;
    const KEY_LEN: usize;
    /// Records may cover the same blocks, so nodes hold a highest key too.
    const OVERLAP: bool;
    type Rec: Copy + std::fmt::Debug + PartialEq;

    fn read_rec(b: &[u8]) -> Result<Self::Rec>;
    fn write_rec(r: &Self::Rec, b: &mut [u8]) -> Result<()>;
    fn key(r: &Self::Rec) -> Key;
    /// The highest key a record covers (only read where `OVERLAP`).
    fn high(r: &Self::Rec) -> Key {
        Self::key(r)
    }
    fn read_key(b: &[u8]) -> Result<Key>;
    fn write_key(k: &Key, b: &mut [u8]) -> Result<()>;
    /// The blocks the record covers, as (first, count), for range checks.
    fn blocks(r: &Self::Rec) -> (u32, u32);

    /// A record must cover at least one block, all inside the AG.
    fn check(r: &Self::Rec, ag_len: u32) -> Result<()> {
        let (start, count) = Self::blocks(r);
        if count == 0 {
            return Err(invalid("record block count", 0));
        }
        match start.checked_add(count) {
            Some(end) if end <= ag_len => Ok(()),
            _ => Err(out_of_range(
                "record block",
                u64::from(start),
                "AG blocks",
                u64::from(ag_len),
            )),
        }
    }
}

fn narrow(v: u64) -> Result<u32> {
    u32::try_from(v).map_err(|_| other("a key number does not fit its field"))
}

/// A run of free blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Free {
    pub start: u32,
    pub count: u32,
}

impl Free {
    /// One past the last block. Saturates: records are range checked when
    /// they are read.
    pub fn end(&self) -> u32 {
        self.start.saturating_add(self.count)
    }
}

fn read_free(b: &[u8]) -> Result<Free> {
    Ok(Free {
        start: be32(b, 0)?,
        count: be32(b, 4)?,
    })
}

fn write_free(r: &Free, b: &mut [u8]) -> Result<()> {
    put32(b, 0, r.start)?;
    put32(b, 4, r.count)
}

/// Free space ordered by block number.
pub(crate) struct Bno;

impl Shape for Bno {
    const MAGIC: u32 = 0x4142_3342; // "AB3B"
    const TREE: Tree = Tree::Bno;
    const REC_LEN: usize = 8;
    const KEY_LEN: usize = 8;
    const OVERLAP: bool = false;
    type Rec = Free;

    fn read_rec(b: &[u8]) -> Result<Free> {
        read_free(b)
    }
    fn write_rec(r: &Free, b: &mut [u8]) -> Result<()> {
        write_free(r, b)
    }
    fn key(r: &Free) -> Key {
        [u64::from(r.start), u64::from(r.count), 0]
    }
    fn read_key(b: &[u8]) -> Result<Key> {
        read_free(b).map(|r| Self::key(&r))
    }
    fn write_key(k: &Key, b: &mut [u8]) -> Result<()> {
        put32(b, 0, narrow(k[0])?)?;
        put32(b, 4, narrow(k[1])?)
    }
    fn blocks(r: &Free) -> (u32, u32) {
        (r.start, r.count)
    }
}

/// Free space ordered by size, then block number.
pub(crate) struct Cnt;

impl Shape for Cnt {
    const MAGIC: u32 = 0x4142_3343; // "AB3C"
    const TREE: Tree = Tree::Cnt;
    const REC_LEN: usize = 8;
    const KEY_LEN: usize = 8;
    const OVERLAP: bool = false;
    type Rec = Free;

    fn read_rec(b: &[u8]) -> Result<Free> {
        read_free(b)
    }
    fn write_rec(r: &Free, b: &mut [u8]) -> Result<()> {
        write_free(r, b)
    }
    fn key(r: &Free) -> Key {
        [u64::from(r.count), u64::from(r.start), 0]
    }
    fn read_key(b: &[u8]) -> Result<Key> {
        read_free(b).map(|r| Self::key(&r))
    }
    fn write_key(k: &Key, b: &mut [u8]) -> Result<()> {
        put32(b, 0, narrow(k[1])?)?;
        put32(b, 4, narrow(k[0])?)
    }
    fn blocks(r: &Free) -> (u32, u32) {
        (r.start, r.count)
    }
}

/// Flags in the top bits of a reverse mapping's file offset.
pub(crate) const OFF_ATTR: u64 = 1 << 63;
pub(crate) const OFF_BMBT: u64 = 1 << 62;
pub(crate) const OFF_UNWRITTEN: u64 = 1 << 61;
pub(crate) const OFF_FLAGS: u64 = OFF_ATTR | OFF_BMBT | OFF_UNWRITTEN;
/// The file block number below the flags (54 bits in the format).
pub(crate) const OFF_MASK: u64 = (1 << 54) - 1;

/// Owners that are not inodes (negative numbers on disk).
pub(crate) const OWN_FS: u64 = u64::MAX - 2;
pub(crate) const OWN_AG: u64 = u64::MAX - 4;
pub(crate) const OWN_INOBT: u64 = u64::MAX - 5;
pub(crate) const OWN_INODES: u64 = u64::MAX - 6;
pub(crate) const OWN_REFC: u64 = u64::MAX - 7;

/// A run of blocks and what owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Map {
    pub start: u32,
    pub count: u32,
    pub owner: u64,
    /// The file block offset and the flags.
    pub offset: u64,
}

impl Map {
    /// An inode owns it (not the AG's own structures).
    pub fn inode_owned(&self) -> bool {
        self.owner >> 63 == 0
    }

    /// The file offset advances with the block: file data and attributes,
    /// not B+tree blocks or AG structures.
    pub fn linear(&self) -> bool {
        self.inode_owned() && self.offset & OFF_BMBT == 0
    }

    /// File data of an inode: what reflink may share.
    pub fn file_data(&self) -> bool {
        self.inode_owned() && self.offset & (OFF_BMBT | OFF_ATTR) == 0
    }

    pub fn end(&self) -> u32 {
        self.start.saturating_add(self.count)
    }

    /// The mapping of the part starting `skip` blocks in, `count` long.
    pub fn part(&self, skip: u32, count: u32) -> Self {
        let offset = if self.linear() {
            self.offset.saturating_add(u64::from(skip))
        } else {
            self.offset
        };
        Self {
            start: self.start.saturating_add(skip),
            count,
            owner: self.owner,
            offset,
        }
    }
}

/// What owns each used block, ordered by (block, owner, offset).
pub(crate) struct Rmap;

impl Shape for Rmap {
    const MAGIC: u32 = 0x524D_4233; // "RMB3"
    const TREE: Tree = Tree::Rmap;
    const REC_LEN: usize = 24;
    const KEY_LEN: usize = 20;
    const OVERLAP: bool = true;
    type Rec = Map;

    fn read_rec(b: &[u8]) -> Result<Map> {
        Ok(Map {
            start: be32(b, 0)?,
            count: be32(b, 4)?,
            owner: be64(b, 8)?,
            offset: be64(b, 16)?,
        })
    }
    fn write_rec(r: &Map, b: &mut [u8]) -> Result<()> {
        put32(b, 0, r.start)?;
        put32(b, 4, r.count)?;
        put64(b, 8, r.owner)?;
        put64(b, 16, r.offset)
    }
    // Keys never carry the unwritten flag: two records differ by more.
    fn key(r: &Map) -> Key {
        [u64::from(r.start), r.owner, r.offset & !OFF_UNWRITTEN]
    }
    fn high(r: &Map) -> Key {
        let last = r.count.saturating_sub(1);
        let mut offset = r.offset & !OFF_UNWRITTEN;
        if r.linear() {
            offset = offset.saturating_add(u64::from(last));
        }
        [u64::from(r.start.saturating_add(last)), r.owner, offset]
    }
    fn read_key(b: &[u8]) -> Result<Key> {
        Ok([
            u64::from(be32(b, 0)?),
            be64(b, 4)?,
            be64(b, 12)? & !OFF_UNWRITTEN,
        ])
    }
    fn write_key(k: &Key, b: &mut [u8]) -> Result<()> {
        put32(b, 0, narrow(k[0])?)?;
        put64(b, 4, k[1])?;
        put64(b, 12, k[2])
    }
    fn blocks(r: &Map) -> (u32, u32) {
        (r.start, r.count)
    }
}

/// Set in a reference count record's block number for a copy-on-write
/// staging extent, which sorts after all shared extents.
pub(crate) const REFC_COW: u32 = 1 << 31;

/// A run of blocks shared by `refs` owners. Blocks with one owner have no
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shared {
    /// The first block, with [`REFC_COW`] for a staging extent.
    pub start: u32,
    pub count: u32,
    pub refs: u32,
}

/// Reference counts ordered by block.
pub(crate) struct Refc;

impl Shape for Refc {
    const MAGIC: u32 = 0x5233_4643; // "R3FC"
    const TREE: Tree = Tree::Refc;
    const REC_LEN: usize = 12;
    const KEY_LEN: usize = 4;
    const OVERLAP: bool = false;
    type Rec = Shared;

    fn read_rec(b: &[u8]) -> Result<Shared> {
        Ok(Shared {
            start: be32(b, 0)?,
            count: be32(b, 4)?,
            refs: be32(b, 8)?,
        })
    }
    fn write_rec(r: &Shared, b: &mut [u8]) -> Result<()> {
        put32(b, 0, r.start)?;
        put32(b, 4, r.count)?;
        put32(b, 8, r.refs)
    }
    fn key(r: &Shared) -> Key {
        [u64::from(r.start), 0, 0]
    }
    fn read_key(b: &[u8]) -> Result<Key> {
        Ok([u64::from(be32(b, 0)?), 0, 0])
    }
    fn write_key(k: &Key, b: &mut [u8]) -> Result<()> {
        put32(b, 0, narrow(k[0])?)
    }
    fn blocks(r: &Shared) -> (u32, u32) {
        (r.start & !REFC_COW, r.count)
    }
}
