// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Blocks of an inode's own metadata, in either fork (folder blocks, hash
//! index blocks, attribute leaves): where they are, their headers, and
//! mapping and freeing them.

use atlas_fs_core::error::Result;

use super::bmap::{Mapping, Which};
use super::buf::Kind;
use super::space::{Request, Space};
use super::{put16, put32, put64};
use crate::bytes::{be16, be32, be64, slice};
use crate::{invalid, other};

/// Where a block with a 56 byte header keeps its owner and position.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    pub kind: Kind,
    /// Width of the magic number at offset 0, or of the one at offset 8.
    pub magic_at: usize,
    pub wide_magic: bool,
    pub blkno_at: usize,
    pub lsn_at: usize,
    pub uuid_at: usize,
    pub owner_at: usize,
}

/// Folder data, single-block and free index blocks.
pub(crate) const DIR: Layout = Layout {
    kind: Kind::Dir,
    magic_at: 0,
    wide_magic: true,
    blkno_at: 8,
    lsn_at: 16,
    uuid_at: 24,
    owner_at: 40,
};

/// Hash index blocks and attribute leaves (`xfs_da3_blkinfo`).
pub(crate) const INFO: Layout = Layout {
    kind: Kind::Da,
    magic_at: 8,
    wide_magic: false,
    blkno_at: 16,
    lsn_at: 24,
    uuid_at: 32,
    owner_at: 48,
};

impl Layout {
    pub fn magic(&self, b: &[u8]) -> Result<u32> {
        if self.wide_magic {
            be32(b, self.magic_at)
        } else {
            be16(b, self.magic_at).map(u32::from)
        }
    }

    pub fn set_magic(&self, b: &mut [u8], magic: u32) -> Result<()> {
        if self.wide_magic {
            put32(b, self.magic_at, magic)
        } else {
            put16(
                b,
                self.magic_at,
                u16::try_from(magic).map_err(|_| other("a magic number too wide"))?,
            )
        }
    }
}

impl Space {
    /// The byte offset of the `count` file blocks at `off` of a fork, which
    /// must lie together on the volume.
    pub(crate) fn run_offset(&self, map: &Mapping, off: u64, count: u32) -> Result<u64> {
        let first = map
            .block(off)
            .ok_or_else(|| invalid("a metadata block that is not mapped", off))?;
        for i in 1..u64::from(count) {
            if map.block(off.saturating_add(i)) != Some(first.saturating_add(i)) {
                return Err(atlas_fs_core::error::Error::unsupported(
                    "a folder block in pieces: write this folder on Linux",
                ));
            }
        }
        let (agno, agbno) = self.geo.split(first)?;
        self.geo.offset(agno, agbno)
    }

    /// A copy of the block of `count` file blocks at `off`, its address,
    /// owner and UUID checked.
    pub(crate) fn meta_block(
        &mut self,
        owner: u64,
        map: &Mapping,
        off: u64,
        count: u32,
        layout: Layout,
    ) -> Result<Vec<u8>> {
        let offset = self.run_offset(map, off, count)?;
        let len = (self.geo.block_size as usize).saturating_mul(count as usize);
        let uuid = self.geo.uuid;
        let b = self.bufs.read(offset, len, layout.kind)?;
        if be64(b, layout.blkno_at)? != offset / 512
            || be64(b, layout.owner_at)? != owner
            || slice(b, layout.uuid_at, 16)? != uuid
        {
            return Err(invalid("a block of another folder or file", off));
        }
        Ok(b.to_vec())
    }

    /// Replaces the contents of a block that is mapped, stamping its header.
    pub(crate) fn put_meta_block(
        &mut self,
        owner: u64,
        map: &Mapping,
        off: u64,
        count: u32,
        layout: Layout,
        mut data: Vec<u8>,
    ) -> Result<()> {
        let offset = self.run_offset(map, off, count)?;
        let first = map
            .block(off)
            .ok_or_else(|| other("a block that is not mapped"))?;
        let (agno, _) = self.geo.split(first)?;
        let lsn = self.ag(agno)?.agf_lsn()?;
        put64(&mut data, layout.blkno_at, offset / 512)?;
        put64(&mut data, layout.lsn_at, lsn)?;
        put64(&mut data, layout.owner_at, owner)?;
        let uuid = self.geo.uuid;
        data.get_mut(layout.uuid_at..layout.uuid_at.saturating_add(16))
            .ok_or_else(|| other("a short block"))?
            .copy_from_slice(&uuid);
        self.bufs.create(offset, layout.kind, data);
        Ok(())
    }

    /// [`Self::put_meta_block`] for a hash index or attribute block that may
    /// hold the same already: a cached block of this owner that differs in
    /// its LSN and checksum only is left as it is.
    pub(crate) fn keep_meta_block(
        &mut self,
        owner: u64,
        map: &Mapping,
        off: u64,
        data: Vec<u8>,
    ) -> Result<()> {
        let offset = self.run_offset(map, off, 1)?;
        let uuid = self.geo.uuid;
        let same = self.bufs.cached(offset).is_some_and(|old| {
            old.len() == data.len()
                && old.get(..12) == data.get(..12)
                && old.get(56..) == data.get(56..)
                && be64(old, INFO.blkno_at).is_ok_and(|v| v == offset / 512)
                && be64(old, INFO.owner_at).is_ok_and(|v| v == owner)
                && slice(old, INFO.uuid_at, 16).is_ok_and(|v| v == uuid)
        });
        if same {
            return Ok(());
        }
        self.put_meta_block(owner, map, off, 1, INFO, data)
    }

    /// Maps `count` new blocks, together, at file block `off` of a fork.
    pub(crate) fn map_new(
        &mut self,
        owner: u64,
        which: Which,
        map: &mut Mapping,
        off: u64,
        count: u32,
    ) -> Result<()> {
        let hint = map
            .extents
            .last()
            .map(|e| e.start.saturating_add(u64::from(e.len)));
        let (start, len) = self.allocate(Request {
            hint,
            min: count,
            max: count,
            owner,
            offset: off | which.flags(),
        })?;
        map.insert(super::bmap::Ext {
            off,
            start,
            len,
            unwritten: false,
        })
    }

    /// Unmaps and frees the `count` file blocks at `off` of a fork.
    pub(crate) fn unmap_blocks(
        &mut self,
        owner: u64,
        which: Which,
        map: &mut Mapping,
        off: u64,
        count: u64,
    ) -> Result<()> {
        for e in map.remove(off, count)? {
            let (agno, agbno) = self.geo.split(e.start)?;
            for i in 0..e.len {
                let offset = self.geo.offset(agno, agbno.saturating_add(i))?;
                self.bufs.forget(offset);
            }
            self.free(e.start, e.len, owner, e.rmap_offset(which))?;
        }
        Ok(())
    }
}
