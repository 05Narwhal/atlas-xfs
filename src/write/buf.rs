// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The metadata blocks one transaction reads and changes, held in memory
//! until the commit. Nothing reaches the target before then.
//!
//! A buffer keeps what was on the target as well, so the log can record
//! exactly the ranges that changed.

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockTarget;

use crate::bytes::le32;
use crate::crc::crc32c_zeroed;
use crate::{bad_crc, other};

/// Clean buffers kept after a commit; more than this and the cache is dropped.
const KEEP: usize = 4096;

/// What a buffer holds, which says where its checksum is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A superblock sector.
    Super,
    /// An AG's free space header.
    Agf,
    /// An AG's inode header.
    Agi,
    /// An AG's free list.
    Agfl,
    /// A block of a per-AG B+tree.
    Btree,
    /// A piece of an inode chunk, holding inodes of this many bytes, each with
    /// its own checksum.
    Inodes(u16),
    /// A folder data, single block or free index block.
    Dir,
    /// A block that starts with the 56 byte folder and attribute header
    /// (hash index and attribute leaf), or a remote value or link block.
    Da,
    /// A block of an inode's extent B+tree.
    Bmbt,
}

impl Kind {
    /// Offset of the CRC32C inside the buffer.
    pub fn crc_at(self) -> usize {
        match self {
            Self::Super => 224,
            Self::Agf => 216,
            Self::Agi => 312,
            Self::Agfl => 32,
            Self::Btree => 52,
            Self::Inodes(_) => 100,
            Self::Dir => 4,
            Self::Da => 12,
            Self::Bmbt => 64,
        }
    }
}

/// One metadata block or sector.
#[derive(Debug)]
pub(crate) struct Buf {
    pub kind: Kind,
    pub data: Vec<u8>,
    /// What the target holds; `None` for a block made in this transaction.
    pub original: Option<Vec<u8>>,
    pub dirty: bool,
}

/// The buffers of one transaction, by byte offset on the target.
pub(crate) struct Buffers {
    target: Arc<dyn BlockTarget>,
    map: BTreeMap<u64, Buf>,
}

/// Puts the checksum of `data` in its place.
pub(crate) fn seal(kind: Kind, data: &mut [u8]) -> Result<()> {
    let at = kind.crc_at();
    if let Kind::Inodes(size) = kind {
        for inode in data.chunks_mut(usize::from(size).max(1)) {
            seal_one(at, inode)?;
        }
        return Ok(());
    }
    seal_one(at, data)
}

/// Whether the checksums of `data` are right.
fn sealed(kind: Kind, data: &[u8]) -> Result<bool> {
    let at = kind.crc_at();
    let one =
        |piece: &[u8]| -> Result<bool> { Ok(crc32c_zeroed(piece, at) == Some(le32(piece, at)?)) };
    if let Kind::Inodes(size) = kind {
        for inode in data.chunks(usize::from(size).max(1)) {
            if !one(inode)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    one(data)
}

fn seal_one(at: usize, data: &mut [u8]) -> Result<()> {
    let crc =
        crc32c_zeroed(data, at).ok_or_else(|| other("a buffer too short for its checksum"))?;
    at.checked_add(4)
        .and_then(|end| data.get_mut(at..end))
        .ok_or_else(|| other("a buffer too short for its checksum"))?
        .copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

impl Buffers {
    pub fn new(target: Arc<dyn BlockTarget>) -> Self {
        Self {
            target,
            map: BTreeMap::new(),
        }
    }

    /// What the changes will be written to; file data goes there directly.
    pub fn target(&self) -> &Arc<dyn BlockTarget> {
        &self.target
    }

    /// The buffer at `offset`, read and checked on first use.
    pub fn read(&mut self, offset: u64, len: usize, kind: Kind) -> Result<&[u8]> {
        self.load(offset, len, kind).map(|b| b.data.as_slice())
    }

    /// The same buffer for changing; it counts as changed.
    pub fn change(&mut self, offset: u64, len: usize, kind: Kind) -> Result<&mut [u8]> {
        let buf = self.load(offset, len, kind)?;
        buf.dirty = true;
        Ok(buf.data.as_mut_slice())
    }

    fn load(&mut self, offset: u64, len: usize, kind: Kind) -> Result<&mut Buf> {
        use std::collections::btree_map::Entry;
        let buf = match self.map.entry(offset) {
            Entry::Occupied(slot) => slot.into_mut(),
            Entry::Vacant(slot) => {
                let mut data = vec![0u8; len];
                self.target.read_at(offset, &mut data)?;
                if !sealed(kind, &data)? {
                    return Err(bad_crc("XFS metadata", offset));
                }
                slot.insert(Buf {
                    kind,
                    original: Some(data.clone()),
                    data,
                    dirty: false,
                })
            }
        };
        if buf.kind != kind || buf.data.len() != len {
            return Err(other("one block is two kinds of metadata"));
        }
        Ok(buf)
    }

    /// A block that becomes metadata now: what it held does not matter.
    pub fn create(&mut self, offset: u64, kind: Kind, data: Vec<u8>) {
        let original = self.map.remove(&offset).and_then(|b| b.original);
        self.map.insert(
            offset,
            Buf {
                kind,
                data,
                original,
                dirty: true,
            },
        );
    }

    /// What the block at `offset` holds, if it was read or made already.
    pub fn cached(&self, offset: u64) -> Option<&[u8]> {
        self.map.get(&offset).map(|b| b.data.as_slice())
    }

    /// A block that stops being metadata: it is not written.
    pub fn forget(&mut self, offset: u64) {
        self.map.remove(&offset);
    }

    /// Drops what is cached of `len` bytes at `offset`: file data is about
    /// to be written there past this cache, so the next use of those blocks
    /// as metadata must read them, or log them whole.
    pub fn forget_range(&mut self, offset: u64, len: u64) {
        let end = offset.saturating_add(len);
        let gone: Vec<u64> = self.map.range(offset..end).map(|(&o, _)| o).collect();
        for o in gone {
            self.map.remove(&o);
        }
    }

    /// Writes every changed buffer in place and flushes. This is not atomic:
    /// the logged commit replaces it.
    pub fn write_back(&mut self) -> Result<()> {
        for (&offset, buf) in &mut self.map {
            if buf.dirty {
                seal(buf.kind, &mut buf.data)?;
                self.target.write_at(offset, &buf.data)?;
            }
        }
        self.target.flush()?;
        for buf in self.map.values_mut() {
            if buf.dirty {
                buf.dirty = false;
                buf.original = Some(buf.data.clone());
            }
        }
        if self.map.len() > KEEP {
            self.map.clear();
        }
        Ok(())
    }

    /// Drops every change.
    pub fn discard(&mut self) {
        self.map.clear();
    }

    /// The changed buffers, in offset order.
    #[cfg(test)]
    pub fn dirty(&self) -> impl Iterator<Item = (u64, &Buf)> {
        self.map
            .iter()
            .filter(|(_, b)| b.dirty)
            .map(|(&o, b)| (o, b))
    }
}

impl Buffers {
    /// Puts the checksums of the changed buffers in place.
    pub fn seal_dirty(&mut self) -> Result<()> {
        for buf in self.map.values_mut().filter(|b| b.dirty) {
            seal(buf.kind, &mut buf.data)?;
        }
        Ok(())
    }

    /// The log items of the changed buffers (sealed first): the pieces that
    /// differ from what the target holds.
    pub fn log_items(&mut self) -> Result<Vec<super::log::BufItem>> {
        self.seal_dirty()?;
        let mut items = Vec::new();
        for (&offset, buf) in self.map.iter().filter(|(_, b)| b.dirty) {
            items.extend(super::log::make_items(
                offset / 512,
                super::log::item_flags(buf.kind, &buf.data),
                &buf.data,
                buf.original.as_deref(),
            ));
        }
        Ok(items)
    }
}
