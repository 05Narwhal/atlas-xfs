// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Folders in their four forms, changed in place and grown from one form into
//! the next:
//!
//! - short: the entries in the inode;
//! - block: one block with the entries and their hash index;
//! - leaf: data blocks, and one index block that also notes each data
//!   block's longest free region;
//! - node: data blocks, a B+tree hash index ([`super::dirindex`]) and free
//!   index blocks that note the longest free regions.
//!
//! A block folder that fits in the inode goes back to short; the other forms
//! stay once reached (the kernel reads a leaf or node folder with few
//! entries). Changes touch the inode's data fork; the caller writes the inode.

use atlas_fs_core::error::{Error, Result};

use super::bmap::{Mapping, Which};
use super::da::{DIR, INFO};
use super::dirdata::{self, DATA_HDR, DirEntry, Short, entry_size};
use super::dirindex::{Index, Tree, pairs, put_pairs};
use super::hash::name_hash;
use super::inode::{Fork, Inode};
use super::space::Space;
use super::{put16, put32};
use crate::bytes::{be16, be32};
use crate::{invalid, limit, other};

const BLOCK: u32 = 0x5844_4233; // "XDB3"
const DATA: u32 = 0x5844_4433; // "XDD3"
const FREE: u32 = 0x5844_4633; // "XDF3"
const LEAF1: u32 = 0x3DF1;
/// Where the leaf and free index spaces of a folder start, in bytes.
const LEAF_BYTES: u64 = 1 << 35;
const FREE_BYTES: u64 = 2 << 35;
const LEAF_HDR: usize = 64;
const FREE_HDR: usize = 64;
/// A best free length of a data block that does not exist.
const NO_BLOCK: u16 = 0xFFFF;
const MAX_DATA_BLOCKS: u64 = 1 << 20;

pub(crate) const FT_DIR: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Short,
    Block,
    Leaf,
    Node,
}

/// The sizes of a folder's blocks and spaces.
#[derive(Debug, Clone, Copy)]
struct Shape {
    owner: u64,
    /// Bytes in a folder block.
    len: usize,
    /// Fs blocks in a folder block.
    count: u32,
    leaf: u64,
    free: u64,
}

impl Shape {
    fn tree(&self) -> Tree {
        Tree {
            owner: self.owner,
            root: self.leaf,
            end: self.free,
            count: self.count,
        }
    }

    fn data_off(&self, db: u64) -> u64 {
        db.saturating_mul(u64::from(self.count))
    }

    fn free_off(&self, index: u64) -> u64 {
        self.free
            .saturating_add(index.saturating_mul(u64::from(self.count)))
    }

    /// The address of byte `at` of data block `db`, in 8 byte units.
    fn address(&self, db: u64, at: usize) -> Result<u32> {
        let byte = db.saturating_mul(self.len as u64).saturating_add(at as u64);
        u32::try_from(byte / 8).map_err(|_| limit("folder size", u64::from(u32::MAX)))
    }

    fn place(&self, address: u32) -> (u64, usize) {
        let byte = u64::from(address).saturating_mul(8);
        let len = (self.len as u64).max(1);
        (
            byte.checked_div(len).unwrap_or(0),
            usize::try_from(byte.checked_rem(len).unwrap_or(0)).unwrap_or(0),
        )
    }

    /// Data blocks one free index block covers.
    fn per_free(&self) -> u64 {
        (self.len.saturating_sub(FREE_HDR) / 2) as u64
    }
}

/// A data block as read: its bytes and where the data area ends. In the
/// block form `index` holds the hash index at its end.
struct Data {
    bytes: Vec<u8>,
    end: usize,
    index: Vec<(u32, u32)>,
}

struct Leaf {
    entries: Vec<(u32, u32)>,
    bests: Vec<u16>,
}

impl Leaf {
    fn fits(&self, len: usize) -> bool {
        LEAF_HDR
            .saturating_add(self.entries.len().saturating_mul(8))
            .saturating_add(4)
            .saturating_add(self.bests.len().saturating_mul(2))
            <= len
    }
}

fn add_sorted(entries: &mut Vec<(u32, u32)>, hash: u32, address: u32) {
    let at = entries.partition_point(|e| e.0 <= hash);
    entries.insert(at, (hash, address));
}

fn take_sorted(entries: &mut Vec<(u32, u32)>, hash: u32, address: u32) -> Result<()> {
    let at = entries
        .iter()
        .position(|e| *e == (hash, address))
        .ok_or_else(|| invalid("a name missing from its hash index", u64::from(hash)))?;
    entries.remove(at);
    Ok(())
}

fn mapping(inode: &Inode) -> Result<&Mapping> {
    inode
        .data
        .mapping()
        .ok_or_else(|| other("a folder without data blocks"))
}

fn mapping_mut(inode: &mut Inode) -> Result<&mut Mapping> {
    match &mut inode.data {
        Fork::Map(m) => Ok(m),
        _ => Err(other("a folder without data blocks")),
    }
}

impl Space {
    fn shape(&self, inode: &Inode) -> Result<Shape> {
        if !inode.is_dir() {
            return Err(Error::unsupported("not a folder"));
        }
        let count = 1u32
            .checked_shl(u32::from(self.geo.dir_blk_log))
            .filter(|&c| c <= 64)
            .ok_or_else(|| invalid("sb_dirblklog", u64::from(self.geo.dir_blk_log)))?;
        let len = (self.geo.block_size as usize).saturating_mul(count as usize);
        if len > 65536 {
            return Err(Error::unsupported(
                "folder blocks over 64 KiB are not written",
            ));
        }
        let block = u64::from(self.geo.block_size).max(1);
        Ok(Shape {
            owner: inode.ino,
            len,
            count,
            leaf: LEAF_BYTES.checked_div(block).unwrap_or(0),
            free: FREE_BYTES.checked_div(block).unwrap_or(0),
        })
    }

    /// Makes `inode` an empty folder in `parent`.
    pub fn dir_init(&mut self, inode: &mut Inode, parent: u64) -> Result<()> {
        let short = Short {
            parent,
            entries: Vec::new(),
        };
        let bytes = short.encode()?;
        inode.size = bytes.len() as u64;
        inode.data = Fork::Local(bytes);
        Ok(())
    }

    /// The folder that holds the folder `inode`: its "..".
    pub fn dir_parent(&mut self, inode: &Inode) -> Result<u64> {
        if let Fork::Local(bytes) = &inode.data {
            return Ok(Short::parse(bytes)?.parent);
        }
        self.dir_lookup(inode, b"..")?
            .map(|e| e.ino)
            .ok_or_else(|| invalid("folder without \"..\"", inode.ino))
    }

    pub fn dir_form(&mut self, inode: &Inode) -> Result<Form> {
        let shape = self.shape(inode)?;
        let map = match &inode.data {
            Fork::Local(_) => return Ok(Form::Short),
            Fork::Map(m) => m,
            Fork::Dev(_) => return Err(invalid("folder data fork", inode.ino)),
        };
        if map.extents.last().is_some_and(|e| e.end() <= shape.leaf) {
            return Ok(Form::Block);
        }
        let b = self.meta_block(shape.owner, map, shape.leaf, shape.count, INFO)?;
        Ok(if INFO.magic(&b)? == LEAF1 {
            Form::Leaf
        } else {
            Form::Node
        })
    }

    fn data_block(&mut self, s: &Shape, map: &Mapping, db: u64, block_form: bool) -> Result<Data> {
        let bytes = self.meta_block(s.owner, map, s.data_off(db), s.count, DIR)?;
        let magic = DIR.magic(&bytes)?;
        if magic != if block_form { BLOCK } else { DATA } {
            return Err(invalid("folder block magic", u64::from(magic)));
        }
        if !block_form {
            return Ok(Data {
                bytes,
                end: s.len,
                index: Vec::new(),
            });
        }
        let count = be32(&bytes, s.len.saturating_sub(8))? as usize;
        let end = count
            .checked_mul(8)
            .and_then(|n| s.len.saturating_sub(8).checked_sub(n))
            .filter(|&end| end >= DATA_HDR)
            .ok_or_else(|| invalid("folder block index count", count as u64))?;
        let index = pairs(&bytes, end, count, true)?;
        Ok(Data { bytes, end, index })
    }

    fn put_data(&mut self, s: &Shape, map: &Mapping, db: u64, bytes: Vec<u8>) -> Result<()> {
        self.put_meta_block(s.owner, map, s.data_off(db), s.count, DIR, bytes)
    }

    /// Writes a block form folder's index at its end. `false` when the
    /// entries are in its way.
    fn set_block_index(s: &Shape, d: &mut Data) -> Result<bool> {
        let end = d
            .index
            .len()
            .checked_mul(8)
            .and_then(|n| s.len.saturating_sub(8).checked_sub(n));
        let Some(end) = end.filter(|&e| e >= DATA_HDR) else {
            return Ok(false);
        };
        if !dirdata::move_end(&mut d.bytes, d.end, end)? {
            return Ok(false);
        }
        d.end = end;
        put_pairs(&mut d.bytes, end, &d.index)?;
        let count = u32::try_from(d.index.len()).map_err(|_| other("too many entries"))?;
        put32(&mut d.bytes, s.len.saturating_sub(8), count)?;
        put32(&mut d.bytes, s.len.saturating_sub(4), 0)?;
        Ok(true)
    }

    /// Adds `e` to a block form folder held in `d`. `false` when it is full.
    fn block_insert(s: &Shape, d: &mut Data, e: &DirEntry) -> Result<bool> {
        // The index grows first: its new pair comes out of the last region.
        d.index.push((u32::MAX, u32::MAX));
        if !Self::set_block_index(s, d)? {
            return Ok(false);
        }
        d.index.pop();
        let Some(at) = dirdata::insert(&mut d.bytes, d.end, e)? else {
            return Ok(false);
        };
        add_sorted(&mut d.index, name_hash(&e.name), s.address(0, at)?);
        put_pairs(&mut d.bytes, d.end, &d.index)?;
        let count = u32::try_from(d.index.len()).map_err(|_| other("too many entries"))?;
        put32(&mut d.bytes, s.len.saturating_sub(8), count)?;
        put32(&mut d.bytes, s.len.saturating_sub(4), 0)?;
        Ok(true)
    }

    fn leaf_block(&mut self, s: &Shape, map: &Mapping) -> Result<Leaf> {
        let b = self.meta_block(s.owner, map, s.leaf, s.count, INFO)?;
        if INFO.magic(&b)? != LEAF1 {
            return Err(invalid("folder leaf magic", u64::from(INFO.magic(&b)?)));
        }
        let count = usize::from(be16(&b, 56)?);
        let tail = s.len.saturating_sub(4);
        let bests_len = be32(&b, tail)? as usize;
        let bests_at = bests_len
            .checked_mul(2)
            .and_then(|n| tail.checked_sub(n))
            .filter(|&at| at >= LEAF_HDR.saturating_add(count.saturating_mul(8)))
            .ok_or_else(|| invalid("folder leaf bests", bests_len as u64))?;
        let mut bests = Vec::with_capacity(bests_len);
        for i in 0..bests_len {
            bests.push(be16(&b, bests_at.saturating_add(i.saturating_mul(2)))?);
        }
        Ok(Leaf {
            entries: pairs(&b, LEAF_HDR, count, true)?,
            bests,
        })
    }

    fn put_leaf(&mut self, s: &Shape, map: &Mapping, leaf: &Leaf) -> Result<()> {
        if !leaf.fits(s.len) {
            return Err(other("a folder leaf too full"));
        }
        let mut b = vec![0u8; s.len];
        INFO.set_magic(&mut b, LEAF1)?;
        let count = u16::try_from(leaf.entries.len()).map_err(|_| other("too many entries"))?;
        put16(&mut b, 56, count)?;
        put_pairs(&mut b, LEAF_HDR, &leaf.entries)?;
        let tail = s.len.saturating_sub(4);
        let bests = u32::try_from(leaf.bests.len()).map_err(|_| other("too many blocks"))?;
        put32(&mut b, tail, bests)?;
        let from = tail.saturating_sub(leaf.bests.len().saturating_mul(2));
        for (i, &best) in leaf.bests.iter().enumerate() {
            put16(&mut b, from.saturating_add(i.saturating_mul(2)), best)?;
        }
        self.put_meta_block(s.owner, map, s.leaf, s.count, INFO, b)
    }

    /// The bests of free index block `index`.
    fn free_block(&mut self, s: &Shape, map: &Mapping, index: u64) -> Result<Vec<u16>> {
        let b = self.meta_block(s.owner, map, s.free_off(index), s.count, DIR)?;
        let first = u64::from(be32(&b, 48)?);
        let valid = u64::from(be32(&b, 52)?);
        if DIR.magic(&b)? != FREE
            || first != index.saturating_mul(s.per_free())
            || valid > s.per_free()
        {
            return Err(invalid("folder free index block", index));
        }
        (0..valid)
            .map(|i| {
                be16(
                    &b,
                    FREE_HDR
                        .saturating_add(usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(2)),
                )
            })
            .collect()
    }

    fn put_free_block(
        &mut self,
        s: &Shape,
        map: &Mapping,
        index: u64,
        bests: &[u16],
    ) -> Result<()> {
        let mut b = vec![0u8; s.len];
        DIR.set_magic(&mut b, FREE)?;
        let first = u32::try_from(index.saturating_mul(s.per_free()))
            .map_err(|_| limit("folder size", u64::from(u32::MAX)))?;
        put32(&mut b, 48, first)?;
        let valid = u32::try_from(bests.len()).map_err(|_| other("too many blocks"))?;
        put32(&mut b, 52, valid)?;
        let used = bests.iter().filter(|&&v| v != NO_BLOCK).count();
        put32(&mut b, 56, u32::try_from(used).unwrap_or(0))?;
        for (i, &best) in bests.iter().enumerate() {
            put16(&mut b, FREE_HDR.saturating_add(i.saturating_mul(2)), best)?;
        }
        self.put_meta_block(s.owner, map, s.free_off(index), s.count, DIR, b)
    }

    /// The free index blocks there are, in order.
    fn free_indices(s: &Shape, map: &Mapping) -> Vec<u64> {
        let count = u64::from(s.count).max(1);
        let mut out = Vec::new();
        for e in map.extents.iter().filter(|e| e.end() > s.free) {
            let mut off = e.off.max(s.free);
            while off < e.end() {
                let index = off.saturating_sub(s.free).checked_div(count).unwrap_or(0);
                if out.last() != Some(&index) {
                    out.push(index);
                }
                off = s.free_off(index.saturating_add(1));
            }
        }
        out
    }

    /// The data blocks a folder has.
    fn data_blocks(s: &Shape, map: &Mapping) -> Result<Vec<u64>> {
        let count = u64::from(s.count).max(1);
        let mut out = Vec::new();
        for e in map.extents.iter().filter(|e| e.off < s.leaf) {
            let mut db = e.off.checked_div(count).unwrap_or(0);
            while s.data_off(db) < e.end().min(s.leaf) {
                if out.last() != Some(&db) {
                    out.push(db);
                }
                if out.len() as u64 > MAX_DATA_BLOCKS {
                    return Err(limit("folder data blocks", MAX_DATA_BLOCKS));
                }
                db = db.saturating_add(1);
            }
        }
        Ok(out)
    }

    /// The entries other than "." and "..", in data order.
    pub fn dir_entries(&mut self, inode: &Inode) -> Result<Vec<DirEntry>> {
        let form = self.dir_form(inode)?;
        if let Fork::Local(bytes) = &inode.data {
            return Ok(Short::parse(bytes)?
                .entries
                .into_iter()
                .map(|e| e.1)
                .collect());
        }
        let s = self.shape(inode)?;
        let map = mapping(inode)?;
        let mut out = Vec::new();
        for db in Self::data_blocks(&s, map)? {
            let d = self.data_block(&s, map, db, form == Form::Block)?;
            for r in dirdata::regions(&d.bytes, d.end)? {
                if r.free {
                    continue;
                }
                let e = dirdata::entry_at(&d.bytes, r.at)?;
                if e.name != b"." && e.name != b".." {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }

    /// Where the entry `name` of a block, leaf or node folder is: its
    /// address and the entry.
    fn find(&mut self, inode: &Inode, form: Form, name: &[u8]) -> Result<Option<(u32, DirEntry)>> {
        let s = self.shape(inode)?;
        let map = mapping(inode)?;
        let hash = name_hash(name);
        let candidates: Vec<u32> = match form {
            Form::Short => Vec::new(),
            Form::Block => self
                .data_block(&s, map, 0, true)?
                .index
                .into_iter()
                .filter(|e| e.0 == hash)
                .map(|e| e.1)
                .collect(),
            Form::Leaf => self
                .leaf_block(&s, map)?
                .entries
                .into_iter()
                .filter(|e| e.0 == hash)
                .map(|e| e.1)
                .collect(),
            Form::Node => self.index_lookup(&s.tree(), map, hash)?,
        };
        for address in candidates {
            let (db, at) = s.place(address);
            let d = self.data_block(&s, map, db, form == Form::Block)?;
            let e = dirdata::entry_at(&d.bytes, at)?;
            if e.name == name {
                return Ok(Some((address, e)));
            }
        }
        Ok(None)
    }

    pub fn dir_lookup(&mut self, inode: &Inode, name: &[u8]) -> Result<Option<DirEntry>> {
        let form = self.dir_form(inode)?;
        if let Fork::Local(bytes) = &inode.data {
            let short = Short::parse(bytes)?;
            return Ok(short
                .entries
                .into_iter()
                .map(|e| e.1)
                .find(|e| e.name == name));
        }
        Ok(self.find(inode, form, name)?.map(|f| f.1))
    }

    /// Writes a short folder into the inode if it has room there; `false`
    /// leaves the inode as it was.
    fn put_short(&mut self, inode: &mut Inode, s: &Shape, short: &Short) -> Result<bool> {
        if short.entries.len() > usize::from(u8::MAX) || !short.fits_block(s.len) {
            return Ok(false);
        }
        let bytes = short.encode()?;
        let attr = inode.attr.as_ref().map(Fork::min_bytes);
        if Inode::place(&self.geo, inode.forkoff, bytes.len(), attr).is_none() {
            return Ok(false);
        }
        inode.size = bytes.len() as u64;
        inode.data = Fork::Local(bytes);
        Ok(true)
    }

    /// Adds `e`, whose name must not be in the folder.
    pub fn dir_add(&mut self, inode: &mut Inode, e: &DirEntry) -> Result<()> {
        if e.name.is_empty() || e.name.len() > 255 || e.name == b"." || e.name == b".." {
            return Err(invalid("name length", e.name.len() as u64));
        }
        if self.dir_lookup(inode, &e.name)?.is_some() {
            return Err(other("the name is in the folder already"));
        }
        let s = self.shape(inode)?;
        match self.dir_form(inode)? {
            Form::Short => {
                let Fork::Local(bytes) = &inode.data else {
                    return Err(other("a short folder without its bytes"));
                };
                let mut short = Short::parse(bytes)?;
                let offset = u16::try_from(short.next_offset())
                    .map_err(|_| other("a shortform folder too long"))?;
                short.entries.push((offset, e.clone()));
                if !short.fits_block(s.len) {
                    short.repack()?;
                }
                if self.put_short(inode, &s, &short)? {
                    return Ok(());
                }
                short.entries.pop();
                self.short_to_block(inode, &s, &short)?;
                self.dir_add(inode, e)
            }
            Form::Block => {
                let map = mapping(inode)?;
                let mut d = self.data_block(&s, map, 0, true)?;
                if Self::block_insert(&s, &mut d, e)? {
                    return self.put_data(&s, map, 0, d.bytes);
                }
                self.block_to_leaf(inode, &s)?;
                self.dir_add(inode, e)
            }
            Form::Leaf => {
                if self.leaf_add(inode, &s, e)? {
                    return Ok(());
                }
                self.leaf_to_node(inode, &s)?;
                self.node_add(inode, &s, e)
            }
            Form::Node => self.node_add(inode, &s, e),
        }
    }

    /// Moves a short folder out into a block of its own.
    pub(crate) fn dir_unshorten(&mut self, inode: &mut Inode) -> Result<()> {
        let s = self.shape(inode)?;
        let Fork::Local(bytes) = &inode.data else {
            return Err(other("the folder is not short"));
        };
        let short = Short::parse(bytes)?;
        self.short_to_block(inode, &s, &short)
    }

    fn short_to_block(&mut self, inode: &mut Inode, s: &Shape, short: &Short) -> Result<()> {
        let mut map = Mapping::default();
        self.map_new(s.owner, Which::Data, &mut map, 0, s.count)?;
        let mut bytes = vec![0u8; s.len];
        DIR.set_magic(&mut bytes, BLOCK)?;
        let end = s.len.saturating_sub(8);
        dirdata::put_free(&mut bytes, DATA_HDR, end.saturating_sub(DATA_HDR))?;
        dirdata::write_best(&mut bytes, end)?;
        let mut d = Data {
            bytes,
            end,
            index: Vec::new(),
        };
        let dot = |name: &[u8], ino: u64| DirEntry {
            name: name.to_vec(),
            ino,
            ftype: FT_DIR,
        };
        let all = [dot(b".", s.owner), dot(b"..", short.parent)]
            .into_iter()
            .chain(short.entries.iter().map(|x| x.1.clone()));
        for e in all {
            if !Self::block_insert(s, &mut d, &e)? {
                return Err(other("a short folder that does not fit a block"));
            }
        }
        self.put_data(s, &map, 0, d.bytes)?;
        inode.data = Fork::Map(map);
        inode.size = s.len as u64;
        Ok(())
    }

    fn block_to_leaf(&mut self, inode: &mut Inode, s: &Shape) -> Result<()> {
        let map = mapping_mut(inode)?;
        let mut d = self.data_block(s, map, 0, true)?;
        if !dirdata::move_end(&mut d.bytes, d.end, s.len)? {
            return Err(other("a folder block that cannot grow its data"));
        }
        DIR.set_magic(&mut d.bytes, DATA)?;
        let leaf = Leaf {
            entries: d.index,
            bests: vec![dirdata::longest(&d.bytes)?],
        };
        self.put_data(s, map, 0, d.bytes)?;
        self.map_new(s.owner, Which::Data, map, s.leaf, s.count)?;
        self.put_leaf(s, map, &leaf)
    }

    /// A new data block with `e` in it, and where.
    fn new_data(
        &mut self,
        s: &Shape,
        map: &mut Mapping,
        db: u64,
        e: &DirEntry,
    ) -> Result<(usize, u16)> {
        self.map_new(s.owner, Which::Data, map, s.data_off(db), s.count)?;
        let mut bytes = vec![0u8; s.len];
        DIR.set_magic(&mut bytes, DATA)?;
        dirdata::put_free(&mut bytes, DATA_HDR, s.len.saturating_sub(DATA_HDR))?;
        let at = dirdata::insert(&mut bytes, s.len, e)?
            .ok_or_else(|| other("a name too long for a folder block"))?;
        let best = dirdata::longest(&bytes)?;
        self.put_data(s, map, db, bytes)?;
        Ok((at, best))
    }

    /// Puts `e` into data block `db`, which its noted best says has room.
    fn write_into(
        &mut self,
        s: &Shape,
        map: &Mapping,
        db: u64,
        e: &DirEntry,
    ) -> Result<(usize, u16)> {
        let mut d = self.data_block(s, map, db, false)?;
        let at = dirdata::insert(&mut d.bytes, d.end, e)?
            .ok_or_else(|| invalid("folder best free length", db))?;
        let best = dirdata::longest(&d.bytes)?;
        self.put_data(s, map, db, d.bytes)?;
        Ok((at, best))
    }

    /// Adds to a leaf folder; `false` when its index block is full.
    fn leaf_add(&mut self, inode: &mut Inode, s: &Shape, e: &DirEntry) -> Result<bool> {
        let map = mapping_mut(inode)?;
        let mut leaf = self.leaf_block(s, map)?;
        let need = entry_size(e.name.len());
        let room = leaf
            .bests
            .iter()
            .position(|&b| b != NO_BLOCK && usize::from(b) >= need);
        let db = room.unwrap_or_else(|| {
            leaf.bests
                .iter()
                .position(|&b| b == NO_BLOCK)
                .unwrap_or(leaf.bests.len())
        });
        // Room for one more pair and, for a new block at the end, one more
        // best.
        let grown = Leaf {
            entries: vec![(0, 0); leaf.entries.len().saturating_add(1)],
            bests: vec![0; leaf.bests.len().max(db.saturating_add(1))],
        };
        if !grown.fits(s.len) {
            return Ok(false);
        }
        let number = db as u64;
        let (at, best) = if room.is_some() {
            self.write_into(s, map, number, e)?
        } else {
            self.new_data(s, map, number, e)?
        };
        leaf.bests.resize(grown.bests.len(), NO_BLOCK);
        *leaf
            .bests
            .get_mut(db)
            .ok_or_else(|| other("a folder best missing"))? = best;
        add_sorted(
            &mut leaf.entries,
            name_hash(&e.name),
            s.address(number, at)?,
        );
        self.put_leaf(s, map, &leaf)?;
        inode.size = (leaf.bests.len() as u64).saturating_mul(s.len as u64);
        Ok(true)
    }

    fn leaf_to_node(&mut self, inode: &mut Inode, s: &Shape) -> Result<()> {
        let map = mapping_mut(inode)?;
        let leaf = self.leaf_block(s, map)?;
        if leaf.bests.len() as u64 > s.per_free() {
            return Err(invalid("folder leaf bests", leaf.bests.len() as u64));
        }
        let root = Index {
            forw: 0,
            back: 0,
            level: 0,
            entries: leaf.entries,
        };
        // One pair more per block than a leaf holds without its bests.
        let max = s.len.saturating_sub(LEAF_HDR) / 8;
        if root.entries.len() > max {
            return Err(invalid("folder leaf entries", root.entries.len() as u64));
        }
        self.write_index(&s.tree(), map, s.leaf, &root)?;
        self.map_new(s.owner, Which::Data, map, s.free, s.count)?;
        self.put_free_block(s, map, 0, &leaf.bests)?;
        Ok(())
    }

    fn node_add(&mut self, inode: &mut Inode, s: &Shape, e: &DirEntry) -> Result<()> {
        let map = mapping_mut(inode)?;
        let need = entry_size(e.name.len());
        let per = s.per_free().max(1);
        let mut room = None;
        for index in Self::free_indices(s, map) {
            let bests = self.free_block(s, map, index)?;
            if let Some(j) = bests
                .iter()
                .position(|&b| b != NO_BLOCK && usize::from(b) >= need)
            {
                room = Some(index.saturating_mul(per).saturating_add(j as u64));
                break;
            }
        }
        let (db, at, best) = match room {
            Some(db) => {
                let (at, best) = self.write_into(s, map, db, e)?;
                (db, at, best)
            }
            None => {
                // The first data block number with nothing mapped.
                let db = (0..MAX_DATA_BLOCKS)
                    .find(|&db| map.block(s.data_off(db)).is_none())
                    .ok_or_else(|| limit("folder data blocks", MAX_DATA_BLOCKS))?;
                let (at, best) = self.new_data(s, map, db, e)?;
                (db, at, best)
            }
        };
        let index = db.checked_div(per).unwrap_or(0);
        let slot = usize::try_from(db.checked_rem(per).unwrap_or(0))
            .map_err(|_| other("a folder block out of range"))?;
        let mut bests = if map.block(s.free_off(index)).is_some() {
            self.free_block(s, map, index)?
        } else {
            self.map_new(s.owner, Which::Data, map, s.free_off(index), s.count)?;
            Vec::new()
        };
        if bests.len() <= slot {
            bests.resize(slot.saturating_add(1), NO_BLOCK);
        }
        *bests
            .get_mut(slot)
            .ok_or_else(|| other("a folder best missing"))? = best;
        self.put_free_block(s, map, index, &bests)?;
        let address = s.address(db, at)?;
        self.index_insert(&s.tree(), map, name_hash(&e.name), address)?;
        inode.size = inode
            .size
            .max(db.saturating_add(1).saturating_mul(s.len as u64));
        Ok(())
    }

    /// Takes the entry `name` out and returns it.
    pub fn dir_remove(&mut self, inode: &mut Inode, name: &[u8]) -> Result<DirEntry> {
        let missing = || other("no entry of that name in the folder");
        let form = self.dir_form(inode)?;
        let s = self.shape(inode)?;
        if let Fork::Local(bytes) = &inode.data {
            let mut short = Short::parse(bytes)?;
            let at = short
                .entries
                .iter()
                .position(|e| e.1.name == name)
                .ok_or_else(missing)?;
            let gone = short.entries.remove(at).1;
            let bytes = short.encode()?;
            inode.size = bytes.len() as u64;
            inode.data = Fork::Local(bytes);
            return Ok(gone);
        }
        if name == b"." || name == b".." {
            return Err(invalid("name length", name.len() as u64));
        }
        let (address, entry) = self.find(inode, form, name)?.ok_or_else(missing)?;
        let hash = name_hash(name);
        let (db, at) = s.place(address);
        let map = mapping_mut(inode)?;
        let mut d = self.data_block(&s, map, db, form == Form::Block)?;
        dirdata::remove(&mut d.bytes, d.end, at)?;
        if form == Form::Block {
            take_sorted(&mut d.index, hash, address)?;
            if !Self::set_block_index(&s, &mut d)? {
                return Err(other("a folder block that cannot shrink its index"));
            }
            self.put_data(&s, map, db, d.bytes)?;
            self.block_to_short(inode, &s)?;
            return Ok(entry);
        }
        let emptied = db != 0 && dirdata::is_empty(&d.bytes, d.end)?;
        let best = if emptied {
            self.unmap_blocks(
                s.owner,
                Which::Data,
                map,
                s.data_off(db),
                u64::from(s.count),
            )?;
            NO_BLOCK
        } else {
            let best = dirdata::longest(&d.bytes)?;
            self.put_data(&s, map, db, d.bytes)?;
            best
        };
        let slot = usize::try_from(db).map_err(|_| other("a folder block out of range"))?;
        if form == Form::Leaf {
            let mut leaf = self.leaf_block(&s, map)?;
            take_sorted(&mut leaf.entries, hash, address)?;
            *leaf
                .bests
                .get_mut(slot)
                .ok_or_else(|| invalid("folder leaf bests", db))? = best;
            while leaf.bests.last() == Some(&NO_BLOCK) {
                leaf.bests.pop();
            }
            self.put_leaf(&s, map, &leaf)?;
            inode.size = (leaf.bests.len() as u64).saturating_mul(s.len as u64);
            return Ok(entry);
        }
        let per = s.per_free().max(1);
        let index = db.checked_div(per).unwrap_or(0);
        let slot = usize::try_from(db.checked_rem(per).unwrap_or(0))
            .map_err(|_| other("a folder block out of range"))?;
        let mut bests = self.free_block(&s, map, index)?;
        *bests
            .get_mut(slot)
            .ok_or_else(|| invalid("folder free index", db))? = best;
        while bests.last() == Some(&NO_BLOCK) {
            bests.pop();
        }
        if bests.is_empty() && index != 0 {
            self.unmap_blocks(
                s.owner,
                Which::Data,
                map,
                s.free_off(index),
                u64::from(s.count),
            )?;
        } else {
            self.put_free_block(&s, map, index, &bests)?;
        }
        self.index_remove(&s.tree(), map, hash, address)?;
        if emptied {
            let last = Self::data_blocks(&s, map)?
                .last()
                .map_or(0, |&d| d.saturating_add(1));
            inode.size = last.saturating_mul(s.len as u64);
        }
        Ok(entry)
    }

    /// Moves a block folder into its inode when it fits there.
    fn block_to_short(&mut self, inode: &mut Inode, s: &Shape) -> Result<()> {
        let map = mapping(inode)?.clone();
        let d = self.data_block(s, &map, 0, true)?;
        // "." and ".." and at most what a short folder can count.
        if d.index.len() > 2 + usize::from(u8::MAX) {
            return Ok(());
        }
        let mut short = Short {
            parent: 0,
            entries: Vec::new(),
        };
        for r in dirdata::regions(&d.bytes, d.end)? {
            if r.free {
                continue;
            }
            let e = dirdata::entry_at(&d.bytes, r.at)?;
            match e.name.as_slice() {
                b"." => {}
                b".." => short.parent = e.ino,
                _ => short.entries.push((0, e)),
            }
        }
        short.repack()?;
        let mut moved = inode.clone();
        if !self.put_short(&mut moved, s, &short)? {
            return Ok(());
        }
        let mut gone = map;
        self.unmap_blocks(s.owner, Which::Data, &mut gone, 0, u64::from(s.count))?;
        // The tree of a fork that had one is dropped when the inode is
        // written; a local fork has none to carry it.
        self.drop_bmbt(s.owner, Which::Data, &mut gone)?;
        *inode = moved;
        Ok(())
    }

    /// Points the entry `name` at another inode.
    pub fn dir_replace(
        &mut self,
        inode: &mut Inode,
        name: &[u8],
        ino: u64,
        ftype: u8,
    ) -> Result<()> {
        let missing = || other("no entry of that name in the folder");
        let form = self.dir_form(inode)?;
        let s = self.shape(inode)?;
        if let Fork::Local(bytes) = &inode.data {
            let mut short = Short::parse(bytes)?;
            if name == b".." {
                short.parent = ino;
            } else {
                let e = short
                    .entries
                    .iter_mut()
                    .find(|e| e.1.name == name)
                    .ok_or_else(missing)?;
                e.1.ino = ino;
                e.1.ftype = ftype;
            }
            if self.put_short(inode, &s, &short)? {
                return Ok(());
            }
            // A wider inode number may no longer fit.
            self.short_to_block(inode, &s, &short)?;
            return Ok(());
        }
        let (address, entry) = self.find(inode, form, name)?.ok_or_else(missing)?;
        let (db, at) = s.place(address);
        let map = mapping(inode)?;
        let mut d = self.data_block(&s, map, db, form == Form::Block)?;
        super::put64(&mut d.bytes, at, ino)?;
        let type_at = at.saturating_add(9).saturating_add(entry.name.len());
        *d.bytes
            .get_mut(type_at)
            .ok_or_else(|| other("a folder entry past its block"))? = ftype;
        self.put_data(&s, map, db, d.bytes)
    }

    /// Frees every block of a folder that is going away.
    pub fn dir_clear(&mut self, inode: &mut Inode) -> Result<()> {
        let s = self.shape(inode)?;
        if let Fork::Map(map) = &mut inode.data {
            self.unmap_blocks(s.owner, Which::Data, map, 0, u64::MAX)?;
        } else {
            inode.data = Fork::Map(Mapping::default());
        }
        inode.size = 0;
        Ok(())
    }
}
