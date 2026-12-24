// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes, parent pointers among them, and long symbolic links.
//!
//! The attribute fork is written whole from the list of attributes: in the
//! inode (short form) when they fit, else in one leaf block, else in leaves in
//! hash order under nodes, with the root in the fork's first block (node
//! form). Large values are in blocks of their own and stay where they are; the
//! leaves and nodes are written again over the blocks the old ones had. A
//! change whose log records do not fit the log is refused before anything is
//! written.

use std::collections::HashSet;

use atlas_fs_core::error::Result;

use super::bmap::{Mapping, Which};
use super::buf::Kind;
use super::da::INFO;
use super::dirindex::put_pairs;
use super::hash::{name_hash, parent_hash};
use super::inode::{Fork, Inode};
use super::space::Space;
use super::{put16, put32, put64};
use crate::bytes::{be16, be32, be64, slice, u8_at};
use crate::{invalid, limit, other};

const LEAF: u32 = 0x3BEE;
const NODE: u32 = 0x3EBE;
const REMOTE: u32 = 0x5841_524D; // "XARM"
const LINK: u32 = 0x5853_4C4D; // "XSLM"
const LEAF_HDR: usize = 80;
const NODE_HDR: usize = 64;
/// The deepest attribute tree XFS takes.
const MAX_LEVEL: u16 = 5;
/// The most bytes of leaves and nodes one list is read or rewritten in.
const MAX_TREE_BYTES: u64 = 64 << 20;
/// The header of a remote value or link block.
const BLOCK_HDR: usize = 56;
const NO_LSN: u64 = u64::MAX;

pub(crate) const LOCAL: u8 = 0x01;
pub(crate) const ROOT: u8 = 0x02;
pub(crate) const SECURE: u8 = 0x04;
pub(crate) const PARENT: u8 = 0x08;
/// A change in progress that never finished.
const INCOMPLETE: u8 = 0x80;

const MAX_VALUE: usize = 65536;
/// The longest link target XFS takes.
pub(crate) const MAX_LINK: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Bytes(Vec<u8>),
    /// In blocks of the attribute fork, from file block `block`.
    Remote {
        block: u32,
        len: u32,
    },
}

/// One attribute. `flags` holds its namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attr {
    pub flags: u8,
    pub name: Vec<u8>,
    pub value: Value,
}

impl Attr {
    fn hash(&self) -> Result<u32> {
        if self.flags & PARENT == 0 {
            return Ok(name_hash(&self.name));
        }
        match &self.value {
            Value::Bytes(v) if v.len() == 12 => Ok(parent_hash(&self.name, be64(v, 0)?)),
            _ => Err(invalid("parent pointer value", 0)),
        }
    }

    /// Whether this is the attribute `name` of namespace `flags`; parent
    /// pointers of one name differ by their values.
    fn is(&self, flags: u8, name: &[u8], value: Option<&[u8]>) -> bool {
        self.flags == flags
            && self.name == name
            && value.is_none_or(|v| matches!(&self.value, Value::Bytes(b) if b == v))
    }
}

/// Whether a value is kept in blocks of its own in any form: with its name it
/// would take three quarters of a block of `size` bytes or more.
fn too_large(name: usize, value: usize, size: usize) -> bool {
    local_size(name, value) >= (size / 2).saturating_add(size / 4)
}

/// The room one entry takes in a leaf, its slot included.
fn entry_room(a: &Attr) -> usize {
    match &a.value {
        Value::Bytes(v) => local_size(a.name.len(), v.len()),
        Value::Remote { .. } => remote_size(a.name.len()),
    }
    .saturating_add(8)
}

/// `list`, in hash order, cut into the leaves of `size` bytes that hold it.
fn cut_leaves(list: &[(u32, Attr)], size: usize) -> Vec<&[(u32, Attr)]> {
    let mut out = Vec::new();
    let (mut rest, mut used, mut taken) = (list, LEAF_HDR, 0usize);
    for (_, a) in list {
        let room = entry_room(a);
        if taken > 0 && used.saturating_add(room) > size {
            let (leaf, after) = rest.split_at(taken.min(rest.len()));
            out.push(leaf);
            (rest, used, taken) = (after, LEAF_HDR, 0);
        }
        used = used.saturating_add(room);
        taken = taken.saturating_add(1);
    }
    out.push(rest);
    out
}

/// A node `level` blocks above the leaves: each child's highest hash and file
/// block.
fn encode_node(
    size: usize,
    level: u16,
    (back, forw): (u32, u32),
    children: &[(u32, u32)],
) -> Result<Vec<u8>> {
    let mut b = vec![0u8; size];
    put32(&mut b, 0, forw)?;
    put32(&mut b, 4, back)?;
    INFO.set_magic(&mut b, NODE)?;
    let count = u16::try_from(children.len()).map_err(|_| other("too many attributes"))?;
    put16(&mut b, 56, count)?;
    put16(&mut b, 58, level)?;
    put_pairs(&mut b, NODE_HDR, children)?;
    Ok(b)
}

/// The blocks before and after position `i` of one level.
fn siblings(blocks: &[u32], i: usize) -> (u32, u32) {
    let at = |i: Option<usize>| i.and_then(|i| blocks.get(i)).copied().unwrap_or(0);
    (at(i.checked_sub(1)), at(i.checked_add(1)))
}

/// The value of a parent pointer: the parent's inode number and generation.
pub(crate) fn parent_value(parent: u64, generation: u32) -> Vec<u8> {
    let mut v = parent.to_be_bytes().to_vec();
    v.extend_from_slice(&generation.to_be_bytes());
    v
}

fn local_size(name: usize, value: usize) -> usize {
    name.saturating_add(value)
        .saturating_add(3)
        .next_multiple_of(4)
}

/// The room an entry whose value is in blocks of its own takes: more than
/// its fields (as measured on kernel-made leaves: 12 bytes for a name of 1
/// byte, 16 from 2 to 5, 20 from 6).
fn remote_size(name: usize) -> usize {
    name.saturating_add(11).next_multiple_of(4)
}

fn parse_short(b: &[u8]) -> Result<Vec<Attr>> {
    let count = usize::from(u8_at(b, 2)?);
    let mut at = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = usize::from(u8_at(b, at)?);
        let value_len = usize::from(u8_at(b, at.saturating_add(1))?);
        let flags = u8_at(b, at.saturating_add(2))?;
        let name_at = at.saturating_add(3);
        let value_at = name_at.saturating_add(name_len);
        out.push(Attr {
            flags,
            name: slice(b, name_at, name_len)?.to_vec(),
            value: Value::Bytes(slice(b, value_at, value_len)?.to_vec()),
        });
        at = value_at.saturating_add(value_len);
    }
    if at != b.len() {
        return Err(invalid("short attribute list size", b.len() as u64));
    }
    Ok(out)
}

/// The short form, if every attribute can be written in it.
fn encode_short(list: &[Attr]) -> Option<Vec<u8>> {
    let count = u8::try_from(list.len()).ok()?;
    let mut out = vec![0, 0, count, 0];
    for a in list {
        let Value::Bytes(v) = &a.value else {
            return None;
        };
        out.push(u8::try_from(a.name.len()).ok()?);
        out.push(u8::try_from(v.len()).ok()?);
        out.push(a.flags);
        out.extend_from_slice(&a.name);
        out.extend_from_slice(v);
    }
    let total = u16::try_from(out.len()).ok()?;
    out.get_mut(..2)?.copy_from_slice(&total.to_be_bytes());
    Some(out)
}

impl Space {
    /// The attributes of a leaf block.
    fn parse_leaf(&self, b: &[u8]) -> Result<Vec<Attr>> {
        let count = usize::from(be16(b, 56)?);
        if count > b.len().saturating_sub(LEAF_HDR) / 8 {
            return Err(invalid("attribute leaf entries", count as u64));
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let at = LEAF_HDR.saturating_add(i.saturating_mul(8));
            let name_at = usize::from(be16(b, at.saturating_add(4))?);
            let flags = u8_at(b, at.saturating_add(6))?;
            if name_at < LEAF_HDR.saturating_add(count.saturating_mul(8)) {
                return Err(invalid("attribute name offset", name_at as u64));
            }
            if flags & INCOMPLETE != 0 {
                continue;
            }
            let attr = if flags & LOCAL != 0 {
                let value_len = usize::from(be16(b, name_at)?);
                let name_len = usize::from(u8_at(b, name_at.saturating_add(2))?);
                let name = name_at.saturating_add(3);
                Attr {
                    flags: flags & !LOCAL,
                    name: slice(b, name, name_len)?.to_vec(),
                    value: Value::Bytes(
                        slice(b, name.saturating_add(name_len), value_len)?.to_vec(),
                    ),
                }
            } else {
                let len = be32(b, name_at.saturating_add(4))?;
                if len as usize > MAX_VALUE {
                    return Err(invalid("attribute value length", u64::from(len)));
                }
                let name_len = usize::from(u8_at(b, name_at.saturating_add(8))?);
                Attr {
                    flags,
                    name: slice(b, name_at.saturating_add(9), name_len)?.to_vec(),
                    value: Value::Remote {
                        block: be32(b, name_at)?,
                        len,
                    },
                }
            };
            out.push(attr);
        }
        Ok(out)
    }

    /// The attributes of `inode`, in any form.
    pub fn attr_list(&mut self, inode: &Inode) -> Result<Vec<Attr>> {
        match &inode.attr {
            None => Ok(Vec::new()),
            Some(Fork::Local(b)) => parse_short(b),
            Some(Fork::Map(m)) if m.extents.is_empty() => Ok(Vec::new()),
            Some(Fork::Map(m)) => self.tree_list(inode.ino, m),
            Some(Fork::Dev(_)) => Err(invalid("attribute fork format", inode.ino)),
        }
    }

    /// Down the left edge from the root at block 0 to the first leaf, then
    /// along the chain of leaves.
    fn tree_list(&mut self, owner: u64, map: &Mapping) -> Result<Vec<Attr>> {
        let budget = MAX_TREE_BYTES
            .checked_div(u64::from(self.geo.block_size))
            .unwrap_or(0);
        let mut off = 0u64;
        let mut b = self.meta_block(owner, map, off, 1, INFO)?;
        let mut above = MAX_LEVEL.saturating_add(1);
        while INFO.magic(&b)? == NODE {
            let level = be16(&b, 58)?;
            if level == 0 || level >= above || be16(&b, 56)? == 0 {
                return Err(invalid("attribute node level", u64::from(level)));
            }
            above = level;
            off = u64::from(be32(&b, NODE_HDR.saturating_add(4))?);
            b = self.meta_block(owner, map, off, 1, INFO)?;
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        loop {
            if !seen.insert(off) {
                return Err(other("the attribute blocks form a loop"));
            }
            if seen.len() as u64 > budget {
                return Err(limit("bytes of attribute blocks", MAX_TREE_BYTES));
            }
            let magic = INFO.magic(&b)?;
            if magic != LEAF {
                return Err(invalid("attribute block magic", u64::from(magic)));
            }
            out.append(&mut self.parse_leaf(&b)?);
            off = u64::from(be32(&b, 0)?);
            if off == 0 {
                return Ok(out);
            }
            b = self.meta_block(owner, map, off, 1, INFO)?;
        }
    }

    fn remote_room(&self) -> usize {
        (self.geo.block_size as usize)
            .saturating_sub(BLOCK_HDR)
            .max(1)
    }

    /// Writes `bytes` in headed blocks at file block `from` of a fork, which
    /// are mapped already.
    fn put_headed(
        &mut self,
        owner: u64,
        map: &Mapping,
        from: u64,
        magic: u32,
        bytes: &[u8],
    ) -> Result<()> {
        let room = self.remote_room();
        for (i, piece) in bytes.chunks(room).enumerate() {
            let off = from.saturating_add(i as u64);
            let offset = self.run_offset(map, off, 1)?;
            let first = map
                .block(off)
                .ok_or_else(|| other("a block that is not mapped"))?;
            let (agno, _) = self.geo.split(first)?;
            let lsn = if magic == REMOTE {
                NO_LSN
            } else {
                self.ag(agno)?.agf_lsn()?
            };
            let mut b = vec![0u8; self.geo.block_size as usize];
            put32(&mut b, 0, magic)?;
            let skip = i.saturating_mul(room);
            put32(
                &mut b,
                4,
                u32::try_from(skip).map_err(|_| other("a value too long"))?,
            )?;
            put32(
                &mut b,
                8,
                u32::try_from(piece.len()).map_err(|_| other("a value too long"))?,
            )?;
            let uuid = self.geo.uuid;
            b.get_mut(16..32)
                .ok_or_else(|| other("a short block"))?
                .copy_from_slice(&uuid);
            put64(&mut b, 32, owner)?;
            put64(&mut b, 40, offset / 512)?;
            put64(&mut b, 48, lsn)?;
            b.get_mut(BLOCK_HDR..BLOCK_HDR.saturating_add(piece.len()))
                .ok_or_else(|| other("a short block"))?
                .copy_from_slice(piece);
            self.bufs.create(offset, Kind::Da, b);
        }
        Ok(())
    }

    /// Reads `len` bytes kept in headed blocks from file block `from`.
    fn read_headed(
        &mut self,
        owner: u64,
        map: &Mapping,
        from: u64,
        magic: u32,
        len: usize,
    ) -> Result<Vec<u8>> {
        let room = self.remote_room();
        let mut out = Vec::with_capacity(len.min(MAX_VALUE));
        let mut off = from;
        while out.len() < len {
            let offset = self.run_offset(map, off, 1)?;
            let size = self.geo.block_size as usize;
            let b = self.bufs.read(offset, size, Kind::Da)?;
            let want = len.saturating_sub(out.len()).min(room);
            if be32(b, 0)? != magic
                || be32(b, 4)? as usize != out.len()
                || (be32(b, 8)? as usize) < want
                || be64(b, 32)? != owner
                || be64(b, 40)? != offset / 512
            {
                return Err(invalid("a value block of another file", off));
            }
            out.extend_from_slice(slice(b, BLOCK_HDR, want)?);
            off = off.saturating_add(1);
        }
        Ok(out)
    }

    /// The value of an attribute of `inode`.
    pub fn attr_value(&mut self, inode: &Inode, attr: &Attr) -> Result<Vec<u8>> {
        match &attr.value {
            Value::Bytes(v) => Ok(v.clone()),
            Value::Remote { block, len } => {
                let map = inode
                    .attr
                    .as_ref()
                    .and_then(Fork::mapping)
                    .ok_or_else(|| invalid("remote value without blocks", inode.ino))?;
                self.read_headed(inode.ino, map, u64::from(*block), REMOTE, *len as usize)
            }
        }
    }

    /// Sets the attribute `name` of namespace `flags`, replacing one of the
    /// same name. A parent pointer is added beside others of its name.
    pub fn attr_set(
        &mut self,
        inode: &mut Inode,
        flags: u8,
        name: &[u8],
        value: &[u8],
    ) -> Result<()> {
        if name.is_empty() || name.len() > 255 || value.len() > MAX_VALUE {
            return Err(invalid("attribute length", name.len() as u64));
        }
        let mut list = self.attr_list(inode)?;
        let same = (flags & PARENT != 0).then_some(value);
        let mut gone = Vec::new();
        list.retain(|a| {
            let hit = a.is(flags, name, same);
            if hit {
                gone.push(a.clone());
            }
            !hit
        });
        list.push(Attr {
            flags,
            name: name.to_vec(),
            value: Value::Bytes(value.to_vec()),
        });
        self.put_attrs(inode, list, &gone)
    }

    /// Removes the attribute `name`; `value` picks among parent pointers.
    /// `false` when there is none.
    pub fn attr_remove(
        &mut self,
        inode: &mut Inode,
        flags: u8,
        name: &[u8],
        value: Option<&[u8]>,
    ) -> Result<bool> {
        let mut list = self.attr_list(inode)?;
        let Some(at) = list.iter().position(|a| a.is(flags, name, value)) else {
            return Ok(false);
        };
        let gone = list.remove(at);
        self.put_attrs(inode, list, &[gone])?;
        Ok(true)
    }

    /// Frees the whole attribute fork, whatever its form.
    pub fn attr_clear(&mut self, inode: &mut Inode) -> Result<()> {
        if let Some(Fork::Map(mut m)) = inode.attr.take() {
            self.unmap_blocks(inode.ino, Which::Attr, &mut m, 0, u64::MAX)?;
            self.drop_bmbt(inode.ino, Which::Attr, &mut m)?;
        }
        inode.attr = None;
        inode.forkoff = 0;
        Ok(())
    }

    /// Writes the attribute fork anew from `list`; `gone` are the entries
    /// that left it.
    fn put_attrs(&mut self, inode: &mut Inode, mut list: Vec<Attr>, gone: &[Attr]) -> Result<()> {
        if list.is_empty() {
            return self.attr_clear(inode);
        }
        let mut map = match inode.attr.take() {
            Some(Fork::Map(m)) => m,
            _ => Mapping::default(),
        };
        let room = self.remote_room() as u64;
        for a in gone {
            if let Value::Remote { block, len } = a.value {
                let blocks = u64::from(len).div_ceil(room).max(1);
                self.unmap_blocks(inode.ino, Which::Attr, &mut map, u64::from(block), blocks)?;
            }
        }
        let data = inode.data.min_bytes();
        if let Some(short) = encode_short(&list)
            && let Some(off) = Inode::place(&self.geo, inode.forkoff, data, Some(short.len()))
        {
            self.unmap_blocks(inode.ino, Which::Attr, &mut map, 0, u64::MAX)?;
            self.drop_bmbt(inode.ino, Which::Attr, &mut map)?;
            inode.forkoff = off;
            inode.attr = Some(Fork::Local(short));
            return Ok(());
        }
        // Blocks. The data fork must leave room for one extent of them.
        if Inode::place(&self.geo, inode.forkoff, data, Some(16)).is_none() {
            self.make_room_in_inode(inode)?;
        }
        let size = self.geo.block_size as usize;
        if map.block(0).is_none() {
            self.map_new(inode.ino, Which::Attr, &mut map, 0, 1)?;
        }
        for a in &mut list {
            let Value::Bytes(v) = &a.value else {
                continue;
            };
            if !too_large(a.name.len(), v.len(), size) {
                continue;
            }
            let blocks = u32::try_from((v.len() as u64).div_ceil(room).max(1))
                .map_err(|_| limit("attribute value", MAX_VALUE as u64))?;
            let from = map.hole(1, blocks);
            self.map_new(inode.ino, Which::Attr, &mut map, from, blocks)?;
            self.put_headed(inode.ino, &map, from, REMOTE, v)?;
            a.value = Value::Remote {
                block: u32::try_from(from).map_err(|_| other("an attribute block out of range"))?,
                len: u32::try_from(v.len()).map_err(|_| other("a value too long"))?,
            };
        }
        let mut hashed = list
            .into_iter()
            .map(|a| a.hash().map(|h| (h, a)))
            .collect::<Result<Vec<_>>>()?;
        hashed.sort_by_key(|x| x.0);
        self.put_tree(inode.ino, &mut map, &hashed)?;
        inode.attr = Some(Fork::Map(map));
        Ok(())
    }

    /// The blocks of the fork that hold leaves and nodes: all that no value of
    /// `list` is in.
    fn tree_blocks(&self, map: &Mapping, list: &[(u32, Attr)]) -> Result<Vec<u64>> {
        let room = self.remote_room() as u64;
        let mut values: Vec<(u64, u64)> = list
            .iter()
            .filter_map(|(_, a)| match a.value {
                Value::Remote { block, len } => {
                    let from = u64::from(block);
                    let blocks = u64::from(len).div_ceil(room).max(1);
                    Some((from, from.saturating_add(blocks)))
                }
                Value::Bytes(_) => None,
            })
            .collect();
        values.sort_unstable();
        let budget = MAX_TREE_BYTES
            .checked_div(u64::from(self.geo.block_size))
            .unwrap_or(0);
        let mapped: u64 = map.extents.iter().map(|e| u64::from(e.len)).sum();
        // Values lie in the fork too: 64 KiB each at most.
        let value_blocks: u64 = values.iter().map(|v| v.1.saturating_sub(v.0)).sum();
        if mapped > budget.saturating_add(value_blocks) {
            return Err(limit("bytes of attribute blocks", MAX_TREE_BYTES));
        }
        let mut out = Vec::new();
        let mut next = values.iter().peekable();
        for e in &map.extents {
            for i in 0..u64::from(e.len) {
                let off = e.off.saturating_add(i);
                while next.peek().is_some_and(|v| v.1 <= off) {
                    next.next();
                }
                if next.peek().is_none_or(|v| off < v.0) {
                    out.push(off);
                }
            }
        }
        Ok(out)
    }

    /// Writes the leaves of `list`, which is in hash order, and the nodes over
    /// them when there are several, over the blocks the old ones had. Blocks
    /// that are left over are freed.
    fn put_tree(&mut self, owner: u64, map: &mut Mapping, list: &[(u32, Attr)]) -> Result<()> {
        let size = self.geo.block_size as usize;
        let mut spare = self.tree_blocks(map, list)?.into_iter();
        if spare.next() != Some(0) {
            return Err(invalid("an attribute value over the root block", owner));
        }
        let leaves = cut_leaves(list, size);
        if let [only] = leaves.as_slice() {
            let b = Self::encode_leaf(size, only, (0, 0))?;
            self.keep_meta_block(owner, map, 0, b)?;
        } else {
            // The leaves, then each level of nodes until one block holds it.
            let mut level = 0u16;
            let mut blocks = self.tree_places(owner, map, &mut spare, leaves.len())?;
            let mut children = Vec::with_capacity(leaves.len());
            for (i, leaf) in leaves.iter().enumerate() {
                let off = blocks.get(i).copied().unwrap_or(0);
                let b = Self::encode_leaf(size, leaf, siblings(&blocks, i))?;
                self.keep_meta_block(owner, map, u64::from(off), b)?;
                children.push((leaf.last().map_or(0, |e| e.0), off));
            }
            let fan = (size.saturating_sub(NODE_HDR) / 8).max(2);
            while children.len() > fan {
                level = level.saturating_add(1);
                if level >= MAX_LEVEL {
                    return Err(limit("levels of attribute blocks", u64::from(MAX_LEVEL)));
                }
                blocks = self.tree_places(owner, map, &mut spare, children.len().div_ceil(fan))?;
                let mut above = Vec::with_capacity(blocks.len());
                for (i, part) in children.chunks(fan).enumerate() {
                    let off = blocks.get(i).copied().unwrap_or(0);
                    let b = encode_node(size, level, siblings(&blocks, i), part)?;
                    self.keep_meta_block(owner, map, u64::from(off), b)?;
                    above.push((part.last().map_or(0, |e| e.0), off));
                }
                children = above;
            }
            let b = encode_node(size, level.saturating_add(1), (0, 0), &children)?;
            self.keep_meta_block(owner, map, 0, b)?;
        }
        for off in spare {
            self.unmap_blocks(owner, Which::Attr, map, off, 1)?;
        }
        Ok(())
    }

    /// `count` file blocks for one level: old ones first, then new ones.
    fn tree_places(
        &mut self,
        owner: u64,
        map: &mut Mapping,
        spare: &mut impl Iterator<Item = u64>,
        count: usize,
    ) -> Result<Vec<u32>> {
        let mut out = Vec::with_capacity(count);
        // A new block is mapped as it is found, so the next hole is after it.
        for _ in 0..count {
            let off = match spare.next() {
                Some(off) => off,
                None => {
                    let off = map.hole(1, 1);
                    self.map_new(owner, Which::Attr, map, off, 1)?;
                    off
                }
            };
            out.push(u32::try_from(off).map_err(|_| other("an attribute block out of range"))?);
        }
        Ok(out)
    }

    fn encode_leaf(size: usize, list: &[(u32, Attr)], (back, forw): (u32, u32)) -> Result<Vec<u8>> {
        let mut b = vec![0u8; size];
        put32(&mut b, 0, forw)?;
        put32(&mut b, 4, back)?;
        INFO.set_magic(&mut b, LEAF)?;
        let count = u16::try_from(list.len()).map_err(|_| other("too many attributes"))?;
        put16(&mut b, 56, count)?;
        let table = LEAF_HDR.saturating_add(list.len().saturating_mul(8));
        let mut end = size;
        for (i, (hash, a)) in list.iter().enumerate() {
            let (len, flags) = match &a.value {
                Value::Bytes(v) => (local_size(a.name.len(), v.len()), a.flags | LOCAL),
                Value::Remote { .. } => (remote_size(a.name.len()), a.flags),
            };
            end = end
                .checked_sub(len)
                .filter(|&e| e >= table)
                .ok_or_else(|| other("an attribute leaf too full"))?;
            let name_len = u8::try_from(a.name.len()).map_err(|_| other("a name too long"))?;
            let name_at = match &a.value {
                Value::Bytes(v) => {
                    put16(
                        &mut b,
                        end,
                        u16::try_from(v.len()).map_err(|_| other("a value too long"))?,
                    )?;
                    set(&mut b, end.saturating_add(2), &[name_len])?;
                    let value_at = end.saturating_add(3).saturating_add(a.name.len());
                    set(&mut b, value_at, v)?;
                    end.saturating_add(3)
                }
                Value::Remote { block, len } => {
                    put32(&mut b, end, *block)?;
                    put32(&mut b, end.saturating_add(4), *len)?;
                    set(&mut b, end.saturating_add(8), &[name_len])?;
                    end.saturating_add(9)
                }
            };
            set(&mut b, name_at, &a.name)?;
            let at = LEAF_HDR.saturating_add(i.saturating_mul(8));
            put32(&mut b, at, *hash)?;
            put16(
                &mut b,
                at.saturating_add(4),
                u16::try_from(end).map_err(|_| other("a block too long"))?,
            )?;
            set(&mut b, at.saturating_add(6), &[flags])?;
        }
        let short = |v: usize| u16::try_from(v).map_err(|_| other("a block too long"));
        put16(&mut b, 58, short(size.saturating_sub(end))?)?;
        put16(&mut b, 60, short(end)?)?;
        put16(&mut b, 64, short(table)?)?;
        put16(&mut b, 66, short(end.saturating_sub(table))?)?;
        Ok(b)
    }

    /// Moves a short folder or link out of the inode, so that an attribute
    /// fork has room.
    fn make_room_in_inode(&mut self, inode: &mut Inode) -> Result<()> {
        let Fork::Local(bytes) = &inode.data else {
            return Err(other("no room in the inode for attributes"));
        };
        if inode.is_dir() {
            self.dir_unshorten(inode)
        } else {
            let bytes = bytes.clone();
            self.link_blocks(inode, &bytes)
        }
    }

    fn link_blocks(&mut self, inode: &mut Inode, target: &[u8]) -> Result<()> {
        let blocks = u32::try_from(target.len().div_ceil(self.remote_room()).max(1))
            .map_err(|_| other("a link too long"))?;
        let mut map = Mapping::default();
        self.map_new(inode.ino, Which::Data, &mut map, 0, blocks)?;
        self.put_headed(inode.ino, &map, 0, LINK, target)?;
        inode.data = Fork::Map(map);
        Ok(())
    }

    /// Gives a new symbolic link its target.
    pub fn link_set(&mut self, inode: &mut Inode, target: &[u8]) -> Result<()> {
        if target.is_empty() || target.len() > MAX_LINK || target.contains(&0) {
            return Err(invalid("link target length", target.len() as u64));
        }
        inode.size = target.len() as u64;
        let attr = inode.attr.as_ref().map(Fork::min_bytes);
        if Inode::place(&self.geo, inode.forkoff, target.len(), attr).is_some() {
            inode.data = Fork::Local(target.to_vec());
            return Ok(());
        }
        self.link_blocks(inode, target)
    }

    /// The target of a symbolic link.
    #[cfg(test)]
    pub fn link_target(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        match &inode.data {
            Fork::Local(b) => Ok(b.clone()),
            Fork::Map(m) => {
                let len = usize::try_from(inode.size)
                    .ok()
                    .filter(|&n| n <= MAX_LINK)
                    .ok_or_else(|| invalid("link target length", inode.size))?;
                self.read_headed(inode.ino, m, 0, LINK, len)
            }
            Fork::Dev(_) => Err(invalid("link data fork", inode.ino)),
        }
    }
}

fn set(b: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    at.checked_add(bytes.len())
        .and_then(|end| b.get_mut(at..end))
        .ok_or_else(|| other("a structure is shorter than its fields"))?
        .copy_from_slice(bytes);
    Ok(())
}

// `ROOT` and `SECURE` name the trusted and security namespaces the operations
// map xattr names to.
const _: u8 = ROOT | SECURE;

#[cfg(test)]
mod tests {
    #[test]
    fn entry_sizes_are_the_kernels() {
        let remote: Vec<usize> = (1..=8).map(super::remote_size).collect();
        assert_eq!(remote, [12, 16, 16, 16, 16, 20, 20, 20]);
        // A parent pointer of a name of one byte.
        assert_eq!(super::local_size(1, 12), 16);
    }
}
