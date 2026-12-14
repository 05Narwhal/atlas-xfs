// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes, parent pointers among them, and long symbolic links.
//!
//! The attribute fork is written whole from the list of attributes: in the
//! inode (short form) when they fit, else in one leaf block, with large values
//! in remote blocks. A list too large for one leaf block needs the node form,
//! which is not written (it takes about 140 hard links, or hundreds of
//! attributes, to get there): changing such a list is refused, removing the
//! file is not.

use atlas_fs_core::error::{Error, Result};

use super::bmap::{Mapping, Which};
use super::buf::Kind;
use super::da::INFO;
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

/// Which values of `list` go into remote blocks so that one leaf block of
/// `size` bytes holds it: those too large to stay (three quarters of a
/// block), then the largest others until it fits. `None` when it cannot.
fn remote_choice(list: &[Attr], size: usize) -> Option<Vec<usize>> {
    let local_max = (size / 2).saturating_add(size / 4);
    let mut used = LEAF_HDR;
    let mut away = Vec::new();
    // What moving a local value out would save, and which it is.
    let mut could = Vec::new();
    for (i, a) in list.iter().enumerate() {
        let name = a.name.len();
        let entry = match &a.value {
            Value::Bytes(v) => {
                let local = local_size(name, v.len());
                if local >= local_max {
                    away.push(i);
                    remote_size(name)
                } else {
                    if a.flags & PARENT == 0 && local > remote_size(name) {
                        could.push((local.saturating_sub(remote_size(name)), i));
                    }
                    local
                }
            }
            Value::Remote { .. } => remote_size(name),
        };
        used = used.saturating_add(entry).saturating_add(8);
    }
    could.sort_unstable();
    while used > size {
        let (saved, i) = could.pop()?;
        used = used.saturating_sub(saved);
        away.push(i);
    }
    Some(away)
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

    /// The attributes of `inode`; the node form is refused.
    pub fn attr_list(&mut self, inode: &Inode) -> Result<Vec<Attr>> {
        match &inode.attr {
            None => Ok(Vec::new()),
            Some(Fork::Local(b)) => parse_short(b),
            Some(Fork::Map(m)) if m.extents.is_empty() => Ok(Vec::new()),
            Some(Fork::Map(m)) => {
                let b = self.meta_block(inode.ino, m, 0, 1, INFO)?;
                match INFO.magic(&b)? {
                    LEAF => self.parse_leaf(&b),
                    NODE => Err(Error::unsupported(
                        "a file with this many attributes or hard links: change it on Linux",
                    )),
                    found => Err(invalid("attribute block magic", u64::from(found))),
                }
            }
            Some(Fork::Dev(_)) => Err(invalid("attribute fork format", inode.ino)),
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
        // A leaf block. The data fork must leave room for one extent of it.
        if Inode::place(&self.geo, inode.forkoff, data, Some(16)).is_none() {
            self.make_room_in_inode(inode)?;
        }
        let size = self.geo.block_size as usize;
        let away = remote_choice(&list, size).ok_or_else(|| {
            Error::unsupported(
                "this many attributes or hard links on one file are not written: use Linux",
            )
        })?;
        if map.block(0).is_none() {
            self.map_new(inode.ino, Which::Attr, &mut map, 0, 1)?;
        }
        for (i, a) in list.iter_mut().enumerate() {
            let Value::Bytes(v) = &a.value else {
                continue;
            };
            if !away.contains(&i) {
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
        let b = Self::encode_leaf(size, &hashed)?;
        self.put_meta_block(inode.ino, &map, 0, 1, INFO, b)?;
        inode.attr = Some(Fork::Map(map));
        Ok(())
    }

    fn encode_leaf(size: usize, list: &[(u32, Attr)]) -> Result<Vec<u8>> {
        let mut b = vec![0u8; size];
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
