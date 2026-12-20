// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes as the reader sees them: in the inode (short form), in
//! one leaf block, or in leaves under a B-tree (node form), with large values
//! in blocks of their own.
//!
//! Every block of a version 5 volume is checked (magic, checksum, owner and
//! address). The walk of the tree and of the leaf chain is bounded and visits
//! no block twice.

use std::collections::HashSet;

use atlas_fs_core::error::{Error, Result};

use super::bytes::{be16, be32, be64, le32, slice, u8_at};
use super::crc::crc32c_zeroed;
use super::inode::{Core, Run};
use super::{Inner, acl, bad_crc, invalid, limit, other};

const LEAF_V4: u16 = 0xFBEE;
const LEAF_V5: u16 = 0x3BEE;
const NODE_V4: u16 = 0xFEBE;
const NODE_V5: u16 = 0x3EBE;
/// "XARM": a block of a large value, version 5.
const REMOTE_MAGIC: u32 = 0x5841_524D;
const REMOTE_HDR: usize = 56;

const LOCAL: u8 = 0x01;
const ROOT: u8 = 0x02;
const SECURE: u8 = 0x04;
/// A change in progress that never finished.
const INCOMPLETE: u8 = 0x80;

/// The longest value XFS takes.
const MAX_VALUE: usize = 65_536;
/// The most bytes of leaf blocks one listing walks.
const MAX_LEAF_BYTES: u64 = 64 << 20;
/// Deepest attribute tree the format produces.
const MAX_LEVEL: u16 = 5;

/// One attribute.
pub(super) struct Attr {
    flags: u8,
    name: Vec<u8>,
    value: Value,
}

enum Value {
    Here(Vec<u8>),
    /// In blocks of the attribute fork, from file block `block`.
    Away {
        block: u32,
        len: u32,
    },
}

impl Attr {
    fn len(&self) -> u64 {
        match &self.value {
            Value::Here(v) => v.len() as u64,
            Value::Away { len, .. } => u64::from(*len),
        }
    }

    /// Whether this holds an ACL, and so is shown under the Linux name in the
    /// Linux form.
    fn is_acl(&self) -> bool {
        self.flags & !LOCAL == ROOT && (self.name == acl::ACCESS || self.name == acl::DEFAULT)
    }

    /// The name programs know it by; `None` for what XFS keeps for itself
    /// (parent pointers).
    pub(super) fn full_name(&self) -> Option<String> {
        let prefix = match self.flags & !LOCAL {
            0 => "user.",
            ROOT if self.name == acl::ACCESS => return Some(acl::ACCESS_NAME.to_owned()),
            ROOT if self.name == acl::DEFAULT => return Some(acl::DEFAULT_NAME.to_owned()),
            ROOT => "trusted.",
            SECURE => "security.",
            // Parent pointers (and what is not yet known).
            _ => return None,
        };
        Some(format!("{prefix}{}", String::from_utf8_lossy(&self.name)))
    }

    /// The size of the value programs read.
    pub(super) fn size(&self) -> u64 {
        if self.is_acl() {
            acl::posix_len(self.len())
        } else {
            self.len()
        }
    }
}

fn parse_short(fork: &[u8]) -> Result<Vec<Attr>> {
    let total = usize::from(be16(fork, 0)?);
    let fork = slice(fork, 0, total)?;
    let count = usize::from(u8_at(fork, 2)?);
    let mut at = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = usize::from(u8_at(fork, at)?);
        let value_len = usize::from(u8_at(fork, at.saturating_add(1))?);
        let flags = u8_at(fork, at.saturating_add(2))?;
        let name_at = at.saturating_add(3);
        let value_at = name_at.saturating_add(name_len);
        out.push(Attr {
            flags,
            name: slice(fork, name_at, name_len)?.to_vec(),
            value: Value::Here(slice(fork, value_at, value_len)?.to_vec()),
        });
        at = value_at.saturating_add(value_len);
    }
    Ok(out)
}

/// The entries of the leaf block `b`.
fn parse_leaf(b: &[u8], v5: bool, out: &mut Vec<Attr>) -> Result<()> {
    let (count_at, table) = if v5 { (56, 80) } else { (12, 32) };
    let count = usize::from(be16(b, count_at)?);
    if count > b.len().saturating_sub(table) / 8 {
        return Err(invalid("attribute leaf entries", count as u64));
    }
    let entries_end = count.saturating_mul(8).saturating_add(table);
    for i in 0..count {
        let at = i.saturating_mul(8).saturating_add(table);
        let name_at = usize::from(be16(b, at.saturating_add(4))?);
        let flags = u8_at(b, at.saturating_add(6))?;
        if name_at < entries_end {
            return Err(invalid("attribute name offset", name_at as u64));
        }
        if flags & INCOMPLETE != 0 {
            continue;
        }
        let (name, value) = if flags & LOCAL != 0 {
            let value_len = usize::from(be16(b, name_at)?);
            let name_len = usize::from(u8_at(b, name_at.saturating_add(2))?);
            let name = name_at.saturating_add(3);
            (
                slice(b, name, name_len)?.to_vec(),
                Value::Here(slice(b, name.saturating_add(name_len), value_len)?.to_vec()),
            )
        } else {
            let len = be32(b, name_at.saturating_add(4))?;
            if len as usize > MAX_VALUE {
                return Err(invalid("attribute value length", u64::from(len)));
            }
            let name_len = usize::from(u8_at(b, name_at.saturating_add(8))?);
            (
                slice(b, name_at.saturating_add(9), name_len)?.to_vec(),
                Value::Away {
                    block: be32(b, name_at)?,
                    len,
                },
            )
        };
        out.push(Attr {
            flags: flags & !LOCAL,
            name,
            value,
        });
    }
    Ok(())
}

impl Inner {
    /// The bytes of block `fblock` of the attribute fork, and where they lie.
    fn attr_block(&self, runs: &[Run], fblock: u64, out: &mut [u8]) -> Result<u64> {
        let idx = runs.partition_point(|r| r.off.saturating_add(r.count) <= fblock);
        let run = runs
            .get(idx)
            .filter(|r| r.off <= fblock && !r.unwritten)
            .ok_or_else(|| invalid("attribute block", fblock))?;
        let fsb = run
            .start
            .checked_add(fblock.saturating_sub(run.off))
            .ok_or_else(|| invalid("br_startblock", run.start))?;
        let at = self.geo.block_offset(fsb)?;
        self.source.read_at(at, out)?;
        Ok(at)
    }

    /// One block of the tree: its magic, with the header of a version 5 block
    /// checked against where it came from.
    fn tree_block(&self, core: &Core, runs: &[Run], fblock: u64, out: &mut [u8]) -> Result<u16> {
        let at = self.attr_block(runs, fblock, out)?;
        let magic = be16(out, 8)?;
        let v5 = matches!(magic, LEAF_V5 | NODE_V5);
        if v5 != self.geo.v5 || !(v5 || matches!(magic, LEAF_V4 | NODE_V4)) {
            return Err(invalid("attribute block magic", u64::from(magic)));
        }
        if v5 {
            if crc32c_zeroed(out, 12) != Some(le32(out, 12)?) {
                return Err(bad_crc("XFS attribute block", at));
            }
            if be64(out, 48)? != core.ino || be64(out, 16)? != at / 512 {
                return Err(invalid("attribute block owner", be64(out, 48)?));
            }
            if slice(out, 32, 16)? != self.geo.meta_uuid {
                return Err(invalid("attribute block uuid", u64::from(be32(out, 32)?)));
            }
        }
        Ok(magic)
    }

    /// The attributes of the inode `core`, whose buffer is `ibuf`.
    pub(super) fn attrs(&self, core: &Core, ibuf: &[u8]) -> Result<Vec<Attr>> {
        let Some(fork) = core.attr_fork(ibuf)? else {
            return Ok(Vec::new());
        };
        if core.aformat == 1 {
            return parse_short(fork);
        }
        let runs = self.load_attr_runs(core, fork)?;
        if runs.is_empty() {
            return Ok(Vec::new());
        }
        let size = self.geo.block_size;
        let len = usize::try_from(size).map_err(|_| invalid("sb_blocksize", size))?;
        let budget = MAX_LEAF_BYTES.checked_div(size).unwrap_or(0);
        let mut block = vec![0u8; len];
        let mut seen = HashSet::new();
        // Down the left edge of the tree to the first leaf.
        let mut fblock = 0u64;
        let mut magic = self.tree_block(core, &runs, fblock, &mut block)?;
        let mut above = MAX_LEVEL.saturating_add(1);
        while matches!(magic, NODE_V4 | NODE_V5) {
            let (count_at, level_at, table): (usize, usize, usize) = if self.geo.v5 {
                (56, 58, 64)
            } else {
                (12, 14, 16)
            };
            let level = be16(&block, level_at)?;
            if level == 0 || level >= above || be16(&block, count_at)? == 0 {
                return Err(invalid("attribute node level", u64::from(level)));
            }
            above = level;
            seen.insert(fblock);
            fblock = u64::from(be32(&block, table.saturating_add(4))?);
            magic = self.tree_block(core, &runs, fblock, &mut block)?;
        }
        // Along the chain of leaves.
        let mut out = Vec::new();
        loop {
            if !seen.insert(fblock) {
                return Err(other("the attribute blocks form a loop"));
            }
            if seen.len() as u64 > budget {
                return Err(limit("bytes of attribute blocks", MAX_LEAF_BYTES));
            }
            if !matches!(magic, LEAF_V4 | LEAF_V5) {
                return Err(invalid("attribute block magic", u64::from(magic)));
            }
            parse_leaf(&block, self.geo.v5, &mut out)?;
            fblock = u64::from(be32(&block, 0)?);
            if fblock == 0 {
                return Ok(out);
            }
            magic = self.tree_block(core, &runs, fblock, &mut block)?;
        }
    }

    /// The bytes stored for `attr`: at most `max` of them, else an error.
    fn stored(&self, core: &Core, ibuf: &[u8], attr: &Attr, max: usize) -> Result<Vec<u8>> {
        let len = usize::try_from(attr.len())
            .ok()
            .filter(|&n| n <= MAX_VALUE)
            .ok_or_else(|| invalid("attribute value length", attr.len()))?;
        if len > max {
            return Err(Error::unsupported(
                "an attribute value longer than the caller takes",
            ));
        }
        let (block, v5) = match &attr.value {
            Value::Here(v) => return Ok(v.clone()),
            Value::Away { block, .. } => (u64::from(*block), self.geo.v5),
        };
        let fork = core
            .attr_fork(ibuf)?
            .ok_or_else(|| invalid("remote value without blocks", core.ino))?;
        let runs = self.load_attr_runs(core, fork)?;
        let size = self.geo.block_size;
        let bs = usize::try_from(size).map_err(|_| invalid("sb_blocksize", size))?;
        let header = if v5 { REMOTE_HDR } else { 0 };
        let room = bs
            .checked_sub(header)
            .filter(|&n| n > 0)
            .ok_or_else(|| invalid("sb_blocksize", size))?;
        let mut buf = vec![0u8; bs];
        let mut out = Vec::with_capacity(len);
        let mut fblock = block;
        while out.len() < len {
            let at = self.attr_block(&runs, fblock, &mut buf)?;
            let want = len.saturating_sub(out.len()).min(room);
            if v5 {
                if be32(&buf, 0)? != REMOTE_MAGIC
                    || be32(&buf, 4)? as usize != out.len()
                    || (be32(&buf, 8)? as usize) < want
                    || be64(&buf, 32)? != core.ino
                    || be64(&buf, 40)? != at / 512
                    || slice(&buf, 16, 16)? != self.geo.meta_uuid
                {
                    return Err(invalid("a value block of another file", fblock));
                }
                if crc32c_zeroed(&buf, 12) != Some(le32(&buf, 12)?) {
                    return Err(bad_crc("XFS attribute value block", at));
                }
            }
            out.extend_from_slice(slice(&buf, header, want)?);
            fblock = fblock.saturating_add(1);
        }
        Ok(out)
    }

    /// The value of `attr` as programs read it, at most `max` bytes.
    pub(super) fn attr_value(
        &self,
        core: &Core,
        ibuf: &[u8],
        attr: &Attr,
        max: usize,
    ) -> Result<Vec<u8>> {
        if !attr.is_acl() {
            return self.stored(core, ibuf, attr, max);
        }
        let value = acl::to_posix(&self.stored(core, ibuf, attr, acl::MAX_STORED)?)?;
        if value.len() > max {
            return Err(Error::unsupported(
                "an attribute value longer than the caller takes",
            ));
        }
        Ok(value)
    }
}
