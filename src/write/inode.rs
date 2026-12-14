// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Version 3 inodes as the writer changes them: the core fields and the two
//! forks, decoded from the inode and encoded back whole.
//!
//! Where the attribute fork starts (`di_forkoff`) is chosen at encoding from
//! what both forks hold; a fork of extents that does not fit becomes a B+tree
//! ([`super::bmap`]).

use atlas_fs_core::error::{Error, Result};

use super::bmap::{self, Mapping, Which};
use super::buf::Kind;
use super::geo::Geo;
use super::space::Space;
use super::{put16, put32, put64};
use crate::bytes::{be16, be32, be64, slice, u8_at};
use crate::{invalid, other};

const MAGIC: u16 = 0x494E;
/// Bytes of a version 3 inode before the forks.
pub(crate) const CORE: usize = 176;
const NULL_AGINO: u32 = u32::MAX;

pub(crate) const S_IFMT: u16 = 0o170_000;
pub(crate) const S_IFDIR: u16 = 0o040_000;
pub(crate) const S_IFREG: u16 = 0o100_000;
pub(crate) const S_IFLNK: u16 = 0o120_000;

pub(crate) const FLAGS2_BIGTIME: u64 = 1 << 3;
pub(crate) const FLAGS2_NREXT64: u64 = 1 << 4;
const DIFLAG_REALTIME: u16 = 1;

const FMT_DEV: u8 = 0;
const FMT_LOCAL: u8 = 1;
const FMT_EXTENTS: u8 = 2;
const FMT_BTREE: u8 = 3;

/// The data fork share of the literal area a new inode gets, in bytes, as
/// the kernel leaves it where an attribute fork exists.
const USUAL_DATA: usize = 192;

/// A time: seconds since 1970 and nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Time {
    pub sec: i64,
    pub nsec: u32,
}

const BIG_EPOCH: i64 = 1 << 31;
const NANOS: u64 = 1_000_000_000;

impl Time {
    fn read(b: &[u8], at: usize, big: bool) -> Result<Self> {
        let raw = be64(b, at)?;
        Ok(if big {
            let sec = i64::try_from(raw / NANOS)
                .unwrap_or(i64::MAX)
                .saturating_sub(BIG_EPOCH);
            Self {
                sec,
                nsec: u32::try_from(raw % NANOS).unwrap_or(0),
            }
        } else {
            let high = u32::try_from(raw >> 32).unwrap_or(0);
            Self {
                sec: i64::from(high.cast_signed()),
                nsec: u32::try_from(raw & u64::from(u32::MAX)).unwrap_or(0),
            }
        })
    }

    fn write(self, b: &mut [u8], at: usize, big: bool) -> Result<()> {
        let nsec = u64::from(self.nsec).min(NANOS - 1);
        let raw = if big {
            // Held to the range the 64 bit form can say.
            let sec = u64::try_from(self.sec.saturating_add(BIG_EPOCH).max(0)).unwrap_or(0);
            sec.saturating_mul(NANOS).saturating_add(nsec)
        } else {
            let sec =
                i32::try_from(self.sec).unwrap_or(if self.sec < 0 { i32::MIN } else { i32::MAX });
            (u64::from(sec.cast_unsigned()) << 32) | nsec
        };
        put64(b, at, raw)
    }
}

/// What one fork holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fork {
    /// A device number (device nodes, and FIFOs and sockets, with 0).
    Dev(u32),
    /// The bytes themselves: a short folder, link or attribute list.
    Local(Vec<u8>),
    /// Blocks elsewhere, listed in the fork or in a B+tree of its own.
    Map(Mapping),
}

impl Fork {
    /// The fewest bytes of the literal area the fork can take.
    pub fn min_bytes(&self) -> usize {
        match self {
            Self::Dev(_) => 4,
            Self::Local(v) => v.len(),
            Self::Map(m) => m.extents.len().saturating_mul(16).min(bmap::MIN_ROOT),
        }
    }

    pub fn mapping(&self) -> Option<&Mapping> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }
}

/// One inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inode {
    pub ino: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub projid: u32,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub crtime: Time,
    pub size: u64,
    pub extsize: u32,
    pub flags: u16,
    pub flags2: u64,
    pub cowextsize: u32,
    pub generation: u32,
    pub next_unlinked: u32,
    pub change_count: u64,
    pub lsn: u64,
    pub dm: [u8; 6],
    /// Where the attribute fork starts, in 8 byte units; 0 when there is
    /// none. Encoding may move it.
    pub forkoff: u8,
    pub data: Fork,
    pub attr: Option<Fork>,
}

impl Inode {
    /// An empty inode for a new file of `mode`.
    pub fn new(geo: &Geo, ino: u64, mode: u16, generation: u32, now: Time) -> Self {
        let mut flags2 = 0;
        if geo.bigtime {
            flags2 |= FLAGS2_BIGTIME;
        }
        if geo.nrext64 {
            flags2 |= FLAGS2_NREXT64;
        }
        Self {
            ino,
            mode,
            uid: 0,
            gid: 0,
            nlink: 1,
            projid: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            size: 0,
            extsize: 0,
            flags: 0,
            flags2,
            cowextsize: 0,
            generation,
            next_unlinked: NULL_AGINO,
            change_count: 0,
            lsn: 0,
            dm: [0; 6],
            forkoff: 0,
            data: Fork::Map(Mapping::default()),
            attr: None,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// Blocks the inode owns: mapped extents and the blocks of its extent
    /// trees.
    pub fn blocks(&self) -> u64 {
        [Some(&self.data), self.attr.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(Fork::mapping)
            .fold(0u64, |sum, m| sum.saturating_add(m.blocks()))
    }

    /// Bytes of each fork when the attribute fork starts at `forkoff`.
    pub fn fork_sizes(geo: &Geo, forkoff: u8) -> (usize, usize) {
        let literal = (geo.inode_size as usize).saturating_sub(CORE);
        if forkoff == 0 {
            (literal, 0)
        } else {
            let data = usize::from(forkoff).saturating_mul(8).min(literal);
            (data, literal.saturating_sub(data))
        }
    }

    /// Where the attribute fork can start for a data fork of at least `data`
    /// bytes and an attribute fork of at least `attr`: where it is now if it
    /// fits, else the usual place, else wherever both fit.
    pub fn place(geo: &Geo, current: u8, data: usize, attr: Option<usize>) -> Option<u8> {
        let literal = (geo.inode_size as usize).saturating_sub(CORE);
        let Some(attr) = attr else {
            return (data <= literal).then_some(0);
        };
        let fits = |off: usize| {
            off > 0
                && off.saturating_mul(8) >= data
                && literal.saturating_sub(off.saturating_mul(8)) >= attr
        };
        let usual = USUAL_DATA.min(literal / 2) / 8;
        let low = data.div_ceil(8).max(3);
        let high = literal.saturating_sub(attr) / 8;
        let wanted = [usize::from(current), usual, low.max(usual).min(high), low];
        wanted
            .into_iter()
            .find(|&off| fits(off))
            .and_then(|off| u8::try_from(off).ok())
    }
}

/// Writes an inode that holds nothing, as new chunks and freed inodes have.
pub(crate) fn empty(geo: &Geo, ino: u64, lsn: u64, out: &mut [u8]) -> Result<()> {
    out.fill(0);
    put16(out, 0, MAGIC)?;
    set_byte(out, 4, 3)?;
    set_byte(out, 5, FMT_EXTENTS)?;
    set_byte(out, 83, FMT_EXTENTS)?;
    put32(out, 96, NULL_AGINO)?;
    put64(out, 112, lsn)?;
    put64(out, 152, ino)?;
    copy(out, 160, &geo.uuid)
}

fn set_byte(out: &mut [u8], at: usize, v: u8) -> Result<()> {
    *out.get_mut(at)
        .ok_or_else(|| other("an inode shorter than its fields"))? = v;
    Ok(())
}

fn copy(out: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    at.checked_add(bytes.len())
        .and_then(|end| out.get_mut(at..end))
        .ok_or_else(|| other("a fork past the end of its inode"))?
        .copy_from_slice(bytes);
    Ok(())
}

/// The length the folder, link or attribute list in a local fork says it is.
fn local_len(which: Which, mode: u16, size: u64, fork: &[u8]) -> Result<usize> {
    let len = match which {
        Which::Attr => usize::from(be16(fork, 0)?),
        Which::Data => {
            if !matches!(mode & S_IFMT, S_IFDIR | S_IFLNK) {
                return Err(invalid("local data fork mode", u64::from(mode)));
            }
            usize::try_from(size).map_err(|_| invalid("inode size", size))?
        }
    };
    if len > fork.len() {
        return Err(invalid("local fork length", len as u64));
    }
    Ok(len)
}

impl Space {
    /// The byte offset of the block holding inode `ino` and the inode's place
    /// in it.
    fn inode_place(&self, ino: u64) -> Result<(u64, usize)> {
        let (agno, agino) = self.geo.split_ino(ino)?;
        let log = u32::from(self.geo.inop_log);
        let agbno = agino.checked_shr(log).unwrap_or(0);
        let slot = agino & 1u32.checked_shl(log).unwrap_or(1).saturating_sub(1);
        let offset = self.geo.offset(agno, agbno)?;
        Ok((
            offset,
            (slot as usize).saturating_mul(self.geo.inode_size as usize),
        ))
    }

    fn inode_kind(&self) -> Result<Kind> {
        Ok(Kind::Inodes(
            u16::try_from(self.geo.inode_size).map_err(|_| other("inodes too large"))?,
        ))
    }

    /// The raw bytes of inode `ino`, checked: magic, number and UUID.
    fn raw_inode(&mut self, ino: u64) -> Result<Vec<u8>> {
        let (offset, at) = self.inode_place(ino)?;
        let kind = self.inode_kind()?;
        let (block, size) = (self.geo.block_size as usize, self.geo.inode_size as usize);
        let data = self.bufs.read(offset, block, kind)?;
        let raw = slice(data, at, size)?.to_vec();
        if be16(&raw, 0)? != MAGIC {
            return Err(invalid("di_magic", u64::from(be16(&raw, 0)?)));
        }
        if u8_at(&raw, 4)? != 3 {
            return Err(invalid("di_version", u64::from(u8_at(&raw, 4)?)));
        }
        if be64(&raw, 152)? != ino || slice(&raw, 160, 16)? != self.geo.uuid {
            return Err(invalid("di_ino", be64(&raw, 152)?));
        }
        // The checksum was verified when the block was read from the target.
        Ok(raw)
    }

    /// Reads inode `ino` with both forks. A free inode has mode 0.
    pub fn read_inode(&mut self, ino: u64) -> Result<Inode> {
        let raw = self.raw_inode(ino)?;
        let flags = be16(&raw, 90)?;
        if flags & DIFLAG_REALTIME != 0 {
            return Err(Error::unsupported(
                "files on the realtime section are not written",
            ));
        }
        let flags2 = be64(&raw, 120)?;
        let big_time = flags2 & FLAGS2_BIGTIME != 0;
        let big_count = flags2 & FLAGS2_NREXT64 != 0;
        let mode = be16(&raw, 2)?;
        let size = be64(&raw, 56)?;
        let forkoff = u8_at(&raw, 82)?;
        let (data_len, attr_len) = Inode::fork_sizes(&self.geo, forkoff);
        if forkoff != 0 && attr_len == 0 {
            return Err(invalid("di_forkoff", u64::from(forkoff)));
        }
        let (data_count, attr_count) = if big_count {
            (be64(&raw, 24)?, u64::from(be32(&raw, 76)?))
        } else {
            (u64::from(be32(&raw, 76)?), u64::from(be16(&raw, 80)?))
        };
        let data_fork = slice(&raw, CORE, data_len)?;
        let data = self.read_fork(
            ino,
            Which::Data,
            u8_at(&raw, 5)?,
            data_fork,
            data_count,
            mode,
            size,
        )?;
        let attr = if forkoff == 0 {
            None
        } else {
            let fork = slice(&raw, CORE.saturating_add(data_len), attr_len)?;
            Some(self.read_fork(
                ino,
                Which::Attr,
                u8_at(&raw, 83)?,
                fork,
                attr_count,
                mode,
                size,
            )?)
        };
        let mut dm = [0u8; 6];
        dm.copy_from_slice(slice(&raw, 84, 6)?);
        Ok(Inode {
            ino,
            mode,
            uid: be32(&raw, 8)?,
            gid: be32(&raw, 12)?,
            nlink: be32(&raw, 16)?,
            projid: u32::from(be16(&raw, 20)?) | (u32::from(be16(&raw, 22)?) << 16),
            atime: Time::read(&raw, 32, big_time)?,
            mtime: Time::read(&raw, 40, big_time)?,
            ctime: Time::read(&raw, 48, big_time)?,
            crtime: Time::read(&raw, 144, big_time)?,
            size,
            extsize: be32(&raw, 72)?,
            flags,
            flags2,
            cowextsize: be32(&raw, 128)?,
            generation: be32(&raw, 92)?,
            next_unlinked: be32(&raw, 96)?,
            change_count: be64(&raw, 104)?,
            lsn: be64(&raw, 112)?,
            dm,
            forkoff,
            data,
            attr,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_fork(
        &mut self,
        ino: u64,
        which: Which,
        format: u8,
        fork: &[u8],
        count: u64,
        mode: u16,
        size: u64,
    ) -> Result<Fork> {
        Ok(match format {
            FMT_DEV if which == Which::Data => Fork::Dev(be32(fork, 0)?),
            FMT_LOCAL => {
                let len = local_len(which, mode, size, fork)?;
                Fork::Local(slice(fork, 0, len)?.to_vec())
            }
            FMT_EXTENTS => Fork::Map(bmap::read_list(&self.geo, fork, count)?),
            FMT_BTREE => Fork::Map(self.read_bmbt(ino, which, fork, count)?),
            _ => return Err(invalid("inode fork format", u64::from(format))),
        })
    }

    /// Writes `inode` back, moving the fork boundary and building or dropping
    /// extent trees as its forks need.
    pub fn write_inode(&mut self, inode: &mut Inode) -> Result<()> {
        let attr_min = inode.attr.as_ref().map(Fork::min_bytes);
        let data_min = inode.data.min_bytes();
        let forkoff = Inode::place(&self.geo, inode.forkoff, data_min, attr_min)
            .ok_or_else(|| other("the inode's forks do not fit in it"))?;
        inode.forkoff = forkoff;
        let (data_len, attr_len) = Inode::fork_sizes(&self.geo, forkoff);
        let (data_fmt, data_bytes) =
            self.encode_fork(inode.ino, Which::Data, &mut inode.data, data_len)?;
        let (attr_fmt, attr_bytes) = match inode.attr.as_mut() {
            Some(fork) => {
                let (f, b) = self.encode_fork(inode.ino, Which::Attr, fork, attr_len)?;
                (f, Some(b))
            }
            None => (FMT_EXTENTS, None),
        };
        let size = self.geo.inode_size as usize;
        let mut raw = vec![0u8; size];
        put16(&mut raw, 0, MAGIC)?;
        put16(&mut raw, 2, inode.mode)?;
        set_byte(&mut raw, 4, 3)?;
        set_byte(&mut raw, 5, data_fmt)?;
        put32(&mut raw, 8, inode.uid)?;
        put32(&mut raw, 12, inode.gid)?;
        put32(&mut raw, 16, inode.nlink)?;
        put16(
            &mut raw,
            20,
            u16::try_from(inode.projid & 0xFFFF).unwrap_or(0),
        )?;
        put16(&mut raw, 22, u16::try_from(inode.projid >> 16).unwrap_or(0))?;
        let big_time = inode.flags2 & FLAGS2_BIGTIME != 0;
        inode.atime.write(&mut raw, 32, big_time)?;
        inode.mtime.write(&mut raw, 40, big_time)?;
        inode.ctime.write(&mut raw, 48, big_time)?;
        inode.crtime.write(&mut raw, 144, big_time)?;
        put64(&mut raw, 56, inode.size)?;
        put64(&mut raw, 64, inode.blocks())?;
        put32(&mut raw, 72, inode.extsize)?;
        let data_count = inode.data.mapping().map_or(0, |m| m.extents.len() as u64);
        let attr_count = inode
            .attr
            .as_ref()
            .and_then(Fork::mapping)
            .map_or(0, |m| m.extents.len() as u64);
        if inode.flags2 & FLAGS2_NREXT64 != 0 {
            put64(&mut raw, 24, data_count)?;
            put32(
                &mut raw,
                76,
                u32::try_from(attr_count).map_err(|_| other("too many attribute extents"))?,
            )?;
        } else {
            let data =
                i32::try_from(data_count).map_err(|_| other("too many extents for this volume"))?;
            let attr =
                i16::try_from(attr_count).map_err(|_| other("too many attribute extents"))?;
            put32(&mut raw, 76, data.cast_unsigned())?;
            put16(&mut raw, 80, attr.cast_unsigned())?;
        }
        set_byte(&mut raw, 82, forkoff)?;
        set_byte(&mut raw, 83, attr_fmt)?;
        copy(&mut raw, 84, &inode.dm)?;
        put16(&mut raw, 90, inode.flags)?;
        put32(&mut raw, 92, inode.generation)?;
        put32(&mut raw, 96, inode.next_unlinked)?;
        inode.change_count = inode.change_count.saturating_add(1);
        put64(&mut raw, 104, inode.change_count)?;
        put64(&mut raw, 112, inode.lsn)?;
        put64(&mut raw, 120, inode.flags2)?;
        put32(&mut raw, 128, inode.cowextsize)?;
        put64(&mut raw, 152, inode.ino)?;
        copy(&mut raw, 160, &self.geo.uuid)?;
        copy(&mut raw, CORE, &data_bytes)?;
        if let Some(bytes) = attr_bytes {
            copy(&mut raw, CORE.saturating_add(data_len), &bytes)?;
        }
        self.put_raw_inode(inode.ino, &raw)
    }

    /// The format and bytes of a fork in `room` bytes of the inode.
    fn encode_fork(
        &mut self,
        ino: u64,
        which: Which,
        fork: &mut Fork,
        room: usize,
    ) -> Result<(u8, Vec<u8>)> {
        let mut out = vec![0u8; room];
        let format = match fork {
            Fork::Dev(dev) => {
                put32(&mut out, 0, *dev)?;
                FMT_DEV
            }
            Fork::Local(bytes) => {
                copy(&mut out, 0, bytes)?;
                FMT_LOCAL
            }
            Fork::Map(mapping) => {
                if mapping.extents.len().saturating_mul(16) <= room {
                    self.drop_bmbt(ino, which, mapping)?;
                    bmap::write_list(mapping, &mut out)?;
                    FMT_EXTENTS
                } else {
                    self.build_bmbt(ino, which, mapping, &mut out)?;
                    FMT_BTREE
                }
            }
        };
        Ok((format, out))
    }

    fn put_raw_inode(&mut self, ino: u64, raw: &[u8]) -> Result<()> {
        let (offset, at) = self.inode_place(ino)?;
        let kind = self.inode_kind()?;
        let block = self.geo.block_size as usize;
        let data = self.bufs.change(offset, block, kind)?;
        copy(data, at, raw)
    }

    /// Writes inode `ino` empty, with the next generation. Its blocks must be
    /// freed already.
    pub fn clear_inode(&mut self, ino: u64) -> Result<()> {
        let raw = self.raw_inode(ino)?;
        let generation = be32(&raw, 92)?.wrapping_add(1);
        let change = be64(&raw, 104)?.saturating_add(1);
        let lsn = be64(&raw, 112)?;
        let mut new = vec![0u8; self.geo.inode_size as usize];
        empty(&self.geo, ino, lsn, &mut new)?;
        put32(&mut new, 92, generation)?;
        put64(&mut new, 104, change)?;
        self.put_raw_inode(ino, &new)
    }
}
