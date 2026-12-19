// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the writer needs from the superblock, and the volumes it will not
//! write.

use atlas_fs_core::error::{Error, Result};

use super::ag::AGFL_HDR;
use crate::bytes::{be16, be32, be64, le32, slice};
use crate::crc::crc32c_zeroed;
use crate::sb::{MAGIC, Superblock};
use crate::{invalid, other, out_of_range};

/// Incompatible features the writer keeps right: file types in folders,
/// sparse inode chunks, a separate metadata UUID, big timestamps, large
/// extent counts, exchange-range (nothing logs an exchange) and parent
/// pointers.
const WRITE_INCOMPAT: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x40 | 0x80;
const INCOMPAT_SPARSE: u32 = 0x2;
const INCOMPAT_META_UUID: u32 = 0x4;
const INCOMPAT_FTYPE: u32 = 0x1;
const INCOMPAT_BIGTIME: u32 = 0x8;
const INCOMPAT_NREXT64: u32 = 0x20;
const INCOMPAT_PARENT: u32 = 0x80;
/// The superblock version bit of ASCII case-insensitive names.
const VERSION_ASCII_CI: u16 = 0x4000;

/// Read-only compatible features: the free inode B+tree, the reverse
/// mapping, reference counts and inode B+tree block counts.
const RO_FINOBT: u32 = 0x1;
const RO_RMAPBT: u32 = 0x2;
const RO_REFLINK: u32 = 0x4;
const RO_INOBTCNT: u32 = 0x8;
const WRITE_RO: u32 = RO_FINOBT | RO_RMAPBT | RO_REFLINK | RO_INOBTCNT;

/// Superblock fields the writer reads beside the reader's.
pub(crate) mod sb_at {
    pub const RBLOCKS: usize = 16;
    pub const UUID: usize = 32;
    pub const LOGSTART: usize = 48;
    pub const LOGBLOCKS: usize = 96;
    pub const LOGSECTSIZE: usize = 194;
    pub const LOGSUNIT: usize = 196;
    pub const SECTSIZE: usize = 102;
    /// The inodes of the realtime bitmap and summary, and of the quotas.
    pub const SYSTEM_INODES: [usize; 5] = [64, 72, 160, 168, 232];
    pub const LSN: usize = 240;
    pub const ICOUNT: usize = 128;
    pub const IFREE: usize = 136;
    pub const FDBLOCKS: usize = 144;
    pub const QFLAGS: usize = 176;
    pub const RO_COMPAT: usize = 212;
    pub const INCOMPAT: usize = 216;
    pub const LOG_INCOMPAT: usize = 220;
    pub const CRC: usize = 224;
    pub const META_UUID: usize = 248;
}

/// The numbers of a volume that the writer's space code uses.
#[derive(Debug, Clone)]
pub(crate) struct Geo {
    pub block_size: u32,
    pub sect_size: u32,
    pub ag_blocks: u32,
    pub ag_count: u32,
    pub data_blocks: u64,
    pub ag_blk_log: u8,
    /// The UUID every metadata block carries.
    pub uuid: [u8; 16],
    pub sparse: bool,
    pub finobt: bool,
    pub rmap: bool,
    pub reflink: bool,
    pub inobtcnt: bool,
    /// Block numbers one AG's free list holds.
    pub agfl_slots: u32,
    /// Blocks at the start of every AG that hold its headers.
    pub header_blocks: u32,
    pub inode_size: u32,
    /// Log2 of the inodes in a block.
    pub inop_log: u8,
    /// Fs blocks in a folder block, as a power of two.
    pub dir_blk_log: u8,
    /// Blocks an inode chunk starts on a multiple of.
    pub ino_align: u32,
    /// The same for a sparse half chunk.
    pub spino_align: u32,
    pub root_ino: u64,
    pub bigtime: bool,
    pub nrext64: bool,
    pub parent: bool,
    /// Where the internal log starts on the target, in bytes.
    pub log_start: u64,
    /// Its length in 512 byte units.
    pub log_bb: u64,
    /// Units a log record is padded to a multiple of (the log stripe unit
    /// in 512 byte units; 1 without one).
    pub log_unit: u64,
}

fn refuse(why: &'static str) -> Error {
    Error::ReadOnly { reason: why.into() }
}

impl Geo {
    /// Reads the primary superblock and refuses what the writer cannot keep
    /// right. `sector` holds at least the first 4096 bytes of the volume.
    pub fn parse(sector: &[u8]) -> Result<Self> {
        Self::parse_as(sector, true)
    }

    /// The geometry the log needs, of a volume the writer may refuse: the
    /// reader looks at the log of any version and checks only what the log
    /// itself depends on.
    pub fn for_log(sector: &[u8]) -> Result<Self> {
        Self::parse_as(sector, false)
    }

    fn parse_as(sector: &[u8], strict: bool) -> Result<Self> {
        if be32(sector, 0)? != MAGIC {
            return Err(invalid("sb_magicnum", u64::from(be32(sector, 0)?)));
        }
        let base = Superblock::parse(sector)?;
        if strict && !base.geo.v5 {
            return Err(refuse("older XFS: write it on Linux"));
        }
        let sect_size = u32::from(be16(sector, sb_at::SECTSIZE)?);
        let whole = sector
            .get(..sect_size as usize)
            .ok_or_else(|| invalid("sb_sectsize", u64::from(sect_size)))?;
        if strict && crc32c_zeroed(whole, sb_at::CRC) != Some(le32(whole, sb_at::CRC)?) {
            return Err(refuse("the superblock checksum does not match"));
        }
        let incompat = be32(sector, sb_at::INCOMPAT)?;
        let ro = be32(sector, sb_at::RO_COMPAT)?;
        if strict && incompat & !WRITE_INCOMPAT != 0 {
            return Err(refuse(
                "the volume has XFS features this writer does not know",
            ));
        }
        if strict && ro & !WRITE_RO != 0 {
            return Err(refuse(
                "the volume has XFS features this writer does not know",
            ));
        }
        if be32(sector, sb_at::LOG_INCOMPAT)? != 0 {
            return Err(refuse("the log needs a newer XFS: mount it on Linux once"));
        }
        if strict && be64(sector, sb_at::RBLOCKS)? != 0 {
            return Err(refuse("XFS realtime volumes are not written"));
        }
        if strict && be16(sector, sb_at::QFLAGS)? != 0 {
            return Err(refuse("quotas are on: write it on Linux"));
        }
        if be32(sector, sb_at::LOGBLOCKS)? == 0 || be64(sector, sb_at::LOGSTART)? == 0 {
            return Err(refuse("XFS volumes with an external log are not written"));
        }
        if strict && (incompat & INCOMPAT_FTYPE == 0 || be16(sector, 100)? & VERSION_ASCII_CI != 0)
        {
            return Err(refuse(
                "XFS without file types, or with case-insensitive names, is not written",
            ));
        }
        let uuid_at = if incompat & INCOMPAT_META_UUID != 0 {
            sb_at::META_UUID
        } else {
            sb_at::UUID
        };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(sector, uuid_at, 16)?);

        let block_size = u32::try_from(base.geo.block_size)
            .map_err(|_| invalid("sb_blocksize", base.geo.block_size))?;
        let ag_blocks = u32::try_from(base.geo.ag_blocks)
            .map_err(|_| invalid("sb_agblocks", base.geo.ag_blocks))?;
        let ag_count = u32::try_from(base.geo.ag_count)
            .map_err(|_| invalid("sb_agcount", base.geo.ag_count))?;
        if strict && (block_size < 1024 || sect_size > block_size) {
            return Err(refuse("XFS blocks under 1 KiB are not written"));
        }
        let agfl_slots = (sect_size as usize)
            .checked_sub(AGFL_HDR)
            .map(|v| v / 4)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v >= 16)
            .ok_or_else(|| invalid("sb_sectsize", u64::from(sect_size)))?;
        let header_blocks = sect_size
            .checked_mul(4)
            .map(|v| v.div_ceil(block_size))
            .ok_or_else(|| invalid("sb_sectsize", u64::from(sect_size)))?;
        let log_blocks = u64::from(be32(sector, sb_at::LOGBLOCKS)?);
        let logsunit = be32(sector, sb_at::LOGSUNIT)?;
        let log_unit = if logsunit > 1 {
            if logsunit % 512 != 0 || logsunit > 256 * 1024 {
                return Err(refuse("the XFS log stripe unit is not written"));
            }
            u64::from(logsunit / 512)
        } else {
            1
        };
        let log_sect = u32::from(be16(sector, sb_at::LOGSECTSIZE)?);
        if log_sect > 512 && u64::from(log_sect / 512) > log_unit {
            return Err(refuse("the XFS log sector size is not written"));
        }
        let mut geo = Self {
            block_size,
            sect_size,
            ag_blocks,
            ag_count,
            data_blocks: base.geo.data_blocks,
            ag_blk_log: base.geo.ag_blk_log,
            uuid,
            sparse: incompat & INCOMPAT_SPARSE != 0,
            finobt: ro & RO_FINOBT != 0,
            rmap: ro & RO_RMAPBT != 0,
            reflink: ro & RO_REFLINK != 0,
            inobtcnt: ro & RO_INOBTCNT != 0,
            agfl_slots,
            header_blocks,
            inode_size: u32::try_from(base.geo.inode_size)
                .map_err(|_| invalid("sb_inodesize", base.geo.inode_size))?,
            inop_log: base.geo.inop_log,
            dir_blk_log: base.geo.dir_blk_log,
            ino_align: be32(sector, 180)?,
            spino_align: be32(sector, 228)?,
            root_ino: base.geo.root_ino,
            bigtime: incompat & INCOMPAT_BIGTIME != 0,
            nrext64: incompat & INCOMPAT_NREXT64 != 0,
            parent: incompat & INCOMPAT_PARENT != 0,
            log_start: 0,
            log_bb: 0,
            log_unit,
        };
        let (log_ag, log_agbno) = geo.split(be64(sector, sb_at::LOGSTART)?)?;
        geo.log_start = geo.offset(log_ag, log_agbno)?;
        geo.log_bb = log_blocks
            .checked_mul(u64::from(block_size) / 512)
            .ok_or_else(|| invalid("sb_logblocks", log_blocks))?;
        let log_end = geo
            .log_start
            .checked_add(geo.log_bb.saturating_mul(512))
            .ok_or_else(|| invalid("sb_logblocks", log_blocks))?;
        if geo.log_bb < geo.log_unit.saturating_mul(4).max(64)
            || log_end > geo.data_blocks.saturating_mul(u64::from(block_size))
        {
            return Err(invalid("sb_logblocks", log_blocks));
        }
        Ok(geo)
    }

    /// Blocks in AG `agno`.
    pub fn ag_len(&self, agno: u32) -> Result<u32> {
        if agno >= self.ag_count {
            return Err(out_of_range(
                "AG number",
                u64::from(agno),
                "AG count",
                u64::from(self.ag_count),
            ));
        }
        let before = u64::from(agno).saturating_mul(u64::from(self.ag_blocks));
        let left = self
            .data_blocks
            .checked_sub(before)
            .ok_or_else(|| other("an AG past the end of the volume"))?;
        Ok(u32::try_from(left.min(u64::from(self.ag_blocks))).unwrap_or(self.ag_blocks))
    }

    fn linear(&self, agno: u32, agbno: u32) -> u64 {
        u64::from(agno)
            .saturating_mul(u64::from(self.ag_blocks))
            .saturating_add(u64::from(agbno))
    }

    /// Byte offset of a block of an AG.
    pub fn offset(&self, agno: u32, agbno: u32) -> Result<u64> {
        let block = self.linear(agno, agbno);
        if agbno >= self.ag_blocks || block >= self.data_blocks {
            return Err(out_of_range(
                "block number",
                block,
                "data blocks",
                self.data_blocks,
            ));
        }
        block
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| invalid("block number", block))
    }

    /// The 512 byte unit number of a block, as block headers record it.
    pub fn daddr(&self, agno: u32, agbno: u32) -> Result<u64> {
        Ok(self.offset(agno, agbno)? / 512)
    }

    /// The packed block number of a block of an AG.
    pub fn fsblock(&self, agno: u32, agbno: u32) -> u64 {
        u64::from(agno)
            .checked_shl(u32::from(self.ag_blk_log))
            .unwrap_or(0)
            | u64::from(agbno)
    }

    /// The inode number of AG inode `agino`.
    pub fn ino(&self, agno: u32, agino: u32) -> u64 {
        let shift = u32::from(self.ag_blk_log).saturating_add(u32::from(self.inop_log));
        u64::from(agno).checked_shl(shift).unwrap_or(0) | u64::from(agino)
    }

    /// The AG and the number inside it of inode `ino`, inside the volume.
    pub fn split_ino(&self, ino: u64) -> Result<(u32, u32)> {
        let shift = u32::from(self.ag_blk_log).saturating_add(u32::from(self.inop_log));
        let agno = ino.checked_shr(shift).unwrap_or(0);
        let mask = 1u64.checked_shl(shift).unwrap_or(0).saturating_sub(1);
        let agno = u32::try_from(agno).map_err(|_| invalid("inode number", ino))?;
        let agino = u32::try_from(ino & mask).map_err(|_| invalid("inode number", ino))?;
        let agbno = agino.checked_shr(u32::from(self.inop_log)).unwrap_or(0);
        if agbno < self.header_blocks || agbno >= self.ag_len(agno)? {
            return Err(invalid("inode number", ino));
        }
        Ok((agno, agino))
    }

    /// The AG and block of a packed block number.
    pub fn split(&self, fsb: u64) -> Result<(u32, u32)> {
        let shift = u32::from(self.ag_blk_log);
        let agno = fsb.checked_shr(shift).unwrap_or(0);
        let mask = 1u64.checked_shl(shift).unwrap_or(0).saturating_sub(1);
        let agno = u32::try_from(agno).map_err(|_| invalid("block number", fsb))?;
        let agbno = u32::try_from(fsb & mask).map_err(|_| invalid("block number", fsb))?;
        if agbno >= self.ag_len(agno)? {
            return Err(invalid("block number", fsb));
        }
        Ok((agno, agbno))
    }
}
