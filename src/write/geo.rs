// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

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
    pub const LOGBLOCKS: usize = 96;
    pub const SECTSIZE: usize = 102;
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
}

fn refuse(why: &'static str) -> Error {
    Error::ReadOnly { reason: why.into() }
}

impl Geo {
    /// Reads the primary superblock and refuses what the writer cannot keep
    /// right. `sector` holds at least the first 4096 bytes of the volume.
    pub fn parse(sector: &[u8]) -> Result<Self> {
        if be32(sector, 0)? != MAGIC {
            return Err(invalid("sb_magicnum", u64::from(be32(sector, 0)?)));
        }
        let base = Superblock::parse(sector)?;
        if !base.geo.v5 {
            return Err(refuse("older XFS: write it on Linux"));
        }
        let sect_size = u32::from(be16(sector, sb_at::SECTSIZE)?);
        let whole = sector
            .get(..sect_size as usize)
            .ok_or_else(|| invalid("sb_sectsize", u64::from(sect_size)))?;
        if crc32c_zeroed(whole, sb_at::CRC) != Some(le32(whole, sb_at::CRC)?) {
            return Err(refuse("the superblock checksum does not match"));
        }
        let incompat = be32(sector, sb_at::INCOMPAT)?;
        let ro = be32(sector, sb_at::RO_COMPAT)?;
        if incompat & !WRITE_INCOMPAT != 0 {
            return Err(refuse(
                "the volume has XFS features this writer does not know",
            ));
        }
        if ro & !WRITE_RO != 0 {
            return Err(refuse(
                "the volume has XFS features this writer does not know",
            ));
        }
        if be32(sector, sb_at::LOG_INCOMPAT)? != 0 {
            return Err(refuse("the log needs a newer XFS: mount it on Linux once"));
        }
        if be64(sector, sb_at::RBLOCKS)? != 0 {
            return Err(refuse("XFS realtime volumes are not written"));
        }
        if be16(sector, sb_at::QFLAGS)? != 0 {
            return Err(refuse("quotas are on: write it on Linux"));
        }
        if be32(sector, sb_at::LOGBLOCKS)? == 0 || be64(sector, 48)? == 0 {
            return Err(refuse("XFS volumes with an external log are not written"));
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
        if block_size < 1024 || sect_size > block_size {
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
        Ok(Self {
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
        })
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
