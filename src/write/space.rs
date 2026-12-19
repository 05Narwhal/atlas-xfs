// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The volume's space: allocate, free and share blocks across the AGs.
//!
//! Changes stay in memory until [`Space::write_back`]. A call that fails may
//! have changed some buffers: [`Space::discard`] then, never write them.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

use super::ag::{Ag, agf, agi};
use super::alloc::Want;
use super::buf::{Buffers, Kind};
use super::busy::Busy;
use super::geo::{Geo, sb_at};
use super::log::{Log, Region, State};
use super::put64;
use super::shapes::Map;
#[cfg(test)]
use super::shapes::REFC_COW;
use crate::{invalid, other};

/// Blocks kept free in each AG for its trees to grow into. At mount the kernel
/// sets aside about 1/52 of an AG for the reverse mapping, reference count and
/// free inode trees (`xfs_db agresv` on mkfs volumes of 19200 to 2^28 blocks
/// per AG), so nothing else goes below that, and file data stops earlier.
pub(crate) fn reserve(ag_len: u32, data: bool) -> u32 {
    if data {
        (ag_len / 32).max(64)
    } else {
        (ag_len / 48).max(32)
    }
}

/// Sectors one replay may touch: far past what one transaction of a 2 GiB
/// log's worth of metadata would name.
const MAX_REPLAY_SECTORS: usize = 1 << 19;

/// Writes the pieces a log holds, in order, as whole sectors.
fn apply(target: &dyn BlockTarget, regions: impl Iterator<Item = Region>) -> Result<()> {
    for (at, sector) in replayed_sectors(target, regions)? {
        target.write_at(at, &sector)?;
    }
    Ok(())
}

/// The whole sectors of `source` that the pieces a log holds change, as they
/// read after the log is taken in. Nothing is written.
pub(crate) fn replayed_sectors(
    target: &dyn BlockSource,
    regions: impl Iterator<Item = Region>,
) -> Result<BTreeMap<u64, Vec<u8>>> {
    let unit = u64::from(target.sector_size().max(512));
    let size = usize::try_from(unit).map_err(|_| invalid("sector size", unit))?;
    let mut sectors: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for region in regions {
        let mut done = 0usize;
        while done < region.data.len() {
            let at = region.offset.saturating_add(done as u64);
            let into = usize::try_from(at.checked_rem(unit).unwrap_or(0))
                .map_err(|_| invalid("log item block", at))?;
            let base = at.saturating_sub(into as u64);
            let take = size
                .saturating_sub(into)
                .min(region.data.len().saturating_sub(done));
            if sectors.len() >= MAX_REPLAY_SECTORS && !sectors.contains_key(&base) {
                return Err(other("a log with too much to replay"));
            }
            let sector = match sectors.entry(base) {
                Entry::Occupied(slot) => slot.into_mut(),
                Entry::Vacant(slot) => {
                    let mut now = vec![0u8; size];
                    target.read_at(base, &mut now)?;
                    slot.insert(now)
                }
            };
            sector
                .get_mut(into..into.saturating_add(take))
                .zip(region.data.get(done..done.saturating_add(take)))
                .map(|(to, from)| to.copy_from_slice(from))
                .ok_or_else(|| other("a log region"))?;
            done = done.saturating_add(take);
        }
    }
    Ok(sectors)
}

/// An allocation request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Request {
    /// A packed block number the run would best start at.
    pub hint: Option<u64>,
    pub min: u32,
    pub max: u32,
    /// The inode, or one of the `OWN_` numbers.
    pub owner: u64,
    /// The file block offset and the `OFF_` flags.
    pub offset: u64,
}

/// The space of a writable XFS volume.
pub(crate) struct Space {
    pub geo: Geo,
    pub bufs: Buffers,
    pub busy: Busy,
    pub log: Log,
}

impl Space {
    /// Reads the superblock of `target` and refuses volumes the writer
    /// cannot keep right. Nothing is written.
    pub fn open(target: Arc<dyn BlockTarget>) -> Result<Self> {
        let len = usize::try_from(target.len().min(4096)).unwrap_or(4096);
        let mut head = vec![0u8; len];
        target.read_at(0, &mut head)?;
        let geo = Geo::parse(&head)?;
        let size = geo.data_blocks.saturating_mul(u64::from(geo.block_size));
        if size > target.len() {
            return Err(invalid("sb_dblocks", geo.data_blocks));
        }
        let log = Log::new(Arc::clone(&target), &geo);
        Ok(Self {
            geo,
            log,
            bufs: Buffers::new(target),
            busy: Busy::default(),
        })
    }

    /// Takes in the transactions a log left committed (this writer's own,
    /// after a crash) and leaves the log clean. A log that holds anything
    /// else is refused. Call before anything else; it writes only when the
    /// log was not clean.
    pub fn recover(&mut self) -> Result<bool> {
        match self.log.inspect()? {
            State::Clean => Ok(false),
            State::Dirty(txs) => {
                let target = Arc::clone(self.bufs.target());
                apply(&*target, txs.into_iter().flatten())?;
                target.flush()?;
                self.log.mark_clean()?;
                Ok(true)
            }
        }
    }

    /// Makes every change since the last commit durable and atomic: file
    /// data first, then the log transaction, then the blocks in place, then
    /// the log is marked clean. An error leaves the volume as the log
    /// says: the caller stops writing and the next open recovers.
    pub fn commit(&mut self) -> Result<()> {
        self.bufs.target().flush()?;
        let items = self.bufs.log_items()?;
        if !items.is_empty() {
            self.log.commit(&items)?;
            self.bufs.write_back()?;
            self.log.mark_clean()?;
        }
        self.busy.clear();
        Ok(())
    }

    /// AG `agno`, its headers checked.
    pub fn ag(&mut self, agno: u32) -> Result<Ag<'_>> {
        Ag::open(&self.geo, &mut self.bufs, &mut self.busy, agno)
    }

    /// Allocates one run of `min..=max` blocks, near the hint when it can,
    /// and records its owner. Returns the first block (packed) and the length.
    pub fn allocate(&mut self, want: Request) -> Result<(u64, u32)> {
        if want.min == 0 || want.max < want.min {
            return Err(other("an allocation of nothing"));
        }
        let data = Map {
            start: 0,
            count: 1,
            owner: want.owner,
            offset: want.offset,
        }
        .file_data();
        let hint = want.hint.and_then(|h| self.geo.split(h).ok());
        let first = hint.map_or(0, |h| h.0);
        let count = self.geo.ag_count;
        // First an AG that can hold all of it, then one that can hold some.
        for goal in [want.max, want.min] {
            for i in 0..count {
                let agno = first
                    .checked_add(i)
                    .and_then(|v| v.checked_rem(count))
                    .ok_or_else(|| other("no AG"))?;
                let near = hint.filter(|h| h.0 == agno).map(|h| h.1);
                let mut ag = self.ag(agno)?;
                if ag.agf_u32(agf::LONGEST)? < goal.min(ag.len) {
                    continue;
                }
                let spare = ag
                    .agf_u32(agf::FREEBLKS)?
                    .saturating_sub(reserve(ag.len, data));
                if spare < want.min {
                    continue;
                }
                let got = ag.alloc_here(Want {
                    hint: near,
                    min: want.min,
                    max: want.max.min(spare),
                    owner: want.owner,
                    offset: want.offset,
                })?;
                if let Some((start, n)) = got {
                    return Ok((self.geo.fsblock(agno, start), n));
                }
            }
        }
        Err(Error::NoSpace {
            needed: u64::from(want.min),
            free: self.free_blocks()?,
            what: "volume full",
        })
    }

    /// A run of blocks inside one AG, past its headers.
    fn run(&self, fsb: u64, len: u32) -> Result<(u32, u32)> {
        let (agno, start) = self.geo.split(fsb)?;
        let end = u64::from(start).saturating_add(u64::from(len));
        if len == 0 || start < self.geo.header_blocks || end > u64::from(self.geo.ag_len(agno)?) {
            return Err(invalid("extent", fsb));
        }
        Ok((agno, start))
    }

    /// Takes the mapping of `len` blocks at `fsb` from `owner`. They become
    /// free unless another file shares them.
    pub fn free(&mut self, fsb: u64, len: u32, owner: u64, offset: u64) -> Result<()> {
        let (agno, start) = self.run(fsb, len)?;
        self.ag(agno)?.unmap(Map {
            start,
            count: len,
            owner,
            offset,
        })
    }

    /// Gives `owner` another reference to file data that is already in use
    /// (a reflink copy). No operation of the writer shares blocks yet; the
    /// tests do, to prove that freeing shared data keeps it.
    #[cfg(test)]
    pub fn share(&mut self, fsb: u64, len: u32, owner: u64, offset: u64) -> Result<()> {
        if !self.geo.reflink {
            return Err(Error::unsupported("this volume cannot share blocks"));
        }
        let (agno, start) = self.run(fsb, len)?;
        let map = Map {
            start,
            count: len,
            owner,
            offset,
        };
        if !map.file_data() {
            return Err(other("only file data is shared"));
        }
        let mut ag = self.ag(agno)?;
        let last = start.saturating_add(len.saturating_sub(1));
        if ag.free_extent_at(start)?.is_some()
            || ag
                .lookup_le::<super::shapes::Bno>([u64::from(last), u64::MAX, u64::MAX])?
                .is_some_and(|r| r.end() > start && r.start <= last)
        {
            return Err(invalid("a shared extent that is free", fsb));
        }
        if ag.geo.rmap && !ag.rmap_covers_data(start, len)? {
            return Err(invalid("a shared extent that no file has", fsb));
        }
        ag.fix_freelist()?;
        ag.rmap_add(map)?;
        ag.refc_adjust(start, len, true)?;
        Ok(())
    }

    /// The parts of `fsb..fsb + len` that more than one file uses: they must
    /// be copied before they are written.
    #[cfg(test)]
    pub fn shared(&mut self, fsb: u64, len: u32) -> Result<Vec<(u64, u32)>> {
        let (agno, start) = self.run(fsb, len)?;
        if !self.geo.reflink {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len);
        let mut ag = self.ag(agno)?;
        let records = ag.shared_in(start, end.saturating_sub(1))?;
        let mut out = Vec::new();
        for r in records {
            debug_assert!(r.start & REFC_COW == 0);
            let a = r.start.max(start);
            let b = r.start.saturating_add(r.count).min(end);
            if b > a {
                out.push((self.geo.fsblock(agno, a), b.saturating_sub(a)));
            }
        }
        Ok(out)
    }

    /// [`Space::commit`] stopped after a stage, for the tests and fuzz seeds
    /// that leave a log behind: 1 after the log transaction, 2 after the blocks
    /// are in place, 3 complete.
    #[cfg(any(test, feature = "test-util"))]
    pub fn commit_stage(&mut self, stage: u8) -> Result<()> {
        self.bufs.target().flush()?;
        let items = self.bufs.log_items()?;
        if items.is_empty() {
            return Ok(());
        }
        self.log.commit(&items)?;
        if stage >= 2 {
            self.bufs.write_back()?;
        }
        if stage >= 3 {
            self.log.mark_clean()?;
        }
        self.busy.clear();
        Ok(())
    }

    /// Free blocks as the superblock counts them: free extents, the free
    /// lists and the free space trees.
    pub fn free_blocks(&mut self) -> Result<u64> {
        let mut total = 0u64;
        for agno in 0..self.geo.ag_count {
            let mut ag = self.ag(agno)?;
            for field in [agf::FREEBLKS, agf::FLCOUNT, agf::BTREEBLKS] {
                total = total.saturating_add(u64::from(ag.agf_u32(field)?));
            }
        }
        Ok(total)
    }

    /// The free block count in the primary superblock's buffer.
    fn super_sector(&mut self) -> Result<&mut [u8]> {
        let len = self.geo.sect_size as usize;
        self.bufs.change(0, len, Kind::Super)
    }

    /// Writes the free block count into the superblock. With lazy counters
    /// (every version 5 volume) this happens when the volume is closed.
    pub fn sync_super(&mut self) -> Result<()> {
        let total = self.free_blocks()?;
        let (inodes, free) = self.inode_counts()?;
        // Behind the transaction that carries it, so a replay never skips
        // it; it makes the volume's change identity move.
        let lsn = self.log.last_lsn();
        let sector = self.super_sector()?;
        put64(sector, sb_at::LSN, lsn)?;
        put64(sector, sb_at::FDBLOCKS, total)?;
        put64(sector, sb_at::ICOUNT, inodes)?;
        put64(sector, sb_at::IFREE, free)
    }

    /// Inodes there are and inodes free, summed over the AGs.
    pub fn inode_counts(&mut self) -> Result<(u64, u64)> {
        let (mut all, mut free) = (0u64, 0u64);
        for agno in 0..self.geo.ag_count {
            let mut ag = self.ag(agno)?;
            all = all.saturating_add(u64::from(ag.agi_u32(agi::COUNT)?));
            free = free.saturating_add(u64::from(ag.agi_u32(agi::FREECOUNT)?));
        }
        Ok((all, free))
    }

    /// Writes the changes in place, without the log: for the tests of the
    /// layers under it.
    #[cfg(test)]
    pub fn write_back(&mut self) -> Result<()> {
        self.bufs.write_back()?;
        self.busy.clear();
        Ok(())
    }

    /// Forgets every change since the last write.
    pub fn discard(&mut self) {
        self.bufs.discard();
        self.busy.clear();
    }
}
