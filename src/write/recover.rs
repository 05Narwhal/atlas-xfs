// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replay, for reading, of a log the Linux kernel wrote. Nothing is written:
//! the result is the sectors of the volume as they read once the log has been
//! taken in. The writer does not use this; it refuses such a log.
//!
//! The head is found as far as a cut write allows: the kernel keeps several
//! log buffers in flight, so blocks short of the head can be missing, and the
//! records at the end can be half written. Only the last eight records can be
//! (the kernel gives up on a damaged one further back, and so does this). Records from the tail to the head
//! give operations, which are put back together into transactions (a region
//! can be split over records), and committed transactions give items:
//! changed pieces of metadata buffers, inodes, newly made inode chunks, and
//! intents. Buffers freed later are not replayed (the cancel items), and
//! neither is a change older than what the object on disk already holds
//! (version 5 objects carry the sequence number of their last change). The
//! checksums of what changed are computed again.
//!
//! An extent free, reverse map or reference count intent left unfinished
//! changes only the free space, which the reader never looks at; an
//! unfinished block mapping, attribute or exchange intent would change a
//! file, so the state says the replay is partial.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;

use super::geo::Geo;
use super::log::Log;
use crate::bytes::{be16, be32, be64, le16, le32, slice, u8_at};
use crate::crc::{Crc, crc32c_zeroed};
use crate::{invalid, other};

const BB: usize = 512;
const MAGIC: u32 = 0xFEED_BABE;
/// Bytes of a record header the checksum covers.
const HDR_CRC_LEN: usize = 328;
/// Bytes of an extended record header the checksum covers: its cycle number
/// and the 64 saved words.
const EXT_CRC_LEN: usize = 260;
/// Data bytes one header block describes; a larger log buffer has more.
const HEADER_CYCLE_SIZE: u32 = 32 * 1024;
/// The largest log buffer (`logbsize`), so the largest record.
const MAX_ICLOG: u32 = 256 * 1024;
/// Log buffers the kernel has in flight at most: a record that is not whole
/// is left out, with all after it, only among the last this many (measured:
/// kernel 7.2 mounts with the 8th record from the head damaged, and fails
/// with "failed to locate log tail" at the 9th).
const MAX_ICLOGS: u64 = 8;
/// Blocks before the head that writes in flight can have left unwritten.
const WINDOW: u64 = MAX_ICLOGS * (MAX_ICLOG as u64 / BB as u64 + 8);
/// Bytes of log operations held at most.
const MAX_HELD: u64 = 512 << 20;
/// Bytes of the volume the replay can change at most: they are held for as
/// long as the volume is mounted.
const MAX_CHANGED: u64 = 256 << 20;
/// The transaction type of this crate's own transactions.
const OWN_TYPE: u32 = 0x5841_5833;
const TRANS_MAGIC: u32 = 0x5452_414E;

const CLIENT_TRANS: u8 = 0x69;
const CLIENT_LOG: u8 = 0xAA;
const OP_START: u8 = 0x01;
const OP_COMMIT: u8 = 0x02;
const OP_CONTINUE: u8 = 0x04;
const OP_WAS_CONT: u8 = 0x08;
const OP_END: u8 = 0x10;
const OP_UNMOUNT: u8 = 0x20;

// Item types. Intents and their done items are pairs, the intent the even
// number: extent free (0x1236), then from reverse map (0x1240) to the
// realtime reference count (0x124E).
const LI_EFI: u16 = 0x1236;
const LI_EFD: u16 = 0x1237;
const LI_IUNLINK: u16 = 0x1238;
const LI_INODE: u16 = 0x123B;
const LI_BUF: u16 = 0x123C;
const LI_DQUOT: u16 = 0x123D;
const LI_QUOTAOFF: u16 = 0x123E;
const LI_ICREATE: u16 = 0x123F;
const LI_RUI: u16 = 0x1240;
const LI_BUI: u16 = 0x1244;
const LI_ATTRI: u16 = 0x1246;
const LI_XMI: u16 = 0x1248;
const LI_LAST: u16 = 0x124F;

/// Buffer item flags.
const BLF_INODE_BUF: u16 = 0x1;
const BLF_CANCEL: u16 = 0x2;
const BLF_DQUOT: u16 = 0x4 | 0x8 | 0x10;
const CHUNK: u64 = 128;
/// 512 byte units of the largest buffer (a 64 KiB folder block).
const MAX_BUF_BB: u16 = 128;

/// Inode item fields.
const ILOG_DDATA: u32 = 0x002;
const ILOG_DEXT: u32 = 0x004;
const ILOG_DBROOT: u32 = 0x008;
const ILOG_DEV: u32 = 0x010;
const ILOG_ADATA: u32 = 0x040;
const ILOG_AEXT: u32 = 0x080;
const ILOG_ABROOT: u32 = 0x100;
/// Owner changes of a whole extent tree (`xfs_fsr`), not taken in.
const ILOG_OWNER: u32 = 0x200 | 0x400;

const INODE_MAGIC: u16 = 0x494E;
/// Bytes of a version 3 inode core.
const CORE: usize = 176;
const DIFLAG2_BIGTIME: u64 = 1 << 3;
const DIFLAG2_NREXT64: u64 = 1 << 4;

/// What the kernel's log holds.
pub(crate) enum Outcome {
    /// Nothing to take in.
    Clean,
    /// The log holds this crate's own transactions.
    Own,
    /// The changed sectors, the transactions they come from, and what was not
    /// taken in.
    Replayed {
        sectors: BTreeMap<u64, Vec<u8>>,
        transactions: u32,
        /// Records at the end were not whole and are left out.
        stopped_early: bool,
        /// The sequence number of the last record taken in.
        last: u64,
        partial: Option<&'static str>,
    },
}

/// A committed transaction: the sequence number of the record it starts in
/// and its regions.
struct Trans {
    lsn: u64,
    regions: Vec<Vec<u8>>,
}

fn damaged() -> Error {
    other("the log is damaged")
}

fn too_large() -> Error {
    other("a log with too much to take in")
}

/// One record: the bytes of its operations and what it says of the log.
struct Record {
    lsn: u64,
    ops: u32,
    data: Vec<u8>,
    /// Blocks of headers and data.
    blocks: u64,
}

/// The record whose header is at `block`, `None` when it was not completely
/// written.
fn record(log: &Log, block: u64) -> Result<Option<Record>> {
    let head = log.read(block, 1)?;
    if be32(&head, 0)? != MAGIC {
        return Ok(None);
    }
    let len = be32(&head, 12)?;
    let size = be32(&head, 320)?;
    if be32(&head, 8)? != 2 || be32(&head, 300)? != 1 || slice(&head, 304, 16)? != log.uuid() {
        return Err(other("a log record this reader does not know"));
    }
    let lsn = be64(&head, 16)?;
    if size > MAX_ICLOG || len > MAX_ICLOG || (lsn & u64::from(u32::MAX)) != block {
        return Ok(None);
    }
    let headers = u64::from(size.max(1).div_ceil(HEADER_CYCLE_SIZE));
    let nb = u64::from(len).div_ceil(BB as u64);
    let ext = log.read(
        log.wrapped(block.saturating_add(1)),
        headers.saturating_sub(1),
    )?;
    let mut data = log.read(log.wrapped(block.saturating_add(headers)), nb)?;
    let mut crc = Crc::new();
    let mut zeroed = head.get(..HDR_CRC_LEN).unwrap_or(&[]).to_vec();
    if let Some(field) = zeroed.get_mut(32..36) {
        field.fill(0);
    }
    crc.add(&zeroed);
    // A larger log buffer has a header block for every 32 KiB it can hold,
    // and the checksum covers as many of them as the data needs.
    let covered = usize::try_from(len.div_ceil(HEADER_CYCLE_SIZE).saturating_sub(1)).unwrap_or(0);
    for h in ext.chunks(BB).take(covered) {
        crc.add(h.get(..EXT_CRC_LEN).unwrap_or(h));
    }
    crc.add(&data);
    if crc.finish() != le32(&head, 32)? {
        return Ok(None);
    }
    // The first word of every data block was replaced by the cycle: the real
    // one is in a header.
    for i in 0..usize::try_from(nb).unwrap_or(0) {
        let saved = if i < 64 {
            slice(&head, 44usize.saturating_add(i.saturating_mul(4)), 4)?
        } else {
            let extended = (i / 64).saturating_sub(1);
            let at = extended
                .saturating_mul(BB)
                .saturating_add(4)
                .saturating_add((i % 64).saturating_mul(4));
            slice(&ext, at, 4)?
        };
        data.get_mut(i.saturating_mul(BB)..i.saturating_mul(BB).saturating_add(4))
            .ok_or_else(damaged)?
            .copy_from_slice(saved);
    }
    data.truncate(usize::try_from(len).map_err(|_| damaged())?);
    Ok(Some(Record {
        lsn,
        ops: be32(&head, 40)?,
        data,
        blocks: headers.saturating_add(nb),
    }))
}

/// The first block with no write of this lap: as the cycle search finds it,
/// or earlier where writes in flight left a hole.
fn find_head(log: &Log) -> Result<u64> {
    let bb = log.bb();
    let cycle0 = log.cycle_at(0)?;
    if cycle0 == 0 {
        return Err(damaged());
    }
    let head = if log.cycle_at(bb.saturating_sub(1))? == cycle0 {
        bb
    } else {
        let (mut lo, mut hi) = (0u64, bb.saturating_sub(1));
        while hi.saturating_sub(lo) > 1 {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            if log.cycle_at(mid)? == cycle0 {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        hi
    };
    let window = WINDOW.min(bb.saturating_sub(1));
    let mut done = 0u64;
    let mut at = log.wrapped(head.saturating_add(bb).saturating_sub(window));
    while done < window {
        let n = window
            .saturating_sub(done)
            .min(512)
            .min(bb.saturating_sub(at));
        let blocks = log.read(at, n)?;
        for (i, b) in blocks.chunks(BB).enumerate() {
            let index = at.saturating_add(i as u64);
            let first = be32(b, 0)?;
            let cycle = if first == MAGIC { be32(b, 4)? } else { first };
            let want = if index < head {
                cycle0
            } else {
                cycle0.wrapping_sub(1)
            };
            if cycle != want {
                return Ok(index);
            }
        }
        done = done.saturating_add(n);
        at = log.wrapped(at.saturating_add(n));
    }
    Ok(head)
}

/// Blocks from `from` forward to `to`.
fn distance(log: &Log, from: u64, to: u64) -> u64 {
    log.wrapped(to.saturating_add(log.bb()).saturating_sub(from))
}

/// The records headed between block `from` and `head`, the one at `from`
/// counted even when its header is not there.
fn records_from(log: &Log, from: u64, head: u64) -> Result<u64> {
    let span = distance(log, from, head);
    let mut count = 1u64;
    let mut done = 1u64;
    while done < span {
        let at = log.wrapped(from.saturating_add(done));
        let n = span
            .saturating_sub(done)
            .min(512)
            .min(log.bb().saturating_sub(at));
        for (i, b) in log.read(at, n)?.chunks(BB).enumerate() {
            let here = at.saturating_add(i as u64);
            if be32(b, 0)? == MAGIC && be64(b, 16)? & u64::from(u32::MAX) == here {
                count = count.saturating_add(1);
            }
        }
        done = done.saturating_add(n);
    }
    Ok(count)
}

/// What the records from the tail to the head hold.
struct Recorded {
    txs: Vec<Trans>,
    stopped_early: bool,
    /// The sequence number of the last record.
    last: u64,
}

enum Walk {
    Done(Vec<Trans>, u64),
    /// The record at this block is not whole.
    Cut(u64),
}

/// The committed transactions of the records from `tail` to `head`.
fn walk(log: &Log, tail: u64, head: u64) -> Result<Walk> {
    let mut block = tail;
    let mut open: HashMap<u32, Trans> = HashMap::new();
    let mut done = Vec::new();
    let mut held = 0u64;
    let mut walked = 0u64;
    let mut last = 0u64;
    let end = log.wrapped(head);
    while block != end {
        let Some(r) = record(log, block)? else {
            return Ok(Walk::Cut(block));
        };
        if r.blocks > distance(log, block, head) {
            return Ok(Walk::Cut(block));
        }
        last = r.lsn;
        walked = walked.saturating_add(r.blocks);
        if walked > log.bb() {
            return Err(damaged());
        }
        let mut at = 0usize;
        for _ in 0..r.ops {
            let tid = be32(&r.data, at)?;
            let plen =
                usize::try_from(be32(&r.data, at.saturating_add(4))?).map_err(|_| damaged())?;
            let client = u8_at(&r.data, at.saturating_add(8))?;
            let mut flags = u8_at(&r.data, at.saturating_add(9))?;
            let payload = slice(&r.data, at.saturating_add(12), plen)?;
            at = at.saturating_add(12).saturating_add(plen);
            match client {
                CLIENT_LOG => continue,
                CLIENT_TRANS => {}
                _ => return Err(damaged()),
            }
            if flags & OP_START != 0 {
                held = held.saturating_add(64);
                if held > MAX_HELD {
                    return Err(too_large());
                }
                open.entry(tid).or_insert_with(|| Trans {
                    lsn: r.lsn,
                    regions: Vec::new(),
                });
                continue;
            }
            if flags & OP_END != 0 {
                flags &= !(OP_CONTINUE | OP_END);
            }
            // A transaction that started before the tail is not in the log.
            let Some(t) = open.get_mut(&tid) else {
                continue;
            };
            held = held.saturating_add(plen as u64).saturating_add(32);
            if held > MAX_HELD {
                return Err(too_large());
            }
            if flags & OP_WAS_CONT != 0 {
                t.regions
                    .last_mut()
                    .ok_or_else(damaged)?
                    .extend_from_slice(payload);
            } else if flags & OP_COMMIT != 0 {
                if let Some(t) = open.remove(&tid) {
                    done.push(t);
                }
            } else if flags & OP_UNMOUNT == 0 && !payload.is_empty() {
                t.regions.push(payload.to_vec());
            }
        }
        block = log.wrapped(block.saturating_add(r.blocks));
    }
    Ok(Walk::Done(done, last))
}

/// The committed transactions of the log, oldest first; `None` when it is
/// closed.
fn transactions(log: &Log) -> Result<Option<Recorded>> {
    let end = find_head(log)?;
    let mut head = end;
    let mut stopped_early = false;
    for _ in 0..=MAX_ICLOGS {
        let last = log.last_header(head)?;
        let first = log.read(last, 2)?;
        if Log::is_unmount(&first)? && record(log, last)?.is_some() {
            // Records after an unmount record were not whole: nothing is
            // left to say the volume is as it was closed.
            return if stopped_early {
                Err(damaged())
            } else {
                Ok(None)
            };
        }
        let tail = be64(&first, 24)? & u64::from(u32::MAX);
        if tail >= log.bb() {
            return Err(invalid("log tail", tail));
        }
        match walk(log, tail, head)? {
            Walk::Done(txs, _) if stopped_early && txs.is_empty() => return Err(damaged()),
            Walk::Done(txs, last) => {
                return Ok(Some(Recorded {
                    txs,
                    stopped_early,
                    last,
                }));
            }
            // Only the writes in flight when it stopped can be half done.
            Walk::Cut(at) => {
                if distance(log, at, end) > WINDOW || records_from(log, at, end)? > MAX_ICLOGS {
                    return Err(damaged());
                }
                stopped_early = true;
                // A head at block 0 is the end of the log.
                head = if at == 0 { log.bb() } else { at };
            }
        }
    }
    Err(damaged())
}

/// The volume as the replay reads and changes it.
struct Overlay<'a> {
    base: &'a dyn BlockSource,
    unit: u64,
    /// Bytes of the volume that hold the data device.
    end: u64,
    sectors: BTreeMap<u64, Vec<u8>>,
}

impl Overlay<'_> {
    fn check(&self, at: u64, len: usize) -> Result<()> {
        if at.checked_add(len as u64).is_none_or(|e| e > self.end) {
            return Err(invalid("log item block", at >> 9));
        }
        Ok(())
    }

    fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        self.check(at, len)?;
        let mut out = vec![0u8; len];
        self.base.read_at(at, &mut out)?;
        let end = at.saturating_add(len as u64);
        let first = at.saturating_sub(at.checked_rem(self.unit).unwrap_or(0));
        for (&s, sector) in self.sectors.range(first..end) {
            let from = s.max(at);
            let to = s.saturating_add(sector.len() as u64).min(end);
            let dst = usize::try_from(from.saturating_sub(at))
                .ok()
                .zip(usize::try_from(to.saturating_sub(at)).ok())
                .and_then(|(a, b)| out.get_mut(a..b));
            let src = usize::try_from(from.saturating_sub(s))
                .ok()
                .zip(usize::try_from(to.saturating_sub(s)).ok())
                .and_then(|(a, b)| sector.get(a..b));
            let (Some(dst), Some(src)) = (dst, src) else {
                return Err(invalid("replayed sector", s));
            };
            dst.copy_from_slice(src);
        }
        Ok(out)
    }

    fn write(&mut self, at: u64, data: &[u8]) -> Result<()> {
        self.check(at, data.len())?;
        let size = usize::try_from(self.unit).map_err(|_| invalid("sector size", self.unit))?;
        let mut done = 0usize;
        while done < data.len() {
            let here = at.saturating_add(done as u64);
            let into = usize::try_from(here.checked_rem(self.unit).unwrap_or(0))
                .map_err(|_| invalid("log item block", here))?;
            let base = here.saturating_sub(into as u64);
            let take = size
                .saturating_sub(into)
                .min(data.len().saturating_sub(done));
            let held = (self.sectors.len() as u64).saturating_mul(self.unit);
            if held >= MAX_CHANGED && !self.sectors.contains_key(&base) {
                return Err(too_large());
            }
            let sector = match self.sectors.entry(base) {
                Entry::Occupied(slot) => slot.into_mut(),
                Entry::Vacant(slot) => {
                    let mut now = vec![0u8; size];
                    self.base.read_at(base, &mut now)?;
                    slot.insert(now)
                }
            };
            sector
                .get_mut(into..into.saturating_add(take))
                .zip(data.get(done..done.saturating_add(take)))
                .map(|(to, from)| to.copy_from_slice(from))
                .ok_or_else(|| other("a log region"))?;
            done = done.saturating_add(take);
        }
        Ok(())
    }
}

/// The offset of the checksum in a version 5 block the reader verifies, and
/// whether the block is a folder block, which is `sb_dirblklog` blocks long.
fn block_crc(block: &[u8]) -> Option<(usize, bool)> {
    match be32(block, 0).ok()? {
        // The superblock.
        0x5846_5342 => return Some((224, false)),
        // Folder data, single block and free index.
        0x5844_4433 | 0x5844_4233 | 0x5844_4633 => return Some((4, true)),
        // Extent B-tree and symbolic link target.
        0x424D_4133 => return Some((64, false)),
        0x5853_4C4D => return Some((12, false)),
        _ => {}
    }
    match be16(block, 8).ok()? {
        // Folder leaf blocks; attribute leaf, and the node form of both.
        0x3DF1 | 0x3DFF => Some((12, true)),
        0x3EBE | 0x3BEE => Some((12, false)),
        _ => None,
    }
}

/// Where a version 5 block keeps the sequence number of its last change, and
/// the UUID of its volume.
fn block_lsn(block: &[u8]) -> Option<(usize, Option<usize>)> {
    match be32(block, 0).ok()? {
        0x5846_5342 => return Some((240, None)),
        0x5844_4433 | 0x5844_4233 | 0x5844_4633 => return Some((16, Some(24))),
        0x424D_4133 => return Some((32, Some(40))),
        0x5853_4C4D => return Some((48, Some(16))),
        _ => {}
    }
    match be16(block, 8).ok()? {
        0x3DF1 | 0x3DFF | 0x3EBE | 0x3BEE => Some((24, Some(32))),
        _ => None,
    }
}

/// Whether a buffer holds a change at `lsn` or a later one already.
fn newer(held: u64, lsn: u64) -> bool {
    held != 0 && held != u64::MAX && held >= lsn
}

/// Whether an inode holds a change later than `lsn`. An equal one is taken in
/// again: two transactions can start in one record, and the replay itself
/// stamps the inode with the first's number.
fn newer_inode(held: u64, lsn: u64) -> bool {
    newer(held, lsn) && held != lsn
}

/// The format region of a buffer item.
struct Buf<'a> {
    flags: u16,
    /// Bytes of the buffer.
    len: usize,
    /// Block address in 512 byte units.
    blkno: u64,
    map: &'a [u8],
}

fn le64(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from(le32(b, at)?) | (u64::from(le32(b, at.saturating_add(4))?) << 32))
}

fn buf_format(f: &[u8]) -> Result<Buf<'_>> {
    let blocks = le16(f, 6)?;
    let words = le32(f, 16)?;
    if blocks == 0 || blocks > MAX_BUF_BB || words == 0 || words > 32 {
        return Err(other("a log buffer item"));
    }
    Ok(Buf {
        flags: le16(f, 4)?,
        len: usize::from(blocks).saturating_mul(BB),
        blkno: le64(f, 8)?,
        map: slice(f, 20, usize::try_from(words).unwrap_or(0).saturating_mul(4))?,
    })
}

struct Replay<'a> {
    geo: &'a Geo,
    vol: Overlay<'a>,
    /// Buffers freed later in the log: how many cancel items are still ahead.
    cancelled: BTreeMap<(u64, usize), u32>,
    /// Buffers changed, by byte offset, whose checksums are computed last.
    changed: BTreeMap<u64, usize>,
    /// Intents with no done item yet, by identifier and item type.
    open: HashSet<(u64, u16)>,
    partial: Option<&'static str>,
}

impl Replay<'_> {
    fn is_cancelled(&self, blkno: u64, len: usize) -> bool {
        self.cancelled.get(&(blkno, len)).is_some_and(|&n| n > 0)
    }

    fn offset(&self, blkno: u64) -> Result<u64> {
        blkno
            .checked_mul(BB as u64)
            .ok_or_else(|| invalid("log item block", blkno))
    }

    /// The changed pieces of a buffer, unless the object is newer.
    fn buffer(&mut self, lsn: u64, item: &[Vec<u8>]) -> Result<()> {
        let b = buf_format(item.first().ok_or_else(damaged)?)?;
        if self.is_cancelled(b.blkno, b.len) {
            return Ok(());
        }
        let at = self.offset(b.blkno)?;
        let held = self.vol.read(at, BB)?;
        if let Some((lsn_at, uuid_at)) = block_lsn(&held) {
            let same_volume = match uuid_at {
                Some(u) => slice(&held, u, 16)? == self.geo.uuid,
                None => true,
            };
            if same_volume && newer(be64(&held, lsn_at)?, lsn) {
                return Ok(());
            }
        }
        let chunks = b.len as u64 / CHUNK;
        let set = |i: u64| {
            let byte = usize::try_from(i / 8).unwrap_or(usize::MAX);
            b.map.get(byte).is_some_and(|m| m & (1 << (i % 8)) != 0)
        };
        // Each region holds the next changed pieces, in order; a run of
        // pieces can be split over regions.
        let mut chunk = 0u64;
        for region in item.iter().skip(1) {
            let n = region.len() as u64 / CHUNK;
            if n == 0 || !(region.len() as u64).is_multiple_of(CHUNK) {
                return Err(other("a log buffer region"));
            }
            while chunk < chunks && !set(chunk) {
                chunk = chunk.saturating_add(1);
            }
            let end = chunk.saturating_add(n);
            if end > chunks || !(chunk..end).all(set) {
                return Err(other("a log buffer region"));
            }
            self.vol
                .write(at.saturating_add(chunk.saturating_mul(CHUNK)), region)?;
            chunk = end;
        }
        self.changed.insert(at, b.len);
        Ok(())
    }

    /// A newly made chunk of inodes: every inode blank, with its number.
    fn icreate(&mut self, item: &[Vec<u8>]) -> Result<()> {
        let f = item.first().ok_or_else(damaged)?;
        let (agno, agbno) = (be32(f, 4)?, be32(f, 8)?);
        let (count, size, blocks) = (be32(f, 12)?, be32(f, 16)?, be32(f, 20)?);
        let generation = be32(f, 24)?;
        let bytes = u64::from(blocks).saturating_mul(u64::from(self.geo.block_size));
        if size != self.geo.inode_size
            || count == 0
            || count > 4096
            || u64::from(count).saturating_mul(u64::from(size)) != bytes
            || agbno.saturating_add(blocks) > self.geo.ag_len(agno)?
        {
            return Err(other("a log inode chunk item"));
        }
        let start = self.geo.offset(agno, agbno)?;
        let first = start >> 9;
        let after = first.saturating_add(bytes >> 9);
        // A chunk whose blocks were freed later holds something else now.
        let from = first.saturating_sub(u64::from(MAX_BUF_BB));
        let freed = self
            .cancelled
            .range((from, 0)..(after, 0))
            .any(|(&(blkno, len), &n)| n > 0 && blkno.saturating_add(len as u64 >> 9) > first);
        if freed {
            return Ok(());
        }
        let size = usize::try_from(size).map_err(|_| damaged())?;
        let mut inode = vec![0u8; size];
        let put = |v: &mut Vec<u8>, at: usize, bytes: &[u8]| {
            if let Some(s) = v.get_mut(at..at.saturating_add(bytes.len())) {
                s.copy_from_slice(bytes);
            }
        };
        put(&mut inode, 0, &INODE_MAGIC.to_be_bytes());
        put(&mut inode, 4, &[3]);
        put(&mut inode, 92, &generation.to_be_bytes());
        put(&mut inode, 96, &u32::MAX.to_be_bytes());
        put(&mut inode, 160, &self.geo.uuid);
        let agino = agbno
            .checked_shl(u32::from(self.geo.inop_log))
            .ok_or_else(damaged)?;
        for k in 0..count {
            let ino = self.geo.ino(agno, agino.saturating_add(k));
            put(&mut inode, 152, &ino.to_be_bytes());
            seal(&mut inode);
            self.vol.write(
                start.saturating_add(u64::from(k).saturating_mul(size as u64)),
                &inode,
            )?;
        }
        Ok(())
    }

    /// The core and the logged forks of one inode, unless it is newer.
    fn inode(&mut self, lsn: u64, item: &[Vec<u8>]) -> Result<()> {
        let f = item.first().ok_or_else(damaged)?;
        let fields = le32(f, 4)?;
        let ino = le64(f, 16)?;
        let rdev = le32(f, 24)?;
        let blkno = le64(f, 40)?;
        let blocks = le32(f, 48)?;
        let boffset = le32(f, 52)?;
        let size = self.geo.inode_size as usize;
        let len = (blocks as usize).saturating_mul(BB);
        if blocks > u32::from(MAX_BUF_BB) || (boffset as usize).saturating_add(size) > len {
            return Err(other("a log inode item"));
        }
        if self.is_cancelled(blkno, len) {
            return Ok(());
        }
        let at = self.offset(blkno)?.saturating_add(u64::from(boffset));
        let mut disk = self.vol.read(at, size)?;
        if be16(&disk, 0)? != INODE_MAGIC {
            return Err(invalid("di_magic", ino));
        }
        if u8_at(&disk, 4)? >= 3 && newer_inode(be64(&disk, 112)?, lsn) {
            return Ok(());
        }
        let core = item.get(1).ok_or_else(damaged)?;
        if core.len() < CORE || le16(core, 0)? != INODE_MAGIC || u8_at(core, 4)? != 3 {
            return Err(other("a log inode core"));
        }
        if le64(core, 152)? != ino {
            return Err(invalid("di_ino", ino));
        }
        core_to_disk(core, &mut disk, lsn)?;
        if fields & ILOG_OWNER != 0 {
            self.partial = Some("a change of the owner of a file's extent tree");
        }
        let forkoff = usize::from(u8_at(&disk, 82)?).saturating_mul(8);
        if forkoff >= size.saturating_sub(CORE) {
            return Err(other("a log inode with a bad attribute fork"));
        }
        let data_end = if forkoff == 0 {
            size
        } else {
            CORE.saturating_add(forkoff)
        };
        let mut regions = item.iter().skip(2);
        if fields & ILOG_DEV != 0 {
            disk.get_mut(CORE..CORE.saturating_add(4))
                .ok_or_else(damaged)?
                .copy_from_slice(&rdev.to_be_bytes());
        }
        if fields & (ILOG_DDATA | ILOG_DEXT | ILOG_DBROOT) != 0 {
            let region = regions.next().ok_or_else(damaged)?;
            let fork = disk.get_mut(CORE..data_end).ok_or_else(damaged)?;
            put_fork(fork, region, fields & ILOG_DBROOT != 0)?;
        }
        if fields & (ILOG_ADATA | ILOG_AEXT | ILOG_ABROOT) != 0 {
            let region = regions.next().ok_or_else(damaged)?;
            if forkoff == 0 {
                return Err(other("a log inode with a bad attribute fork"));
            }
            let fork = disk.get_mut(data_end..).ok_or_else(damaged)?;
            put_fork(fork, region, fields & ILOG_ABROOT != 0)?;
        }
        seal(&mut disk);
        self.vol.write(at, &disk)
    }

    /// An intent or done item: an intent left without its done is work the
    /// kernel would finish.
    fn intent(&mut self, ty: u16, item: &[Vec<u8>]) -> Result<()> {
        let id = le64(item.first().ok_or_else(damaged)?, 8)?;
        if ty.is_multiple_of(2) {
            self.open.insert((id, ty));
        } else {
            self.open.remove(&(id, ty.saturating_sub(1)));
        }
        Ok(())
    }

    /// What the intents still open would have changed in files.
    fn unfinished(&mut self) {
        for &(_, ty) in &self.open {
            self.partial = Some(match ty {
                LI_BUI => "an unfinished block mapping change",
                LI_ATTRI => "an unfinished attribute change",
                LI_XMI => "an unfinished exchange of file contents",
                _ => continue,
            });
        }
    }

    /// The checksums of the changed buffers.
    fn checksums(&mut self) -> Result<()> {
        let folder = (self.geo.block_size as usize) << self.geo.dir_blk_log.min(16);
        for (at, len) in std::mem::take(&mut self.changed) {
            let mut block = self.vol.read(at, len)?;
            let Some((crc_at, in_folder)) = block_crc(&block) else {
                continue;
            };
            if in_folder && len < folder {
                // A folder block in pieces: its checksum covers all of them.
                self.partial = Some("a folder block split over two places");
                continue;
            }
            let covered = if crc_at == 224 {
                (self.geo.sect_size as usize).min(len)
            } else {
                len
            };
            let Some(part) = block.get_mut(..covered) else {
                continue;
            };
            let Some(crc) = crc32c_zeroed(part, crc_at) else {
                continue;
            };
            if let Some(field) = part.get_mut(crc_at..crc_at.saturating_add(4)) {
                field.copy_from_slice(&crc.to_le_bytes());
            }
            self.vol.write(at, &block)?;
        }
        Ok(())
    }
}

/// The checksum of an inode.
fn seal(inode: &mut [u8]) {
    if let Some(crc) = crc32c_zeroed(inode, 100)
        && let Some(field) = inode.get_mut(100..104)
    {
        field.copy_from_slice(&crc.to_le_bytes());
    }
}

/// The inode core of the log, which is in the order of the machine that wrote
/// it (little endian), as the disk holds it, stamped with `lsn`. The unlinked
/// list pointer stays: the log takes it in through the inode buffers.
fn core_to_disk(core: &[u8], disk: &mut [u8], lsn: u64) -> Result<()> {
    let flags2 = le64(core, 120)?;
    let bigtime = flags2 & DIFLAG2_BIGTIME != 0;
    let nrext64 = flags2 & DIFLAG2_NREXT64 != 0;
    // Fields to turn round, as (offset, length); a length of 1 is a copy.
    let mut fields: Vec<(usize, usize)> = vec![(4, 1), (5, 1), (82, 1), (83, 1)];
    fields.extend([0, 2, 6, 20, 22, 80, 88, 90].map(|at| (at, 2)));
    fields.extend([8, 12, 16, 72, 76, 84, 92, 128].map(|at| (at, 4)));
    fields.extend([56, 64, 104, 120, 152].map(|at| (at, 8)));
    // Times: one 64 bit number, or seconds and nanoseconds.
    for at in [32usize, 40, 48, 144] {
        if bigtime {
            fields.push((at, 8));
        } else {
            fields.extend([(at, 4), (at.saturating_add(4), 4)]);
        }
    }
    let mut copied = vec![132..144, 160..176];
    if nrext64 {
        fields.push((24, 8));
    } else {
        copied.push(24..30);
        fields.push((30, 2));
    }
    for (at, len) in fields {
        let from = slice(core, at, len)?;
        let to = disk
            .get_mut(at..at.saturating_add(len))
            .ok_or_else(damaged)?;
        for (t, f) in to.iter_mut().zip(from.iter().rev()) {
            *t = *f;
        }
    }
    for range in copied {
        let from = core.get(range.clone()).ok_or_else(damaged)?;
        disk.get_mut(range)
            .ok_or_else(damaged)?
            .copy_from_slice(from);
    }
    disk.get_mut(112..120)
        .ok_or_else(damaged)?
        .copy_from_slice(&lsn.to_be_bytes());
    Ok(())
}

/// A fork region of the log into the fork of the inode.
fn put_fork(fork: &mut [u8], region: &[u8], tree_root: bool) -> Result<()> {
    if !tree_root {
        // Local data and extent records are already as on disk.
        fork.get_mut(..region.len())
            .ok_or_else(|| other("a log inode fork"))?
            .copy_from_slice(region);
        return Ok(());
    }
    // The root in the log is a B-tree block header, keys, then pointers after
    // the room for the most keys it holds; on disk it is the level, the count,
    // keys, then pointers after the room for the most keys the fork holds.
    let header = match be32(region, 0)? {
        0x424D_4133 => 72usize,
        _ => return Err(other("a log extent tree root")),
    };
    let count = usize::from(be16(region, 6)?);
    let log_max = region.len().saturating_sub(header) / 16;
    let max = fork.len().saturating_sub(4) / 16;
    if count > log_max || count > max {
        return Err(other("a log extent tree root"));
    }
    let mut copy = |from: usize, to: usize, len: usize| -> Result<()> {
        let v = slice(region, from, len)?;
        fork.get_mut(to..to.saturating_add(len))
            .ok_or_else(damaged)?
            .copy_from_slice(v);
        Ok(())
    };
    // Level and count.
    copy(4, 0, 4)?;
    for i in 0..count {
        let step = i.saturating_mul(8);
        copy(header.saturating_add(step), 4usize.saturating_add(step), 8)?;
        copy(
            header
                .saturating_add(log_max.saturating_mul(8))
                .saturating_add(step),
            4usize
                .saturating_add(max.saturating_mul(8))
                .saturating_add(step),
            8,
        )?;
    }
    Ok(())
}

/// An item: its type and its regions.
type Item<'a> = (u16, &'a [Vec<u8>]);

/// The items of a transaction: each starts with a region that says its type
/// and how many regions it has.
fn items(t: &Trans) -> Result<Vec<Item<'_>>> {
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < t.regions.len() {
        let f = t.regions.get(i).ok_or_else(damaged)?;
        let ty = le16(f, 0)?;
        let n = usize::from(le16(f, 2)?);
        let item = t
            .regions
            .get(i..i.saturating_add(n))
            .filter(|_| n > 0)
            .ok_or_else(|| other("a log item cut short"))?;
        out.push((ty, item));
        i = i.saturating_add(n);
    }
    Ok(out)
}

/// Takes in the log: the changed sectors of the volume `source` holds.
pub(crate) fn replay(source: &dyn BlockSource, log: &Log, geo: &Geo) -> Result<Outcome> {
    let Some(Recorded {
        txs,
        stopped_early,
        last,
    }) = transactions(log)?
    else {
        return Ok(Outcome::Clean);
    };
    let mut parsed = Vec::with_capacity(txs.len());
    for t in &txs {
        if let Some(h) = t.regions.first() {
            if h.len() < 16 || le32(h, 0)? != TRANS_MAGIC {
                return Err(other("a log transaction header"));
            }
            if le32(h, 4)? == OWN_TYPE {
                return Ok(Outcome::Own);
            }
        }
        parsed.push((t.lsn, items(t)?));
    }
    let mut r = Replay {
        geo,
        vol: Overlay {
            base: source,
            unit: u64::from(source.sector_size().max(512)),
            end: geo
                .data_blocks
                .saturating_mul(u64::from(geo.block_size))
                .min(source.len()),
            sectors: BTreeMap::new(),
        },
        cancelled: BTreeMap::new(),
        changed: BTreeMap::new(),
        open: HashSet::new(),
        partial: None,
    };
    // First the buffers freed later, over the whole log.
    for (_, items) in &parsed {
        for &(ty, item) in items {
            if ty == LI_BUF {
                let b = buf_format(item.first().ok_or_else(damaged)?)?;
                if b.flags & BLF_CANCEL != 0 {
                    let n = r.cancelled.entry((b.blkno, b.len)).or_insert(0);
                    *n = n.saturating_add(1);
                }
            }
        }
    }
    for (lsn, items) in &parsed {
        // Inode chunks and buffers first, then the inodes; a cancel item
        // ends the life of the buffers it names, so it comes last.
        let mut inodes = Vec::new();
        let mut cancels = Vec::new();
        for &(ty, item) in items {
            match ty {
                LI_BUF => {
                    let b = buf_format(item.first().ok_or_else(damaged)?)?;
                    if b.flags & BLF_CANCEL != 0 {
                        cancels.push((b.blkno, b.len));
                    } else if b.flags & (BLF_INODE_BUF | BLF_DQUOT) == 0 {
                        // Inode buffers carry only the unlinked list, quota
                        // buffers what the reader never reads.
                        r.buffer(*lsn, item)?;
                    }
                }
                LI_ICREATE => r.icreate(item)?,
                LI_INODE => inodes.push(item),
                LI_IUNLINK | LI_DQUOT | LI_QUOTAOFF => {}
                LI_EFI | LI_EFD | LI_RUI..=LI_LAST => r.intent(ty, item)?,
                _ => return Err(other("a log item of a type this reader does not know")),
            }
        }
        for item in inodes {
            r.inode(*lsn, item)?;
        }
        for key in cancels {
            if let Some(n) = r.cancelled.get_mut(&key) {
                *n = n.saturating_sub(1);
            }
        }
    }
    r.unfinished();
    r.checksums()?;
    Ok(Outcome::Replayed {
        sectors: r.vol.sectors,
        transactions: u32::try_from(parsed.len()).unwrap_or(u32::MAX),
        stopped_early,
        last,
        partial: r.partial,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_image::{Sparse, load_packed};

    fn volume() -> (Geo, std::sync::Arc<Sparse>) {
        let image = load_packed(include_bytes!("../fixtures/l_dirty.pack.zst"));
        let mut head = vec![0u8; 4096];
        image.read_at(0, &mut head).unwrap();
        (Geo::for_log(&head).unwrap(), image)
    }

    fn replay_over<'a>(geo: &'a Geo, base: &'a Sparse) -> Replay<'a> {
        Replay {
            geo,
            vol: Overlay {
                base,
                unit: 512,
                end: base.len(),
                sectors: BTreeMap::new(),
            },
            cancelled: BTreeMap::new(),
            changed: BTreeMap::new(),
            open: HashSet::new(),
            partial: None,
        }
    }

    /// Two transactions can start in one record, so carry one sequence
    /// number: the second change to an inode is taken in too, though the
    /// first one's replay stamped the inode with that number. An inode that
    /// holds a later number is left as it is.
    #[test]
    fn an_inode_logged_twice_from_one_record_takes_both_changes() {
        let (geo, image) = volume();
        let mut r = replay_over(&geo, &image);
        let ino = geo.root_ino;
        let (agno, agino) = geo.split_ino(ino).unwrap();
        let per_block = 1u32 << geo.inop_log;
        let block = geo.offset(agno, agino / per_block).unwrap();
        let within = (agino % per_block) * geo.inode_size;
        let logged = |mode: u16| {
            let mut fmt = vec![0u8; 56];
            fmt[0..2].copy_from_slice(&LI_INODE.to_le_bytes());
            fmt[16..24].copy_from_slice(&ino.to_le_bytes());
            fmt[40..48].copy_from_slice(&(block / 512).to_le_bytes());
            fmt[48..52].copy_from_slice(&(geo.block_size / 512).to_le_bytes());
            fmt[52..56].copy_from_slice(&within.to_le_bytes());
            let mut core = vec![0u8; CORE];
            core[0..2].copy_from_slice(&INODE_MAGIC.to_le_bytes());
            core[2..4].copy_from_slice(&mode.to_le_bytes());
            core[4] = 3;
            core[152..160].copy_from_slice(&ino.to_le_bytes());
            vec![fmt, core]
        };
        let mode =
            |r: &Replay<'_>| be16(&r.vol.read(block + u64::from(within), 512).unwrap(), 2).unwrap();
        let lsn = 5 << 32;
        r.inode(lsn, &logged(0o40700)).unwrap();
        r.inode(lsn, &logged(0o40711)).unwrap();
        assert_eq!(mode(&r), 0o40711);
        // An older transaction after that does not.
        r.inode(lsn - 1, &logged(0o40777)).unwrap();
        assert_eq!(mode(&r), 0o40711);
    }

    /// A folder block that holds a change as new as the logged one, or newer,
    /// is left as it is; an older one takes the pieces in.
    #[test]
    fn a_block_newer_than_the_log_is_not_overwritten() {
        let (geo, image) = volume();
        let mut r = replay_over(&geo, &image);
        // A block in the middle of the first allocation group.
        let at = geo.offset(0, geo.ag_blocks / 2).unwrap();
        let mut block = vec![0u8; 4096];
        block[0..4].copy_from_slice(b"XDB3");
        block[16..24].copy_from_slice(&100u64.to_be_bytes());
        block[24..40].copy_from_slice(&geo.uuid);
        r.vol.write(at, &block).unwrap();
        // One piece of 128 bytes, the second of the block.
        let mut fmt = vec![0u8; 24];
        fmt[0..2].copy_from_slice(&LI_BUF.to_le_bytes());
        fmt[6..8].copy_from_slice(&8u16.to_le_bytes());
        fmt[8..16].copy_from_slice(&(at / 512).to_le_bytes());
        fmt[16..20].copy_from_slice(&1u32.to_le_bytes());
        fmt[20] = 0b10;
        let item = vec![fmt, vec![0xAB; 128]];
        let piece = |r: &Replay<'_>| r.vol.read(at + 128, 1).unwrap()[0];
        for lsn in [99, 100] {
            r.buffer(lsn, &item).unwrap();
            assert_eq!(piece(&r), 0, "a change at {lsn}");
        }
        r.buffer(101, &item).unwrap();
        assert_eq!(piece(&r), 0xAB);
    }
}
