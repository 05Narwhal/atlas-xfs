// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The internal log. Every operation is written as one transaction of buffer
//! items (the changed 128 byte pieces of the metadata blocks it touches),
//! flushed, then the blocks are written in place, then an unmount record
//! marks the log clean again. A cut anywhere leaves either the old volume
//! (no commit record) or a log that replays to the new one: the kernel's
//! recovery does it, and so does [`Log::inspect`] for the records this module
//! writes.
//!
//! Records follow each other from the head. One that would run past the end
//! goes to the start of the log under the next cycle number, after the blocks
//! left over are given the old one, so that the usual cycle search finds the
//! head. The layout of records and items is the one `xfs_logprint` prints for logs the kernel wrote (the
//! "Changes during build" notes of lane X, unit X3): record headers and
//! operation headers are big-endian, the items inside are little-endian,
//! the first word of every 512 byte block of a record is replaced by the
//! cycle number (the real words ride in the header), and the record checksum
//! covers 328 bytes of header and then the block data as stored, which is
//! always whole blocks.
//!
//! Buffers are replayed byte for byte. Inode blocks are logged as inode
//! buffers *without* the inode flag (with it the kernel takes only the
//! unlinked list from them), and the blocks written in place keep their old
//! log sequence numbers, so that a replay never skips a block a cut-off
//! write left half done.

use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockTarget;

use super::geo::Geo;
use crate::bytes::{be16, be32, be64, slice, u8_at};
use crate::crc::Crc;
use crate::{invalid, other};

const BB: usize = 512;
const MAGIC: u32 = 0xFEED_BABE;
/// Bytes of a record header the checksum covers.
const HDR_CRC_LEN: usize = 328;
/// Data bytes in one record: the iclog size of 32 KiB less its header.
const REC_MAX: usize = 32_256;
const H_SIZE: u32 = 32_768;
const CLIENT_TRANS: u8 = 0x69;
const CLIENT_LOG: u8 = 0xAA;
const OP_START: u8 = 0x01;
const OP_COMMIT: u8 = 0x02;
const OP_UNMOUNT: u8 = 0x20;
const TRANS_MAGIC: u32 = 0x5452_414E;
const LI_BUF: u16 = 0x123C;
/// The transaction type of this writer's own transactions. Buffers the kernel logs
/// carry checksums it fills in when it writes them back, so only logs that
/// hold nothing else are taken in here.
const OWN_TYPE: u32 = 0x5841_5833;
const BLF_CANCEL: u16 = 0x4;
const UNMOUNT_TID: u32 = 0xB0C0_D0D0;
/// Bytes of a buffer item's data one region carries at most.
pub(crate) const MAX_REGION: usize = 16 * 1024;
/// The size of one piece of a buffer the bitmap of an item names.
pub(crate) const CHUNK: usize = 128;
/// Pieces a 512 byte block holds.
const PER_BLOCK: u64 = (BB / CHUNK) as u64;
/// Largest record header a log may claim.
const MAX_RECORD: u32 = 1 << 20;

/// What the log holds when a volume is opened.
#[derive(Debug)]
pub(crate) enum State {
    /// Unmounted cleanly, or never written.
    Clean,
    /// Committed transactions the volume has to take in, oldest first.
    Dirty(Vec<Vec<Region>>),
}

/// Bytes that belong at `offset` of the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Region {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// One changed metadata block: the pieces of it that differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BufItem {
    /// Block address in 512 byte units.
    pub daddr: u64,
    /// Length of the whole buffer in bytes.
    pub len: usize,
    /// The buffer type and kind bits of the item.
    pub flags: u16,
    /// Changed pieces: byte offset in the buffer, a multiple of [`CHUNK`],
    /// and the bytes, a multiple of it.
    pub runs: Vec<(usize, Vec<u8>)>,
}

/// The buffer type of a block, which is how recovery finds the verifier
/// of what it writes back.
pub(crate) fn item_flags(kind: super::buf::Kind, data: &[u8]) -> u16 {
    use super::buf::Kind;
    let (ty, extra) = match kind {
        Kind::Super => (18u16, 0),
        Kind::Agf => (5, 0),
        Kind::Agi => (7, 0),
        Kind::Agfl => (6, 0),
        Kind::Btree | Kind::Bmbt => (4, 0),
        Kind::Inodes(_) => (8, 0),
        Kind::Dir => (
            match be32(data, 0).unwrap_or(0) {
                0x5844_4233 => 10,
                0x5844_4433 => 11,
                0x5844_4633 => 12,
                _ => 0,
            },
            0,
        ),
        Kind::Da => (
            match (be16(data, 8).unwrap_or(0), be32(data, 0).unwrap_or(0)) {
                (0x3DF1, _) => 13,
                (0x3DFF, _) => 14,
                (0x3EBE, _) => 15,
                (0x3BEE, _) => 16,
                (_, 0x5841_524D) => 17,
                (_, 0x5853_4C4D) => 9,
                _ => 0,
            },
            0,
        ),
    };
    (ty << 11) | extra
}

/// Splits what differs between `data` and what the target held into the
/// items of a transaction. `None` for `original` means a new block: all of it.
pub(crate) fn make_items(
    daddr: u64,
    flags: u16,
    data: &[u8],
    original: Option<&[u8]>,
) -> Vec<BufItem> {
    let chunks = data.len() / CHUNK;
    let differs = |i: usize| -> bool {
        let from = i.saturating_mul(CHUNK);
        let to = from.saturating_add(CHUNK);
        match original {
            None => true,
            Some(old) => data.get(from..to) != old.get(from..to),
        }
    };
    let per = MAX_REGION / CHUNK;
    let mut items: Vec<BufItem> = Vec::new();
    let mut i = 0usize;
    while i < chunks {
        if !differs(i) {
            i = i.saturating_add(1);
            continue;
        }
        let mut end = i;
        while end < chunks && differs(end) {
            end = end.saturating_add(1);
        }
        // The pieces of one run go to different items, so that they are not
        // adjacent in an item's bitmap.
        let mut at = i;
        let mut k = 0usize;
        while at < end {
            let to = at.saturating_add(per).min(end);
            let bytes = data
                .get(at.saturating_mul(CHUNK)..to.saturating_mul(CHUNK))
                .unwrap_or(&[])
                .to_vec();
            while items.len() <= k {
                items.push(BufItem {
                    daddr,
                    len: data.len(),
                    flags,
                    runs: Vec::new(),
                });
            }
            if let Some(item) = items.get_mut(k) {
                item.runs.push((at.saturating_mul(CHUNK), bytes));
            }
            at = to;
            k = k.saturating_add(1);
        }
        i = end;
    }
    items
}

/// An operation of a record: its header and what it carries.
fn op(tid: u32, client: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len().saturating_add(12));
    v.extend_from_slice(&tid.to_be_bytes());
    v.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    v.push(client);
    v.push(flags);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    v
}

/// The format region of a buffer item.
fn buf_format(item: &BufItem) -> Vec<u8> {
    let chunks = item.len / CHUNK;
    let words = chunks.div_ceil(32);
    let mut map = vec![0u32; words];
    for (at, bytes) in &item.runs {
        let first = at / CHUNK;
        for c in first..first.saturating_add(bytes.len() / CHUNK) {
            if let Some(w) = map.get_mut(c / 32) {
                *w |= 1u32 << (c % 32);
            }
        }
    }
    let mut v = Vec::with_capacity(20usize.saturating_add(words.saturating_mul(4)));
    v.extend_from_slice(&LI_BUF.to_le_bytes());
    v.extend_from_slice(
        &u16::try_from(item.runs.len().saturating_add(1))
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    v.extend_from_slice(&item.flags.to_le_bytes());
    v.extend_from_slice(
        &u16::try_from(item.len / BB)
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    v.extend_from_slice(&item.daddr.to_le_bytes());
    v.extend_from_slice(&u32::try_from(words).unwrap_or(u32::MAX).to_le_bytes());
    for w in map {
        v.extend_from_slice(&w.to_le_bytes());
    }
    v
}

/// The log of a volume.
pub(crate) struct Log {
    target: Arc<dyn BlockTarget>,
    start: u64,
    bb: u64,
    unit: u64,
    uuid: [u8; 16],
    /// The cycle of the first block now.
    cycle: u32,
    /// Blocks the last transaction's records took.
    head: u64,
    tid: u32,
    /// The sequence number of the last record looked at or written.
    last: u64,
    /// Only the unmount record is understood: a log with anything after it
    /// is "only Linux can replay" (the logs of version 4 volumes).
    closed_only: bool,
}

fn unsupported_log() -> Error {
    Error::ReadOnly {
        reason: "the log holds changes only Linux can replay: mount the volume on Linux once"
            .into(),
    }
}

impl Log {
    pub fn new(target: Arc<dyn BlockTarget>, geo: &Geo) -> Self {
        Self {
            target,
            start: geo.log_start,
            bb: geo.log_bb,
            unit: geo.log_unit,
            uuid: geo.uuid,
            cycle: 0,
            head: 0,
            tid: 0x1000_0001,
            last: 0,
            closed_only: false,
        }
    }

    /// The log of a volume this writer never writes: told apart only as
    /// closed or not.
    pub fn closed_only(mut self) -> Self {
        self.closed_only = true;
        self
    }

    /// Length of the log in 512 byte units.
    pub(super) fn bb(&self) -> u64 {
        self.bb
    }

    pub(super) fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    /// The cycle, the head and the length in 512 byte units.
    #[cfg(test)]
    pub fn position(&self) -> (u32, u64, u64) {
        (self.cycle, self.head, self.bb)
    }

    pub(super) fn read(&self, block: u64, count: u64) -> Result<Vec<u8>> {
        let len = usize::try_from(count.saturating_mul(BB as u64))
            .map_err(|_| invalid("log record", count))?;
        let mut out = vec![0u8; len];
        let first = count.min(self.bb.saturating_sub(block));
        let first_len = usize::try_from(first.saturating_mul(BB as u64)).unwrap_or(len);
        let (a, b) = out.split_at_mut(first_len.min(len));
        self.target.read_at(
            self.start.saturating_add(block.saturating_mul(BB as u64)),
            a,
        )?;
        if !b.is_empty() {
            self.target.read_at(self.start, b)?;
        }
        Ok(out)
    }

    /// Block `block` of a log that goes round.
    pub(super) fn wrapped(&self, block: u64) -> u64 {
        block.checked_rem(self.bb).unwrap_or(0)
    }

    pub(super) fn cycle_at(&self, block: u64) -> Result<u32> {
        let mut w = [0u8; 8];
        self.target.read_at(
            self.start.saturating_add(block.saturating_mul(BB as u64)),
            &mut w,
        )?;
        let first = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        Ok(if first == MAGIC {
            u32::from_be_bytes([w[4], w[5], w[6], w[7]])
        } else {
            first
        })
    }

    /// Blocks the unmount record takes.
    fn unmount_blocks(&self) -> u64 {
        if self.unit > 1 { self.unit } else { 2 }
    }

    /// Looks at the log: clean, or the committed transactions to take in.
    /// Finds where the next record goes.
    pub fn inspect(&mut self) -> Result<State> {
        let cycle0 = self.cycle_at(0)?;
        let last = self.cycle_at(self.bb.saturating_sub(1))?;
        if cycle0 == 0 {
            // Never written, as mkfs leaves it before the first record, or a
            // log that is not ours to understand.
            self.cycle = 1;
            self.head = 0;
            return if last == 0 {
                Ok(State::Clean)
            } else {
                Err(unsupported_log())
            };
        }
        self.cycle = cycle0;
        // The head is the first block whose cycle is not the first block's.
        let head = if last == cycle0 {
            self.bb
        } else {
            let (mut lo, mut hi) = (0u64, self.bb.saturating_sub(1));
            while hi.saturating_sub(lo) > 1 {
                let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
                if self.cycle_at(mid)? == cycle0 {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            hi
        };
        self.head = head;
        let last_header = self.last_header(head)?;
        let first = self.read(last_header, 2)?;
        self.last = be64(&first, 16)?;
        if Self::is_unmount(&first)? {
            return Ok(State::Clean);
        }
        if self.closed_only {
            return Err(unsupported_log());
        }
        self.replay_plan(head, last_header, &first)
    }

    /// The block of the last record header before `head`.
    pub(super) fn last_header(&self, head: u64) -> Result<u64> {
        const STEP: u64 = 128;
        // A record is at most `MAX_RECORD` bytes after its header (and the
        // extra headers of a large one): a header further back than this
        // before the head means a log that is not ours. Without the bound,
        // a log of up to 2 GiB with no header read whole (0.5 s for 1.5 GB
        // of zeros on a fast disk, measured).
        const MAX_SEARCH: u64 = (MAX_RECORD as u64 / BB as u64) * 2 + STEP;
        let mut end = head;
        let mut searched = 0u64;
        while searched < self.bb.min(MAX_SEARCH) {
            let from = end.saturating_sub(STEP);
            let count = end.saturating_sub(from);
            if count == 0 {
                break;
            }
            let blocks = self.read(from, count)?;
            for i in (0..usize::try_from(count).unwrap_or(0)).rev() {
                if be32(&blocks, i.saturating_mul(BB))? == MAGIC {
                    return Ok(from.saturating_add(i as u64));
                }
            }
            searched = searched.saturating_add(count);
            end = from;
            if end == 0 {
                // Wrapped: the search goes on at the end of the log.
                end = self.bb;
            }
        }
        Err(unsupported_log())
    }

    /// Whether a record header and its first data block are an unmount record.
    pub(super) fn is_unmount(blocks: &[u8]) -> Result<bool> {
        if be32(blocks, 0)? != MAGIC {
            return Ok(false);
        }
        // The operation sits at the start of the first data block.
        Ok(be32(blocks, BB.saturating_add(4))? <= 8
            && u8_at(blocks, BB.saturating_add(8))? == CLIENT_LOG
            && u8_at(blocks, BB.saturating_add(9))? & OP_UNMOUNT != 0)
    }

    /// The transactions from the tail to the head.
    fn replay_plan(&self, head: u64, last_header: u64, first: &[u8]) -> Result<State> {
        let _ = last_header;
        let tail = be64(first, 24)?;
        let tail_block = tail & u64::from(u32::MAX);
        if tail_block >= self.bb {
            return Err(invalid("log tail", tail));
        }
        let mut block = tail_block;
        let mut txs: Vec<Tx> = Vec::new();
        let mut done: Vec<Vec<Region>> = Vec::new();
        let mut steps = 0u64;
        while block != head {
            steps = steps.saturating_add(1);
            if steps > self.bb {
                return Err(unsupported_log());
            }
            let Some(next) = self.record(block, &mut txs, &mut done)? else {
                // A record that fails is a cut write only where it reaches
                // the head. Before it, the log is damaged.
                if self.reaches_head(block, head)? {
                    break;
                }
                return Err(unsupported_log());
            };
            block = next;
        }
        Ok(State::Dirty(done))
    }

    /// Whether the record whose header is at `block` runs to the head of the
    /// log or past it: the last one, which a cut can leave half written.
    fn reaches_head(&self, block: u64, head: u64) -> Result<bool> {
        let header = self.read(block, 1)?;
        if be32(&header, 0)? != MAGIC {
            return Ok(false);
        }
        let blocks = u64::from(be32(&header, 12)?.min(MAX_RECORD)).div_ceil(BB as u64);
        let to_head = head
            .saturating_add(self.bb)
            .saturating_sub(block)
            .checked_rem(self.bb)
            .unwrap_or(0);
        Ok(blocks.saturating_add(1) >= to_head)
    }

    /// Reads the record at `block` and feeds its operations to `txs`.
    /// Returns where the next record starts, or `None` for a record that was
    /// not completely written.
    fn record(
        &self,
        block: u64,
        txs: &mut Vec<Tx>,
        done: &mut Vec<Vec<Region>>,
    ) -> Result<Option<u64>> {
        let head = self.read(block, 1)?;
        if be32(&head, 0)? != MAGIC {
            return Ok(None);
        }
        let len = be32(&head, 12)?;
        if be32(&head, 8)? != 2
            || be32(&head, 300)? != 1
            || slice(&head, 304, 16)? != self.uuid
            || be32(&head, 320)? > H_SIZE
            || len > MAX_RECORD
        {
            return Err(unsupported_log());
        }
        let nb = u64::from(len).div_ceil(BB as u64);
        if nb > 64 {
            return Err(unsupported_log());
        }
        let mut data = self.read(self.wrapped(block.saturating_add(1)), nb)?;
        let mut crc = Crc::new();
        let mut zeroed = head.get(..HDR_CRC_LEN).unwrap_or(&[]).to_vec();
        if let Some(field) = zeroed.get_mut(32..36) {
            field.fill(0);
        }
        crc.add(&zeroed);
        crc.add(&data);
        let want = crate::bytes::le32(&head, 32)?;
        if crc.finish() != want {
            return Ok(None);
        }
        for i in 0..usize::try_from(nb).unwrap_or(0) {
            let saved = slice(&head, 44usize.saturating_add(i.saturating_mul(4)), 4)?.to_vec();
            data.get_mut(i.saturating_mul(BB)..i.saturating_mul(BB).saturating_add(4))
                .ok_or_else(|| other("a log record"))?
                .copy_from_slice(&saved);
        }
        let used = data.get(..usize::try_from(len).unwrap_or(0)).unwrap_or(&[]);
        let mut at = 0usize;
        for _ in 0..be32(&head, 40)? {
            let tid = be32(used, at)?;
            let plen = be32(used, at.saturating_add(4))? as usize;
            let client = u8_at(used, at.saturating_add(8))?;
            let flags = u8_at(used, at.saturating_add(9))?;
            let payload = slice(used, at.saturating_add(12), plen)?;
            at = at.saturating_add(12).saturating_add(plen);
            match (client, flags) {
                (CLIENT_LOG, f) if f & OP_UNMOUNT != 0 => {}
                (CLIENT_TRANS, OP_START) => txs.push(Tx::new(tid)),
                (CLIENT_TRANS, OP_COMMIT) => {
                    let i = txs
                        .iter()
                        .position(|t| t.tid == tid)
                        .ok_or_else(|| other("a commit without a start"))?;
                    let tx = txs.remove(i);
                    done.push(tx.finish(self.target.len())?);
                }
                (CLIENT_TRANS, 0) => txs
                    .iter_mut()
                    .find(|t| t.tid == tid)
                    .ok_or_else(|| other("an operation of no transaction"))?
                    .add(payload)?,
                _ => return Err(unsupported_log()),
            }
        }
        let used_blocks = 1u64.saturating_add(nb);
        Ok(Some(self.wrapped(block.saturating_add(used_blocks))))
    }

    fn next_tid(&mut self) -> u32 {
        self.tid = self.tid.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.tid
    }

    fn lsn(&self, cycle: u32, block: u64) -> u64 {
        (u64::from(cycle) << 32) | block
    }

    /// Builds one record: header and data, the first words of the data
    /// blocks swapped for the cycle.
    fn pack(&self, cycle: u32, block: u64, tail: u64, prev: u32, ops: &[Vec<u8>]) -> Vec<u8> {
        let mut data: Vec<u8> = ops.iter().flatten().copied().collect();
        // The length is always whole blocks (the kernel's records are, and it
        // takes the checksum over exactly that length).
        let nb = self.data_blocks(data.len());
        let h_len = nb.saturating_mul(BB);
        data.resize(h_len, 0);
        let mut head = vec![0u8; BB];
        fn put(head: &mut [u8], at: usize, bytes: &[u8]) {
            if let Some(s) = head.get_mut(at..at.saturating_add(bytes.len())) {
                s.copy_from_slice(bytes);
            }
        }
        put(&mut head, 0, &MAGIC.to_be_bytes());
        put(&mut head, 4, &cycle.to_be_bytes());
        put(&mut head, 8, &2u32.to_be_bytes());
        put(
            &mut head,
            12,
            &u32::try_from(h_len).unwrap_or(u32::MAX).to_be_bytes(),
        );
        put(&mut head, 16, &self.lsn(cycle, block).to_be_bytes());
        put(&mut head, 24, &tail.to_be_bytes());
        put(&mut head, 36, &prev.to_be_bytes());
        put(
            &mut head,
            40,
            &u32::try_from(ops.len()).unwrap_or(u32::MAX).to_be_bytes(),
        );
        for i in 0..nb {
            let from = i.saturating_mul(BB);
            let word: Vec<u8> = data
                .get(from..from.saturating_add(4))
                .unwrap_or(&[])
                .to_vec();
            put(
                &mut head,
                44usize.saturating_add(i.saturating_mul(4)),
                &word,
            );
            if let Some(s) = data.get_mut(from..from.saturating_add(4)) {
                s.copy_from_slice(&cycle.to_be_bytes());
            }
        }
        put(&mut head, 300, &1u32.to_be_bytes());
        put(&mut head, 304, &self.uuid);
        put(&mut head, 320, &H_SIZE.to_be_bytes());
        let mut crc = Crc::new();
        crc.add(head.get(..HDR_CRC_LEN).unwrap_or(&[]));
        crc.add(&data);
        put(&mut head, 32, &crc.finish().to_le_bytes());
        head.extend_from_slice(&data);
        head
    }

    fn put_record(&self, block: u64, bytes: &[u8]) -> Result<u64> {
        let blocks = (bytes.len() / BB) as u64;
        if block.saturating_add(blocks) > self.bb {
            return Err(other("a log record past the end of the log"));
        }
        self.target.write_at(
            self.start.saturating_add(block.saturating_mul(BB as u64)),
            bytes,
        )?;
        Ok(blocks)
    }

    /// Data blocks a record of `len` bytes takes, padding included.
    fn data_blocks(&self, len: usize) -> usize {
        let nb = len.div_ceil(BB);
        if self.unit > 1 {
            let unit = usize::try_from(self.unit).unwrap_or(1);
            nb.saturating_add(1)
                .next_multiple_of(unit)
                .saturating_sub(1)
        } else {
            nb
        }
    }

    /// Where `need` blocks go: at the head, or, when they do not fit before
    /// the end, at the start of the log with the next cycle. A log holds two
    /// cycle numbers, so the blocks between the head and the end are first
    /// given the current one: otherwise they keep the one before it (or
    /// nothing, the first time round).
    fn reserve(&mut self, need: u64) -> Result<(u64, u32)> {
        if need > self.bb {
            return Err(Error::NoSpace {
                needed: need,
                free: self.bb,
                what: "the change is larger than the log",
            });
        }
        if self.head.saturating_add(need) <= self.bb {
            return Ok((self.head, self.cycle));
        }
        self.fill(self.head, self.bb)?;
        self.cycle = self
            .cycle
            .checked_add(1)
            .ok_or_else(|| other("the log cycle ran out"))?;
        self.head = 0;
        Ok((0, self.cycle))
    }

    /// Gives blocks `from..to` the current cycle as their first word.
    fn fill(&self, from: u64, to: u64) -> Result<()> {
        const CHUNK_BLOCKS: u64 = 2048;
        let mut at = from;
        while at < to {
            let n = (to.saturating_sub(at)).min(CHUNK_BLOCKS);
            let mut buf = vec![0u8; usize::try_from(n).unwrap_or(0).saturating_mul(BB)];
            for block in buf.chunks_mut(BB) {
                if let Some(w) = block.get_mut(..4) {
                    w.copy_from_slice(&self.cycle.to_be_bytes());
                }
            }
            self.put_record(at, &buf)?;
            // In order: a hole in the cycle numbers would move the head.
            self.target.flush()?;
            at = at.saturating_add(n);
        }
        Ok(())
    }

    /// Writes the transaction and makes it durable. After this the change is
    /// committed: recovery brings it in. The unmount record that marks the
    /// log clean again is [`Log::mark_clean`], after the blocks are in place.
    pub fn commit(&mut self, items: &[BufItem]) -> Result<()> {
        let tid = self.next_tid();
        let mut ops: Vec<Vec<u8>> = Vec::new();
        ops.push(op(tid, CLIENT_TRANS, OP_START, &[]));
        let mut header = Vec::with_capacity(16);
        header.extend_from_slice(&TRANS_MAGIC.to_le_bytes());
        header.extend_from_slice(&OWN_TYPE.to_le_bytes());
        header.extend_from_slice(&tid.to_le_bytes());
        header.extend_from_slice(&u32::try_from(items.len()).unwrap_or(u32::MAX).to_le_bytes());
        ops.push(op(tid, CLIENT_TRANS, 0, &header));
        for item in items {
            ops.push(op(tid, CLIENT_TRANS, 0, &buf_format(item)));
            for (_, bytes) in &item.runs {
                ops.push(op(tid, CLIENT_TRANS, 0, bytes));
            }
        }
        ops.push(op(tid, CLIENT_TRANS, OP_COMMIT, &[]));
        // Records of whole operations, none over the iclog's data size.
        let mut records: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        let mut size = 0usize;
        for o in ops {
            if o.len() > REC_MAX {
                return Err(other("a log operation too large"));
            }
            if size.saturating_add(o.len()) > REC_MAX {
                records.push(Vec::new());
                size = 0;
            }
            size = size.saturating_add(o.len());
            if let Some(r) = records.last_mut() {
                r.push(o);
            }
        }
        let mut need = self.unmount_blocks();
        for r in &records {
            let len: usize = r.iter().map(Vec::len).sum();
            need = need
                .saturating_add(1)
                .saturating_add(self.data_blocks(len) as u64);
        }
        let (start, cycle) = self.reserve(need)?;
        let tail = self.lsn(cycle, start);
        let mut block = start;
        let mut prev = u32::MAX;
        for r in &records {
            let bytes = self.pack(cycle, block, tail, prev, r);
            let at = block;
            block = block.saturating_add(self.put_record(at, &bytes)?);
            self.target.flush()?;
            prev = u32::try_from(at).unwrap_or(u32::MAX);
        }
        self.head = block;
        self.last = tail;
        Ok(())
    }

    /// A sequence number behind every record still to come, different after
    /// each commit.
    pub fn last_lsn(&self) -> u64 {
        self.last
    }

    /// Writes the unmount record at the head and flushes: the log is clean.
    pub fn mark_clean(&mut self) -> Result<()> {
        let tid = UNMOUNT_TID;
        let payload = [0x6E, 0x55, 0, 0, 0, 0, 0, 0];
        let o = op(tid, CLIENT_LOG, OP_UNMOUNT, &payload);
        let (block, cycle) = self.reserve(self.unmount_blocks())?;
        let bytes = self.pack(cycle, block, self.lsn(cycle, block), u32::MAX, &[o]);
        self.head = block.saturating_add(self.put_record(block, &bytes)?);
        self.last = self.lsn(cycle, block);
        self.target.flush()
    }
}

/// A transaction being read back.
struct Tx {
    tid: u32,
    header: bool,
    items: Vec<Region>,
    /// The item whose regions are still to come: where its runs go.
    pending: Option<Pending>,
}

struct Pending {
    runs: Vec<(u64, usize)>,
    got: usize,
}

impl Tx {
    fn new(tid: u32) -> Self {
        Self {
            tid,
            header: false,
            items: Vec::new(),
            pending: None,
        }
    }

    fn add(&mut self, payload: &[u8]) -> Result<()> {
        if !self.header {
            if payload.len() != 16
                || l32(payload, 0)? != TRANS_MAGIC
                || l32(payload, 4)? != OWN_TYPE
            {
                return Err(unsupported_log());
            }
            self.header = true;
            return Ok(());
        }
        if let Some(p) = &mut self.pending {
            let (offset, len) = *p.runs.get(p.got).ok_or_else(|| other("a log item"))?;
            if payload.len() != len {
                return Err(other("a log region of the wrong length"));
            }
            self.items.push(Region {
                offset,
                data: payload.to_vec(),
            });
            p.got = p.got.saturating_add(1);
            if p.got == p.runs.len() {
                self.pending = None;
            }
            return Ok(());
        }
        // A new item: only buffer items are replayed.
        if l16(payload, 0)? != LI_BUF {
            return Err(unsupported_log());
        }
        let flags = l16(payload, 4)?;
        if flags & BLF_CANCEL != 0 {
            return Err(unsupported_log());
        }
        let size = usize::from(l16(payload, 2)?);
        let blocks = u64::from(l16(payload, 6)?);
        let daddr = l64(payload, 8)?;
        let words = l32(payload, 16)? as usize;
        let chunks = blocks.saturating_mul(PER_BLOCK);
        if payload.len() != 20usize.saturating_add(words.saturating_mul(4))
            || words as u64 != chunks.div_ceil(32)
        {
            return Err(other("a log item format"));
        }
        let mut runs: Vec<(u64, usize)> = Vec::new();
        let mut c = 0u64;
        while c < chunks {
            let bit = |i: u64| -> Result<bool> {
                let w = l32(
                    payload,
                    20usize.saturating_add(usize::try_from(i / 32).unwrap_or(0).saturating_mul(4)),
                )?;
                Ok(w & (1u32 << (i % 32)) != 0)
            };
            if !bit(c)? {
                c = c.saturating_add(1);
                continue;
            }
            let from = c;
            while c < chunks && bit(c)? {
                c = c.saturating_add(1);
            }
            let offset = daddr
                .checked_mul(BB as u64)
                .and_then(|v| v.checked_add(from.saturating_mul(CHUNK as u64)))
                .ok_or_else(|| invalid("log item block", daddr))?;
            runs.push((
                offset,
                usize::try_from(c.saturating_sub(from).saturating_mul(CHUNK as u64))
                    .map_err(|_| other("a log item"))?,
            ));
        }
        if runs.len().saturating_add(1) != size || runs.is_empty() {
            return Err(other("a log item with the wrong number of regions"));
        }
        self.pending = Some(Pending { runs, got: 0 });
        Ok(())
    }

    fn finish(self, target_len: u64) -> Result<Vec<Region>> {
        if self.pending.is_some() {
            return Err(other("a log item cut short"));
        }
        for r in &self.items {
            if r.offset.saturating_add(r.data.len() as u64) > target_len {
                return Err(invalid("log item block", r.offset / 512));
            }
        }
        Ok(self.items)
    }
}

fn l16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        slice(b, at, 2)?
            .try_into()
            .map_err(|_| other("a log item"))?,
    ))
}

fn l32(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        slice(b, at, 4)?
            .try_into()
            .map_err(|_| other("a log item"))?,
    ))
}

fn l64(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        slice(b, at, 8)?
            .try_into()
            .map_err(|_| other("a log item"))?,
    ))
}
