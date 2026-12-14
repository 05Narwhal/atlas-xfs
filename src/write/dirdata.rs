// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The contents of folder blocks: shortform lists, the entries and free
//! regions of data blocks, and the three best free regions their headers
//! name. Pure functions over bytes.

use atlas_fs_core::error::Result;

use super::{put16, put32, put64};
use crate::bytes::{be16, be32, be64, slice, u8_at};
use crate::{invalid, other};

/// Bytes of a version 5 data block header.
pub(crate) const DATA_HDR: usize = 64;
/// Where the first entry after "." and ".." goes, which shortform offsets
/// count from.
pub(crate) const FIRST_OFFSET: usize = DATA_HDR + 16 + 16;
const FREE_TAG: u16 = 0xFFFF;
const BEST_AT: usize = 48;

/// One entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirEntry {
    pub name: Vec<u8>,
    pub ino: u64,
    pub ftype: u8,
}

/// Bytes an entry takes in a data block: number, length, name, type and tag,
/// rounded to 8.
pub(crate) fn entry_size(name_len: usize) -> usize {
    name_len.saturating_add(12).next_multiple_of(8)
}

/// A shortform folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Short {
    pub parent: u64,
    /// Entries with the data block offset each would have, increasing.
    pub entries: Vec<(u16, DirEntry)>,
}

impl Short {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let count = usize::from(u8_at(b, 0)?);
        let wide = u8_at(b, 1)? != 0;
        let width = if wide { 8 } else { 4 };
        let number = |at: usize| -> Result<u64> {
            if wide {
                be64(b, at)
            } else {
                be32(b, at).map(u64::from)
            }
        };
        let parent = number(2)?;
        let mut at = 2usize.saturating_add(width);
        let mut entries = Vec::with_capacity(count);
        let mut after = 0usize;
        for _ in 0..count {
            let len = usize::from(u8_at(b, at)?);
            let offset = be16(b, at.saturating_add(1))?;
            if len == 0 || usize::from(offset) < after {
                return Err(invalid("shortform folder entry", u64::from(offset)));
            }
            after = usize::from(offset).saturating_add(entry_size(len));
            let name = slice(b, at.saturating_add(3), len)?.to_vec();
            let type_at = at.saturating_add(3).saturating_add(len);
            let ftype = u8_at(b, type_at)?;
            let ino = number(type_at.saturating_add(1))?;
            at = type_at.saturating_add(1).saturating_add(width);
            entries.push((offset, DirEntry { name, ino, ftype }));
        }
        if at != b.len() {
            return Err(invalid("shortform folder size", b.len() as u64));
        }
        Ok(Self { parent, entries })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let big = |v: u64| v > u64::from(u32::MAX);
        let wide_count = usize::from(big(self.parent))
            .saturating_add(self.entries.iter().filter(|(_, e)| big(e.ino)).count());
        let wide = wide_count > 0;
        let mut out = vec![
            u8::try_from(self.entries.len()).map_err(|_| other("too many short entries"))?,
            u8::try_from(wide_count).map_err(|_| other("too many short entries"))?,
        ];
        let number = |out: &mut Vec<u8>, v: u64| {
            if wide {
                out.extend_from_slice(&v.to_be_bytes());
            } else {
                out.extend_from_slice(&u32::try_from(v).unwrap_or(0).to_be_bytes());
            }
        };
        number(&mut out, self.parent);
        for (offset, e) in &self.entries {
            out.push(u8::try_from(e.name.len()).map_err(|_| other("a name too long"))?);
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&e.name);
            out.push(e.ftype);
            number(&mut out, e.ino);
        }
        Ok(out)
    }

    /// The offset for a new entry: after the last.
    pub fn next_offset(&self) -> usize {
        self.entries.last().map_or(FIRST_OFFSET, |(at, e)| {
            usize::from(*at).saturating_add(entry_size(e.name.len()))
        })
    }

    /// Whether a block form of this folder fits in `block` bytes, which
    /// shortform requires.
    pub fn fits_block(&self, block: usize) -> bool {
        let leaf = self.entries.len().saturating_add(2).saturating_mul(8);
        self.next_offset().saturating_add(leaf).saturating_add(8) <= block
    }

    /// Gives every entry the offset it would have if added in order.
    pub fn repack(&mut self) -> Result<()> {
        let mut at = FIRST_OFFSET;
        for (offset, e) in &mut self.entries {
            *offset = u16::try_from(at).map_err(|_| other("a shortform folder too long"))?;
            at = at.saturating_add(entry_size(e.name.len()));
        }
        Ok(())
    }
}

/// A region of a data block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Region {
    pub at: usize,
    pub len: usize,
    pub free: bool,
}

/// The regions of the data area `DATA_HDR..end`, which must tile it.
pub(crate) fn regions(b: &[u8], end: usize) -> Result<Vec<Region>> {
    if end > b.len() || end < DATA_HDR {
        return Err(invalid("folder data end", end as u64));
    }
    let mut out = Vec::new();
    let mut at = DATA_HDR;
    while at < end {
        let free = be16(b, at)? == FREE_TAG;
        let len = if free {
            usize::from(be16(b, at.saturating_add(2))?)
        } else {
            entry_size(usize::from(u8_at(b, at.saturating_add(8))?))
        };
        if len < 8 || !len.is_multiple_of(8) || at.saturating_add(len) > end {
            return Err(invalid("folder data region", at as u64));
        }
        out.push(Region { at, len, free });
        at = at.saturating_add(len);
    }
    Ok(out)
}

/// The entry that starts at `at`.
pub(crate) fn entry_at(b: &[u8], at: usize) -> Result<DirEntry> {
    if at < DATA_HDR || !at.is_multiple_of(8) || be16(b, at)? == FREE_TAG {
        return Err(invalid("folder entry address", at as u64));
    }
    let len = usize::from(u8_at(b, at.saturating_add(8))?);
    if len == 0 {
        return Err(invalid("folder entry name", at as u64));
    }
    let name = slice(b, at.saturating_add(9), len)?.to_vec();
    Ok(DirEntry {
        ftype: u8_at(b, at.saturating_add(9).saturating_add(len))?,
        ino: be64(b, at)?,
        name,
    })
}

/// Writes a free region over `at..at + len`.
pub(crate) fn put_free(b: &mut [u8], at: usize, len: usize) -> Result<()> {
    let wide = u16::try_from(len).map_err(|_| other("a free region too long"))?;
    let tag = u16::try_from(at).map_err(|_| other("a folder block too long"))?;
    put16(b, at, FREE_TAG)?;
    put16(b, at.saturating_add(2), wide)?;
    put16(b, at.saturating_add(len).saturating_sub(2), tag)
}

fn put_entry(b: &mut [u8], at: usize, e: &DirEntry) -> Result<()> {
    let len = entry_size(e.name.len());
    let end = at.saturating_add(len);
    b.get_mut(at..end)
        .ok_or_else(|| other("an entry past its block"))?
        .fill(0);
    put64(b, at, e.ino)?;
    let name_len = u8::try_from(e.name.len()).map_err(|_| other("a name too long"))?;
    let name_at = at.saturating_add(9);
    *b.get_mut(at.saturating_add(8))
        .ok_or_else(|| other("a short block"))? = name_len;
    b.get_mut(name_at..name_at.saturating_add(e.name.len()))
        .ok_or_else(|| other("a short block"))?
        .copy_from_slice(&e.name);
    *b.get_mut(name_at.saturating_add(e.name.len()))
        .ok_or_else(|| other("a short block"))? = e.ftype;
    let tag = u16::try_from(at).map_err(|_| other("a folder block too long"))?;
    put16(b, end.saturating_sub(2), tag)
}

/// Puts `e` in the smallest free region of `DATA_HDR..end` that holds it and
/// returns where; `None` when none does.
pub(crate) fn insert(b: &mut [u8], end: usize, e: &DirEntry) -> Result<Option<usize>> {
    let need = entry_size(e.name.len());
    let found = regions(b, end)?
        .into_iter()
        .filter(|r| r.free && r.len >= need)
        .min_by_key(|r| (r.len, r.at));
    let Some(r) = found else {
        return Ok(None);
    };
    put_entry(b, r.at, e)?;
    if r.len > need {
        put_free(b, r.at.saturating_add(need), r.len.saturating_sub(need))?;
    }
    write_best(b, end)?;
    Ok(Some(r.at))
}

/// Takes the entry at `at` out, joining its space with free neighbours.
pub(crate) fn remove(b: &mut [u8], end: usize, at: usize) -> Result<()> {
    let all = regions(b, end)?;
    let index = all
        .iter()
        .position(|r| r.at == at && !r.free)
        .ok_or_else(|| invalid("folder entry address", at as u64))?;
    let mut from = at;
    let mut len = all.get(index).map_or(0, |r| r.len);
    if let Some(before) = index
        .checked_sub(1)
        .and_then(|i| all.get(i))
        .filter(|r| r.free)
    {
        from = before.at;
        len = len.saturating_add(before.len);
    }
    if let Some(after) = all.get(index.saturating_add(1)).filter(|r| r.free) {
        len = len.saturating_add(after.len);
    }
    b.get_mut(from..from.saturating_add(len))
        .ok_or_else(|| other("a region past its block"))?
        .fill(0);
    put_free(b, from, len)?;
    write_best(b, end)
}

/// Moves the end of the data area, as a single-block folder does when its
/// index grows or shrinks. `false` when the last entry is in the way.
pub(crate) fn move_end(b: &mut [u8], old: usize, new: usize) -> Result<bool> {
    if new == old {
        return Ok(true);
    }
    let last = regions(b, old)?.last().copied();
    let free = last.filter(|r| r.free);
    let from = free.map_or(old, |r| r.at);
    if new < from {
        return Ok(false);
    }
    if new > from {
        put_free(b, from, new.saturating_sub(from))?;
    }
    write_best(b, new)?;
    Ok(true)
}

/// Writes the three longest free regions into the header.
pub(crate) fn write_best(b: &mut [u8], end: usize) -> Result<()> {
    let mut free: Vec<Region> = regions(b, end)?.into_iter().filter(|r| r.free).collect();
    free.sort_by_key(|r| (std::cmp::Reverse(r.len), r.at));
    for i in 0..3usize {
        let (at, len) = free.get(i).map_or((0, 0), |r| (r.at, r.len));
        let spot = BEST_AT.saturating_add(i.saturating_mul(4));
        put16(b, spot, u16::try_from(at).unwrap_or(0))?;
        put16(b, spot.saturating_add(2), u16::try_from(len).unwrap_or(0))?;
    }
    put32(b, 60, 0)
}

/// The longest free region a data block's header names.
pub(crate) fn longest(b: &[u8]) -> Result<u16> {
    be16(b, BEST_AT.saturating_add(2))
}

/// Whether the data area holds no entry.
pub(crate) fn is_empty(b: &[u8], end: usize) -> Result<bool> {
    Ok(regions(b, end)?.iter().all(|r| r.free))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str, ino: u64) -> DirEntry {
        DirEntry {
            name: name.as_bytes().to_vec(),
            ino,
            ftype: 1,
        }
    }

    #[test]
    fn entries_go_in_and_out_of_a_data_block() {
        let mut b = vec![0u8; 512];
        put_free(&mut b, DATA_HDR, 448).unwrap();
        let first = insert(&mut b, 512, &named("a", 5)).unwrap().unwrap();
        let second = insert(&mut b, 512, &named("a longer name here", 6))
            .unwrap()
            .unwrap();
        assert_eq!(entry_at(&b, second).unwrap().ino, 6);
        remove(&mut b, 512, first).unwrap();
        assert_eq!(regions(&b, 512).unwrap().len(), 3);
        remove(&mut b, 512, second).unwrap();
        assert!(is_empty(&b, 512).unwrap());
        assert_eq!(longest(&b).unwrap(), 448);
    }

    #[test]
    fn a_shortform_folder_round_trips_wide_and_narrow() {
        for parent in [128, 1 << 40] {
            let mut s = Short {
                parent,
                entries: vec![(0, named("x", 131)), (0, named("yy", 132))],
            };
            s.repack().unwrap();
            let bytes = s.encode().unwrap();
            assert_eq!(Short::parse(&bytes).unwrap(), s);
        }
    }

    #[test]
    fn broken_regions_are_refused() {
        let mut b = vec![0u8; 512];
        put_free(&mut b, DATA_HDR, 448).unwrap();
        put16(&mut b, DATA_HDR + 2, 7).unwrap();
        assert!(regions(&b, 512).is_err());
        assert!(entry_at(&b, 3).is_err());
        assert!(Short::parse(&[5, 0, 0]).is_err());
    }
}
