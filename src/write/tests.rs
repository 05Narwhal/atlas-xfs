// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The space layer on `mkfs.xfs` volumes (`fixtures/make_write_fixtures.sh`).
//! The outside check of what it writes is `stress_an_image`, run on a copy of
//! an image file and followed by `xfs_repair -n` and a kernel mount.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};
use atlas_fs_core::io::file::FileTarget;

use super::ag::agf;
use super::buf::{Kind, seal};
use super::shapes::{
    Bno, Cnt, Map, OFF_ATTR, OFF_BMBT, OFF_UNWRITTEN, OWN_AG, OWN_REFC, Refc, Rmap, Shared,
};
use super::space::{Request, Space};
use crate::bytes::be16;
use crate::test_image::{Sparse, load, load_packed};

const WRITABLE: [&str; 7] = [
    "w_default",
    "w_plain",
    "w_sect4k",
    "w_churn",
    "w_repaired",
    "w_forks",
    "w_short",
];

pub(super) fn fixture(name: &str) -> Arc<Sparse> {
    static CACHE: [OnceLock<Arc<Sparse>>; 7] = [const { OnceLock::new() }; 7];
    let index = WRITABLE.iter().position(|n| *n == name).expect("a fixture");
    CACHE[index]
        .get_or_init(|| match index {
            0 => load_packed(include_bytes!("../fixtures/w_default.pack.zst")),
            1 => load_packed(include_bytes!("../fixtures/w_plain.pack.zst")),
            2 => load_packed(include_bytes!("../fixtures/w_sect4k.pack.zst")),
            3 => load_packed(include_bytes!("../fixtures/w_churn.pack.zst")),
            4 => load_packed(include_bytes!("../fixtures/w_repaired.pack.zst")),
            5 => load_packed(include_bytes!("../fixtures/w_forks.pack.zst")),
            _ => load_packed(include_bytes!("../fixtures/w_short.pack.zst")),
        })
        .clone()
}

/// A fixture that takes writes: changed 512 byte pieces over the image.
pub(super) struct Overlay {
    base: Arc<Sparse>,
    pieces: Mutex<BTreeMap<u64, [u8; 512]>>,
}

impl Overlay {
    /// The same volume with its changes, to damage apart from this one.
    pub(super) fn copy(&self) -> Arc<Self> {
        Arc::new(Self {
            base: self.base.clone(),
            pieces: Mutex::new(self.pieces.lock().unwrap().clone()),
        })
    }

    /// The offsets of the 512 byte pieces that differ from those of `from`.
    pub(super) fn changed_since(&self, from: &Self) -> Vec<u64> {
        let theirs = from.pieces.lock().unwrap().clone();
        self.pieces
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, piece)| theirs.get(at) != Some(piece))
            .map(|(at, _)| at * 512)
            .collect()
    }

    pub(super) fn new(base: Arc<Sparse>) -> Arc<Self> {
        Arc::new(Self {
            base,
            pieces: Mutex::new(BTreeMap::new()),
        })
    }
}

impl BlockSource for Overlay {
    fn len(&self) -> u64 {
        self.base.len()
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        self.base.read_at(offset, buf)?;
        let pieces = self.pieces.lock().unwrap();
        let end = offset + buf.len() as u64;
        for (&at, piece) in pieces.range(offset / 512..end.div_ceil(512)) {
            let start = at * 512;
            let from = start.max(offset);
            let to = (start + 512).min(end);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&piece[(from - start) as usize..(to - start) as usize]);
        }
        Ok(())
    }
}

impl BlockTarget for Overlay {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        assert!(offset.is_multiple_of(512) && buf.len().is_multiple_of(512));
        let mut pieces = self.pieces.lock().unwrap();
        for (i, chunk) in buf.chunks(512).enumerate() {
            pieces.insert(offset / 512 + i as u64, chunk.try_into().unwrap());
        }
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

fn open(name: &str) -> Space {
    Space::open(Overlay::new(fixture(name))).unwrap()
}

fn assert_clean(space: &mut Space, counters: bool, when: &str) {
    let report = space.check(counters).unwrap();
    assert!(report.problems.is_empty(), "{when}: {:#?}", report.problems);
    assert!(report.checked > 0);
}

/// What must come back after everything allocated is freed again: the
/// mappings and shares that are not the free space trees' own, and the free
/// blocks with the reference count tree's.
#[derive(Debug, PartialEq)]
struct Census {
    maps: Vec<(u32, Map)>,
    shares: Vec<(u32, Shared)>,
    spare: u64,
}

fn census(space: &mut Space) -> Census {
    let mut maps = Vec::new();
    let mut shares = Vec::new();
    let mut spare = space.free_blocks().unwrap();
    for agno in 0..space.geo.ag_count {
        let (rmap, reflink) = (space.geo.rmap, space.geo.reflink);
        let mut ag = space.ag(agno).unwrap();
        if rmap {
            let (records, _) = ag.audit::<Rmap>().unwrap();
            maps.extend(
                records
                    .into_iter()
                    .filter(|m| m.owner != OWN_AG && m.owner != OWN_REFC)
                    .map(|m| (agno, m)),
            );
        }
        if reflink {
            shares.extend(ag.audit::<Refc>().unwrap().0.into_iter().map(|r| (agno, r)));
            spare += u64::from(ag.agf_u32(agf::REFC_BLOCKS).unwrap());
        }
    }
    Census {
        maps,
        shares,
        spare,
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }
}

#[derive(Debug, Clone, Copy)]
struct Held {
    fsb: u64,
    len: u32,
    owner: u64,
    offset: u64,
}

/// File offsets for the test's mappings: each gets its own range, so no two
/// records of one owner clash.
fn fresh_offset(next: &mut u64) -> u64 {
    *next += 10_000;
    *next
}

/// Moves the free list's window round its slots until it wraps past the last
/// one, by taking its first block and putting it back at the end.
fn wrap_free_list(space: &mut Space, agno: u32) {
    let slots = space.geo.agfl_slots;
    let mut ag = space.ag(agno).unwrap();
    for _ in 0..slots {
        if ag.agf_u32(agf::FLLAST).unwrap() < ag.agf_u32(agf::FLFIRST).unwrap() {
            return;
        }
        let block = ag.agfl_take().unwrap();
        ag.agfl_put(block).unwrap();
    }
    panic!("the free list of AG {agno} did not wrap");
}

/// Made-up owners start here: numbers an inode of this volume could have
/// (the kernel refuses a mapping of any other), in blocks near the end of the
/// last AG, where `mkfs.xfs` volumes have no inodes. These volumes have eight
/// inodes in a block.
fn owner_base(space: &Space) -> u64 {
    let last = space.geo.ag_count - 1;
    let agbno = space.geo.ag_len(last).unwrap() - 1500;
    (u64::from(last) << (space.geo.ag_blk_log + 3)) | (u64::from(agbno) << 3)
}

/// Allocates many fragmented runs, then frees, shares and allocates at
/// random, then frees everything. With `hold` it stops after the fragmenting
/// and sharing and leaves it all in place.
fn stress(space: &mut Space, seed: u64, singles: usize, churn: usize, hold: bool) {
    stress_in(space, 0, seed, singles, churn, hold);
}

/// [`stress`], with the fragmenting begun at the front of AG `home`.
fn stress_in(space: &mut Space, home: u32, seed: u64, singles: usize, churn: usize, hold: bool) {
    let front = space.geo.fsblock(home, space.geo.header_blocks);
    let mut rng = Rng(seed);
    let mut held: Vec<Held> = Vec::new();
    let mut next_owner = owner_base(space);
    let mut offsets = 0u64;
    let before = census(space);
    let reflink = space.geo.reflink;
    let mut deepest = [0u32; 4];
    let note = |space: &mut Space, deepest: &mut [u32; 4]| {
        let mut ag = space.ag(home).unwrap();
        for (i, field) in [
            agf::BNO_LEVEL,
            agf::CNT_LEVEL,
            agf::RMAP_LEVEL,
            agf::REFC_LEVEL,
        ]
        .into_iter()
        .enumerate()
        {
            deepest[i] = deepest[i].max(ag.agf_u32(field).unwrap());
        }
    };
    // Single blocks of ever new owners, so no mapping joins another. Some are
    // unwritten extents, which the trees' keys leave out.
    for i in 0..singles {
        next_owner += 1;
        let offset = if i % 3 == 1 { OFF_UNWRITTEN } else { 0 };
        let (fsb, len) = space
            .allocate(Request {
                hint: Some(held.last().map_or(front, |h| h.fsb + 1)),
                min: 1,
                max: 1,
                owner: next_owner,
                offset,
            })
            .unwrap();
        // It stays where it was sent.
        assert_eq!(space.geo.split(fsb).unwrap().0, home);
        held.push(Held {
            fsb,
            len,
            owner: next_owner,
            offset,
        });
        if i.is_multiple_of(97) {
            space.write_back().unwrap();
        }
    }
    // Every second one goes: thousands of one block holes.
    let mut keep = Vec::new();
    for (i, h) in held.drain(..).enumerate() {
        if i % 2 == 0 {
            space.free(h.fsb, h.len, h.owner, h.offset).unwrap();
        } else {
            keep.push(h);
        }
        if i.is_multiple_of(89) {
            space.write_back().unwrap();
        }
    }
    held = keep;
    note(space, &mut deepest);
    space.write_back().unwrap();
    assert_clean(space, false, "after fragmenting");
    if reflink {
        // Many separate shared runs, for a tall reference count tree.
        let copies: Vec<Held> = held.iter().copied().step_by(2).take(singles / 3).collect();
        for h in copies {
            next_owner += 1;
            space.share(h.fsb, h.len, next_owner, 7).unwrap();
            held.push(Held {
                owner: next_owner,
                offset: 7,
                ..h
            });
        }
        note(space, &mut deepest);
        space.write_back().unwrap();
        assert_clean(space, false, "after sharing");
    }
    if hold {
        for agno in 0..space.geo.ag_count {
            wrap_free_list(space, agno);
        }
        space.sync_super().unwrap();
        space.write_back().unwrap();
        assert_clean(space, true, "held");
        return;
    }
    for i in 0..churn {
        match rng.next(10) {
            0..=3 => {
                next_owner += 1;
                let widest = if rng.next(20) == 0 { 3000 } else { 40 };
                let max = 1 + rng.next(widest) as u32;
                // Sometimes the same file goes on where it ended.
                let after = (rng.next(2) == 0 && !held.is_empty())
                    .then(|| held[rng.next(held.len() as u64) as usize])
                    .filter(|h| h.offset & OFF_BMBT == 0);
                let (hint, owner, offset) = match after {
                    Some(h) => (
                        Some(h.fsb + u64::from(h.len)),
                        h.owner,
                        fresh_offset(&mut offsets),
                    ),
                    None if rng.next(8) == 0 => (None, next_owner, OFF_BMBT),
                    None => (None, next_owner, fresh_offset(&mut offsets)),
                };
                // Half the time it goes on in the file too, so records join.
                let offset = match after {
                    Some(h) if rng.next(2) == 0 && h.offset.is_multiple_of(10_000) => {
                        h.offset + u64::from(h.len)
                    }
                    _ => offset,
                };
                let taken = held.iter().any(|h| {
                    h.owner == owner
                        && offset < h.offset + u64::from(h.len)
                        && h.offset < offset + u64::from(max)
                });
                if taken {
                    continue;
                }
                match space.allocate(Request {
                    hint,
                    min: 1,
                    max,
                    owner,
                    offset,
                }) {
                    Ok((fsb, len)) => held.push(Held {
                        fsb,
                        len,
                        owner,
                        offset,
                    }),
                    Err(Error::NoSpace { .. }) => space.discard(),
                    Err(e) => panic!("allocate at step {i}: {e}"),
                }
            }
            4 if reflink && !held.is_empty() => {
                let h = held[rng.next(held.len() as u64) as usize];
                if h.offset & OFF_BMBT == 0 {
                    next_owner += 1;
                    let skip = rng.next(u64::from(h.len)) as u32;
                    let len = 1 + rng.next(u64::from(h.len - skip)) as u32;
                    let offset = fresh_offset(&mut offsets);
                    let fsb = h.fsb + u64::from(skip);
                    space.share(fsb, len, next_owner, offset).unwrap();
                    held.push(Held {
                        fsb,
                        len,
                        owner: next_owner,
                        offset,
                    });
                }
            }
            _ if !held.is_empty() => {
                // Free all of a run, or a piece out of it.
                let h = held.swap_remove(rng.next(held.len() as u64) as usize);
                let (skip, len) = if rng.next(3) == 0 {
                    let skip = rng.next(u64::from(h.len)) as u32;
                    (skip, 1 + rng.next(u64::from(h.len - skip)) as u32)
                } else {
                    (0, h.len)
                };
                let moves = h.offset & OFF_BMBT == 0;
                let at = |n: u32| {
                    if moves {
                        h.offset + u64::from(n)
                    } else {
                        h.offset
                    }
                };
                space
                    .free(h.fsb + u64::from(skip), len, h.owner, at(skip))
                    .unwrap_or_else(|e| panic!("free at step {i}: {e}"));
                if skip > 0 {
                    held.push(Held { len: skip, ..h });
                }
                if skip + len < h.len {
                    held.push(Held {
                        fsb: h.fsb + u64::from(skip + len),
                        len: h.len - skip - len,
                        owner: h.owner,
                        offset: at(skip + len),
                    });
                }
            }
            _ => {}
        }
        if i.is_multiple_of(7) {
            space.write_back().unwrap();
        }
        if i % 500 == 499 {
            note(space, &mut deepest);
            space.write_back().unwrap();
            assert_clean(space, false, "in the random part");
        }
    }
    while !held.is_empty() {
        let h = held.swap_remove(rng.next(held.len() as u64) as usize);
        space.free(h.fsb, h.len, h.owner, h.offset).unwrap();
        if held.len().is_multiple_of(61) {
            space.write_back().unwrap();
        }
    }
    space.sync_super().unwrap();
    space.write_back().unwrap();
    assert_clean(space, true, "after freeing everything");
    assert_eq!(census(space), before);
    if singles >= 1500 {
        assert!(deepest[0] >= 2 && deepest[1] >= 2, "levels {deepest:?}");
        if space.geo.rmap {
            assert!(deepest[2] >= 2, "levels {deepest:?}");
        }
        if reflink {
            assert!(deepest[3] >= 2, "levels {deepest:?}");
        }
    }
}

#[test]
fn volumes_made_by_mkfs_pass_the_check() {
    for name in WRITABLE {
        let mut space = open(name);
        assert_clean(&mut space, true, name);
    }
    for name in ["v5_main", "v5_tiny"] {
        let mut space = Space::open(Overlay::new(load(name))).unwrap();
        assert_clean(&mut space, true, name);
    }
}

#[test]
fn the_churned_volume_has_a_wrapped_free_list_and_tall_trees() {
    let mut space = open("w_churn");
    let mut ag = space.ag(0).unwrap();
    assert!(ag.agf_u32(agf::FLLAST).unwrap() < ag.agf_u32(agf::FLFIRST).unwrap());
    for field in [
        agf::BNO_LEVEL,
        agf::CNT_LEVEL,
        agf::RMAP_LEVEL,
        agf::REFC_LEVEL,
    ] {
        assert!(ag.agf_u32(field).unwrap() >= 2);
    }
    let list = ag.agfl_blocks().unwrap();
    assert_eq!(list.len() as u32, ag.agf_u32(agf::FLCOUNT).unwrap());
}

/// The kernel made records with every flag, so the trees' keys and highest
/// keys, as the check compares them, are its own.
#[test]
fn the_kernel_made_mappings_carry_every_flag() {
    let mut space = open("w_forks");
    let mut maps = Vec::new();
    let mut shares = 0;
    let mut deepest = 0;
    for agno in 0..space.geo.ag_count {
        let mut ag = space.ag(agno).unwrap();
        deepest = deepest.max(ag.agf_u32(agf::RMAP_LEVEL).unwrap());
        maps.extend(ag.audit::<Rmap>().unwrap().0);
        shares += ag.audit::<Refc>().unwrap().0.len();
    }
    for flag in [OFF_ATTR, OFF_BMBT, OFF_UNWRITTEN] {
        let with = maps
            .iter()
            .filter(|m| m.inode_owned() && m.offset & flag != 0);
        assert!(with.count() > 0, "no mapping with {flag:#x}");
    }
    assert!(deepest >= 2 && shares > 0);
}

#[test]
fn every_tree_block_encodes_back_byte_for_byte() {
    for name in WRITABLE {
        let mut space = open(name);
        for agno in 0..space.geo.ag_count {
            let (rmap, reflink) = (space.geo.rmap, space.geo.reflink);
            let mut ag = space.ag(agno).unwrap();
            let mut blocks = Vec::new();
            blocks.extend(ag.audit::<Bno>().unwrap().1.into_iter().map(|b| (0, b)));
            blocks.extend(ag.audit::<Cnt>().unwrap().1.into_iter().map(|b| (1, b)));
            if rmap {
                blocks.extend(ag.audit::<Rmap>().unwrap().1.into_iter().map(|b| (2, b)));
            }
            if reflink {
                blocks.extend(ag.audit::<Refc>().unwrap().1.into_iter().map(|b| (3, b)));
            }
            for (tree, block) in blocks {
                let at = ag.block_offset(block).unwrap();
                let size = ag.geo.block_size as usize;
                let level =
                    u32::from(be16(ag.bufs.read(at, size, Kind::Btree).unwrap(), 4).unwrap());
                match tree {
                    0 => {
                        let n = ag.read_node::<Bno>(block, level).unwrap();
                        ag.write_node::<Bno>(block, &n).unwrap();
                    }
                    1 => {
                        let n = ag.read_node::<Cnt>(block, level).unwrap();
                        ag.write_node::<Cnt>(block, &n).unwrap();
                    }
                    2 => {
                        let n = ag.read_node::<Rmap>(block, level).unwrap();
                        ag.write_node::<Rmap>(block, &n).unwrap();
                    }
                    _ => {
                        let n = ag.read_node::<Refc>(block, level).unwrap();
                        ag.write_node::<Refc>(block, &n).unwrap();
                    }
                }
            }
        }
        let mut seen = 0;
        for (offset, buf) in space.bufs.dirty() {
            let mut sealed = buf.data.clone();
            seal(buf.kind, &mut sealed).unwrap();
            assert_eq!(Some(&sealed), buf.original.as_ref(), "{name} at {offset}");
            seen += 1;
        }
        assert!(seen >= 8);
    }
}

#[test]
fn space_comes_back_after_random_use_default() {
    stress(
        &mut open("w_default"),
        0x1234_5678_9abc_def1,
        2400,
        2500,
        false,
    );
}

#[test]
fn space_comes_back_after_random_use_without_rmap_and_reflink() {
    stress(
        &mut open("w_plain"),
        0x0fed_cba9_8765_4321,
        2400,
        2000,
        false,
    );
}

#[test]
fn space_comes_back_after_random_use_4k_sectors() {
    stress(
        &mut open("w_sect4k"),
        0x5151_7272_9393_b4b5,
        600,
        1200,
        false,
    );
}

#[test]
fn space_comes_back_after_random_use_churned() {
    stress(
        &mut open("w_churn"),
        0xdead_beef_cafe_f00d,
        1600,
        2500,
        false,
    );
}

fn one(space: &mut Space, owner: u64, len: u32) -> (u64, u32) {
    space
        .allocate(Request {
            hint: None,
            min: len,
            max: len,
            owner,
            offset: 0,
        })
        .unwrap()
}

#[test]
fn shared_blocks_stay_until_the_last_owner_goes() {
    let mut space = open("w_default");
    let (fsb, len) = one(&mut space, 500, 8);
    space.share(fsb + 2, 4, 501, 0).unwrap();
    assert_eq!(space.shared(fsb, len).unwrap(), [(fsb + 2, 4)]);
    let free = space.free_blocks().unwrap();
    space.free(fsb, len, 500, 0).unwrap();
    // Four of the eight have no owner left.
    assert_eq!(space.free_blocks().unwrap(), free + 4);
    assert_eq!(space.shared(fsb, len).unwrap(), []);
    space.free(fsb + 2, 4, 501, 0).unwrap();
    assert_eq!(space.free_blocks().unwrap(), free + 8);
    space.sync_super().unwrap();
    space.write_back().unwrap();
    assert_clean(&mut space, true, "after both");
}

#[test]
fn data_stays_off_blocks_freed_in_the_same_transaction() {
    let mut space = open("w_default");
    let (fsb, len) = one(&mut space, 600, 16);
    space.write_back().unwrap();
    space.free(fsb, len, 600, 0).unwrap();
    for owner in 601..660 {
        let (at, n) = one(&mut space, owner, 16);
        assert!(at + u64::from(n) <= fsb || at >= fsb + 16, "reused {at}");
    }
    space.write_back().unwrap();
    // Committed: the hole is free to use.
    let got = space
        .allocate(Request {
            hint: Some(fsb),
            min: 16,
            max: 16,
            owner: 700,
            offset: 0,
        })
        .unwrap();
    assert_eq!(got, (fsb, 16));
}

#[test]
fn wrong_requests_are_refused_and_change_nothing_on_the_volume() {
    let mut space = open("w_default");
    let (fsb, len) = one(&mut space, 800, 4);
    space.write_back().unwrap();
    // Not that owner, not that offset, more than is mapped, the headers,
    // outside the volume, nothing, too much.
    for (at, n, owner, offset) in [
        (fsb, len, 801, 0),
        (fsb, len, 800, 5),
        (fsb, len + 1, 800, 0),
        (0, 1, 800, 0),
        (1 << 40, 1, 800, 0),
        (fsb, 0, 800, 0),
        (fsb, u32::MAX, 800, 0),
    ] {
        assert!(space.free(at, n, owner, offset).is_err(), "{at} {n}");
        space.discard();
    }
    space.free(fsb, len, 800, 0).unwrap();
    assert!(space.free(fsb, len, 800, 0).is_err());
    space.discard();
    assert!(space.share(fsb + 20_000, 1, 900, 0).is_err());
    space.discard();
    let huge = space.allocate(Request {
        hint: None,
        min: 1 << 20,
        max: 1 << 20,
        owner: 1,
        offset: 0,
    });
    assert!(matches!(huge, Err(Error::NoSpace { .. })));
    space.discard();
    assert_clean(&mut space, false, "after the refusals");
    // Without rmap, the free space trees still refuse a double free.
    let mut plain = open("w_plain");
    let (fsb, len) = one(&mut plain, 800, 4);
    plain.free(fsb, len, 800, 0).unwrap();
    assert!(plain.free(fsb, len, 800, 0).is_err());
    plain.discard();
    assert!(matches!(
        plain.share(fsb, len, 801, 0),
        Err(Error::Unsupported(_))
    ));
}

/// Patches the primary superblock and puts its checksum right.
fn with_super(at: usize, bytes: &[u8]) -> Result<Space> {
    let target = Overlay::new(fixture("w_default"));
    let mut sector = [0u8; 512];
    target.read_at(0, &mut sector).unwrap();
    sector[at..at + bytes.len()].copy_from_slice(bytes);
    seal(Kind::Super, &mut sector).unwrap();
    target.write_at(0, &sector).unwrap();
    Space::open(target)
}

#[test]
fn volumes_the_writer_cannot_keep_right_are_refused() {
    let refused =
        |r: Result<Space>| matches!(r, Err(Error::ReadOnly { .. } | Error::Unsupported(_)));
    assert!(refused(Space::open(Overlay::new(load("v4_tiny")))));
    // Quota flags, a realtime section, unknown features, a log feature.
    assert!(refused(with_super(176, &[0, 4])));
    // (256 blocks of one-block extents: the reader's own check of the
    // realtime size passes, so it is the writer that refuses.)
    let error = with_super(16, &[0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0])
        .map(|_| ())
        .expect_err("a realtime section");
    assert!(
        matches!(&error, Error::ReadOnly { reason } if reason.contains("realtime")),
        "{error}"
    );
    assert!(refused(with_super(212, &0x8000_000fu32.to_be_bytes())));
    assert!(refused(with_super(216, &0x8000_00ebu32.to_be_bytes())));
    assert!(refused(with_super(220, &1u32.to_be_bytes())));
    // A checksum that does not match.
    let target = Overlay::new(fixture("w_default"));
    let mut sector = [0u8; 512];
    target.read_at(0, &mut sector).unwrap();
    sector[108] ^= 1;
    target.write_at(0, &sector).unwrap();
    assert!(refused(Space::open(target)));
}

/// Damage inside metadata blocks whose checksum is then put right: every
/// check and operation ends, in an error or not, without a panic.
#[test]
fn damaged_space_structures_fail_without_panicking() {
    let base = fixture("w_churn");
    let mut space = Space::open(Overlay::new(base.clone())).unwrap();
    let size = space.geo.block_size as usize;
    // The blocks worth damaging: AG 0's headers and trees.
    let mut targets: Vec<(u64, usize, Kind)> = vec![(512, 512, Kind::Agf), (1536, 512, Kind::Agfl)];
    {
        let mut ag = space.ag(0).unwrap();
        let mut blocks = ag.audit::<Bno>().unwrap().1;
        blocks.extend(ag.audit::<Cnt>().unwrap().1);
        blocks.extend(ag.audit::<Rmap>().unwrap().1);
        blocks.extend(ag.audit::<Refc>().unwrap().1);
        for b in blocks {
            targets.push((ag.block_offset(b).unwrap(), size, Kind::Btree));
        }
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut noticed = 0;
    for case in 0..600u64 {
        let target = Overlay::new(base.clone());
        let pick = if case % 4 == 0 {
            (case / 4 % 2) as usize
        } else {
            rng.next(targets.len() as u64) as usize
        };
        let (at, len, kind) = targets[pick];
        let mut data = vec![0u8; len];
        target.read_at(at, &mut data).unwrap();
        for _ in 0..=rng.next(3) {
            // Mostly in the header and the first records.
            let reach = if rng.next(2) == 0 { 96 } else { len as u64 };
            let i = rng.next(reach.min(len as u64)) as usize;
            match rng.next(3) {
                0 => data[i] ^= 1 << rng.next(8),
                1 => data[i] = 0xFF,
                _ => data[i] = rng.next(256) as u8,
            }
        }
        seal(kind, &mut data).unwrap();
        target.write_at(at, &data).unwrap();
        let mut space = Space::open(target).unwrap();
        let report = space.check(true).unwrap();
        noticed += usize::from(!report.problems.is_empty());
        space.discard();
        let mut held = Vec::new();
        for owner in 0..12u64 {
            let want = Request {
                hint: None,
                min: 1,
                max: 1 + rng.next(30) as u32,
                owner: 2000 + owner,
                offset: 0,
            };
            match space.allocate(want) {
                Ok((fsb, len)) => held.push((fsb, len, 2000 + owner)),
                Err(_) => {
                    space.discard();
                    held.clear();
                }
            }
        }
        for (fsb, len, owner) in held {
            if space.share(fsb, len, owner + 100, 0).is_err()
                || space.free(fsb, len, owner, 0).is_err()
            {
                space.discard();
                break;
            }
        }
    }
    assert!(noticed > 200, "{noticed}");
}

/// The outside check: run on a copy of an image file, then `xfs_repair -n`
/// and a kernel mount.
/// `XFS_STRESS_IMAGE=<image> cargo test --release -- --ignored stress_an_image`
/// With `XFS_STRESS_LAST_AG` the work is in the last AG, which may be short.
#[test]
#[ignore = "writes the image named by XFS_STRESS_IMAGE"]
fn stress_an_image() {
    let path = std::env::var("XFS_STRESS_IMAGE").expect("XFS_STRESS_IMAGE");
    let mut space = Space::open(Arc::new(FileTarget::open(path.as_ref()).unwrap())).unwrap();
    assert_clean(&mut space, true, "before");
    let home = if std::env::var_os("XFS_STRESS_LAST_AG").is_some() {
        space.geo.ag_count - 1
    } else {
        0
    };
    if std::env::var_os("XFS_STRESS_HOLD").is_some() {
        // Tall trees stay on the image. Their owners are no inodes, so the
        // outside checker complains about those and nothing else.
        stress_in(&mut space, home, 0x2545_F491_4F6C_DD1D, 3000, 0, true);
        return;
    }
    for seed in 1..=3u64 {
        let seed = seed.wrapping_mul(0x2545_F491_4F6C_DD1D);
        stress_in(&mut space, home, seed, 3000, 4000, false);
    }
}

/// The last AG of a volume is often shorter than the others.
#[test]
fn a_short_last_ag_is_its_own_size() {
    let mut space = open("w_short");
    let last = space.geo.ag_count - 1;
    assert!(space.geo.ag_len(last).unwrap() < space.geo.ag_blocks);
    stress_in(&mut space, last, 0x7777_1111_3333_5555, 1600, 1000, false);
}
