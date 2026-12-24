// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes writing to, and reading, an XFS volume that is damaged.
//!
//! The volume is one of the writer's small test volumes, as made or left with
//! a log to replay. The input names damage to its metadata blocks and its log
//! (checksums put right again, mostly) and then operations. The volume is
//! mounted writable, which replays, checked, written to in every way, checked
//! again and closed. Errors are fine; a panic or a run that never ends is the
//! bug.

#![no_main]

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, OnceLock};

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId, NodeKind,
    SetTimes, Stream, Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};
use atlas_fs_core::repair::{RepairJournal, Saved};
use atlas_fs_core::testkit::{CutDevice, CutMode};
use atlas_xfs::fuzz_seeds::{log_range, reseal, reseal_record, writable_volumes};
use atlas_xfs::test_image::Sparse;
use atlas_xfs::{WriteOptions, mount_writable};
use libfuzzer_sys::fuzz_target;

const BLOCK: usize = 4096;
const MAX_PATCHES: u8 = 24;
const MAX_OPS: usize = 24;
const MAX_ITEMS: usize = 200;

type Pieces = BTreeMap<u64, [u8; 512]>;

const ACL: &str = "system.posix_acl_access";

/// An access list with one named user, whose permission is `perm`.
fn acl(perm: u8) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    let user = u16::from(perm);
    for (tag, perm, id) in [
        (1u16, 6u16, u32::MAX),
        (2, user, 1000),
        (4, 4, u32::MAX),
        (0x10, 6, u32::MAX),
        (0x20, 4, u32::MAX),
    ] {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

/// A volume with its changes, by 512 byte piece.
struct Overlay {
    base: Arc<Sparse>,
    pieces: Mutex<Pieces>,
}

impl Overlay {
    fn new(base: Arc<Sparse>, pieces: Pieces) -> Arc<Self> {
        Arc::new(Self {
            base,
            pieces: Mutex::new(pieces),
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
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let within = (at % 512) as usize;
            let n = (512 - within).min(buf.len() - done);
            let mut piece = [0u8; 512];
            self.read_at(at - within as u64, &mut piece)?;
            piece[within..within + n].copy_from_slice(&buf[done..done + n]);
            self.pieces.lock().unwrap().insert(at / 512, piece);
            done += n;
        }
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// A volume to start from and the blocks worth damaging.
struct Start {
    base: Arc<Sparse>,
    pieces: Pieces,
    metadata: Vec<u64>,
    log: Vec<u64>,
    sector: usize,
}

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

/// A few things made through the writer, so that there is something to damage
/// and to work on: folders in more than one form, links, attributes.
fn populate(target: Arc<dyn BlockTarget>) -> Result<()> {
    let fs = mount_writable(target, WriteOptions::default())?;
    let times = NewTimes::default();
    let root = fs.root();
    let dir = fs.create_dir(root, "dir", &times)?;
    for i in 0..70u32 {
        fs.create_file(
            dir,
            &format!("file number {i:04}"),
            &mut std::io::empty(),
            0,
            &times,
            &mut go,
        )?;
    }
    let f = fs.create_file(
        dir,
        "data",
        &mut std::io::repeat(7),
        20_000,
        &times,
        &mut go,
    )?;
    let value = [9u8; 6000];
    fs.write_xattr(f, "user.big", &mut &value[..], 6000, &mut go)?;
    fs.write_xattr(f, "user.small", &mut &value[..10], 10, &mut go)?;
    let list = acl(6);
    fs.write_xattr(f, ACL, &mut &list[..], list.len() as u64, &mut go)?;
    // What is made in the folder from here on takes a default list.
    let default = "system.posix_acl_default";
    fs.write_xattr(dir, default, &mut &list[..], list.len() as u64, &mut go)?;
    fs.create_dir(dir, "under a default list", &times)?;
    // A list that does not fit one leaf block: leaves under a node.
    for i in 0..60u32 {
        let name = format!("user.x{i}");
        fs.write_xattr(f, &name, &mut &value[..120], 120, &mut go)?;
    }
    fs.link(f, root, "again")?;
    let symlink = LinkKind::Symlink { directory: false };
    fs.create_link(root, "link", &"t/".repeat(400), symlink, &times)?;
    fs.close()
}

fn starts() -> &'static [Start] {
    static STARTS: OnceLock<Vec<Start>> = OnceLock::new();
    STARTS.get_or_init(|| {
        let mut out = Vec::new();
        for base in writable_volumes() {
            let clean = Overlay::new(base.clone(), Pieces::new());
            populate(clean.clone()).expect("populate");
            let mut head = vec![0u8; BLOCK];
            clean.read_at(0, &mut head).unwrap();
            let sector = usize::from(u16::from_be_bytes([head[102], head[103]]));
            let (log_at, log_len) = log_range(&head).expect("a log");
            let remove = |target: Arc<dyn BlockTarget>| -> Result<()> {
                let fs = mount_writable(target, WriteOptions::default())?;
                let r = fs.remove_name(fs.root(), "again");
                let _ = fs.close();
                r
            };
            let pieces = clean.pieces.lock().unwrap().clone();
            let counting = Arc::new(CutDevice::counting(Overlay::new(
                base.clone(),
                pieces.clone(),
            )));
            remove(counting.clone()).expect("remove");
            let dirty = Overlay::new(base.clone(), pieces.clone());
            let cut = Arc::new(CutDevice::new(
                dirty.clone(),
                counting.writes() - 1,
                CutMode::Fail,
            ));
            let _ = remove(cut);
            let dirty = dirty.pieces.lock().unwrap().clone();
            for pieces in [pieces.clone(), dirty] {
                let mut blocks: Vec<u64> = base
                    .spans()
                    .into_iter()
                    .flat_map(|(at, len)| at / 4096..(at + len as u64).div_ceil(4096))
                    .chain(pieces.keys().map(|p| p / 8))
                    .map(|b| b * 4096)
                    .collect();
                blocks.sort_unstable();
                blocks.dedup();
                let log: Vec<u64> = pieces
                    .keys()
                    .map(|p| p * 512)
                    .filter(|&at| at >= log_at && at < log_at + log_len)
                    .collect();
                blocks.retain(|&at| at < log_at || at >= log_at + log_len);
                out.push(Start {
                    base: base.clone(),
                    pieces,
                    metadata: blocks,
                    log,
                    sector,
                });
            }
        }
        out
    })
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }
    fn word(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }
}

fn damage(volume: &Overlay, start: &Start, input: &mut Input<'_>, count: u8, reseals: bool) {
    for _ in 0..count {
        let which = input.word();
        let offset = usize::from(input.word());
        let len = usize::from(input.byte() % 8) + 1;
        let bytes: Vec<u8> = (0..len).map(|_| input.byte()).collect();
        if which & 0x8000 != 0 && !start.log.is_empty() {
            // A sector of the log.
            let at = start.log[usize::from(which & 0x7FFF) % start.log.len()];
            let mut piece = [0u8; 512];
            if volume.read_at(at, &mut piece).is_err() {
                continue;
            }
            let from = offset % 512;
            let n = len.min(512 - from);
            piece[from..from + n].copy_from_slice(&bytes[..n]);
            let _ = volume.write_at(at, &piece);
            if reseals {
                // The record that holds this sector: its header is at or
                // just behind it.
                for back in 0..64u64 {
                    let Some(head_at) = at.checked_sub(back * 512) else {
                        break;
                    };
                    let mut head = [0u8; 512];
                    if volume.read_at(head_at, &mut head).is_err() {
                        break;
                    }
                    if head.starts_with(&[0xFE, 0xED, 0xBA, 0xBE]) {
                        let mut data = vec![0u8; 64 * 512];
                        if volume.read_at(head_at + 512, &mut data).is_ok() {
                            reseal_record(&mut head, &data);
                            let _ = volume.write_at(head_at, &head);
                        }
                        break;
                    }
                }
            }
        } else if !start.metadata.is_empty() {
            let at = start.metadata[usize::from(which) % start.metadata.len()];
            let mut block = vec![0u8; BLOCK];
            if volume.read_at(at, &mut block).is_err() {
                continue;
            }
            // Mostly near the headers.
            let from = if offset & 0x8000 != 0 {
                offset % BLOCK
            } else {
                offset % 256 + (offset / 256 % 8) * 512
            };
            let n = len.min(BLOCK - from);
            block[from..from + n].copy_from_slice(&bytes[..n]);
            if reseals {
                reseal(&mut block, start.sector);
            }
            let _ = volume.write_at(at, &block);
        }
    }
}

/// Items of the volume, a bounded walk.
fn collect(fs: &dyn FileSystem) -> Vec<(NodeId, NodeId, String, NodeKind)> {
    let mut out = Vec::new();
    let mut folders = vec![fs.root()];
    let mut steps = 0;
    while let Some(dir) = folders.pop() {
        steps += 1;
        if steps > 32 || out.len() >= MAX_ITEMS {
            break;
        }
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::default();
        for _ in 0..16 {
            batch.clear();
            let Ok(progress) = stream.next_batch(&mut batch, 64) else {
                break;
            };
            for e in batch.iter() {
                if e.kind == NodeKind::Directory {
                    folders.push(e.node);
                }
                if out.len() < MAX_ITEMS {
                    out.push((e.node, dir, e.name.to_owned(), e.kind));
                }
            }
            if progress == DirProgress::Done {
                break;
            }
        }
    }
    out
}

fn name_of(n: u8) -> String {
    match n % 8 {
        0 => "a".into(),
        1 => "file number 0001".into(),
        2 => "n".repeat(255),
        3 => "dir".into(),
        4 => format!("new {n}"),
        5 => "again".into(),
        6 => "..".into(),
        _ => format!("a rather longer new name number {n:03}"),
    }
}

fn operate(fs: &dyn FileSystem, writer: &dyn FileSystemWrite, input: &mut Input<'_>) {
    let times = NewTimes::default();
    let mut items = Vec::new();
    for turn in 0..MAX_OPS {
        if input.0.is_empty() {
            return;
        }
        let op = input.byte() % 14;
        if turn % 4 == 0 {
            items = collect(fs);
        }
        let pick = |n: u8| items.get(usize::from(n) % items.len().max(1)).cloned();
        let folder = |n: u8| {
            let folders: Vec<NodeId> = std::iter::once(fs.root())
                .chain(
                    items
                        .iter()
                        .filter(|i| i.3 == NodeKind::Directory)
                        .map(|i| i.0),
                )
                .collect();
            folders[usize::from(n) % folders.len()]
        };
        let (a, b, c) = (input.byte(), input.byte(), input.byte());
        let name = name_of(c);
        let len = u64::from(input.word()) * u64::from(a % 5);
        let Some((node, parent, shown, _)) = pick(a) else {
            let _ = writer.create_file(
                fs.root(),
                &name,
                &mut std::io::repeat(b),
                len,
                &times,
                &mut go,
            );
            continue;
        };
        let _ = match op {
            0 => writer
                .create_file(
                    folder(b),
                    &name,
                    &mut std::io::repeat(c),
                    len,
                    &times,
                    &mut go,
                )
                .map(drop),
            1 => writer.create_dir(folder(b), &name, &times).map(drop),
            2 => writer.overwrite(node, &mut std::io::repeat(c), len, &times, &mut go),
            3 if c % 2 == 0 => writer.rename(node, folder(b), &name),
            3 => writer.rename_name(parent, &shown, folder(b), &name),
            4 => writer.remove(node),
            5 => writer.remove_name(parent, &shown),
            6 => writer.link(node, folder(b), &name),
            7 => {
                let target = "z".repeat(usize::from(b) * 4 + 1);
                let kind = LinkKind::Symlink { directory: false };
                writer
                    .create_link(folder(c), &name, &target, kind, &times)
                    .map(drop)
            }
            8 if b % 5 == 0 => {
                // A list from the input, sometimes one Linux would refuse.
                let value = acl(c % 9);
                let attr = if c % 2 == 0 {
                    ACL
                } else {
                    "system.posix_acl_default"
                };
                writer.write_xattr(node, attr, &mut &value[..], value.len() as u64, &mut go)
            }
            8 => {
                let value = vec![c; usize::try_from(len % 70_000).unwrap_or(0)];
                let attr = if b % 2 == 0 {
                    "user.small".to_owned()
                } else {
                    format!("user.x{b}")
                };
                writer.write_xattr(node, &attr, &mut &value[..], value.len() as u64, &mut go)
            }
            9 => writer.remove_xattr(node, ["user.small", "user.big", ACL][usize::from(b) % 3]),
            10 => writer
                .set_mode(node, u32::from(input.word()))
                .and_then(|()| writer.set_owner(node, u32::from(b), u32::from(c))),
            11 => writer.set_times(
                node,
                &SetTimes {
                    modified: Some(Timestamp::from_unix_nanos(
                        i64::from(len as u32) * 1_000_000_007,
                    )),
                    ..SetTimes::default()
                },
            ),
            12 => {
                let _ = fs.metadata(node);
                let _ = fs.xattrs(node);
                let _ = fs.read_xattr(node, "user.big", 1 << 16);
                fs.open(node, Stream::Data).and_then(|s| {
                    let mut buf = vec![0u8; s.len().min(1 << 16) as usize];
                    s.read_at(0, &mut buf)
                })
            }
            _ => writer.check().map(drop),
        };
    }
}

/// A repair journal that keeps nothing.
#[derive(Debug)]
struct Forget;

impl RepairJournal for Forget {
    fn save(&self, _: &str, _: &[Saved]) -> atlas_fs_core::error::Result<()> {
        Ok(())
    }

    fn note(&self, _: &str, _: &str) {}
}

fuzz_target!(|data: &[u8]| {
    let starts = starts();
    let mut input = Input(data);
    let flags = input.byte();
    let start = &starts[usize::from(flags & 7) % starts.len()];
    let volume = Overlay::new(start.base.clone(), start.pieces.clone());
    let count = input.byte() % (MAX_PATCHES + 1);
    damage(&volume, start, &mut input, count, flags & 0x80 == 0);
    // The read mount looks at the log too (its own unclosed log is taken in in
    // memory), so a damaged log reaches that path as well.
    if flags & 0x10 != 0
        && let Ok(read) = atlas_xfs::mount(volume.clone())
    {
        let _ = read.info();
        let _ = read.read_dir(read.root());
    }
    let options = WriteOptions::default().with_repair(Arc::new(Forget));
    let Ok(fs) = mount_writable(volume, options) else {
        return;
    };
    if flags & 0x40 != 0 {
        let _ = fs.check();
    }
    if let Some(writer) = fs.writer() {
        operate(&fs, writer, &mut input);
        if flags & 0x20 != 0 {
            let _ = writer.check();
        }
        let _ = writer.close();
    }
});
