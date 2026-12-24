// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mounted writer: every operation read back and checked, and a cut at
//! any write of each of them.

use std::io::Read;
use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, LinkKind, NewFile, NewTimes, NodeId,
    NodeKind, SetTimes, Stream, Timestamp, UnixMeta,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::repair::{RepairJournal, Saved};
use atlas_fs_core::testkit::ops::{self, Data, Op};
use atlas_fs_core::testkit::{CutDevice, CutMode, cut_points};

use super::mount::{WriteOptions, XfsWrite, mount_writable};
use super::tests::{Overlay, fixture};

/// default, reflink=0 and rmapbt=0, 4 KiB sectors, a short last AG.
const FIXTURES: [&str; 4] = ["w_default", "w_plain", "w_sect4k", "w_short"];
const MODES: [CutMode; 3] = [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector];
const BLOCK: u64 = 4096;
/// A date long before any test runs: dates a test set, not the clock's.
const OLD: i64 = 1_000_000_000;

fn volume(which: &str) -> Arc<Overlay> {
    Overlay::new(fixture(which))
}

fn open(target: Arc<dyn BlockTarget>) -> XfsWrite {
    mount_writable(target, WriteOptions::default()).expect("mount writable")
}

pub(super) fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

pub(super) fn create(fs: &XfsWrite, parent: NodeId, name: &str, data: Data) -> Result<NodeId> {
    fs.create_file(
        parent,
        name,
        &mut data.reader(),
        data.len,
        &NewTimes::default(),
        &mut go,
    )
}

pub(super) fn read(fs: &dyn FileSystem, node: NodeId) -> Vec<u8> {
    let s = fs.open(node, Stream::Data).unwrap();
    let mut b = vec![0u8; usize::try_from(s.len()).unwrap()];
    s.read_at(0, &mut b).unwrap();
    b
}

pub(super) fn at(fs: &dyn FileSystem, path: &str) -> NodeId {
    ops::find(fs, path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub(super) fn listing(fs: &dyn FileSystem, dir: NodeId) -> Vec<(String, NodeId, NodeKind)> {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::default();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let p = stream.next_batch(&mut batch, 128).unwrap();
        out.extend(batch.iter().map(|e| (e.name.to_owned(), e.node, e.kind)));
        if p == DirProgress::Done {
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return out;
        }
    }
}

pub(super) fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    })
}

/// Everything a user can see of the volume below `dir`, except dates the
/// clock set.
fn picture(fs: &XfsWrite, dir: NodeId, prefix: &str, out: &mut Vec<String>) {
    for (name, node, kind) in listing(fs, dir) {
        let path = format!("{prefix}/{name}");
        let m = fs.metadata(node).unwrap();
        let owner = m.owner.expect("an owner");
        let mut line = format!(
            "{path} {kind:?} {:?} {:o} {}:{}",
            m.size, owner.mode, owner.user, owner.group
        );
        if kind == NodeKind::File {
            line += &format!(" {:x}", fnv(&read(fs, node)));
        }
        if let Some(t) = m.modified.filter(|t| t.unix_seconds() < OLD + 100) {
            line += &format!(" modified {}", t.unix_seconds());
        }
        if let Some(target) = m.link_target {
            line += &format!(" -> {target}");
        }
        let mut attrs = fs.xattrs(node).unwrap();
        attrs.sort_by(|a, b| a.name.cmp(&b.name));
        for a in attrs {
            let v = fs.read_xattr(node, &a.name, 1 << 17).unwrap().unwrap();
            line += &format!(" [{}={} {:x}]", a.name, v.len(), fnv(&v));
        }
        out.push(line);
        if kind == NodeKind::Directory {
            picture(fs, node, &path, out);
        }
    }
}

fn pictured(fs: &XfsWrite) -> Vec<String> {
    let mut out = Vec::new();
    picture(fs, fs.root(), "", &mut out);
    out
}

fn assert_clean(fs: &XfsWrite, when: &str) {
    let report = fs.check().unwrap();
    assert!(report.is_clean(), "{when}: {:#?}", report.problems);
    assert!(report.checked > 0);
}

/// One of everything the writer does, checked after each step.
fn everything(fs: &XfsWrite, name: &str) {
    let root = fs.root();
    let times = NewTimes::default();
    let before = fs.info().free_bytes.unwrap();
    let folder = fs.create_dir(root, "New Folder", &times).unwrap();
    assert_clean(fs, &format!("{name}: folder"));
    let sizes = [0, 1, BLOCK, 3 * BLOCK + 1, 5 << 20];
    for (i, len) in sizes.into_iter().enumerate() {
        let data = Data {
            len,
            seed: i as u64 + 3,
        };
        let f = create(fs, folder, &format!("file {i}"), data).unwrap();
        assert_eq!(read(fs, f), data.bytes(), "{name}: file {i}");
    }
    assert_clean(fs, &format!("{name}: files"));
    let small = Data { len: 3, seed: 1 };
    let t = create(fs, root, "tiny.bin", small).unwrap();
    assert!(matches!(
        create(fs, root, "tiny.bin", small),
        Err(Error::AlreadyExists { .. })
    ));
    assert!(matches!(
        create(fs, root, "a/b", small),
        Err(Error::InvalidName { .. })
    ));
    assert!(matches!(
        create(fs, t, "inside a file", small),
        Err(Error::NotADirectory { .. })
    ));
    let grown = Data {
        len: 40 * BLOCK + 7,
        seed: 2,
    };
    fs.overwrite(t, &mut grown.reader(), grown.len, &times, &mut go)
        .unwrap();
    assert_eq!(read(fs, t), grown.bytes());
    fs.overwrite(t, &mut small.reader(), 3, &times, &mut go)
        .unwrap();
    assert_eq!(read(fs, t), small.bytes());
    assert_clean(fs, &format!("{name}: overwritten"));

    // A write that stops half way leaves nothing.
    let big = Data {
        len: 20 << 20,
        seed: 11,
    };
    let cancelled = fs.create_file(
        root,
        "cancelled",
        &mut big.reader(),
        big.len,
        &times,
        &mut |done| {
            if done > 4 << 20 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        },
    );
    assert!(matches!(cancelled, Err(Error::Cancelled)), "{cancelled:?}");
    assert!(fs.lookup(root, "cancelled").unwrap().is_none());
    // A source that ends early is an error, and leaves nothing.
    let mut short: &[u8] = &[1, 2, 3];
    assert!(
        fs.create_file(root, "short source", &mut short, 9000, &times, &mut go)
            .is_err()
    );
    assert!(matches!(
        fs.create_file(
            root,
            "too big",
            &mut std::io::repeat(0),
            u64::MAX / 2,
            &times,
            &mut go
        ),
        Err(Error::NoSpace { .. })
    ));
    assert_clean(fs, &format!("{name}: refused writes"));

    fs.rename(t, folder, "moved.bin").unwrap();
    assert!(fs.lookup(root, "tiny.bin").unwrap().is_none());
    assert_eq!(fs.lookup(folder, "moved.bin").unwrap(), Some(t));
    fs.rename(t, folder, "moved.bin").unwrap();
    assert!(matches!(
        fs.rename(t, folder, "file 1"),
        Err(Error::AlreadyExists { .. })
    ));
    let inner = fs.create_dir(folder, "inner", &times).unwrap();
    assert!(matches!(
        fs.rename(folder, inner, "in itself"),
        Err(Error::InvalidName { .. })
    ));
    assert!(matches!(
        fs.rename(folder, folder, "in itself"),
        Err(Error::InvalidName { .. })
    ));
    fs.rename(inner, root, "outer").unwrap();
    assert!(fs.rename(root, folder, "no").is_err());
    assert!(fs.remove(root).is_err());
    assert_clean(fs, &format!("{name}: renamed"));

    // Hard links, and one name of them removed.
    fs.link(t, root, "second name").unwrap();
    assert_eq!(fs.lookup(root, "second name").unwrap(), Some(t));
    assert_clean(fs, &format!("{name}: linked"));
    fs.remove_name(folder, "moved.bin").unwrap();
    assert_eq!(read(fs, at(fs, "second name")), small.bytes());
    assert!(fs.link(folder, root, "a folder twice").is_err());
    let symlink = LinkKind::Symlink { directory: false };
    let short_link = fs
        .create_link(root, "short link", "New Folder/file 3", symlink, &times)
        .unwrap();
    let long = "x/".repeat(500);
    let long_link = fs
        .create_link(root, "long link", &long, symlink, &times)
        .unwrap();
    assert_eq!(
        fs.metadata(short_link).unwrap().link_target.as_deref(),
        Some("New Folder/file 3")
    );
    assert_eq!(
        fs.metadata(long_link).unwrap().link_target.as_deref(),
        Some(long.as_str())
    );
    assert_clean(fs, &format!("{name}: links"));

    // Extended attributes: small, remote, replaced, removed.
    let f = at(fs, "New Folder/file 2");
    let large = Data {
        len: 20_000,
        seed: 8,
    }
    .bytes();
    for (attr, value) in [
        ("user.note", &b"hello"[..]),
        ("trusted.mark", b"1"),
        ("security.label", b"xyz"),
        ("user.large", &large),
        ("user.note", b"hello again"),
    ] {
        let mut from = value;
        fs.write_xattr(f, attr, &mut from, value.len() as u64, &mut go)
            .unwrap();
        assert_eq!(
            fs.read_xattr(f, attr, 1 << 17).unwrap().as_deref(),
            Some(value),
            "{attr}"
        );
    }
    assert_eq!(fs.xattrs(f).unwrap().len(), 4);
    assert!(
        fs.write_xattr(f, "plain", &mut std::io::empty(), 0, &mut go)
            .is_err()
    );
    assert_clean(fs, &format!("{name}: attributes"));
    fs.remove_xattr(f, "user.large").unwrap();
    assert!(matches!(
        fs.remove_xattr(f, "user.large"),
        Err(Error::NoSuchStream { .. })
    ));
    assert_eq!(fs.read_xattr(f, "user.large", 10).unwrap(), None);

    // Mode, owner, dates.
    fs.set_mode(f, 0o100_4751).unwrap();
    assert_eq!(fs.metadata(f).unwrap().owner.unwrap().mode, 0o104_751);
    fs.set_owner(f, 1234, 5678).unwrap();
    let o = fs.metadata(f).unwrap().owner.unwrap();
    assert_eq!((o.user, o.group, o.mode), (1234, 5678, 0o100_751));
    let when = Timestamp::from_unix_nanos(OLD * 1_000_000_000);
    fs.set_times(
        f,
        &SetTimes {
            modified: Some(when),
            accessed: Some(when),
            created: Some(when),
            changed: None,
        },
    )
    .unwrap();
    let m = fs.metadata(f).unwrap();
    assert_eq!((m.modified, m.created), (Some(when), Some(when)));
    // A copy's facts go in with the file.
    let spec = NewFile {
        len: 10,
        unix: Some(UnixMeta {
            mode: 0o100_600,
            uid: 42,
            gid: 43,
        }),
        times: NewTimes {
            created: Some(when),
            modified: Some(when),
        },
        ..NewFile::default()
    };
    let data = Data { len: 10, seed: 77 };
    let copied = fs
        .create_file_with(root, "copied", &mut data.reader(), &spec, &mut go)
        .unwrap();
    let m = fs.metadata(copied).unwrap();
    let o = m.owner.unwrap();
    assert_eq!((o.user, o.group, o.mode), (42, 43, 0o100_600));
    assert_eq!(m.modified, Some(when));
    assert_clean(fs, &format!("{name}: metadata"));

    // Gone again, all of it.
    assert!(matches!(fs.remove(folder), Err(Error::NotEmpty)));
    for i in 0..sizes.len() {
        fs.remove(at(fs, &format!("New Folder/file {i}"))).unwrap();
    }
    for path in [
        "second name",
        "short link",
        "long link",
        "copied",
        "outer",
        "New Folder",
    ] {
        fs.remove(at(fs, path)).unwrap();
    }
    assert!(matches!(fs.remove(folder), Err(Error::NotFound { .. })));
    assert_clean(fs, &format!("{name}: removed"));
    let after = fs.info().free_bytes.unwrap();
    // All but what the folder trees and a new inode chunk keep.
    assert!(
        before.saturating_sub(after) < 1 << 20,
        "{name}: {before} then {after}"
    );
}

#[test]
fn every_operation_reads_back_and_passes_the_check() {
    for name in FIXTURES {
        let target = volume(name);
        let fs = open(target.clone());
        assert_clean(&fs, &format!("{name}: as made"));
        let start = pictured(&fs);
        everything(&fs, name);
        assert_eq!(pictured(&fs), start, "{name}");
        let kept = Data { len: 9000, seed: 4 };
        create(&fs, fs.root(), "kept", kept).unwrap();
        let identity = fs.identity().unwrap();
        fs.rename(at(&fs, "kept"), fs.root(), "kept 2").unwrap();
        assert_ne!(fs.identity().unwrap(), identity, "{name}: identity");
        let full = pictured(&fs);
        fs.close().unwrap();
        assert!(matches!(
            create(&fs, fs.root(), "late", kept),
            Err(Error::ReadOnly { .. })
        ));
        // A fresh reader sees the same, and so does a second writable mount.
        let reader = crate::mount(target.clone()).unwrap();
        assert_eq!(read(&reader, at(&reader, "kept 2")), kept.bytes());
        let again = open(target.clone());
        assert_eq!(pictured(&again), full, "{name}: mounted again");
        // An item known by its node id alone: its parent pointer says where
        // it is, where the volume has them.
        let node = at(&again, "kept 2");
        let fresh = open(target.copy());
        match fresh.rename(node, fresh.root(), "kept 3") {
            Ok(()) => assert_clean(&fresh, name),
            Err(Error::Unsupported(_)) => {}
            Err(e) => panic!("{name}: {e}"),
        }
    }
}

#[test]
fn one_name_of_a_linked_file_is_renamed_whichever_was_listed_last() {
    for name in FIXTURES {
        let fs = open(volume(name));
        let root = fs.root();
        let a = fs.create_dir(root, "a", &NewTimes::default()).unwrap();
        let data = Data { len: 3000, seed: 5 };
        let f = create(&fs, a, "first", data).unwrap();
        fs.link(f, root, "second").unwrap();
        for (dir, old, other_dir, other) in
            [(a, "first", root, "second"), (root, "second", a, "first")]
        {
            // The other name is the one seen last, under the same node.
            assert_eq!(fs.lookup(dir, old).unwrap(), Some(f), "{name}");
            assert_eq!(fs.lookup(other_dir, other).unwrap(), Some(f), "{name}");
            let new = format!("{old} renamed");
            fs.rename_name(dir, old, dir, &new).unwrap();
            assert_eq!(fs.lookup(dir, old).unwrap(), None, "{name}: {old}");
            assert_eq!(fs.lookup(dir, &new).unwrap(), Some(f), "{name}");
            assert_eq!(fs.lookup(other_dir, other).unwrap(), Some(f), "{name}");
            assert_clean(&fs, &format!("{name}: {old} renamed"));
            fs.rename_name(dir, &new, dir, old).unwrap();
        }
        assert!(matches!(
            fs.rename_name(a, "first", root, "second"),
            Err(Error::AlreadyExists { .. })
        ));
        assert!(matches!(
            fs.rename_name(a, "missing", root, "x"),
            Err(Error::NotFound { .. })
        ));
        fs.rename_name(root, "a", root, "moved").unwrap();
        assert_eq!(read(&fs, at(&fs, "moved/first")), data.bytes(), "{name}");
        assert_clean(&fs, &format!("{name}: after"));
    }
}

/// Runs `step` on a writable mount of `device` and closes it.
fn run(device: Arc<dyn BlockTarget>, step: &dyn Fn(&XfsWrite) -> Result<()>) -> Result<()> {
    let fs = mount_writable(device, WriteOptions::default())?;
    let r = step(&fs);
    let _ = fs.close();
    r
}

/// What is wrong with the volume `medium` was left as, after the replay a
/// writable mount does.
fn judge(
    medium: &Arc<Overlay>,
    allowed: &dyn Fn(&XfsWrite) -> std::result::Result<(), String>,
) -> std::result::Result<(), String> {
    let copy = medium.copy();
    let fs =
        mount_writable(copy.clone(), WriteOptions::default()).map_err(|e| format!("mount: {e}"))?;
    let report = fs.check().map_err(|e| format!("check: {e}"))?;
    if !report.is_clean() {
        return Err(format!("check: {:?}", report.problems));
    }
    allowed(&fs)?;
    // The replay leaves a log with nothing to do.
    let mut space = super::space::Space::open(copy).map_err(|e| format!("open: {e}"))?;
    match space.recover() {
        Ok(false) => Ok(()),
        other => Err(format!("the log after the replay: {other:?}")),
    }
}

/// Cuts `step` at every sampled write in every mode: the volume must come out
/// clean, as before or as after.
fn prove(label: &str, base: &Arc<Overlay>, step: &dyn Fn(&XfsWrite) -> Result<()>) {
    let before = pictured(&open(base.copy()));
    let whole = base.copy();
    let counting = Arc::new(CutDevice::counting(whole.clone()));
    run(counting.clone(), step).unwrap_or_else(|e| panic!("{label}: {e}"));
    let writes = counting.writes();
    let after = pictured(&open(whole.copy()));
    assert_clean(&open(whole.copy()), label);
    let mut seen_after = false;
    let mut failures = Vec::new();
    for point in cut_points(writes) {
        for mode in MODES {
            let medium = base.copy();
            let device = Arc::new(CutDevice::new(medium.clone(), point, mode));
            if catch_unwind(AssertUnwindSafe(|| run(device, step))).is_err() {
                failures.push(format!("{point} {mode:?}: a panic"));
                continue;
            }
            let found = std::cell::Cell::new(false);
            let verdict = judge(&medium, &|fs| {
                let now = pictured(fs);
                if now == after {
                    found.set(true);
                    Ok(())
                } else if now == before {
                    Ok(())
                } else {
                    Err(format!("neither before nor after: {now:#?}"))
                }
            });
            seen_after |= found.get() && point < writes;
            if let Err(e) = verdict {
                failures.push(format!("{point} of {writes} {mode:?}: {e}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{label}: {} cuts failed:\n{}",
        failures.len(),
        failures
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    // Some cut falls after the commit and before the end: replay did it.
    assert!(
        seen_after || before == after,
        "{label}: no replay was needed"
    );
}

/// Takes everything below `dir` away.
fn empty_out(fs: &XfsWrite, dir: NodeId) {
    for (name, node, kind) in listing(fs, dir) {
        if kind == NodeKind::Directory {
            empty_out(fs, node);
        }
        fs.remove_name(dir, &name).unwrap();
    }
}

/// Fixture `which` with nothing in it: the standard operations name their
/// files freely.
fn blank(which: &str) -> Arc<Overlay> {
    let base = volume(which);
    run(base.clone(), &|fs| {
        empty_out(fs, fs.root());
        assert_clean(fs, "emptied");
        Ok(())
    })
    .unwrap();
    base
}

/// The volume `base` with `setup` done, closed.
fn prepared(base: Arc<Overlay>, setup: &dyn Fn(&XfsWrite) -> Result<()>) -> Arc<Overlay> {
    run(base.clone(), setup).expect("setup");
    base
}

fn standard_cuts(name: &str, op: &Op) {
    let base = prepared(blank(name), &|fs| op.prepare(fs));
    // The uncut run gives exactly the files asked for.
    let fs = open(base.copy());
    op.run(&fs).unwrap();
    let wrong = ops::verify(&fs, &op.after(), true, &[]);
    assert!(wrong.is_empty(), "{name} {}: {wrong:?}", op.name);
    prove(&format!("{name} {}", op.name), &base, &|fs| op.run(fs));
}

#[test]
fn the_standard_operations_survive_a_cut_anywhere() {
    for name in &FIXTURES[..3] {
        for op in ops::standard(BLOCK).into_iter().filter(|o| !o.heavy) {
            standard_cuts(name, &op);
        }
    }
}

type Step = Box<dyn Fn(&XfsWrite) -> Result<()>>;

#[test]
fn the_xfs_operations_survive_a_cut_anywhere() {
    let data = Data { len: 9000, seed: 5 };
    let times = NewTimes::default();
    for name in &FIXTURES[..2] {
        let base = prepared(volume(name), &|fs| {
            let d = fs.create_dir(fs.root(), "d", &times)?;
            let f = create(fs, d, "f", data)?;
            fs.write_xattr(f, "user.kept", &mut &b"v"[..], 1, &mut go)?;
            fs.link(f, fs.root(), "other name")?;
            Ok(())
        });
        let large = vec![7u8; 30_000];
        let long = "y".repeat(900);
        let cases: Vec<(&str, Step)> = vec![
            (
                "link",
                Box::new(|fs| fs.link(at(fs, "d/f"), fs.root(), "third")),
            ),
            (
                "remove-one-name",
                Box::new(|fs| fs.remove_name(fs.root(), "other name")),
            ),
            (
                "symlink",
                Box::new(move |fs| {
                    let kind = LinkKind::Symlink { directory: false };
                    fs.create_link(at(fs, "d"), "s", &long, kind, &NewTimes::default())
                        .map(drop)
                }),
            ),
            (
                "remote-attribute",
                Box::new(move |fs| {
                    let mut value: &[u8] = &large;
                    fs.write_xattr(
                        at(fs, "d/f"),
                        "user.large",
                        &mut value,
                        large.len() as u64,
                        &mut go,
                    )
                }),
            ),
            (
                "remove-attribute",
                Box::new(|fs| fs.remove_xattr(at(fs, "d/f"), "user.kept")),
            ),
            ("mode", Box::new(|fs| fs.set_mode(at(fs, "d/f"), 0o600))),
            ("owner", Box::new(|fs| fs.set_owner(at(fs, "d/f"), 7, 8))),
            (
                "times",
                Box::new(|fs| {
                    let when = Timestamp::from_unix_nanos(OLD * 1_000_000_000);
                    fs.set_times(
                        at(fs, "d/f"),
                        &SetTimes {
                            modified: Some(when),
                            ..SetTimes::default()
                        },
                    )
                }),
            ),
            (
                "move-folder",
                Box::new(|fs| fs.rename(at(fs, "d"), fs.root(), "e")),
            ),
        ];
        for (what, step) in &cases {
            prove(&format!("{name} {what}"), &base, step.as_ref());
        }
    }
}

/// `create-large` and a folder of many files, which grows through every form.
/// Run: `cargo test --release --lib heavy_ -- --ignored --nocapture`.
#[test]
#[ignore = "minutes of work: run in release"]
#[allow(clippy::print_stdout)]
fn heavy_operations_survive_a_cut_anywhere() {
    for name in &FIXTURES[..3] {
        let large = ops::standard(BLOCK)
            .into_iter()
            .find(|o| o.name == "create-large")
            .unwrap();
        let from = std::time::Instant::now();
        standard_cuts(name, &large);
        println!("{name} create-large: {:?}", from.elapsed());
        // The folder: each cut leaves a whole number of the creations.
        let many = ops::many_files(1500);
        let base = prepared(blank(name), &|fs| many.prepare(fs));
        let whole = base.copy();
        let counting = Arc::new(CutDevice::counting(whole.clone()));
        run(counting.clone(), &|fs| many.run(fs)).unwrap();
        let writes = counting.writes();
        let fs = open(whole);
        let wrong = ops::verify(&fs, &many.after(), true, &[]);
        assert!(wrong.is_empty(), "{name}: {wrong:?}");
        assert_clean(&fs, "many files");
        let from = std::time::Instant::now();
        for point in cut_points(writes) {
            let mode = MODES[(point % 3) as usize];
            let medium = base.copy();
            let device = Arc::new(CutDevice::new(medium.clone(), point, mode));
            let _ = run(device, &|fs| many.run(fs));
            judge(&medium, &|fs| {
                let n = match ops::find(fs, "many") {
                    Ok(folder) => listing(fs, folder).len() + 1,
                    Err(_) => 0,
                };
                let mut part = many.clone();
                part.steps.truncate(n);
                let wrong = ops::verify(fs, &part.after(), true, &[]);
                if wrong.is_empty() {
                    Ok(())
                } else {
                    Err(format!("{:?}", wrong.iter().take(4).collect::<Vec<_>>()))
                }
            })
            .unwrap_or_else(|e| panic!("{name} many-files cut {point} of {writes} {mode:?}: {e}"));
        }
        println!(
            "{name} many-files: {writes} writes, cuts in {:?}",
            from.elapsed()
        );
    }
}

/// The log used up and started again at its front, cut at every write of the
/// operation that wraps it.
#[test]
#[ignore = "thousands of operations: run in release"]
#[allow(clippy::print_stdout)]
fn heavy_the_log_wraps_and_survives_cuts_there() {
    for name in [FIXTURES[0], FIXTURES[2]] {
        let base = volume(name);
        let fs = open(base.clone());
        let data = Data { len: 100, seed: 1 };
        let mut count = 0u32;
        // Twice round, so that a wrap over an older cycle is covered too.
        for round in 0..2 {
            let (cycle, _, _) = fs.log_position();
            let mut snapshot;
            loop {
                let (_, head, size) = fs.log_position();
                // Near the end, keep the volume as it was before each turn.
                snapshot = (size - head < 200).then(|| base.copy());
                let f = create(&fs, fs.root(), "turn", data).unwrap();
                if fs.log_position().0 > cycle {
                    break;
                }
                fs.remove(f).unwrap();
                if fs.log_position().0 > cycle {
                    snapshot = None;
                    break;
                }
                count += 1;
            }
            println!("{name} round {round}: now {:?}", fs.log_position());
            assert_clean(&fs, "after the wrap");
            if let Some(snapshot) = snapshot {
                prove(&format!("{name} wrap {round}"), &snapshot, &|fs| {
                    create(fs, fs.root(), "turn", data).map(drop)
                });
                println!("{name} round {round}: the wrapping create survives every cut");
            }
            if let Some(f) = fs.lookup(fs.root(), "turn").unwrap() {
                fs.remove(f).unwrap();
            }
        }
        println!("{name}: {count} files made and removed");
    }
}

#[test]
fn hostile_volumes_are_refused_without_panicking() {
    // A byte changed in the log either mounts or fails, and a mounted
    // volume's check never panics.
    let base = prepared(volume("w_default"), &|fs| {
        create(fs, fs.root(), "f", Data { len: 5000, seed: 2 }).map(drop)
    });
    // A log left dirty, so that the replay reads it.
    let step: &dyn Fn(&XfsWrite) -> Result<()> =
        &|fs| create(fs, fs.root(), "g", Data { len: 10, seed: 3 }).map(drop);
    let counting = Arc::new(CutDevice::counting(base.copy()));
    run(counting.clone(), step).unwrap();
    let dirty = base.copy();
    // Everything up to and into the blocks written in place, not the
    // unmount record.
    let device = Arc::new(CutDevice::new(
        dirty.clone(),
        counting.writes() - 1,
        CutMode::Fail,
    ));
    let _ = run(device, step);
    let space = super::space::Space::open(dirty.copy()).unwrap();
    let (start, len) = (space.geo.log_start, space.geo.log_bb * 512);
    let changed: Vec<u64> = dirty
        .changed_since(&base)
        .into_iter()
        .filter(|&at| at >= start && at < start + len)
        .collect();
    assert!(!changed.is_empty());
    let mut tried = 0;
    for (i, &sector) in changed.iter().enumerate() {
        for step in [0u64, 12, 33, 40, 46, 300, 321] {
            let medium = dirty.copy();
            let mut piece = [0u8; 512];
            medium.read_at(sector, &mut piece).unwrap();
            let at = usize::try_from((step + i as u64) % 512).unwrap();
            piece[at] ^= 0xFF;
            medium.write_at(sector, &piece).unwrap();
            if let Ok(fs) = mount_writable(medium, WriteOptions::default()) {
                let _ = fs.check();
            }
            tried += 1;
        }
    }
    assert!(tried > 20);
    // Nodes and names that cannot be.
    let fs = open(base);
    let f = at(&fs, "f");
    assert!(fs.metadata(NodeId(u64::MAX)).is_err());
    assert!(matches!(
        fs.remove(NodeId(u64::MAX)),
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        fs.set_mode(NodeId(f.0 + 40), 0),
        Err(Error::NotFound { .. })
    ));
    assert!(
        fs.write_xattr(f, "user.", &mut std::io::empty(), 0, &mut go)
            .is_err()
    );
    let mut huge: Box<dyn Read> = Box::new(std::io::repeat(1));
    assert!(
        fs.write_xattr(f, "user.huge", &mut huge, 1 << 30, &mut go)
            .is_err()
    );
    assert_clean(&fs, "after refusals");
}

/// The trait's rule: a value longer than `max` is refused. It was cut to
/// `max`, so a copy could write the shortened value and report success.
#[test]
fn a_value_longer_than_asked_for_is_refused_by_the_writable_mount() {
    let image = Overlay::new(fixture("w_default"));
    let fs = mount_writable(image, WriteOptions::default()).unwrap();
    let writer = fs.writer().unwrap();
    let file = writer
        .create_file(
            fs.root(),
            "f",
            &mut std::io::empty(),
            0,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .unwrap();
    for len in [10u64, 6000] {
        writer
            .write_xattr(file, "user.v", &mut std::io::repeat(7), len, &mut |_| {
                ControlFlow::Continue(())
            })
            .unwrap();
        let got = fs.read_xattr(file, "user.v", 4);
        assert!(matches!(got, Err(Error::Unsupported(_))), "{len}: {got:?}");
        assert_eq!(
            fs.read_xattr(file, "user.v", len as usize).unwrap(),
            Some(vec![7; len as usize])
        );
    }
}

/// An ACL in the form programs see: (tag, permission, id).
fn posix_acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

const NONE: u32 = u32::MAX;
const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";

/// Owner rw, user 1000 rwx, group r, mask rx, others nothing.
fn named_acl() -> Vec<u8> {
    posix_acl(&[
        (0x01, 6, NONE),
        (0x02, 7, 1000),
        (0x04, 4, NONE),
        (0x10, 5, NONE),
        (0x20, 0, NONE),
    ])
}

fn put(fs: &XfsWrite, node: NodeId, name: &str, value: &[u8]) -> Result<()> {
    fs.write_xattr(node, name, &mut &value[..], value.len() as u64, &mut go)
}

fn mode_of(fs: &XfsWrite, node: NodeId) -> u16 {
    fs.metadata(node).unwrap().owner.unwrap().mode & 0o7777
}

fn child(fs: &XfsWrite, name: &str) -> NodeId {
    fs.lookup(fs.root(), name).unwrap().unwrap()
}

/// The writable mount shows the kernel's ACLs as the reader does, under the
/// Linux names, never under XFS's own, which it also refuses to write.
#[test]
fn the_writable_mount_shows_kernel_acls_under_their_linux_names() {
    let image = Overlay::new(crate::test_image::load_packed(include_bytes!(
        "../fixtures/x_attr5.pack.zst"
    )));
    let fs = open(image.clone());
    let file = child(&fs, "acl.txt");
    let names: Vec<_> = fs.xattrs(file).unwrap();
    assert_eq!(
        names.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
        [ACCESS]
    );
    let read = crate::mount(image.clone()).unwrap();
    let value = fs.read_xattr(file, ACCESS, 1 << 16).unwrap().unwrap();
    assert_eq!(value.len() as u64, names[0].size);
    assert_eq!(Some(value), read.read_xattr(file, ACCESS, 1 << 16).unwrap());
    for name in ["trusted.SGI_ACL_FILE", "trusted.SGI_ACL_DEFAULT"] {
        assert_eq!(fs.read_xattr(file, name, 1 << 16).unwrap(), None);
        assert!(
            matches!(put(&fs, file, name, b"xxxx"), Err(Error::Unsupported(_))),
            "{name}"
        );
        assert!(fs.remove_xattr(file, name).is_err(), "{name}");
    }
}

#[test]
fn an_access_list_and_the_mode_stay_in_step() {
    let image = Overlay::new(fixture("w_default"));
    let fs = open(image.clone());
    let times = NewTimes::default();
    let file = fs
        .create_file(fs.root(), "f", &mut std::io::empty(), 0, &times, &mut go)
        .unwrap();
    let dir = fs.create_dir(fs.root(), "d", &times).unwrap();
    fs.set_mode(file, 0o4755).unwrap();
    put(&fs, file, ACCESS, &named_acl()).unwrap();
    // Owner and others from their entries, the group bits from the mask; the
    // set-id bit stays.
    assert_eq!(mode_of(&fs, file), 0o4650);
    assert_eq!(
        fs.read_xattr(file, ACCESS, 1 << 16).unwrap(),
        Some(named_acl())
    );
    fs.set_mode(file, 0o741).unwrap();
    assert_eq!(mode_of(&fs, file), 0o741);
    assert_eq!(
        fs.read_xattr(file, ACCESS, 1 << 16).unwrap(),
        Some(posix_acl(&[
            (0x01, 7, NONE),
            (0x02, 7, 1000),
            (0x04, 4, NONE),
            (0x10, 4, NONE),
            (0x20, 1, NONE),
        ]))
    );
    // A list that says no more than the mode is not kept, as on Linux.
    let minimal = posix_acl(&[(0x01, 6, NONE), (0x04, 0, NONE), (0x20, 4, NONE)]);
    put(&fs, file, ACCESS, &minimal).unwrap();
    assert_eq!(mode_of(&fs, file), 0o604);
    assert_eq!(fs.read_xattr(file, ACCESS, 1 << 16).unwrap(), None);
    // A default list is a folder's, kept even when minimal, and leaves the
    // mode alone.
    let before = mode_of(&fs, dir);
    put(&fs, dir, DEFAULT, &minimal).unwrap();
    assert_eq!(mode_of(&fs, dir), before);
    assert_eq!(
        fs.read_xattr(dir, DEFAULT, 1 << 16).unwrap(),
        Some(minimal.clone())
    );
    fs.remove_xattr(dir, DEFAULT).unwrap();
    assert_eq!(fs.read_xattr(dir, DEFAULT, 1 << 16).unwrap(), None);

    let link = fs
        .create_link(
            fs.root(),
            "l",
            "f",
            LinkKind::Symlink { directory: false },
            &times,
        )
        .unwrap();
    assert!(put(&fs, link, ACCESS, &named_acl()).is_err());
    assert!(put(&fs, file, DEFAULT, &named_acl()).is_err());
    let no_mask = posix_acl(&[
        (0x01, 6, NONE),
        (0x02, 7, 1000),
        (0x04, 4, NONE),
        (0x20, 0, NONE),
    ]);
    let mut cut = named_acl();
    cut.pop();
    for bad in [
        &b"not an acl"[..],
        &no_mask,
        &cut,
        &posix_acl(&[(0x01, 8, NONE), (0x04, 0, NONE), (0x20, 0, NONE)]),
        &posix_acl(&[(0x04, 0, NONE), (0x01, 6, NONE), (0x20, 0, NONE)]),
    ] {
        assert!(put(&fs, file, ACCESS, bad).is_err(), "{bad:?}");
    }
    assert_eq!(mode_of(&fs, file), 0o604);
    assert_clean(&fs, "acls");
}

/// A cut at every write of setting a list, and of a `chmod` over it, leaves
/// the mode and the list both old or both new.
#[test]
fn cuts_leave_the_access_list_and_the_mode_together() {
    let base = Overlay::new(fixture("w_default"));
    {
        let fs = open(base.clone());
        fs.create_file(
            fs.root(),
            "f",
            &mut std::io::empty(),
            0,
            &NewTimes::default(),
            &mut go,
        )
        .unwrap();
        fs.close().unwrap();
    }
    prove("set an access list", &base, &|fs| {
        put(fs, child(fs, "f"), ACCESS, &named_acl())
    });
    {
        let fs = open(base.clone());
        put(&fs, child(&fs, "f"), ACCESS, &named_acl()).unwrap();
        fs.close().unwrap();
    }
    prove("chmod over an access list", &base, &|fs| {
        fs.set_mode(child(fs, "f"), 0o741)
    });
}

/// A new file and folder take their folder's default list, cut to the mode
/// they are made with; a symbolic link takes nothing.
#[test]
fn new_items_inherit_the_default_list() {
    let fs = open(Overlay::new(fixture("w_default")));
    let times = NewTimes::default();
    let dir = fs.create_dir(fs.root(), "d", &times).unwrap();
    put(&fs, dir, DEFAULT, &named_acl()).unwrap();
    let empty = |parent, name: &str| {
        fs.create_file(parent, name, &mut std::io::empty(), 0, &times, &mut go)
            .unwrap()
    };
    // Asked with 0666: the mask and others lose what the mode does not ask.
    let file = empty(dir, "f");
    assert_eq!(mode_of(&fs, file), 0o640);
    let taken = |mask: u16| {
        posix_acl(&[
            (0x01, 6, NONE),
            (0x02, 7, 1000),
            (0x04, 4, NONE),
            (0x10, mask, NONE),
            (0x20, 0, NONE),
        ])
    };
    let read = |node, name| fs.read_xattr(node, name, 1 << 16).unwrap();
    assert_eq!(read(file, ACCESS), Some(taken(4)));
    assert_eq!(read(file, DEFAULT), None);
    // A folder also passes the list on, as it is.
    let sub = fs.create_dir(dir, "sub", &times).unwrap();
    assert_eq!(mode_of(&fs, sub), 0o650);
    assert_eq!(read(sub, ACCESS), Some(taken(5)));
    assert_eq!(read(sub, DEFAULT), Some(named_acl()));
    assert_eq!(read(empty(sub, "deep"), ACCESS), Some(taken(4)));
    let link = fs
        .create_link(
            dir,
            "l",
            "f",
            LinkKind::Symlink { directory: false },
            &times,
        )
        .unwrap();
    assert_eq!(mode_of(&fs, link), 0o777);
    assert_eq!(read(link, ACCESS), None);
    // A list that says no more than a mode leaves no list behind.
    let minimal = posix_acl(&[(0x01, 7, NONE), (0x04, 0, NONE), (0x20, 5, NONE)]);
    put(&fs, dir, DEFAULT, &minimal).unwrap();
    let plain = empty(dir, "g");
    assert_eq!(mode_of(&fs, plain), 0o604);
    assert_eq!(read(plain, ACCESS), None);
    // With no mode named the umasked 0644 and 0755 do not count: a list that
    // lets the group write keeps it.
    let open_list = posix_acl(&[
        (0x01, 7, NONE),
        (0x02, 7, 1000),
        (0x04, 4, NONE),
        (0x10, 7, NONE),
        (0x20, 0, NONE),
    ]);
    put(&fs, dir, DEFAULT, &open_list).unwrap();
    assert_eq!(mode_of(&fs, empty(dir, "h")), 0o660);
    let folder = fs.create_dir(dir, "h.d", &times).unwrap();
    assert_eq!(mode_of(&fs, folder), 0o770);
    assert_clean(&fs, "inherited lists");
}

/// A cut at every write of making a folder under a default list leaves no
/// folder, or one with its lists and mode.
#[test]
fn cuts_leave_a_new_item_with_its_lists_or_not_at_all() {
    let base = Overlay::new(fixture("w_default"));
    {
        let fs = open(base.clone());
        let dir = fs.create_dir(fs.root(), "d", &NewTimes::default()).unwrap();
        put(&fs, dir, DEFAULT, &named_acl()).unwrap();
        fs.close().unwrap();
    }
    prove("make a folder under a default list", &base, &|fs| {
        fs.create_dir(child(fs, "d"), "new", &NewTimes::default())
            .map(drop)
    });
}

/// Under two folders with default lists on the image named by
/// `XFS_DEFAULT_ACL_IMAGE`, makes `ours` with the modes `touch` and `mkdir`
/// ask for, for the kernel to make `theirs` beside them.
#[test]
#[ignore = "writes the image named by XFS_DEFAULT_ACL_IMAGE"]
fn inherited_lists_on_an_image() {
    let path = std::env::var("XFS_DEFAULT_ACL_IMAGE").expect("XFS_DEFAULT_ACL_IMAGE");
    let target: Arc<dyn BlockTarget> = Arc::new(
        atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).expect("the image"),
    );
    let fs = open(target);
    let minimal = posix_acl(&[(0x01, 7, NONE), (0x04, 0, NONE), (0x20, 5, NONE)]);
    for (folder, list) in [("d", named_acl()), ("m", minimal)] {
        let dir = fs
            .create_dir(fs.root(), folder, &NewTimes::default())
            .unwrap();
        put(&fs, dir, DEFAULT, &list).unwrap();
        let spec = atlas_fs_core::fs::NewFile {
            unix: Some(atlas_fs_core::fs::UnixMeta {
                mode: 0o666,
                uid: 0,
                gid: 0,
            }),
            ..Default::default()
        };
        fs.create_file_with(dir, "ours", &mut std::io::empty(), &spec, &mut go)
            .unwrap();
        let owner = atlas_fs_core::fs::Owner {
            user: 0,
            group: 0,
            mode: 0o777,
        };
        fs.create_dir_as(dir, "ours.d", &NewTimes::default(), owner)
            .unwrap();
    }
    assert_clean(&fs, "inherited lists on an image");
    fs.close().unwrap();
}

/// Writes ACLs into the image named by `XFS_ACL_IMAGE` (a copy of `x_attr5`),
/// for `getfacl`, the kernel and `xfs_repair -n` to judge.
#[test]
#[ignore = "writes the image named by XFS_ACL_IMAGE"]
fn acls_on_an_image() {
    let path = std::env::var("XFS_ACL_IMAGE").expect("XFS_ACL_IMAGE");
    let target: Arc<dyn BlockTarget> = Arc::new(
        atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).expect("the image"),
    );
    let fs = open(target);
    let times = NewTimes::default();
    let file = fs
        .create_file(fs.root(), "ours", &mut std::io::empty(), 0, &times, &mut go)
        .unwrap();
    put(&fs, file, ACCESS, &named_acl()).unwrap();
    let dir = fs.create_dir(fs.root(), "ours.d", &times).unwrap();
    put(&fs, dir, DEFAULT, &named_acl()).unwrap();
    let kernels = child(&fs, "acl.txt");
    fs.set_mode(kernels, 0o600).unwrap();
    assert_clean(&fs, "acls on an image");
    fs.close().unwrap();
}

/// A volume whose UUID was changed after mkfs keeps its old UUID in every
/// block: what the writer adds carries it too, and the reader takes it back.
#[test]
fn a_volume_with_a_changed_uuid_is_written_with_its_meta_uuid() {
    let image = Overlay::new(crate::test_image::load_packed(include_bytes!(
        "../fixtures/x_uuid5.pack.zst"
    )));
    let fs = open(image.clone());
    let times = NewTimes::default();
    let dir = fs.create_dir(fs.root(), "added", &times).unwrap();
    let file = create(
        &fs,
        dir,
        "f",
        Data {
            len: 70_000,
            seed: 4,
        },
    )
    .unwrap();
    put(&fs, file, "user.big", &[7u8; 9000]).unwrap();
    put(&fs, file, ACCESS, &named_acl()).unwrap();
    assert!(fs.check().unwrap().is_clean());
    fs.close().unwrap();
    let read = crate::mount(image).unwrap();
    let found = read.lookup(read.lookup(read.root(), "added").unwrap().unwrap(), "f");
    let found = found.unwrap().unwrap();
    assert_eq!(
        read.read_xattr(found, "user.big", 1 << 16)
            .unwrap()
            .unwrap()
            .len(),
        9000
    );
    assert_eq!(
        read.read_xattr(found, ACCESS, 1 << 16).unwrap(),
        Some(named_acl())
    );
}

/// A list that outgrows one leaf block goes into leaves under a root node,
/// grows, and comes back to one leaf and to the inode; every cut of a change
/// to such a list leaves the list before it or after it.
#[test]
fn an_attribute_list_grows_into_the_node_form_and_back() {
    let image = Overlay::new(fixture("w_default"));
    let fs = open(image.clone());
    let file = create(&fs, fs.root(), "many", Data { len: 1, seed: 1 }).unwrap();
    let large = vec![7u8; 9000];
    put(&fs, file, "user.large", &large).unwrap();
    let small = |i: usize| vec![u8::try_from(i % 251).unwrap(); 100];
    for i in 0..300 {
        put(&fs, file, &format!("user.n{i:04}"), &small(i)).unwrap();
    }
    assert_eq!(fs.xattrs(file).unwrap().len(), 301);
    assert_clean(&fs, "grown");
    keep_repair("attr-node.img", &image);
    assert_eq!(
        fs.read_xattr(file, "user.large", 1 << 16).unwrap(),
        Some(large.clone())
    );

    let names = |t: Arc<dyn BlockTarget>| {
        let read = crate::mount(t).unwrap();
        let found = read.lookup(read.root(), "many").unwrap().unwrap();
        let mut names: Vec<String> = read
            .xattrs(found)
            .unwrap()
            .into_iter()
            .map(|x| x.name)
            .collect();
        names.sort();
        for n in &names {
            assert!(read.read_xattr(found, n, 1 << 16).unwrap().is_some(), "{n}");
        }
        names
    };
    fs.close().unwrap();
    let before = names(image.clone());
    // A change in the middle of the hash order rewrites several leaves.
    let after_image = image.copy();
    let changed = open(after_image.clone());
    put(&changed, file, "user.n0150", &[9u8; 2000]).unwrap();
    put(&changed, file, "user.added", &[1u8; 3000]).unwrap();
    assert_clean(&changed, "changed");
    assert_eq!(
        changed.read_xattr(file, "user.n0150", 1 << 16).unwrap(),
        Some(vec![9u8; 2000])
    );
    changed.close().unwrap();
    assert_eq!(names(after_image).len(), before.len() + 1);
    let mut with_added = before.clone();
    with_added.push("user.added".into());
    with_added.sort();
    let counting = Arc::new(CutDevice::counting(image.copy()));
    put(&open(counting.clone()), file, "user.added", &[1u8; 3000]).unwrap();
    for mode in MODES {
        for cut in cut_points(counting.writes()) {
            let base = image.copy();
            let device = Arc::new(CutDevice::new(base.clone(), cut, mode));
            let Ok(fs) = mount_writable(device.clone(), WriteOptions::default()) else {
                continue;
            };
            let done = put(&fs, file, "user.added", &[1u8; 3000]);
            drop(fs);
            let again = open(base.clone());
            assert_clean(&again, &format!("{mode:?} at {cut}"));
            again.close().unwrap();
            let got = names(base);
            assert!(
                got == before || got == with_added,
                "{mode:?} at {cut}: {} names, {done:?}",
                got.len()
            );
        }
    }

    // Back down: one leaf, then the inode.
    let fs = open(image.clone());
    let gone: Vec<String> = before
        .iter()
        .filter(|n| n.starts_with("user.n"))
        .cloned()
        .collect();
    for (i, name) in gone.iter().enumerate() {
        fs.remove_xattr(file, name).unwrap();
        if i == 150 || i + 5 == gone.len() {
            assert_clean(&fs, "shrinking");
        }
    }
    assert_eq!(fs.xattrs(file).unwrap().len(), 1);
    assert_eq!(
        fs.read_xattr(file, "user.large", 1 << 16).unwrap(),
        Some(large)
    );
    fs.remove(file).unwrap();
    assert_clean(&fs, "after removing the file");
}

/// Two levels of nodes over the leaves: one entry fills each leaf, and names in
/// hash order change the last leaf only.
#[test]
fn an_attribute_tree_with_two_node_levels() {
    let image = Overlay::new(fixture("w_default"));
    let fs = open(image.clone());
    let file = create(&fs, fs.root(), "deeper", Data { len: 1, seed: 1 }).unwrap();
    let mut names: Vec<String> = (0..520).map(|i| format!("v{i:04}")).collect();
    names.sort_by_key(|n| super::hash::name_hash(n.as_bytes()));
    for (i, name) in names.iter().enumerate() {
        put(
            &fs,
            file,
            &format!("user.{name}"),
            &[u8::try_from(i % 251).unwrap(); 2500],
        )
        .unwrap();
    }
    assert_clean(&fs, "two levels");
    keep_repair("attr-deep.img", &image);
    assert_eq!(fs.xattrs(file).unwrap().len(), 520);
    fs.close().unwrap();
    let read = crate::mount(image.clone()).unwrap();
    let found = read.lookup(read.root(), "deeper").unwrap().unwrap();
    for (i, name) in names.iter().enumerate().step_by(97) {
        let value = read
            .read_xattr(found, &format!("user.{name}"), 1 << 16)
            .unwrap();
        assert_eq!(value, Some(vec![u8::try_from(i % 251).unwrap(); 2500]));
    }
    let fs = open(image);
    fs.remove_xattr(file, &format!("user.{}", names[100]))
        .unwrap();
    assert_clean(&fs, "after a removal");
    fs.remove(file).unwrap();
    assert_clean(&fs, "after removing the file");
}

/// Hundreds of names of one file, each with its parent pointer, through the
/// mounted writer: the image `xfs_repair` and the kernel judge.
#[test]
fn hard_links_past_one_leaf_of_parent_pointers() {
    let image = Overlay::new(fixture("w_default"));
    let fs = open(image.clone());
    let dir = fs
        .create_dir(fs.root(), "x2", &NewTimes::default())
        .unwrap();
    let file = create(&fs, dir, "f", Data { len: 1, seed: 1 }).unwrap();
    for i in 0..600 {
        fs.link(file, dir, &format!("another_name_{i}")).unwrap();
    }
    assert_eq!(fs.link_count(file), 601);
    assert_clean(&fs, "linked");
    keep_repair("attr-links.img", &image);
    fs.close().unwrap();
}

// ---- repair inside a write ----

/// A repair journal that keeps everything in memory, or refuses to.
#[derive(Debug, Default)]
struct Kept {
    refuse: bool,
    saved: Mutex<Vec<(u64, Vec<u8>)>>,
    lines: Mutex<Vec<String>>,
}

impl RepairJournal for Kept {
    fn save(&self, _volume: &str, saved: &[Saved]) -> Result<()> {
        if self.refuse {
            return Err(Error::unsupported("no room"));
        }
        let mut held = self.saved.lock().unwrap();
        held.extend(saved.iter().map(|s| (s.offset, s.bytes.clone())));
        Ok(())
    }

    fn note(&self, _volume: &str, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }
}

/// The first `len` bytes: the primary superblock's sector.
fn super_sector(medium: &Overlay) -> Vec<u8> {
    let mut head = [0u8; 512];
    medium.read_at(0, &mut head).unwrap();
    let mut sector = vec![0u8; usize::from(u16::from_be_bytes([head[102], head[103]]))];
    medium.read_at(0, &mut sector).unwrap();
    sector
}

/// A fixture whose superblock counts 100 free blocks too few, 64 inodes too
/// many and 3 free inodes too many, checksum and all.
fn stale(which: &str) -> Arc<Overlay> {
    let medium = volume(which);
    let mut sector = super_sector(&medium);
    for (at, by) in [(144, -100i64), (128, 64), (136, 3)] {
        let was = u64::from_be_bytes(sector[at..at + 8].try_into().unwrap());
        let now = was.checked_add_signed(by).unwrap();
        sector[at..at + 8].copy_from_slice(&now.to_be_bytes());
    }
    let sum = crate::crc::crc32c_zeroed(&sector, 224).unwrap();
    sector[224..228].copy_from_slice(&sum.to_le_bytes());
    medium.write_at(0, &sector).unwrap();
    medium
}

fn make_folder(device: Arc<dyn BlockTarget>, kept: Arc<Kept>) -> Result<()> {
    let fs = mount_writable(device, WriteOptions::default().with_repair(kept))?;
    fs.create_dir(fs.root(), "made", &NewTimes::default())?;
    fs.close()
}

/// With `ATLAS_XFS_REPAIR_DIR` set, keeps the images for `xfs_repair -n`.
fn keep_repair(name: &str, medium: &Overlay) {
    if let Ok(dir) = std::env::var("ATLAS_XFS_REPAIR_DIR") {
        let mut image = vec![0u8; usize::try_from(medium.len()).unwrap()];
        medium.read_at(0, &mut image).unwrap();
        std::fs::write(std::path::Path::new(&dir).join(name), image).unwrap();
    }
}

#[test]
fn stale_counts_are_saved_and_put_right_at_the_first_change() {
    for which in FIXTURES {
        let medium = stale(which);
        let old = super_sector(&medium);
        keep_repair(&format!("{which}-stale.img"), &medium);
        let kept = Arc::new(Kept::default());
        let options = WriteOptions::default().with_repair(kept.clone());
        let fs = mount_writable(medium.clone(), options).expect(which);
        // Mounting and checking repair nothing.
        assert!(!fs.check().unwrap().is_clean(), "{which}");
        assert_eq!(super_sector(&medium), old, "{which}: before a change");
        assert!(kept.saved.lock().unwrap().is_empty(), "{which}");
        for name in ["made", "another"] {
            fs.create_dir(fs.root(), name, &NewTimes::default())
                .expect(which);
        }
        assert_clean(&fs, which);
        fs.close().expect(which);
        assert_eq!(*kept.saved.lock().unwrap(), [(0, old)], "{which}");
        let lines = kept.lines.lock().unwrap();
        assert!(
            lines.len() == 1 && lines[0].ends_with("the next change written corrects them"),
            "{which}: {lines:?}"
        );
        keep_repair(&format!("{which}-repaired.img"), &medium);
    }
}

/// Right counts are not noted; a journal that cannot keep the old sector is
/// told so, and the change goes on (it writes the counts it works out).
#[test]
fn right_counts_are_left_alone_and_a_full_journal_is_told() {
    for (medium, refuse, lines) in [
        (volume("w_default"), false, 0),
        (stale("w_default"), true, 1),
    ] {
        let kept = Arc::new(Kept {
            refuse,
            ..Kept::default()
        });
        make_folder(medium.clone(), kept.clone()).expect("the change");
        assert!(kept.saved.lock().unwrap().is_empty());
        assert_eq!(kept.lines.lock().unwrap().len(), lines, "{refuse}");
        assert_clean(&open(medium), "after");
    }
}

/// A cut at any write leaves at worst the stale counts there were; once the
/// change is there, the counts are right.
#[test]
fn a_cut_during_a_repair_loses_nothing() {
    let base = stale("w_default");
    let counting = Arc::new(CutDevice::counting(base.copy()));
    make_folder(counting.clone(), Arc::default()).expect("uncut");
    for point in cut_points(counting.writes()) {
        for mode in MODES {
            let medium = base.copy();
            let device = Arc::new(CutDevice::new(medium.clone(), point, mode));
            let _ = make_folder(device, Arc::default());
            let fs = open(medium.copy());
            let made = listing(&fs, fs.root()).iter().any(|e| e.0 == "made");
            let problems = fs.check().unwrap().problems;
            let only_counts = problems.iter().all(|p| {
                p.message.contains("sb_fdblocks") || p.message.starts_with("superblock inodes")
            });
            assert!(only_counts, "{point} {mode:?}: {problems:?}");
            assert!(
                !made || problems.is_empty(),
                "{point} {mode:?}: changed but not repaired"
            );
        }
    }
}
