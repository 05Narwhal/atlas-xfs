// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Images the writer made, for the Linux kernel and `xfs_repair` to judge.
//! Each test is run by a script under the lane's testing folder; none runs on
//! its own. Beside each image a manifest lists what must be below `x2`.

use std::fmt::Write as _;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId, NodeKind, SetTimes, Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::io::file::FileTarget;
use atlas_fs_core::testkit::ops::{self, Data, Op, Step};
use atlas_fs_core::testkit::{CutDevice, CutMode};

use super::mount::{WriteOptions, XfsWrite, mount_writable};
use super::tests_mount::{at, create, fnv, go, listing, read};

fn dir_of(var: &str) -> PathBuf {
    PathBuf::from(std::env::var(var).expect(var))
}

fn names() -> Vec<String> {
    std::env::var("XFS_OUTSIDE_NAMES")
        .unwrap_or_else(|_| "default,reflink0,rmapbt0,finobt0,sect4k".into())
        .split(',')
        .map(str::to_owned)
        .collect()
}

fn file(path: &Path) -> Arc<FileTarget> {
    Arc::new(FileTarget::open(path).expect("the image"))
}

fn open(target: Arc<dyn BlockTarget>) -> XfsWrite {
    mount_writable(target, WriteOptions::default()).expect("mount writable")
}

fn assert_clean(fs: &XfsWrite, when: &str) {
    let report = fs.check().unwrap();
    assert!(report.is_clean(), "{when}: {:#?}", report.problems);
}

fn walk(fs: &XfsWrite, node: NodeId, path: &str, lines: &mut Vec<String>) {
    let m = fs.metadata(node).unwrap();
    let o = m.owner.unwrap();
    let names = fs.link_count(node);
    let perms = format!("{:o}\t{}\t{}", o.mode & 0o7777, o.user, o.group);
    match m.kind {
        NodeKind::Directory => lines.push(format!("d\t{path}\t{names}\t{perms}")),
        NodeKind::Symlink => lines.push(format!("l\t{path}\t{}", m.link_target.unwrap())),
        _ => {
            let data = read(fs, node);
            lines.push(format!(
                "f\t{path}\t{names}\t{}\t{:016x}\t{perms}",
                data.len(),
                fnv(&data)
            ));
        }
    }
    if let Some(t) = m.modified.filter(|t| t.unix_seconds() < 1_000_000_000) {
        let (sec, nanos) = (t.unix_seconds(), t.subsec_nanos());
        lines.push(format!(
            "t	{path}	{}",
            i128::from(sec) * 1_000_000_000 + i128::from(nanos)
        ));
    }
    for a in fs.xattrs(node).unwrap() {
        let v = fs.read_xattr(node, &a.name, 1 << 17).unwrap().unwrap();
        lines.push(format!(
            "x\t{path}\t{}\t{}\t{:016x}",
            a.name,
            v.len(),
            fnv(&v)
        ));
    }
    if m.kind == NodeKind::Directory {
        for (name, child, _) in listing(fs, node) {
            walk(fs, child, &format!("{path}/{name}"), lines);
        }
    }
}

/// What `x3-walk.py` must print for the folder `x2`.
fn manifest(fs: &XfsWrite) -> String {
    let mut lines = Vec::new();
    walk(fs, at(fs, "x2"), "x2", &mut lines);
    lines.sort();
    lines.iter().fold(String::new(), |mut out, l| {
        writeln!(out, "{l}").unwrap();
        out
    })
}

/// The files of the tree, as the testkit's steps and so as its model.
fn tree_op() -> Op {
    let d = |len, seed| Data { len, seed };
    let p = String::from;
    let mut steps = vec![
        Step::Folder(p("x2")),
        Step::Folder(p("x2/docs")),
        Step::Folder(p("x2/docs/deep")),
        Step::Folder(p("x2/big")),
        Step::Folder(p("x2/empty")),
        Step::Folder(p("x2/goes")),
        Step::Create(p("x2/empty file"), d(0, 1)),
        Step::Create(p("x2/one byte"), d(1, 2)),
        Step::Create(p("x2/a block less one"), d(4095, 3)),
        Step::Create(p("x2/a block"), d(4096, 4)),
        Step::Create(p("x2/a block and one"), d(4097, 5)),
        Step::Create(p("x2/docs/deep/large.bin"), d(20 << 20, 6)),
        Step::Create(p("x2/docs/\u{dc}n\u{ef}code \u{2713}.txt"), d(70_000, 7)),
        Step::Create(p("x2/grows"), d(100, 8)),
        Step::Create(p("x2/shrinks"), d(3 << 20, 9)),
        Step::Create(p("x2/moves"), d(9000, 10)),
        Step::Create(p("x2/renamed later"), d(20_000, 11)),
        Step::Overwrite(p("x2/grows"), d(5 << 20, 12)),
        Step::Overwrite(p("x2/shrinks"), d(7, 13)),
        Step::Rename(p("x2/moves"), p("x2/docs/deep/moved")),
        Step::Rename(p("x2/renamed later"), p("x2/renamed")),
        Step::Rename(p("x2/docs/deep"), p("x2/deep")),
        Step::Remove(p("x2/goes")),
    ];
    for i in 0..3000u64 {
        steps.push(Step::Create(
            format!("x2/big/a file with a long name {i:05}"),
            d(i % 3 * 40, 100 + i),
        ));
    }
    for i in (0..3000u64).step_by(3) {
        steps.push(Step::Remove(format!(
            "x2/big/a file with a long name {i:05}"
        )));
    }
    Op {
        name: "tree",
        setup: Vec::new(),
        steps,
        heavy: true,
    }
}

/// What the testkit's model has no word for: links, attributes, modes.
fn extras(fs: &XfsWrite) {
    let times = NewTimes::default();
    let x2 = at(fs, "x2");
    let extra = fs.create_dir(x2, "extra", &times).unwrap();
    let f = create(
        fs,
        extra,
        "linked",
        Data {
            len: 5000,
            seed: 31,
        },
    )
    .unwrap();
    for i in 0..60 {
        fs.link(f, extra, &format!("hard link {i}")).unwrap();
    }
    for i in (0..60).step_by(4) {
        fs.remove_name(extra, &format!("hard link {i}")).unwrap();
    }
    let symlink = LinkKind::Symlink { directory: false };
    fs.create_link(extra, "short", "linked", symlink, &times)
        .unwrap();
    fs.create_link(extra, "long", &"deeper/".repeat(140), symlink, &times)
        .unwrap();
    let g = create(fs, extra, "attributed", Data { len: 10, seed: 32 }).unwrap();
    let remote = Data {
        len: 40_000,
        seed: 33,
    }
    .bytes();
    let set = |node: NodeId, name: &str, value: &[u8]| {
        let mut from = value;
        fs.write_xattr(node, name, &mut from, value.len() as u64, &mut go)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    };
    set(g, "user.small", b"value");
    set(g, "trusted.mark", b"trusted value");
    set(g, "security.other", b"x");
    set(g, "user.remote", &remote);
    for i in 0..30 {
        set(g, &format!("user.many {i:02}"), &[b'm'; 90]);
    }
    set(extra, "user.on a folder", b"yes");
    fs.remove_xattr(g, "user.many 03").unwrap();
    fs.set_mode(g, 0o4710).unwrap();
    fs.set_owner(extra, 1000, 1001).unwrap();
    let h = create(fs, extra, "owned", Data { len: 1, seed: 34 }).unwrap();
    fs.set_owner(h, 4_000_000, 7).unwrap();
    fs.set_mode(h, 0o2755).unwrap();
    let when = Timestamp::from_unix_nanos(981_173_106_000_000_007);
    fs.set_times(
        h,
        &SetTimes {
            modified: Some(when),
            accessed: Some(when),
            ..SetTimes::default()
        },
    )
    .unwrap();
    // Folders of every size, emptied again in part.
    for (n, count) in [(1, 3), (2, 12), (3, 200)] {
        let dir = fs
            .create_dir(extra, &format!("folder {n}"), &times)
            .unwrap();
        for i in 0..count {
            create(fs, dir, &format!("n{i}"), Data { len: 0, seed: 1 }).unwrap();
        }
        for i in (0..count).step_by(2) {
            fs.remove_name(dir, &format!("n{i}")).unwrap();
        }
    }
}

/// Run: `XFS_OUTSIDE_DIR=… cargo test --release --lib outside_images -- --ignored`
/// on copies of the reference images named `<name>.img`.
#[test]
#[ignore = "writes images for the outside checkers"]
#[allow(clippy::print_stdout)]
fn outside_images() {
    let dir = dir_of("XFS_OUTSIDE_DIR");
    for name in names() {
        let from = std::time::Instant::now();
        let target = file(&dir.join(format!("{name}.img")));
        let fs = open(target.clone());
        let op = tree_op();
        op.run(&fs).unwrap_or_else(|e| panic!("{name}: {e}"));
        extras(&fs);
        assert_clean(&fs, &name);
        // Exactly the files of the model below x2.
        let model = op.after();
        let wrong = ops::verify(&fs, &model, false, &[]);
        assert!(wrong.is_empty(), "{name}: {wrong:?}");
        std::fs::write(dir.join(format!("{name}.manifest")), manifest(&fs)).unwrap();
        std::fs::write(
            dir.join(format!("{name}.expect.json")),
            model.expect_json(&name, "xfs", &["x2/goes".into(), "x2/moves".into()]),
        )
        .unwrap();
        fs.close().unwrap();
        assert_clean(&open(target), &name);
        println!("{name}: built in {:?}", from.elapsed());
    }
}

/// Makes files of ever smaller sizes in `x2` until each size is refused.
#[allow(clippy::print_stdout)]
fn fill(fs: &XfsWrite, x2: NodeId, made: &mut u64) {
    let mut sizes = Vec::new();
    for len in [64u64 << 20, 4 << 20, 256 << 10, 16 << 10, 4096, 0] {
        let mut count = 0u64;
        loop {
            let data = Data { len, seed: *made };
            match create(fs, x2, &format!("fill {made:06}"), data) {
                Ok(_) => *made += 1,
                Err(Error::NoSpace { .. }) => break,
                Err(e) => panic!("{len}: {e}"),
            }
            count += 1;
            // Empty files go on as long as inodes can be had.
            if len == 0 && count == 3000 {
                break;
            }
        }
        assert_clean(fs, &format!("full of {len}"));
        sizes.push((len, count));
    }
    println!(
        "filled: {sizes:?}, {} bytes free",
        fs.info().free_bytes.unwrap()
    );
}

/// Fills a volume until not one block more can be had, then works on it.
/// `XFS_FULL_IMAGE` names the image; its manifest lands beside it.
#[test]
#[ignore = "fills the image named by XFS_FULL_IMAGE"]
#[allow(clippy::print_stdout)]
fn outside_full() {
    let image = dir_of("XFS_FULL_IMAGE");
    let target = file(&image);
    let fs = open(target.clone());
    let times = NewTimes::default();
    let x2 = fs.create_dir(fs.root(), "x2", &times).unwrap();
    let mut made = 0u64;
    fill(&fs, x2, &mut made);
    // Work at the brim: what cannot be done says so and leaves nothing.
    let mut refused = 0;
    for i in 0..made {
        let name = format!("fill {i:06}");
        let Some(node) = fs.lookup(x2, &name).unwrap() else {
            continue;
        };
        let step = match i % 7 {
            0 => fs.remove(node),
            1 => fs.rename(node, x2, &format!("renamed {i:06} to a much longer name")),
            2 => fs.link(node, x2, &format!("linked {i:06}")),
            3 => {
                let mut value: &[u8] = &[7; 3000];
                fs.write_xattr(node, "user.full", &mut value, 3000, &mut go)
            }
            4 => {
                let data = Data { len: 100, seed: i };
                fs.overwrite(node, &mut data.reader(), 100, &times, &mut go)
            }
            5 => fs
                .create_dir(x2, &format!("folder {i:06}"), &times)
                .map(drop),
            _ => create(
                &fs,
                x2,
                &format!("more {i:06}"),
                Data { len: 5000, seed: i },
            )
            .map(drop),
        };
        match step {
            Ok(()) => {}
            Err(Error::NoSpace { .. }) => refused += 1,
            Err(e) => panic!("{i}: {e}"),
        }
        if i % 500 == 499 {
            assert_clean(&fs, &format!("at the brim, {i}"));
        }
    }
    assert_clean(&fs, "worked at the brim");
    println!("{made} made, {refused} refused for space");
    // Full again, so that what the kernel gets is both worked on and full.
    fill(&fs, x2, &mut made);
    std::fs::write(image.with_extension("manifest"), manifest(&fs)).unwrap();
    fs.close().unwrap();
    assert_clean(&open(target), "full, closed");
}

/// Counts the writes and says which one was the last into the log before the
/// first outside it that follows the log.
struct Recorder {
    inner: Arc<dyn BlockTarget>,
    log: (u64, u64),
    writes: Mutex<Vec<bool>>,
}

impl BlockSource for Recorder {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Recorder {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let logged = offset >= self.log.0 && offset < self.log.0 + self.log.1;
        self.writes.lock().unwrap().push(logged);
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

type Change = (&'static str, fn(&XfsWrite) -> Result<()>);

fn changes() -> Vec<Change> {
    vec![
        ("create", |fs| {
            create(
                fs,
                at(fs, "x2/big"),
                "cut here",
                Data {
                    len: 3 << 20,
                    seed: 41,
                },
            )
            .map(drop)
        }),
        ("move", |fs| {
            fs.rename(at(fs, "x2/deep"), at(fs, "x2/big"), "deep moved")
        }),
        ("remove", |fs| fs.remove(at(fs, "x2/extra/attributed"))),
        ("mkdir", |fs| {
            fs.create_dir(at(fs, "x2/extra"), "cut folder", &NewTimes::default())
                .map(drop)
        }),
        ("link", |fs| {
            fs.link(at(fs, "x2/extra/linked"), at(fs, "x2/big"), "cut link")
        }),
        ("symlink", |fs| {
            fs.create_link(
                at(fs, "x2/extra"),
                "cut symlink",
                "linked",
                LinkKind::Symlink { directory: false },
                &NewTimes::default(),
            )
            .map(drop)
        }),
        ("xset", |fs| {
            let mut value: &[u8] = &[5; 300];
            fs.write_xattr(
                at(fs, "x2/extra/attributed"),
                "user.cut",
                &mut value,
                300,
                &mut |_| ControlFlow::Continue(()),
            )
        }),
        ("xremove", |fs| {
            fs.remove_xattr(at(fs, "x2/extra/attributed"), "user.small")
        }),
        ("mode", |fs| fs.set_mode(at(fs, "x2/extra/owned"), 0o640)),
        ("owner", |fs| fs.set_owner(at(fs, "x2/extra/owned"), 7, 8)),
        ("times", |fs| {
            let when = Timestamp::from_unix_nanos(1_000_000_000_000_000_001);
            fs.set_times(
                at(fs, "x2/extra/owned"),
                &SetTimes {
                    modified: Some(when),
                    ..SetTimes::default()
                },
            )
        }),
        ("overwrite", |fs| {
            let data = Data {
                len: 6 << 20,
                seed: 42,
            };
            fs.overwrite(
                at(fs, "x2/grows"),
                &mut data.reader(),
                data.len,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
        }),
    ]
}

/// Leaves images cut at the points that matter, unreplayed, for the kernel:
/// after the commit record, between two blocks written in place, in the
/// middle of the unmount record. `XFS_CUT_DIR` holds `<name>.img` made by
/// `outside_images` with its manifest.
#[test]
#[ignore = "writes cut images from XFS_CUT_DIR"]
#[allow(clippy::print_stdout)]
fn outside_cuts() {
    let dir = dir_of("XFS_CUT_DIR");
    for name in names() {
        let base = dir.join(format!("{name}.img"));
        for (what, change) in changes() {
            let copy = |tag: &str| {
                let to = dir.join(format!("{name}-{what}-{tag}.img"));
                std::fs::copy(&base, &to).unwrap();
                to
            };
            let whole = copy("after");
            let log = {
                let space = super::space::Space::open(file(&whole)).unwrap();
                (space.geo.log_start, space.geo.log_bb * 512)
            };
            let record = Arc::new(Recorder {
                inner: file(&whole),
                log,
                writes: Mutex::new(Vec::new()),
            });
            let fs = open(record.clone());
            change(&fs).unwrap_or_else(|e| panic!("{name} {what}: {e}"));
            let after = manifest(&fs);
            drop(fs);
            let logged = record.writes.lock().unwrap().clone();
            // Closed before the copy is removed.
            drop(record);
            // The records are the last writes into the log before the blocks;
            // the unmount record is the last write of all.
            let total = logged.len();
            let committed = logged[..total - 1]
                .iter()
                .rposition(|&l| l)
                .expect("a log write")
                + 1;
            assert!(committed < total - 1, "{name} {what}: nothing in place");
            let between = committed + (total - 1 - committed) / 2;
            println!("{name} {what}: {total} writes, committed after {committed}");
            std::fs::write(dir.join(format!("{name}-{what}.after")), after).unwrap();
            for (tag, point, mode) in [
                ("before", committed - 1, CutMode::TearSector),
                ("commit", committed, CutMode::Fail),
                ("between", between, CutMode::TearSector),
                ("unmount", total - 1, CutMode::TearSector),
            ] {
                let image = copy(tag);
                let device = Arc::new(CutDevice::new(file(&image), point as u64, mode));
                if let Ok(fs) = mount_writable(device, WriteOptions::default()) {
                    let _ = change(&fs);
                }
            }
            std::fs::remove_file(whole).unwrap();
        }
    }
}

/// Run: `XFS_ACL_IMAGE=… cargo test --release --lib outside_acl -- --ignored`
/// on a copy of a reference image. Writes access and default lists, a chmod
/// that rewrites a list, a list that goes back to the mode and a list that is
/// removed; the kernel's `getfacl` and `ls -l` and `xfs_repair -n` judge the
/// result against `<image>.manifest`.
#[test]
#[ignore = "writes the image named by XFS_ACL_IMAGE"]
fn outside_acl() {
    use super::tests_mount::{ACCESS, DEFAULT, NONE, named_acl, posix_acl, put};
    let image = dir_of("XFS_ACL_IMAGE");
    let target = file(&image);
    let fs = open(target.clone());
    let times = NewTimes::default();
    let dir = fs.create_dir(fs.root(), "acl", &times).unwrap();
    let make = |name: &str| create(&fs, dir, name, Data { len: 5000, seed: 3 }).unwrap();
    let (named, chmod, minimal, gone) =
        (make("named"), make("chmod"), make("minimal"), make("gone"));
    let folder = fs.create_dir(dir, "folder", &times).unwrap();
    for f in [named, chmod, gone] {
        put(&fs, f, ACCESS, &named_acl()).unwrap();
    }
    fs.set_mode(chmod, 0o741).unwrap();
    let plain = posix_acl(&[(0x01, 6, NONE), (0x04, 4, NONE), (0x20, 4, NONE)]);
    put(&fs, minimal, ACCESS, &named_acl()).unwrap();
    put(&fs, minimal, ACCESS, &plain).unwrap();
    fs.remove_xattr(gone, ACCESS).unwrap();
    put(&fs, folder, DEFAULT, &named_acl()).unwrap();
    put(&fs, folder, ACCESS, &named_acl()).unwrap();
    assert_clean(&fs, "acl");
    let mut lines = Vec::new();
    walk(&fs, dir, "acl", &mut lines);
    std::fs::write(image.with_extension("manifest"), lines.join("\n")).unwrap();
    fs.close().unwrap();
    assert_clean(&open(target), "acl, reopened");
}
