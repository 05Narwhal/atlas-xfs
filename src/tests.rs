// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::BTreeSet;

use super::test_image::{MTIME, Patched, load, pat};
use super::*;
use atlas_fs_core::fs::Timestamp;

fn mounted(name: &str) -> Xfs {
    mount(load(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn list(fs: &Xfs, dir: NodeId) -> Vec<(String, NodeId, NodeKind, Option<u64>, EntryFlags)> {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::default();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 7).unwrap();
        out.extend(
            batch
                .iter()
                .map(|e| (e.name.to_owned(), e.node, e.kind, e.size, e.flags)),
        );
        if progress == DirProgress::Done {
            return out;
        }
    }
}

fn names(fs: &Xfs, dir: NodeId) -> BTreeSet<String> {
    list(fs, dir).into_iter().map(|e| e.0).collect()
}

fn walk_to(fs: &Xfs, path: &str) -> NodeId {
    let mut node = fs.root();
    for part in path.split('/') {
        node = fs
            .lookup(node, part)
            .unwrap()
            .unwrap_or_else(|| panic!("{path}: no {part}"));
    }
    node
}

fn read_all(fs: &Xfs, path: &str) -> Vec<u8> {
    let source = fs.open(walk_to(fs, path), Stream::Data).unwrap();
    let mut buf = vec![0u8; usize::try_from(source.len()).unwrap()];
    source.read_at(0, &mut buf).unwrap();
    buf
}

const MAIN: [&str; 2] = ["v4_main", "v5_main"];
const ALL: [&str; 4] = ["v4_main", "v4_tiny", "v5_main", "v5_tiny"];

#[test]
fn both_versions_list_the_root_and_read_files() {
    for name in MAIN {
        let fs = mounted(name);
        let info = fs.info();
        assert_eq!(info.name, "atlas", "{name}");
        assert_eq!(info.format, Some("XFS"));
        assert_eq!(info.total_bytes, Some(300 << 20));
        assert!(fs.identity().is_some());
        assert!(fs.superblock_checksum_ok());
        assert!(!fs.case_insensitive());

        let root = list(&fs, fs.root());
        let by_name = |n: &str| {
            root.iter()
                .find(|e| e.0 == n)
                .unwrap_or_else(|| panic!("{n}"))
        };
        assert_eq!(by_name("hello.txt").2, NodeKind::File);
        assert_eq!(by_name("hello.txt").3, Some(10));
        assert_eq!(by_name("sf").2, NodeKind::Directory);
        assert_eq!(by_name("sf").3, None);
        assert_eq!(by_name("fifo").2, NodeKind::Other);
        assert_eq!(by_name("null").2, NodeKind::Other);
        assert_eq!(by_name("empty").3, Some(0));
        assert_eq!(root.len(), 17, "{name}: {:?}", names(&fs, fs.root()));

        let hello = walk_to(&fs, "hello.txt");
        assert_eq!(read_all(&fs, "hello.txt"), b"hello xfs\n");
        assert_eq!(walk_to(&fs, "hello-link.txt"), hello);
        assert_eq!(fs.link_count(hello).unwrap(), 2 + 40 + 300 + 1300);
        let meta = fs.metadata(hello).unwrap();
        assert_eq!(
            meta.modified,
            Some(Timestamp::from_unix(MTIME, 123_456_789))
        );
        assert_eq!(meta.size, Some(10));
        assert_eq!(meta.created.is_some(), name == "v5_main");
        assert!(meta.owner.is_some_and(|o| o.mode & 0o170_000 == 0o100_000));

        assert_eq!(read_all(&fs, "big.bin"), pat(100_000, 3));
        assert_eq!(read_all(&fs, "sf/c/d.txt"), b"delta");
        assert_eq!(read_all(&fs, "unicode/héllo wörld.txt"), b"unicode");
        assert_eq!(read_all(&fs, "deep/1/2/3/4/5/6/7/8/9/file.txt"), b"deep");
        assert_eq!(read_all(&fs, "empty"), b"");
        let long = "L".repeat(255);
        assert_eq!(
            names(&fs, walk_to(&fs, "longname")),
            BTreeSet::from([long.clone()])
        );
        assert_eq!(read_all(&fs, &format!("longname/{long}")), b"long name");

        assert!(matches!(
            fs.open(hello, Stream::Resource),
            Err(Error::NoSuchStream { .. })
        ));
        assert!(matches!(
            fs.open(fs.root(), Stream::Data),
            Err(Error::IsADirectory { .. })
        ));
        assert!(matches!(
            fs.open(walk_to(&fs, "fifo"), Stream::Data),
            Err(Error::NoSuchStream { .. })
        ));
        assert!(matches!(
            fs.metadata(NodeId(u64::MAX)),
            Err(Error::NotFound { .. })
        ));
        assert_eq!(fs.lookup(fs.root(), "nope").unwrap(), None);
        assert!(matches!(
            fs.lookup(hello, "x"),
            Err(Error::NotADirectory { .. })
        ));
    }
}

#[test]
fn symbolic_links_of_every_kind() {
    for name in ALL {
        let fs = mounted(name);
        let target = |path: &str| {
            let meta = fs.metadata(walk_to(&fs, path)).unwrap();
            assert_eq!(meta.kind, NodeKind::Symlink, "{name} {path}");
            meta.link_target.unwrap()
        };
        assert_eq!(target("links/short"), "../hello.txt");
        assert_eq!(target("links/dirlink"), "../sf");
        assert_eq!(target("links/dangling"), "nowhere/at/all");
        let long = ["abcdefgh"; 44].join("/");
        assert_eq!(target("links/long"), long);
        assert_eq!(read_all(&fs, "links/long"), long.as_bytes());
        assert_eq!(read_all(&fs, "links/short"), b"../hello.txt");

        let links = list(&fs, walk_to(&fs, "links"));
        let flag = |n: &str| links.iter().find(|e| e.0 == n).unwrap().4;
        assert!(
            flag("dirlink").contains(EntryFlags::LINKS_TO_DIRECTORY),
            "{name}"
        );
        assert!(!flag("short").contains(EntryFlags::LINKS_TO_DIRECTORY));
        assert!(!flag("dangling").contains(EntryFlags::LINKS_TO_DIRECTORY));
        // Metadata of a link found through its folder, and a listing of it.
        let dirlink = walk_to(&fs, "links/dirlink");
        assert!(
            fs.metadata(dirlink)
                .unwrap()
                .flags
                .contains(EntryFlags::LINKS_TO_DIRECTORY)
        );
        assert_eq!(
            names(&fs, dirlink),
            BTreeSet::from(["a.txt".to_owned(), "b.txt".to_owned(), "c".to_owned()])
        );
        let dangling = walk_to(&fs, "links/dangling");
        assert!(matches!(
            fs.read_dir(dangling),
            Err(Error::NotADirectory { .. })
        ));
    }
}

#[test]
fn every_directory_form_lists_every_entry() {
    for name in ALL {
        let fs = mounted(name);
        let blk: BTreeSet<String> = (0..40).map(|i| format!("blk-{i:04}")).collect();
        assert_eq!(names(&fs, walk_to(&fs, "blk")), blk, "{name}");
        assert_eq!(names(&fs, walk_to(&fs, "sf")).len(), 3);
    }
    for name in MAIN {
        let fs = mounted(name);
        let leaf: BTreeSet<String> = (0..300)
            .map(|i| format!("leaf-entry-with-a-long-name-{i:04}"))
            .collect();
        assert_eq!(names(&fs, walk_to(&fs, "leaf")), leaf, "{name}");
        let node: BTreeSet<String> = (0..1300).map(|i| format!("n{i:05}")).collect();
        let listed = list(&fs, walk_to(&fs, "node"));
        assert_eq!(listed.len(), 1300, "{name}");
        assert_eq!(
            listed.into_iter().map(|e| e.0).collect::<BTreeSet<_>>(),
            node
        );
        // The forms are what the names say: the folder is in the inode, or
        // its blocks have a hash index 32 GiB into the file.
        let mut ibuf = Vec::new();
        let sf = fs
            .inner
            .load_inode(walk_to(&fs, "sf").0, &mut ibuf)
            .unwrap();
        assert_eq!(sf.format, inode::Format::Local, "{name}");
        for dir in ["leaf", "node"] {
            let core = fs.inner.load_inode(walk_to(&fs, dir).0, &mut ibuf).unwrap();
            let runs = fs.inner.load_runs(&core, &ibuf).unwrap();
            let leaf_fsb = (1u64 << 35) >> fs.inner.geo.block_size.trailing_zeros();
            assert!(runs.iter().any(|r| r.off >= leaf_fsb), "{name} {dir}");
            assert!(runs.iter().any(|r| r.off < leaf_fsb), "{name} {dir}");
        }
        assert!(fs.lookup(walk_to(&fs, "node"), "n01299").unwrap().is_some());
        assert!(fs.lookup(walk_to(&fs, "node"), "n01300").unwrap().is_none());
    }
}

#[test]
fn fragmented_unwritten_and_sparse_files_read_correctly() {
    for name in MAIN {
        let fs = mounted(name);
        // 600 extents with a hole after each: the extent B-tree.
        let frag = read_all(&fs, "frag.bin");
        assert_eq!(frag.len(), 1199 * 4096, "{name}");
        for block in 0..1199usize {
            let got = &frag[block * 4096..(block + 1) * 4096];
            if block % 2 == 0 {
                assert_eq!(got, pat(4096, (block & 0xFF) as u8), "{name} block {block}");
            } else {
                assert!(got.iter().all(|&b| b == 0), "{name} block {block}");
            }
        }
        let extents = fs.extents(walk_to(&fs, "frag.bin"), Stream::Data).unwrap();
        // The kernel that filled the version 5 image merged most of them.
        assert_eq!(
            extents.len() == 600,
            name == "v4_main",
            "{name}: {}",
            extents.len()
        );
        assert!(extents.iter().map(|e| e.len).sum::<u64>() >= 600 * 4096);
        let mut ibuf = Vec::new();
        let core = fs
            .inner
            .load_inode(walk_to(&fs, "frag.bin").0, &mut ibuf)
            .unwrap();
        assert_eq!(core.format, inode::Format::Btree, "{name}");

        // Preallocated, the first block written: the rest is unwritten.
        let unwritten = read_all(&fs, "unwritten.bin");
        assert_eq!(unwritten.len(), 65_536);
        assert_eq!(unwritten[..4096], pat(4096, 9)[..]);
        assert!(unwritten[4096..].iter().all(|&b| b == 0));
        let on_disk: u64 = fs
            .extents(walk_to(&fs, "unwritten.bin"), Stream::Data)
            .unwrap()
            .iter()
            .map(|e| e.len)
            .sum();
        // mkfs.xfs -p (how the version 4 images were filled) copies only the
        // data, so there the rest is a hole instead of unwritten extents.
        assert_eq!(
            on_disk,
            if name == "v5_main" { 65_536 } else { 4096 },
            "{name}"
        );

        // 5 GiB, sparse: reads across the hole and the tail.
        let huge = fs
            .open(walk_to(&fs, "huge-sparse.bin"), Stream::Data)
            .unwrap();
        let five_gib = 5u64 << 30;
        assert_eq!(huge.len(), five_gib);
        let mut tail = vec![0u8; 8192];
        huge.read_at(five_gib - 8192, &mut tail).unwrap();
        assert!(tail[..4096].iter().all(|&b| b == 0));
        assert_eq!(tail[4096..], pat(4096, 5)[..]);
        let mut head = vec![1u8; 4096];
        huge.read_at(4 << 30, &mut head).unwrap();
        assert!(head.iter().all(|&b| b == 0));
        assert!(huge.read_at(five_gib - 1, &mut [0u8; 2]).is_err());
    }
}

/// Lists, looks up, describes and reads what it can of `fs`, within bounds.
fn exercise(fs: &Xfs) {
    let mut budget = 300usize;
    let mut stack = vec![(fs.root(), 0usize)];
    let mut buf = vec![0u8; 8192];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::default();
        loop {
            batch.clear();
            let progress = stream.next_batch(&mut batch, 64);
            for entry in batch.iter() {
                if budget == 0 {
                    return;
                }
                budget -= 1;
                let _ = fs.lookup(dir, entry.name);
                let _ = fs.metadata(entry.node);
                let _ = fs.extents(entry.node, Stream::Data);
                if let Ok(source) = fs.open(entry.node, Stream::Data) {
                    let n = usize::try_from(source.len()).unwrap_or(0).min(buf.len());
                    let _ = source.read_at(0, &mut buf[..n]);
                    let _ = source.read_at(source.len().saturating_sub(8), &mut buf[..8.min(n)]);
                }
                if entry.is_browsable() && depth < 4 {
                    stack.push((entry.node, depth + 1));
                }
            }
            match progress {
                Ok(DirProgress::More) => {}
                Ok(DirProgress::Done) | Err(_) => break,
            }
        }
    }
}

#[test]
fn damaged_volumes_fail_without_panicking() {
    // A small deterministic generator: the cases are the same every run.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut mounted_ok = 0;
    for (name, cases) in [("v4_tiny", 200), ("v5_tiny", 100), ("v4_main", 40)] {
        let base = load(name);
        let spans = base.spans();
        let total: usize = spans.iter().map(|s| s.1).sum();
        for case in 0..cases {
            let mut patches = Vec::new();
            for _ in 0..=(next() % 4) {
                // A byte of data that is not zero: metadata or file content.
                let mut pick = (next() % total as u64) as usize;
                for &(offset, len) in &spans {
                    if pick < len {
                        patches.push((offset + pick as u64, (next() % 255) as u8 + 1));
                        break;
                    }
                    pick -= len;
                }
            }
            // Every tenth case also cuts the image short.
            let len = if case % 10 == 9 {
                next() % base.len()
            } else {
                base.len()
            };
            let source = Arc::new(Patched {
                base: base.clone(),
                patches,
                len,
            });
            if let Ok(fs) = mount(source) {
                mounted_ok += 1;
                exercise(&fs);
            }
        }
    }
    // The damage often lands where it does no harm, so some still mount.
    assert!(mounted_ok > 0);
    // And so does damage to the very first bytes, and the empty source.
    for at in 0..232u64 {
        let source = Arc::new(Patched {
            base: load("v5_tiny"),
            patches: vec![(at, 0xFF)],
            len: 4096,
        });
        let _ = mount(source);
    }
    assert!(mount(Arc::new(MemSource::new(Vec::new()))).is_err());
    assert!(mount(Arc::new(MemSource::new(vec![0u8; 512]))).is_err());
}

/// `s` repeated, cut to `n` bytes: the fixture script's `rep`.
fn rep(s: &str, n: usize) -> Vec<u8> {
    s.bytes().cycle().take(n).collect()
}

/// A volume from `make_attr_fixtures.sh`.
fn attr_volume(v5: bool) -> Arc<super::test_image::Sparse> {
    super::test_image::load_packed(if v5 {
        include_bytes!("fixtures/x_attr5.pack.zst")
    } else {
        include_bytes!("fixtures/x_attr4.pack.zst")
    })
}

fn attributes(fs: &Xfs, path: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let node = walk_to(fs, path);
    fs.xattrs(node)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .into_iter()
        .map(|x| {
            let value = fs
                .read_xattr(node, &x.name, 1 << 16)
                .unwrap_or_else(|e| panic!("{path} {}: {e}", x.name))
                .unwrap();
            assert_eq!(value.len() as u64, x.size, "{path} {}", x.name);
            (x.name, value)
        })
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// The values are what `getfattr -d -m - -e hex` printed for the volume while
/// the kernel had it mounted, less the parent pointers and XFS's own names for
/// ACLs.
#[test]
fn attributes_and_acls_the_kernel_wrote_read_as_getfattr_shows_them() {
    let fs = mount(attr_volume(true)).unwrap();
    let acl = attributes(&fs, "acl.txt");
    assert_eq!(acl.keys().collect::<Vec<_>>(), ["system.posix_acl_access"]);
    assert_eq!(
        acl["system.posix_acl_access"],
        unhex(
            "0200000001000600ffffffff02000600e803000004000400ffffffff080005003200000010000700ffffffff20000400ffffffff"
        )
    );
    let dir = attributes(&fs, "dir");
    assert_eq!(dir.len(), 2);
    assert_eq!(
        dir["system.posix_acl_access"],
        unhex(
            "0200000001000700ffffffff02000700e803000004000500ffffffff10000700ffffffff20000500ffffffff"
        )
    );
    assert_eq!(
        dir["system.posix_acl_default"],
        unhex(
            "0200000001000700ffffffff02000700e803000004000500ffffffff080004003200000010000700ffffffff20000500ffffffff"
        )
    );
    let short = attributes(&fs, "short");
    assert_eq!(
        short
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect::<Vec<_>>(),
        [
            ("security.c", &b"three"[..]),
            ("trusted.b", &b"two"[..]),
            ("user.a", &b"one"[..]),
            ("user.empty", &b""[..]),
        ]
    );
    let leaf = attributes(&fs, "leaf");
    assert_eq!(leaf.len(), 20);
    for i in 0..20 {
        assert_eq!(
            leaf[&format!("user.k{i}")],
            rep(&format!("value-{i}-"), 100)
        );
    }
    let node = attributes(&fs, "node");
    assert_eq!(node.len(), 401);
    for i in 0..400 {
        assert_eq!(node[&format!("user.n{i}")], rep(&format!("value-{i}-"), 40));
    }
    assert_eq!(node["user.big"], rep("far-", 9000));
    let remote = attributes(&fs, "remote");
    assert_eq!(remote["user.big"], rep("big-", 60000));
    assert_eq!(remote["user.small"], b"tiny");
}

/// Version 4: no checksums and no headers on value blocks. `xfs_db` wrote the
/// attributes, every value that many `v`.
#[test]
fn version_4_attributes_read() {
    let fs = mount(attr_volume(false)).unwrap();
    let short = attributes(&fs, "short");
    assert_eq!(short["user.a"], b"vvv");
    assert_eq!(short["trusted.b"], b"vvv");
    assert_eq!(short["security.c"], b"vvvvv");
    assert_eq!(attributes(&fs, "leaf").len(), 20);
    let node = attributes(&fs, "node");
    assert_eq!(node.len(), 401);
    assert_eq!(node["user.n399"], vec![b'v'; 40]);
    assert_eq!(node["user.big"], vec![b'v'; 9000]);
    assert_eq!(attributes(&fs, "remote")["user.big"], vec![b'v'; 60000]);
}

#[test]
fn a_value_longer_than_asked_for_is_refused_not_cut() {
    let fs = mount(attr_volume(true)).unwrap();
    for (path, name) in [
        ("remote", "user.big"),
        ("short", "user.a"),
        ("acl.txt", "system.posix_acl_access"),
    ] {
        let node = walk_to(&fs, path);
        assert!(
            matches!(fs.read_xattr(node, name, 2), Err(Error::Unsupported(_))),
            "{path}"
        );
    }
    let node = walk_to(&fs, "short");
    assert_eq!(fs.read_xattr(node, "user.none", 8).unwrap(), None);
    assert_eq!(
        fs.read_xattr(node, "trusted.SGI_ACL_FILE", 8).unwrap(),
        None
    );
}

/// Version 4 has no checksums, so damage reaches the parsers: every byte of the
/// headers and first entries of every attribute block, one at a time, and a
/// leaf that points at itself.
#[test]
fn damaged_attribute_blocks_fail_without_panicking() {
    let base = attr_volume(false);
    let fs = mount(base.clone()).unwrap();
    let node = walk_to(&fs, "node");
    let mut buf = Vec::new();
    let core = fs.inner.node_core(node.0, &mut buf).unwrap();
    let fork = core.attr_fork(&buf).unwrap().unwrap();
    let runs = fs.inner.load_attr_runs(&core, fork).unwrap();
    let blocks: Vec<u64> = runs
        .iter()
        .flat_map(|r| (0..r.count).map(|i| fs.inner.geo.block_offset(r.start + i).unwrap()))
        .collect();
    let try_with = |patches: Vec<(u64, u8)>| {
        let fs = mount(Arc::new(Patched {
            base: base.clone(),
            patches,
            len: base.len(),
        }))
        .unwrap();
        let listed = fs.xattrs(node);
        if let Ok(list) = &listed {
            for x in list
                .iter()
                .take(8)
                .chain(list.iter().filter(|x| x.size > 1000))
            {
                let _ = fs.read_xattr(node, &x.name, 1 << 16);
            }
        }
        listed
    };
    for &at in &blocks {
        for offset in 0..80u64 {
            let _ = try_with(vec![(at + offset, 0xFF)]);
            let _ = try_with(vec![(at + offset, 0x01)]);
        }
    }
    // A leaf whose next block is itself. The first block is the node; its first
    // child (at 16 in the header, `before` of the first entry) is a leaf.
    let mut head = [0u8; 24];
    base.read_at(blocks[0], &mut head).unwrap();
    assert_eq!(&head[8..10], &[0xFE, 0xBE], "the node form");
    let child = u32::from_be_bytes(head[20..24].try_into().unwrap());
    let leaf = blocks[child as usize];
    let mut forw = [0u8; 4];
    base.read_at(leaf, &mut forw).unwrap();
    let patches = forw
        .iter()
        .zip(child.to_be_bytes())
        .enumerate()
        .map(|(i, (old, new))| (leaf + i as u64, old ^ new))
        .collect();
    let error = try_with(patches).expect_err("a loop");
    assert!(error.to_string().contains("loop"), "{error}");
}

/// The bytes of a block of `base` with `edits` applied and its checksum made
/// right again, as the xor patches `Patched` takes.
pub(super) fn retag(
    base: &Arc<super::test_image::Sparse>,
    at: u64,
    len: usize,
    crc_at: usize,
    edits: &[(usize, &[u8])],
) -> Vec<(u64, u8)> {
    let mut old = vec![0u8; len];
    base.read_at(at, &mut old).unwrap();
    let mut new = old.clone();
    for (offset, bytes) in edits {
        new[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    }
    let crc = crc::crc32c_zeroed(&new, crc_at).unwrap();
    new[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
    (0..len)
        .filter(|&i| old[i] != new[i])
        .map(|i| (at + i as u64, old[i] ^ new[i]))
        .collect()
}

/// The blocks of `base` that start with `magic` and name `owner` at `owner_at`.
fn blocks_of(
    base: &Arc<super::test_image::Sparse>,
    bs: u64,
    magic: &[u8; 4],
    owner_at: usize,
    owner: u64,
) -> Vec<u64> {
    let mut found = Vec::new();
    for (offset, len) in base.spans() {
        let mut at = offset / bs * bs;
        while at < offset + len as u64 {
            let mut head = [0u8; 64];
            base.read_at(at, &mut head).unwrap();
            let id = u64::from_be_bytes(head[owner_at..owner_at + 8].try_into().unwrap());
            if &head[..4] == magic && id == owner {
                found.push(at);
            }
            at += bs;
        }
    }
    found
}

/// Reads what `node` has: its listing, the start of its data, its attributes.
fn probe(fs: &Xfs, node: NodeId) -> Result<()> {
    match fs.metadata(node)?.kind {
        NodeKind::Directory => {
            let mut stream = fs.read_dir(node)?;
            let mut batch = DirBatch::default();
            loop {
                batch.clear();
                if stream.next_batch(&mut batch, 64)? == DirProgress::Done {
                    break;
                }
            }
        }
        NodeKind::File | NodeKind::Symlink => {
            let source = fs.open(node, Stream::Data)?;
            let mut buf = vec![0u8; usize::try_from(source.len().min(4096)).unwrap()];
            source.read_at(0, &mut buf)?;
        }
        _ => {}
    }
    for x in fs.xattrs(node)? {
        fs.read_xattr(node, &x.name, 1 << 20)?;
    }
    Ok(())
}

/// A version 5 block with a right checksum that belongs to another place, or
/// to a volume with another UUID, is refused. Each case moves or retags one
/// block and makes its checksum right again.
#[test]
fn metadata_of_another_place_or_volume_is_refused() {
    let other = [0xABu8; 16];
    let moved = 1u64.to_be_bytes();
    for (name, attrs) in [("v5_main", false), ("x_attr5", true)] {
        let base = if attrs { attr_volume(true) } else { load(name) };
        let fs = mount(base.clone()).unwrap();
        let geo = fs.inner.geo.clone();
        let bs = geo.block_size;
        let case = |patches: Vec<(u64, u8)>, node: NodeId, want: &str| {
            let len = base.len();
            let fs = mount(Arc::new(Patched {
                base: base.clone(),
                patches,
                len,
            }))
            .unwrap();
            let error = probe(&fs, node).expect_err(want);
            assert!(error.to_string().contains(want), "{name} {want}: {error}");
        };
        let mut buf = Vec::new();
        if !attrs {
            // The inode itself.
            let frag = walk_to(&fs, "frag.bin");
            let at = geo.inode_offset(frag.0).unwrap();
            let edit = retag(&base, at, geo.inode_size as usize, 100, &[(160, &other)]);
            case(edit, frag, "di_uuid");
            // The extent B-tree block of a fragmented file.
            let tree = blocks_of(&base, bs, b"BMA3", 56, frag.0);
            assert!(!tree.is_empty(), "the extent tree block");
            for block in tree {
                let at = block;
                let edit = retag(&base, at, bs as usize, 64, &[(40, &other)]);
                case(edit, frag, "bb_uuid");
                let edit = retag(&base, at, bs as usize, 64, &[(24, &moved)]);
                case(edit, frag, "bb_blkno");
            }
            // The block of a symbolic link that does not fit in its inode.
            let link = walk_to(&fs, "links/long");
            let blocks = blocks_of(&base, bs, b"XSLM", 32, link.0);
            assert!(!blocks.is_empty(), "the remote link block");
            for at in blocks {
                case(
                    retag(&base, at, bs as usize, 12, &[(16, &other)]),
                    link,
                    "sl_uuid",
                );
                case(
                    retag(&base, at, bs as usize, 12, &[(40, &moved)]),
                    link,
                    "sl_blkno",
                );
            }
            // A folder's data block.
            let dir = walk_to(&fs, "blk");
            let core = fs.inner.load_inode(dir.0, &mut buf).unwrap();
            let runs = fs.inner.load_runs(&core, &buf).unwrap();
            let at = geo.block_offset(runs[0].start).unwrap();
            let len = (bs << geo.dir_blk_log) as usize;
            case(
                retag(&base, at, len, 4, &[(24, &other)]),
                dir,
                "directory block uuid",
            );
            case(
                retag(&base, at, len, 4, &[(8, &moved)]),
                dir,
                "directory block address",
            );
        } else {
            // A block of the attribute tree, and a block of a long value.
            let node = walk_to(&fs, "node");
            let core = fs.inner.node_core(node.0, &mut buf).unwrap();
            let fork = core.attr_fork(&buf).unwrap().unwrap();
            let runs = fs.inner.load_attr_runs(&core, fork).unwrap();
            let at = geo.block_offset(runs[0].start).unwrap();
            case(
                retag(&base, at, bs as usize, 12, &[(32, &other)]),
                node,
                "attribute block uuid",
            );
            let mut tried = 0;
            for (offset, len) in base.spans() {
                let mut at = offset / bs * bs;
                while at < offset + len as u64 {
                    let mut head = [0u8; 40];
                    base.read_at(at, &mut head).unwrap();
                    if &head[..4] == b"XARM" {
                        let owner = NodeId(u64::from_be_bytes(head[32..40].try_into().unwrap()));
                        case(
                            retag(&base, at, bs as usize, 12, &[(16, &other)]),
                            owner,
                            "value block",
                        );
                        tried += 1;
                    }
                    at += bs;
                }
            }
            assert!(tried > 0, "a long attribute value");
        }
    }
}

/// A volume whose UUID was changed after mkfs (`xfs_admin -U generate`): its
/// blocks keep the old UUID, which the superblock names as `meta_uuid`.
#[test]
fn a_volume_with_a_changed_uuid_reads_with_its_meta_uuid() {
    let base = super::test_image::load_packed(include_bytes!("fixtures/x_uuid5.pack.zst"));
    let fs = mount(base.clone()).unwrap();
    // The volume's own UUID is 17abc0a7-..., its blocks still carry the one mkfs made.
    let made = [
        0xb5, 0x13, 0x3a, 0x2d, 0xf4, 0x75, 0x42, 0x25, 0x9d, 0xea, 0x8e, 0x6b, 0x71, 0x27, 0xb2,
        0xd9,
    ];
    assert_eq!(fs.inner.geo.meta_uuid, made);
    let mut visited = 0;
    for (name, node, kind, ..) in list(&fs, fs.root()) {
        probe(&fs, node).unwrap_or_else(|e| panic!("{name}: {e}"));
        visited += 1;
        if kind == NodeKind::Directory {
            for entry in list(&fs, node) {
                probe(&fs, entry.1).unwrap_or_else(|e| panic!("{name}/{}: {e}", entry.0));
                visited += 1;
            }
        }
    }
    assert!(visited >= 6, "{visited}");
}
