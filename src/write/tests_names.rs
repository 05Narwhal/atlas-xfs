// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Trees made, changed and removed by the writer on `mkfs.xfs` volumes, and
//! read back with the crate's reader against a model. The outside check is
//! `names_image`, run on a copy of an image file and followed by
//! `xfs_repair -n` and a kernel mount compared with the manifest it writes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, Stream};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::io::file::FileTarget;

use super::attr::ROOT;
use super::bmap::{Ext, MAX_LEN, Which};
use super::buf::{Kind, seal};
use super::dir::Form;
use super::dirdata::DirEntry;
use super::ialloc::Inobt;
use super::inode::{Fork, S_IFDIR, S_IFLNK, S_IFREG, Time};
use super::shapes::OFF_UNWRITTEN;
use super::space::{Request, Space};
use super::tests::{Overlay, fixture};
use crate::{mount, other};

const NOW: Time = Time {
    sec: 1_800_000_000,
    nsec: 5,
};

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
struct Node {
    ino: u64,
    /// `d`, `f` or `l`.
    kind: char,
    size: u64,
    hash: u64,
    target: String,
}

/// What the volume should hold below `/x2`, by path.
#[derive(Default)]
struct Model {
    paths: BTreeMap<String, Node>,
    /// Attributes by inode: name to value.
    attrs: BTreeMap<u64, BTreeMap<String, Vec<u8>>>,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').expect("a path with a parent")
}

struct Maker {
    space: Space,
    model: Model,
    root: u64,
}

impl Maker {
    fn new(target: Arc<dyn BlockTarget>) -> Result<Self> {
        let mut space = Space::open(target)?;
        let top = space.geo.root_ino;
        let root = space.create_node(top, b"x2", S_IFDIR | 0o755, NOW)?;
        let mut model = Model::default();
        model.paths.insert(
            String::new(),
            Node {
                ino: root,
                kind: 'd',
                ..Node::default()
            },
        );
        Ok(Self { space, model, root })
    }

    fn ino(&self, path: &str) -> u64 {
        self.model.paths[path].ino
    }

    fn parent(&self, path: &str) -> (u64, String) {
        let (dir, name) = split(path);
        (self.ino(dir), name.to_owned())
    }

    fn make(&mut self, path: &str, mode: u16) -> Result<u64> {
        let (dir, name) = self.parent(path);
        let ino = self.space.create_node(dir, name.as_bytes(), mode, NOW)?;
        let kind = match mode & 0o170_000 {
            S_IFDIR => 'd',
            S_IFLNK => 'l',
            _ => 'f',
        };
        self.model.paths.insert(
            path.to_owned(),
            Node {
                ino,
                kind,
                hash: fnv(b""),
                ..Node::default()
            },
        );
        self.model.attrs.remove(&ino);
        Ok(ino)
    }

    fn dir(&mut self, path: &str) -> Result<u64> {
        self.make(path, S_IFDIR | 0o755)
    }

    /// Writes `data` as blocks of at most `piece`, each `gap` file blocks
    /// after the one before ends, and records the file as it then reads.
    fn write(&mut self, path: &str, data: &[u8], piece: u32, gap: u64) -> Result<()> {
        let ino = self.ino(path);
        let mut inode = self.space.read_inode(ino)?;
        self.space.truncate_data(&mut inode)?;
        let bs = self.space.geo.block_size as usize;
        let mut whole = Vec::new();
        let mut off = 0u64;
        let mut done = 0usize;
        while done < data.len() {
            let left = (data.len() - done).div_ceil(bs) as u32;
            let hint = inode
                .data
                .mapping()
                .and_then(|m| m.extents.last())
                .map(|e| e.start + u64::from(e.len));
            let (start, len) = self.space.allocate(Request {
                hint,
                min: 1,
                max: left.min(piece).min(MAX_LEN),
                owner: ino,
                offset: off | Which::Data.flags(),
            })?;
            let take = (len as usize * bs).min(data.len() - done);
            let mut block = data[done..done + take].to_vec();
            block.resize(len as usize * bs, 0);
            let (agno, agbno) = self.space.geo.split(start)?;
            let at = self.space.geo.offset(agno, agbno)?;
            self.space.bufs.target().write_at(at, &block)?;
            let Fork::Map(m) = &mut inode.data else {
                return Err(other("a file without a block map"));
            };
            m.insert(Ext {
                off,
                start,
                len,
                unwritten: false,
            })?;
            whole.resize(off as usize * bs, 0);
            whole.extend_from_slice(&data[done..done + take]);
            done += take;
            off += u64::from(len) + gap;
        }
        inode.size = whole.len() as u64;
        self.space.write_inode(&mut inode)?;
        for node in self.model.paths.values_mut().filter(|n| n.ino == ino) {
            node.size = whole.len() as u64;
            node.hash = fnv(&whole);
        }
        Ok(())
    }

    fn file(&mut self, path: &str, seed: u64, len: usize) -> Result<()> {
        self.make(path, S_IFREG | 0o644)?;
        self.write(path, &bytes(seed, len), MAX_LEN, 0)
    }

    fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let ino = self.make(path, S_IFLNK | 0o777)?;
        let mut inode = self.space.read_inode(ino)?;
        self.space.link_set(&mut inode, target.as_bytes())?;
        self.space.write_inode(&mut inode)?;
        let node = self.model.paths.get_mut(path).unwrap();
        node.target = target.to_owned();
        node.size = target.len() as u64;
        Ok(())
    }

    fn link(&mut self, existing: &str, path: &str) -> Result<()> {
        let (dir, name) = self.parent(path);
        let node = self.model.paths[existing].clone();
        self.space.link_node(node.ino, dir, name.as_bytes(), NOW)?;
        self.model.paths.insert(path.to_owned(), node);
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<()> {
        let (dir, name) = self.parent(path);
        self.space.remove_name(dir, name.as_bytes(), NOW)?;
        let node = self.model.paths.remove(path).unwrap();
        if !self.model.paths.values().any(|n| n.ino == node.ino) {
            self.model.attrs.remove(&node.ino);
        }
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (a, old) = self.parent(from);
        let (b, new) = self.parent(to);
        self.space
            .rename_node(a, old.as_bytes(), b, new.as_bytes(), NOW)?;
        if let Some(gone) = self.model.paths.remove(to)
            && !self.model.paths.values().any(|n| n.ino == gone.ino)
        {
            self.model.attrs.remove(&gone.ino);
        }
        let below: Vec<String> = self
            .model
            .paths
            .keys()
            .filter(|p| *p == from || p.starts_with(&format!("{from}/")))
            .cloned()
            .collect();
        for p in below {
            let node = self.model.paths.remove(&p).unwrap();
            self.model
                .paths
                .insert(format!("{to}{}", &p[from.len()..]), node);
        }
        Ok(())
    }

    fn attr(&mut self, path: &str, name: &str, value: Option<&[u8]>) -> Result<()> {
        let ino = self.ino(path);
        let mut inode = self.space.read_inode(ino)?;
        let (flags, bare) = match name.strip_prefix("trusted.") {
            Some(bare) => (ROOT, bare),
            None => (0, name.strip_prefix("user.").expect("a namespace")),
        };
        let known = self.model.attrs.entry(ino).or_default();
        match value {
            Some(v) => {
                self.space.attr_set(&mut inode, flags, bare.as_bytes(), v)?;
                known.insert(name.to_owned(), v.to_vec());
            }
            None => {
                assert!(
                    self.space
                        .attr_remove(&mut inode, flags, bare.as_bytes(), None)?
                );
                known.remove(name);
            }
        }
        self.space.write_inode(&mut inode)
    }

    fn form(&mut self, path: &str) -> Form {
        let inode = self.space.read_inode(self.ino(path)).unwrap();
        self.space.dir_form(&inode).unwrap()
    }

    /// Writes everything in place with the superblock counts, and runs the
    /// writer's own check.
    fn commit(&mut self) -> Result<()> {
        self.space.sync_super()?;
        self.space.write_back()?;
        let report = self.space.check(true)?;
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        // Every name resolves through its folder's hash index.
        let paths: Vec<(String, u64)> = self
            .model
            .paths
            .iter()
            .filter(|(p, _)| !p.is_empty())
            .map(|(p, n)| (p.clone(), n.ino))
            .collect();
        for (path, ino) in paths {
            let (dir, name) = self.parent(&path);
            let folder = self.space.read_inode(dir)?;
            let found = self.space.dir_lookup(&folder, name.as_bytes())?;
            assert_eq!(found.map(|e| e.ino), Some(ino), "{path}");
        }
        Ok(())
    }

    fn links(&self, path: &str) -> u64 {
        let node = &self.model.paths[path];
        if node.kind == 'd' {
            let prefix = format!("{path}/");
            2 + self
                .model
                .paths
                .iter()
                .filter(|(p, n)| {
                    n.kind == 'd' && p.starts_with(&prefix) && !p[prefix.len()..].contains('/')
                })
                .count() as u64
        } else {
            self.model
                .paths
                .values()
                .filter(|n| n.ino == node.ino)
                .count() as u64
        }
    }

    /// One line per path and attribute, as `x2-walk.py` prints them from a
    /// mounted volume.
    fn manifest(&self) -> String {
        let mut lines = Vec::new();
        for (path, n) in &self.model.paths {
            let shown = format!("x2{path}");
            lines.push(match n.kind {
                'd' => format!("d\t{shown}\t{}", self.links(path)),
                'l' => format!("l\t{shown}\t{}", n.target),
                _ => format!(
                    "f\t{shown}\t{}\t{}\t{:016x}",
                    self.links(path),
                    n.size,
                    n.hash
                ),
            });
            for (name, value) in self.model.attrs.get(&n.ino).into_iter().flatten() {
                lines.push(format!(
                    "x\t{shown}\t{name}\t{}\t{:016x}",
                    value.len(),
                    fnv(value)
                ));
            }
        }
        lines.sort();
        let mut out = String::new();
        for l in lines {
            writeln!(out, "{l}").unwrap();
        }
        out
    }

    /// Reads the tree back with the crate's reader.
    fn read_back(&self, source: Arc<dyn BlockSource>) {
        let fs = mount(source).unwrap();
        let top = fs.lookup(fs.root(), "x2").unwrap().expect("x2");
        let mut seen = 0usize;
        let mut stack: Vec<(String, NodeId)> = vec![(String::new(), top)];
        while let Some((path, node)) = stack.pop() {
            let want = &self.model.paths[&path];
            seen += 1;
            assert_eq!(
                u64::from(fs.link_count(node).unwrap()),
                self.links(&path),
                "links of x2{path}"
            );
            match want.kind {
                'd' => {
                    let mut stream = fs.read_dir(node).unwrap();
                    let mut batch = DirBatch::default();
                    loop {
                        batch.clear();
                        let progress = stream.next_batch(&mut batch, 512).unwrap();
                        for e in batch.iter() {
                            stack.push((format!("{path}/{}", e.name), e.node));
                        }
                        if progress == DirProgress::Done {
                            break;
                        }
                    }
                }
                'f' => {
                    let data = fs.open(node, Stream::Data).unwrap();
                    let mut all = vec![0u8; data.len() as usize];
                    data.read_at(0, &mut all).unwrap();
                    assert_eq!(
                        (all.len() as u64, fnv(&all)),
                        (want.size, want.hash),
                        "x2{path}"
                    );
                }
                _ => assert_eq!(fs.metadata(node).unwrap().size, Some(want.size), "x2{path}"),
            }
        }
        assert_eq!(
            seen,
            self.model.paths.len(),
            "paths missing from the volume"
        );
    }
}

/// Makes a tree with every form of folder, fork and attribute list, then
/// changes and removes much of it. `big` is the size of the largest folder.
fn build(m: &mut Maker, big: usize) -> Result<()> {
    for (i, len) in [0, 1, 4096, 3 * 4096 + 1, 300_000].into_iter().enumerate() {
        m.file(&format!("/file{i}"), i as u64 + 1, len)?;
    }
    // Enough scattered extents for an extent tree.
    m.make("/scattered", S_IFREG | 0o600)?;
    m.write("/scattered", &bytes(9, 600 * 4096), 1, 1)?;
    m.symlink("/short-link", "file1")?;
    m.symlink("/long-link", &"far/".repeat(250))?;
    m.dir("/sf")?;
    for i in 0..3 {
        m.file(&format!("/sf/small{i}"), i, 10)?;
    }
    for (name, count) in [("block", 40), ("leaf", 250), ("node", 1500)] {
        m.dir(&format!("/{name}"))?;
        for i in 0..count {
            m.make(&format!("/{name}/an_entry_number_{i}"), S_IFREG | 0o644)?;
        }
    }
    assert_eq!(m.form("/sf"), Form::Short);
    assert_eq!(m.form("/block"), Form::Block);
    assert_eq!(m.form("/leaf"), Form::Leaf);
    assert_eq!(m.form("/node"), Form::Node);
    // A folder whose index needs a tree of many leaves.
    m.dir("/big")?;
    for i in 0..big {
        m.make(
            &format!("/big/{}_{i}", "long".repeat(1 + i % 11)),
            S_IFREG | 0o644,
        )?;
    }
    m.commit()?;

    // Attributes: short list, leaf, remote values.
    m.file("/tagged", 20, 100)?;
    m.attr("/tagged", "user.colour", Some(b"blue"))?;
    m.attr("/tagged", "trusted.owner", Some(b"x"))?;
    m.file("/many", 21, 100)?;
    // Attribute blocks are file system blocks: a small one holds few.
    let small = m.space.geo.block_size < 4096;
    let keys: u64 = if small { 6 } else { 25 };
    let links = if small { 14 } else { 100 };
    for i in 0..keys {
        m.attr("/many", &format!("user.key{i}"), Some(&bytes(100 + i, 90)))?;
    }
    m.file("/remote", 22, 100)?;
    m.attr("/remote", "user.big", Some(&bytes(30, 8000)))?;
    m.attr("/remote", "user.huge", Some(&bytes(31, 65536)))?;
    m.attr("/remote", "user.small", Some(b"1"))?;
    m.attr("/sf", "user.on-a-folder", Some(&bytes(32, 200)))?;
    m.attr("/leaf", "user.on-a-leaf-folder", Some(&bytes(33, 3000)))?;
    // Together too large for one leaf, though each would stay in it alone.
    m.file("/bulky", 23, 100)?;
    for i in 0..4 {
        m.attr(
            "/bulky",
            &format!("user.bulk{i}"),
            Some(&bytes(200 + i, 1900)),
        )?;
    }
    m.attr("/long-link", "trusted.on-a-link", Some(b"y"))?;
    // Replaced, shrunk back into the inode, and emptied.
    m.attr("/tagged", "user.colour", Some(&bytes(34, 600)))?;
    m.attr("/tagged", "user.colour", Some(b"red"))?;
    for i in 0..keys {
        if i % 3 != 0 {
            m.attr("/many", &format!("user.key{i}"), None)?;
        }
    }
    m.attr("/remote", "user.big", None)?;
    m.attr("/remote", "user.huge", Some(&bytes(35, 9000)))?;
    // Hard links, within a folder and across, until the parent pointers
    // need a leaf.
    m.link("/file1", "/file1-again")?;
    m.link("/file1", "/sf/file1")?;
    m.dir("/links")?;
    for i in 0..links {
        m.link("/file2", &format!("/links/to_two_{i}"))?;
    }
    m.commit()?;

    // Removals that shrink folders, extents and attribute lists.
    for i in 0..1500 {
        if i % 2 == 0 || i > 1000 {
            m.remove(&format!("/node/an_entry_number_{i}"))?;
        }
    }
    for i in 0..250 {
        if i != 7 {
            m.remove(&format!("/leaf/an_entry_number_{i}"))?;
        }
    }
    for i in 0..40 {
        m.remove(&format!("/block/an_entry_number_{i}"))?;
    }
    m.remove("/block")?;
    for i in 0..links {
        if i % 10 != 0 {
            m.remove(&format!("/links/to_two_{i}"))?;
        }
    }
    // Parent pointers left in leaf form for the outside checks (the loop
    // above shrinks `/file2` back into the inode): one file with a few more
    // links than the inode holds, one with a leaf nearly full.
    m.file("/hub", 41, 10)?;
    m.file("/hub-full", 42, 10)?;
    m.dir("/hubs")?;
    for i in 0..if small { 14 } else { 30 } {
        m.link("/hub", &format!("/hubs/hub_name_{i}"))?;
    }
    for i in 0..links {
        m.link("/hub-full", &format!("/hubs/full_name_{i}"))?;
    }
    m.remove("/scattered")?;
    m.remove("/long-link")?;
    m.remove("/remote")?;
    m.remove("/file4")?;
    let victims: Vec<String> = m
        .model
        .paths
        .keys()
        .filter(|p| p.starts_with("/big/"))
        .cloned()
        .collect();
    for (i, path) in victims.iter().enumerate() {
        if i % 5 != 0 {
            m.remove(path)?;
        }
    }
    m.commit()?;

    // Moves: files and folders, across folders and over what is there.
    m.rename("/file3", "/sf/moved")?;
    m.rename(
        "/sf/moved",
        "/sf/renamed-with-a-much-longer-name-than-before",
    )?;
    m.rename("/file0", "/file1-again")?;
    m.dir("/empty")?;
    m.rename("/leaf", "/sf/leaf")?;
    m.rename("/sf/leaf", "/empty")?;
    m.rename("/sf", "/links/sf")?;
    // Space freed above is used again.
    for i in 0..300 {
        m.file(
            &format!("/node/again_{i}"),
            1000 + i,
            (i as usize % 7) * 1000,
        )?;
    }
    m.file("/scattered-again", 50, 200 * 4096)?;
    m.commit()?;
    // A folder emptied entirely and taken away.
    m.dir("/passing")?;
    for i in 0..700 {
        m.make(&format!("/passing/p{i}"), S_IFREG | 0o644)?;
    }
    for i in (0..700).rev() {
        m.remove(&format!("/passing/p{i}"))?;
    }
    m.remove("/passing")?;
    m.commit()
}

/// Fills the volume with a file of four block extents and gives every other
/// one back: no whole inode chunk fits any more, and extent trees get deep.
/// Returns the number of extents the file keeps.
fn fragment(m: &mut Maker) -> Result<usize> {
    let top = m.space.geo.root_ino;
    let ino = m.space.create_node(top, b"hog", S_IFREG | 0o600, NOW)?;
    let mut inode = m.space.read_inode(ino)?;
    let mut off = 0u64;
    let mut pieces = Vec::new();
    loop {
        match m.space.allocate(Request {
            hint: None,
            min: 4,
            max: 4,
            owner: ino,
            offset: off | OFF_UNWRITTEN,
        }) {
            Ok((start, len)) => {
                pieces.push(Ext {
                    off,
                    start,
                    len,
                    unwritten: true,
                });
                off += u64::from(len);
            }
            Err(atlas_fs_core::error::Error::NoSpace { .. }) => break,
            Err(e) => return Err(e),
        }
    }
    let Fork::Map(map) = &mut inode.data else {
        return Err(other("a file without a block map"));
    };
    for e in pieces {
        if (e.start & 7) < 4 && (e.start >> 3) % 2 == 0 {
            m.space
                .free(e.start, e.len, ino, e.rmap_offset(Which::Data))?;
        } else {
            map.insert(e)?;
        }
    }
    let kept = map.extents.len();
    inode.size = off * u64::from(m.space.geo.block_size);
    m.space.write_inode(&mut inode)?;
    Ok(kept)
}

fn sparse_chunks(m: &mut Maker) -> usize {
    let mut found = 0;
    for agno in 0..m.space.geo.ag_count {
        let mut ag = m.space.ag(agno).unwrap();
        let (chunks, _) = ag.audit::<Inobt>().unwrap();
        found += chunks.iter().filter(|c| c.holes != 0).count();
    }
    found
}

#[test]
fn a_fragmented_volume_gets_sparse_inode_chunks_and_extent_trees() {
    let disk = Overlay::new(fixture("w_default"));
    let mut m = Maker::new(disk.clone()).unwrap();
    assert!(fragment(&mut m).unwrap() > 1000);
    m.commit().unwrap();
    build(&mut m, 6000).unwrap();
    assert!(sparse_chunks(&mut m) > 0);
    m.read_back(disk.clone());
    // The big file's extent tree reads back, and it all goes away again.
    let mut space = Space::open(disk).unwrap();
    let root = space.read_inode(space.geo.root_ino).unwrap();
    let hog = space.dir_lookup(&root, b"hog").unwrap().unwrap();
    assert!(
        space
            .read_inode(hog.ino)
            .unwrap()
            .data
            .mapping()
            .unwrap()
            .tree
            .len()
            > 2
    );
    space.remove_name(space.geo.root_ino, b"hog", NOW).unwrap();
    space.sync_super().unwrap();
    space.write_back().unwrap();
    assert!(space.check(true).unwrap().problems.is_empty());
}

fn on_fixture(name: &str, big: usize) {
    let disk = Overlay::new(fixture(name));
    let mut m = Maker::new(disk.clone()).unwrap();
    build(&mut m, big).unwrap();
    m.read_back(disk);
}

#[test]
fn a_tree_of_every_form_reads_back_default() {
    on_fixture("w_default", 3000);
}

#[test]
fn a_tree_of_every_form_reads_back_without_rmap_and_reflink() {
    on_fixture("w_plain", 600);
}

#[test]
fn a_tree_of_every_form_reads_back_4k_sectors() {
    on_fixture("w_sect4k", 600);
}

#[test]
fn what_cannot_be_written_is_refused() {
    let disk = Overlay::new(fixture("w_default"));
    let mut m = Maker::new(disk).unwrap();
    m.file("/f", 1, 10).unwrap();
    m.dir("/d").unwrap();
    m.file("/d/inside", 2, 10).unwrap();
    assert!(m.remove("/d").is_err());
    assert!(m.space.create_node(m.root, b"f", S_IFREG, NOW).is_err());
    m.space.discard();
    assert!(m.space.create_node(m.root, b"..", S_IFREG, NOW).is_err());
    m.space.discard();
}

/// Some 140 names of one file fill a leaf of parent pointers: more go into the
/// node form, and it comes back as they are removed.
#[test]
fn parent_pointers_past_one_leaf_go_into_the_node_form() {
    let disk = Overlay::new(fixture("w_default"));
    let mut m = Maker::new(disk.clone()).unwrap();
    m.file("/f", 1, 10).unwrap();
    m.commit().unwrap();
    for i in 0..600 {
        m.link("/f", &format!("/another_name_{i}")).unwrap();
        m.commit().unwrap();
    }
    m.read_back(disk.clone());
    let check = |disk: &Arc<Overlay>| {
        use atlas_fs_core::fs::FileSystemWrite as _;
        let report = super::mount::mount_writable(disk.clone(), Default::default())
            .unwrap()
            .check()
            .unwrap();
        assert!(report.is_clean(), "{:?}", report.problems);
    };
    check(&disk);
    for i in (0..600).step_by(2) {
        m.remove(&format!("/another_name_{i}")).unwrap();
        m.commit().unwrap();
    }
    m.read_back(disk.clone());
    check(&disk);
    for i in (1..600).step_by(2) {
        m.remove(&format!("/another_name_{i}")).unwrap();
        m.commit().unwrap();
    }
    m.read_back(disk);
}

/// Every kind of block the names code reads, damaged a few bytes at a time
/// with its checksum put right, must end in an error or an answer.
#[test]
fn damaged_folders_attributes_and_inodes_fail_without_panicking() {
    let disk = Overlay::new(fixture("w_default"));
    let mut m = Maker::new(disk.clone()).unwrap();
    for (name, count) in [("sf", 3), ("block", 30), ("leaf", 200), ("node", 700)] {
        m.dir(&format!("/{name}")).unwrap();
        for i in 0..count {
            m.make(&format!("/{name}/an_entry_number_{i}"), S_IFREG)
                .unwrap();
        }
    }
    m.file("/tagged", 1, 10).unwrap();
    for i in 0..20 {
        m.attr("/tagged", &format!("user.k{i}"), Some(&bytes(i, 90)))
            .unwrap();
    }
    m.attr("/tagged", "user.big", Some(&bytes(5, 9000)))
        .unwrap();
    m.symlink("/far", &"far/".repeat(200)).unwrap();
    m.make("/scattered", S_IFREG).unwrap();
    m.write("/scattered", &bytes(2, 300 * 4096), 1, 1).unwrap();
    m.commit().unwrap();

    // The blocks to damage: those of each inode and of its forks.
    let mut blocks: Vec<(u64, usize, Kind, u64)> = Vec::new();
    let paths = [
        "",
        "/sf",
        "/block",
        "/leaf",
        "/node",
        "/tagged",
        "/far",
        "/scattered",
    ];
    for path in paths {
        let ino = m.ino(path);
        let inode = m.space.read_inode(ino).unwrap();
        let geo = m.space.geo.clone();
        let (agno, agino) = geo.split_ino(ino).unwrap();
        let at = geo.offset(agno, agino >> geo.inop_log).unwrap();
        let size = geo.block_size as usize;
        blocks.push((at, size, Kind::Inodes(512), ino));
        let forks = [
            (Some(&inode.data), inode.is_dir()),
            (inode.attr.as_ref(), false),
        ];
        for (fork, dir) in forks {
            let Some(map) = fork.and_then(Fork::mapping) else {
                continue;
            };
            let mut found = Vec::new();
            for &fsb in &map.tree {
                found.push((fsb, Kind::Bmbt));
            }
            if path != "/scattered" {
                for e in &map.extents {
                    for i in 0..u64::from(e.len) {
                        // Folder data and free index blocks check their sum
                        // early; leaf space and attribute blocks later.
                        let leaf_space = ((1 << 23)..(1 << 24)).contains(&(e.off + i));
                        let kind = if dir && !leaf_space {
                            Kind::Dir
                        } else {
                            Kind::Da
                        };
                        found.push((e.start + i, kind));
                    }
                }
            }
            for (fsb, kind) in found {
                let (agno, agbno) = geo.split(fsb).unwrap();
                blocks.push((geo.offset(agno, agbno).unwrap(), size, kind, ino));
            }
        }
    }
    let mut x = 12345u64;
    let mut next = move |below: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % below.max(1) as u64) as usize
    };
    let mut refused = 0;
    for round in 0..1500 {
        let (at, len, kind, ino) = blocks[round % blocks.len()];
        let copy = disk.copy();
        let mut block = vec![0u8; len];
        copy.read_at(at, &mut block).unwrap();
        // Headers and the first entries are where the counts and offsets are.
        let span = if round % 2 == 0 { 128 } else { len };
        for _ in 0..1 + next(4) {
            let spot = match kind {
                Kind::Inodes(size) => {
                    let size = usize::from(size);
                    let agino = m.space.geo.split_ino(ino).unwrap().1 as usize;
                    (agino % (len / size)) * size + next(size)
                }
                _ => next(span),
            };
            match next(3) {
                0 => block[spot] ^= 1 << next(8),
                1 => block[spot] = 0xFF,
                _ => block[spot] = next(256) as u8,
            }
        }
        seal(kind, &mut block).unwrap();
        copy.write_at(at, &block).unwrap();
        let mut space = Space::open(copy).unwrap();
        let Ok(mut inode) = space.read_inode(ino) else {
            refused += 1;
            continue;
        };
        let mut bad = false;
        if inode.is_dir() {
            bad |= space.dir_entries(&inode).is_err();
            bad |= space.dir_lookup(&inode, b"an_entry_number_7").is_err();
            let entry = DirEntry {
                name: b"one more entry".to_vec(),
                ino,
                ftype: 1,
            };
            let mut grown = inode.clone();
            bad |= space.dir_add(&mut grown, &entry).is_err();
            space.discard();
            let mut shrunk = inode.clone();
            bad |= space.dir_remove(&mut shrunk, b"an_entry_number_7").is_err();
            space.discard();
        } else if inode.mode & 0o170_000 == S_IFLNK {
            bad |= space.link_target(&inode).is_err();
        }
        if let Ok(list) = space.attr_list(&inode) {
            for a in &list {
                bad |= space.attr_value(&inode, a).is_err();
            }
        } else {
            bad = true;
        }
        bad |= space
            .attr_set(&mut inode, 0, b"new", &bytes(7, 5000))
            .is_err();
        bad |= space.write_inode(&mut inode).is_err();
        space.discard();
        let (parent, name) = (m.root, path_of(&m, ino));
        if !name.is_empty() {
            bad |= space.remove_name(parent, name.as_bytes(), NOW).is_err();
            space.discard();
        }
        refused += usize::from(bad);
    }
    assert!(refused > 100, "only {refused} damaged blocks were noticed");
}

/// The name of a direct child of `/x2` with inode `ino`.
fn path_of(m: &Maker, ino: u64) -> String {
    m.model
        .paths
        .iter()
        .find(|(p, n)| n.ino == ino && p.matches('/').count() == 1)
        .map(|(p, _)| p[1..].to_owned())
        .unwrap_or_default()
}

/// Builds the tree on the image file `XFS_NAMES_IMAGE` and writes what it
/// should hold to `XFS_NAMES_MANIFEST`.
#[test]
#[ignore = "writes the image named by XFS_NAMES_IMAGE"]
#[allow(clippy::print_stdout)]
fn names_image() {
    let image = std::env::var("XFS_NAMES_IMAGE").expect("XFS_NAMES_IMAGE");
    let manifest = std::env::var("XFS_NAMES_MANIFEST").expect("XFS_NAMES_MANIFEST");
    let big = std::env::var("XFS_NAMES_BIG")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let target = Arc::new(FileTarget::open(std::path::Path::new(&image)).expect("the image"));
    let mut m = Maker::new(target.clone()).unwrap();
    let started = std::time::Instant::now();
    if std::env::var_os("XFS_NAMES_FRAGMENT").is_some() {
        let kept = fragment(&mut m).unwrap();
        println!("hog keeps {kept} extents after {:?}", started.elapsed());
    }
    build(&mut m, big).unwrap();
    println!("sparse inode chunks: {}", sparse_chunks(&mut m));
    println!("built in {:?}", started.elapsed());
    m.read_back(target);
    std::fs::write(manifest, m.manifest()).expect("the manifest");
}
