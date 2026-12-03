// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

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
use super::dir::Form;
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

#[test]
fn parent_pointers_past_one_leaf_are_refused() {
    let disk = Overlay::new(fixture("w_default"));
    let mut m = Maker::new(disk).unwrap();
    m.file("/f", 1, 10).unwrap();
    m.commit().unwrap();
    let mut refused = None;
    for i in 0..400 {
        if let Err(e) = m.link("/f", &format!("/another_name_{i}")) {
            refused = Some((i, e));
            break;
        }
        m.commit().unwrap();
    }
    let (at, error) = refused.expect("a limit");
    assert!(at > 90, "refused after only {at} links: {error}");
    m.space.discard();
    m.commit().unwrap();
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
