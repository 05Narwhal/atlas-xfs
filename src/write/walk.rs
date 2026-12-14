// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer's check of the tree: every name against its inode, the link
//! counts, parent pointers, the hash indexes, each fork's blocks against the
//! reverse mapping (or the free space where there is none), and the inode
//! trees against what the names reach. It never writes.

use std::collections::{HashMap, HashSet};

use atlas_fs_core::error::{Error, Result};

use super::attr::{LOCAL, PARENT, parent_value};
use super::bmap::{Ext, Mapping, Which};
use super::check::Report;
use super::dir::FT_DIR;
use super::geo::sb_at;
use super::ialloc::Inobt;
use super::inode::{Fork, Inode};
use super::names::ftype_of;
use super::shapes::{Bno, Map, OFF_BMBT, OFF_FLAGS, Rmap};
use super::space::Space;
use crate::bytes::be64;
use crate::limit;

/// Folders and files looked at, at most.
const MAX_NODES: usize = 1 << 22;
const NULL_INO: u64 = u64::MAX;

/// A run of blocks one fork owns, in one AG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Owned {
    agno: u32,
    owner: u64,
    /// The flags of the offset word.
    flags: u64,
    start: u32,
    count: u32,
    /// The file block, 0 for blocks of a tree.
    offset: u64,
}

/// Joins runs that continue each other, so that two ways of cutting the same
/// blocks into records compare equal.
fn joined(mut runs: Vec<Owned>) -> Vec<Owned> {
    runs.sort_unstable_by_key(|r| (r.agno, r.owner, r.flags, r.start));
    let mut out: Vec<Owned> = Vec::with_capacity(runs.len());
    for r in runs {
        if let Some(last) = out.last_mut()
            && (last.agno, last.owner, last.flags) == (r.agno, r.owner, r.flags)
            && last.start.checked_add(last.count) == Some(r.start)
            && (r.flags & OFF_BMBT != 0
                || last.offset.checked_add(u64::from(last.count)) == Some(r.offset))
        {
            last.count = last.count.saturating_add(r.count);
            continue;
        }
        out.push(r);
    }
    out
}

/// What the walk gathers about one inode.
#[derive(Default)]
struct Seen {
    names: u32,
    folders: u32,
}

impl Space {
    fn fork_runs(&self, ino: u64, which: Which, m: &Mapping, out: &mut Vec<Owned>) -> Result<()> {
        for e in &m.extents {
            let (agno, start) = self.geo.split(e.start)?;
            let word = Ext::rmap_offset(e, which);
            out.push(Owned {
                agno,
                owner: ino,
                flags: word & OFF_FLAGS,
                start,
                count: e.len,
                offset: word & !OFF_FLAGS,
            });
        }
        for &fsb in &m.tree {
            let (agno, start) = self.geo.split(fsb)?;
            out.push(Owned {
                agno,
                owner: ino,
                flags: which.flags() | OFF_BMBT,
                start,
                count: 1,
                offset: 0,
            });
        }
        Ok(())
    }

    fn inode_runs(&self, inode: &Inode, out: &mut Vec<Owned>) -> Result<()> {
        if let Fork::Map(m) = &inode.data {
            self.fork_runs(inode.ino, Which::Data, m, out)?;
        }
        if let Some(Fork::Map(m)) = &inode.attr {
            self.fork_runs(inode.ino, Which::Attr, m, out)?;
        }
        Ok(())
    }

    /// Checks the folder tree from the root and what it implies about the
    /// inode trees and the block owners.
    pub fn check_tree(&mut self, report: &mut Report) -> Result<()> {
        let root = self.geo.root_ino;
        let mut seen: HashMap<u64, Seen> = HashMap::new();
        let mut inodes: HashMap<u64, Inode> = HashMap::new();
        let mut folders = vec![(root, root)];
        let mut entered: HashSet<u64> = HashSet::from([root]);
        let mut runs = Vec::new();
        inodes.insert(root, self.read_inode(root)?);
        seen.entry(root).or_default();
        while let Some((ino, parent)) = folders.pop() {
            let Some(dir) = inodes.get(&ino).cloned() else {
                continue;
            };
            match self.dir_parent(&dir) {
                Ok(up) if up == parent => {}
                Ok(up) => report.problem(format!("folder {ino}: \"..\" is {up}, not {parent}")),
                Err(e) => report.problem(format!("folder {ino}: {e}")),
            }
            let entries = match self.dir_entries(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    report.problem(format!("folder {ino}: {e}"));
                    continue;
                }
            };
            for entry in entries {
                report.checked = report.checked.saturating_add(1);
                let shown = String::from_utf8_lossy(&entry.name).into_owned();
                match self.dir_lookup(&dir, &entry.name) {
                    Ok(Some(found)) if found.ino == entry.ino => {}
                    _ => report.problem(format!("folder {ino}: the index misses {shown:?}")),
                }
                if let std::collections::hash_map::Entry::Vacant(slot) = inodes.entry(entry.ino) {
                    match self.read_inode(entry.ino) {
                        Ok(child) if child.mode != 0 => {
                            slot.insert(child);
                        }
                        Ok(_) => {
                            report.problem(format!("{shown:?} names the free inode {}", entry.ino));
                            continue;
                        }
                        Err(e) => {
                            report.problem(format!("{shown:?}, inode {}: {e}", entry.ino));
                            continue;
                        }
                    }
                }
                if inodes.len() > MAX_NODES {
                    return Err(limit("files checked", MAX_NODES as u64));
                }
                let Some(child) = inodes.get(&entry.ino).cloned() else {
                    continue;
                };
                if ftype_of(child.mode) != entry.ftype {
                    report.problem(format!("{shown:?}: the entry says type {}", entry.ftype));
                }
                if self.geo.parent {
                    let value = parent_value(dir.ino, dir.generation);
                    match self.attr_list(&child) {
                        Ok(list) => {
                            let named = list.iter().any(|a| {
                                a.flags & !LOCAL == PARENT
                                    && a.name == entry.name
                                    && matches!(&a.value, super::attr::Value::Bytes(v) if *v == value)
                            });
                            if !named {
                                report.problem(format!("{shown:?}: no parent pointer"));
                            }
                        }
                        Err(Error::Unsupported(_)) => {}
                        Err(e) => report.problem(format!("{shown:?}: {e}")),
                    }
                }
                let named = seen.entry(entry.ino).or_default();
                named.names = named.names.saturating_add(1);
                if entry.ftype == FT_DIR {
                    let holder = seen.entry(ino).or_default();
                    holder.folders = holder.folders.saturating_add(1);
                    if entered.insert(entry.ino) {
                        folders.push((entry.ino, ino));
                    } else {
                        report.problem(format!("{shown:?}: a folder with two names"));
                    }
                }
            }
        }
        for (ino, inode) in &inodes {
            let found = seen.get(ino);
            let want = if inode.is_dir() {
                2u32.saturating_add(found.map_or(0, |s| s.folders))
            } else {
                found.map_or(0, |s| s.names)
            };
            if inode.nlink != want {
                report.problem(format!(
                    "inode {ino}: link count {}, counted {want}",
                    inode.nlink
                ));
            }
            self.inode_runs(inode, &mut runs)?;
        }
        self.check_allocated(&inodes, &mut runs, report)?;
        self.check_owners(runs, report)
    }

    /// Every allocated inode is reached by a name or is one of the volume's
    /// own, every reached one is allocated, and the superblock counts them.
    fn check_allocated(
        &mut self,
        inodes: &HashMap<u64, Inode>,
        runs: &mut Vec<Owned>,
        report: &mut Report,
    ) -> Result<()> {
        let len = self.geo.sect_size as usize;
        let sb = self.bufs.read(0, len, super::buf::Kind::Super)?;
        let mut own = Vec::new();
        for at in sb_at::SYSTEM_INODES {
            let ino = be64(sb, at)?;
            if ino != 0 && ino != NULL_INO {
                own.push(ino);
            }
        }
        let (icount, ifree) = (be64(sb, sb_at::ICOUNT)?, be64(sb, sb_at::IFREE)?);
        let counted = self.inode_counts()?;
        if counted != (icount, ifree) {
            report.problem(format!(
                "superblock inodes {icount}/{ifree}, counted {}/{}",
                counted.0, counted.1
            ));
        }
        for &ino in &own {
            if !inodes.contains_key(&ino) {
                let inode = self.read_inode(ino)?;
                self.inode_runs(&inode, runs)?;
            }
        }
        let mut allocated = HashSet::new();
        for agno in 0..self.geo.ag_count {
            let (chunks, _) = self.ag(agno)?.audit::<Inobt>()?;
            for c in chunks {
                for i in 0..64u32 {
                    let bit = 1u64.checked_shl(i).unwrap_or(0);
                    if c.free & bit == 0 && c.hole_bits() & bit == 0 {
                        let ino = self.geo.ino(agno, c.start.saturating_add(i));
                        allocated.insert(ino);
                        if allocated.len() > MAX_NODES {
                            return Err(limit("inodes checked", MAX_NODES as u64));
                        }
                        if !inodes.contains_key(&ino) && !own.contains(&ino) {
                            report.problem(format!("inode {ino} is allocated and has no name"));
                        }
                    }
                }
            }
        }
        for ino in inodes.keys() {
            if !allocated.contains(ino) {
                report.problem(format!("inode {ino} has a name and is free"));
            }
        }
        Ok(())
    }

    /// The blocks the forks list against the reverse mapping, else against
    /// the free space.
    fn check_owners(&mut self, runs: Vec<Owned>, report: &mut Report) -> Result<()> {
        let runs = joined(runs);
        report.checked = report.checked.saturating_add(runs.len() as u64);
        for agno in 0..self.geo.ag_count {
            let listed: Vec<Owned> = runs.iter().filter(|r| r.agno == agno).copied().collect();
            let mut ag = self.ag(agno)?;
            if ag.geo.rmap {
                let (records, _) = ag.audit::<Rmap>()?;
                let mapped = joined(
                    records
                        .iter()
                        // The volume's own owners sit above every inode number.
                        .filter(|m: &&Map| m.owner >> 63 == 0)
                        .map(|m| Owned {
                            agno,
                            owner: m.owner,
                            flags: m.offset & OFF_FLAGS,
                            start: m.start,
                            count: m.count,
                            offset: m.offset & !OFF_FLAGS,
                        })
                        .collect(),
                );
                if mapped != listed {
                    let only = |a: &[Owned], b: &[Owned]| {
                        a.iter()
                            .filter(|r| !b.contains(r))
                            .take(3)
                            .copied()
                            .collect::<Vec<_>>()
                    };
                    report.problem(format!(
                        "AG {agno}: the files list {:?} and the reverse mapping {:?}",
                        only(&listed, &mapped),
                        only(&mapped, &listed)
                    ));
                }
                continue;
            }
            let (free, _) = ag.audit::<Bno>()?;
            for r in &listed {
                let end = r.start.saturating_add(r.count);
                if free.iter().any(|f| f.start < end && r.start < f.end()) {
                    report.problem(format!("AG {agno}: blocks of inode {} are free", r.owner));
                }
            }
        }
        Ok(())
    }
}
