// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The tree: making, linking, moving and removing names, with the link counts
//! and parent pointers that go with them. The checks a user's operation needs
//! (permissions, moving a folder into itself) are the caller's. A call that
//! fails has changed buffers: discard them.

use atlas_fs_core::error::Result;

use super::attr::{PARENT, parent_value};
use super::bmap::{Mapping, Which};
use super::dir::FT_DIR;
use super::dirdata::DirEntry;
use super::inode::{Fork, Inode, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, Time};
use super::space::Space;
use crate::{invalid, other};

/// The file type byte folder entries carry.
pub(crate) fn ftype_of(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => 1,
        S_IFDIR => FT_DIR,
        0o020_000 => 3,
        0o060_000 => 4,
        0o010_000 => 5,
        0o140_000 => 6,
        S_IFLNK => 7,
        _ => 0,
    }
}

impl Space {
    fn folder(&mut self, ino: u64) -> Result<Inode> {
        let inode = self.read_inode(ino)?;
        if !inode.is_dir() {
            return Err(invalid("not a folder", ino));
        }
        Ok(inode)
    }

    fn add_parent(&mut self, child: &mut Inode, parent: &Inode, name: &[u8]) -> Result<()> {
        if !self.geo.parent {
            return Ok(());
        }
        let value = parent_value(parent.ino, parent.generation);
        self.attr_set(child, PARENT, name, &value)
    }

    fn drop_parent(&mut self, child: &mut Inode, parent: &Inode, name: &[u8]) -> Result<()> {
        if !self.geo.parent {
            return Ok(());
        }
        let value = parent_value(parent.ino, parent.generation);
        if !self.attr_remove(child, PARENT, name, Some(&value))? {
            return Err(invalid("a name without its parent pointer", child.ino));
        }
        Ok(())
    }

    /// Makes an empty file, folder or node of `mode` named `name`.
    pub fn create_node(&mut self, parent: u64, name: &[u8], mode: u16, now: Time) -> Result<u64> {
        let mut folder = self.folder(parent)?;
        let (agno, agino) = self.geo.split_ino(parent)?;
        let ino = self.alloc_inode(agno, agino)?;
        let old = self.read_inode(ino)?;
        if old.mode != 0 {
            return Err(invalid("a free inode that is in use", ino));
        }
        let mut child = Inode::new(&self.geo, ino, mode, old.generation, now);
        child.change_count = old.change_count;
        child.lsn = old.lsn;
        if child.is_dir() {
            child.nlink = 2;
            self.dir_init(&mut child, parent)?;
            folder.nlink = folder.nlink.saturating_add(1);
        } else if mode & S_IFMT != S_IFREG && mode & S_IFMT != S_IFLNK {
            child.data = Fork::Dev(0);
        }
        let entry = DirEntry {
            name: name.to_vec(),
            ino,
            ftype: ftype_of(mode),
        };
        self.dir_add(&mut folder, &entry)?;
        self.add_parent(&mut child, &folder, name)?;
        folder.mtime = now;
        folder.ctime = now;
        self.write_inode(&mut child)?;
        self.write_inode(&mut folder)?;
        Ok(ino)
    }

    /// Gives a file (not a folder) one more name.
    pub fn link_node(&mut self, ino: u64, parent: u64, name: &[u8], now: Time) -> Result<()> {
        let mut folder = self.folder(parent)?;
        let mut child = self.read_inode(ino)?;
        if child.is_dir() || child.mode == 0 {
            return Err(invalid("not a file to link", ino));
        }
        let entry = DirEntry {
            name: name.to_vec(),
            ino,
            ftype: ftype_of(child.mode),
        };
        self.dir_add(&mut folder, &entry)?;
        child.nlink = child
            .nlink
            .checked_add(1)
            .ok_or_else(|| other("too many links"))?;
        self.add_parent(&mut child, &folder, name)?;
        child.ctime = now;
        folder.mtime = now;
        folder.ctime = now;
        self.write_inode(&mut child)?;
        self.write_inode(&mut folder)
    }

    /// Takes the name `name` away; the node goes with its last name. A folder
    /// must be empty.
    pub fn remove_name(&mut self, parent: u64, name: &[u8], now: Time) -> Result<u64> {
        let mut folder = self.folder(parent)?;
        let entry = self
            .dir_lookup(&folder, name)?
            .ok_or_else(|| other("no entry of that name in the folder"))?;
        let mut child = self.read_inode(entry.ino)?;
        if child.is_dir() && !self.dir_entries(&child)?.is_empty() {
            return Err(other("the folder is not empty"));
        }
        self.dir_remove(&mut folder, name)?;
        if child.is_dir() {
            folder.nlink = folder.nlink.saturating_sub(1);
            child.nlink = 0;
        } else {
            child.nlink = child.nlink.saturating_sub(1);
        }
        folder.mtime = now;
        folder.ctime = now;
        self.write_inode(&mut folder)?;
        if child.nlink == 0 {
            self.destroy(&mut child)?;
        } else {
            self.drop_parent(&mut child, &folder, name)?;
            child.ctime = now;
            self.write_inode(&mut child)?;
        }
        Ok(entry.ino)
    }

    /// Frees everything an inode without a name owns, and the inode.
    fn destroy(&mut self, inode: &mut Inode) -> Result<()> {
        match inode.mode & S_IFMT {
            S_IFDIR => self.dir_clear(inode)?,
            S_IFLNK => {
                if let Fork::Map(m) = &mut inode.data {
                    self.unmap_blocks(inode.ino, Which::Data, m, 0, u64::MAX)?;
                }
            }
            _ => self.truncate_data(inode)?,
        }
        if let Fork::Map(m) = &mut inode.data {
            self.drop_bmbt(inode.ino, Which::Data, m)?;
        }
        self.attr_clear(inode)?;
        self.clear_inode(inode.ino)?;
        self.free_inode(inode.ino)
    }

    /// Frees a file's blocks. The caller writes the inode.
    pub fn truncate_data(&mut self, inode: &mut Inode) -> Result<()> {
        if let Fork::Map(m) = &mut inode.data {
            for e in std::mem::take(&mut m.extents) {
                self.free(e.start, e.len, inode.ino, e.rmap_offset(Which::Data))?;
            }
        } else {
            inode.data = Fork::Map(Mapping::default());
        }
        inode.size = 0;
        Ok(())
    }

    /// Moves `old` in folder `from` to `new` in folder `to`, replacing what
    /// is there: a file by a file, an empty folder by a folder.
    pub fn rename_node(
        &mut self,
        from: u64,
        old: &[u8],
        to: u64,
        new: &[u8],
        now: Time,
    ) -> Result<()> {
        let source = self.folder(from)?;
        let entry = self
            .dir_lookup(&source, old)?
            .ok_or_else(|| other("no entry of that name in the folder"))?;
        if from == to && old == new {
            return Ok(());
        }
        let target = self.folder(to)?;
        if let Some(there) = self.dir_lookup(&target, new)? {
            if there.ino == entry.ino {
                return Err(other("both names are the same file"));
            }
            if (there.ftype == FT_DIR) != (entry.ftype == FT_DIR) {
                return Err(other("a folder and a file cannot replace each other"));
            }
            self.remove_name(to, new, now)?;
        }
        let is_dir = entry.ftype == FT_DIR;
        let mut source = self.folder(from)?;
        self.dir_remove(&mut source, old)?;
        if is_dir && from != to {
            source.nlink = source.nlink.saturating_sub(1);
        }
        source.mtime = now;
        source.ctime = now;
        self.write_inode(&mut source)?;
        let mut target = self.folder(to)?;
        let moved = DirEntry {
            name: new.to_vec(),
            ..entry
        };
        self.dir_add(&mut target, &moved)?;
        if is_dir && from != to {
            target.nlink = target.nlink.saturating_add(1);
        }
        target.mtime = now;
        target.ctime = now;
        self.write_inode(&mut target)?;
        let mut child = self.read_inode(moved.ino)?;
        if is_dir && from != to {
            self.dir_replace(&mut child, b"..", to, FT_DIR)?;
        }
        // The new pointer first, so that the list never passes through empty.
        self.add_parent(&mut child, &target, new)?;
        self.drop_parent(&mut child, &source, old)?;
        child.ctime = now;
        self.write_inode(&mut child)
    }
}
