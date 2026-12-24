// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Mounting a volume for writing: [`mount_writable`] gives an [`XfsWrite`],
//! the volume as a [`FileSystem`] and as a [`FileSystemWrite`].
//!
//! **Every operation is one logged transaction.** File data goes to blocks
//! that are free in the committed state and is flushed; then the changed
//! metadata is written to the log with a commit record, written in place,
//! and the log is marked clean again, the superblock counters with it. A cut
//! anywhere leaves the volume as it was before the operation or as it is
//! after it, once the log is replayed: by the next [`mount_writable`] or by
//! Linux.
//!
//! **Node ids** are inode numbers, so they stay the same across a rename.
//! Names are bytes on XFS and text here: a name that is not UTF-8 is shown
//! with replacement characters and found again by what it shows as.

use std::collections::HashMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use atlas_fs_core::error::{Error, IoContext, Result};
use atlas_fs_core::fs::{
    Allowed, CheckReport, DirBatch, DirProgress, DirStream, Extent, FileSystem, FileSystemWrite,
    LinkKind, Metadata, NewFile, NewTimes, NodeId, NodeKind, Owner, ProblemKind, SetTimes, Stream,
    Timestamp, UnixMeta, VolumeIdentity, VolumeInfo, WriteSupport, XattrInfo,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::repair::RepairJournal;

use super::attr::{LOCAL, PARENT, ROOT, SECURE};
use super::bmap::{Ext, MAX_LEN, Mapping, Which};
use super::dirdata::DirEntry;
use super::inode::{Fork, Inode, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, Time};
use super::space::{Request, Space};
use crate::{Xfs, acl, invalid, other};

/// Bytes of file data read from the source and written at once.
const CHUNK: usize = 4 << 20;
/// Names remembered from listings and lookups, to find an item again.
const MAX_NAMES: usize = 1 << 20;
/// Folders on the way from one folder to the root.
const MAX_DEPTH: u32 = 4096;
/// The longest value of an extended attribute.
const MAX_XATTR: u64 = 65_536;
const S_ISUID: u16 = 0o4000;
const S_ISGID: u16 = 0o2000;

/// How the volume is mounted for writing. Nothing to choose yet.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct WriteOptions {
    /// Where the old bytes of a repair are kept. `None` (the default): nothing
    /// is saved or noted. With one, the first change of a volume whose
    /// superblock counts are stale keeps the superblock first.
    pub repair: Option<Arc<dyn RepairJournal>>,
}

impl WriteOptions {
    /// The same options with a journal for repairs, which allows them.
    #[must_use]
    pub fn with_repair(mut self, journal: Arc<dyn RepairJournal>) -> Self {
        self.repair = Some(journal);
        self
    }
}

struct State {
    space: Space,
    /// A commit failed part way: the log decides what the volume holds, so
    /// nothing more is written until it is mounted again.
    poisoned: bool,
    closed: bool,
    /// The journal for repairs, until the first change has looked.
    repair: Option<Arc<dyn RepairJournal>>,
}

impl State {
    fn usable(&self) -> Result<()> {
        let reason = if self.closed {
            "the volume was closed"
        } else if self.poisoned {
            "a write failed part way: eject the volume and open it again"
        } else {
            return Ok(());
        };
        Err(Error::ReadOnly {
            reason: reason.into(),
        })
    }
}

/// Where each node was last seen: its folder and the name it showed.
type Names = HashMap<u64, (u64, String)>;

/// An XFS volume mounted for writing.
pub struct XfsWrite {
    reader: Xfs,
    state: Arc<Mutex<State>>,
    names: Arc<Mutex<Names>>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<XfsWrite>();
};

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn note(names: &Mutex<Names>, node: u64, dir: u64, name: &str) {
    let mut map = held(names);
    if map.len() >= MAX_NAMES && !map.contains_key(&node) {
        map.clear();
    }
    map.insert(node, (dir, name.to_owned()));
}

/// Mounts the XFS volume in `target` for writing.
///
/// Refused with [`Error::ReadOnly`] and a reason, before anything is
/// written: version 4 volumes, features this writer does not know, quotas,
/// a realtime section, an external log, and a log that holds changes only
/// Linux can replay. A log this writer left behind after a cut is replayed
/// here, which is the one thing a mount writes.
pub fn mount_writable(target: Arc<dyn BlockTarget>, options: WriteOptions) -> Result<XfsWrite> {
    let mut space = Space::open(Arc::clone(&target))?;
    space.recover()?;
    let source: Arc<dyn BlockSource> = target;
    let reader = crate::mount(source)?;
    Ok(XfsWrite {
        reader,
        state: Arc::new(Mutex::new(State {
            space,
            poisoned: false,
            closed: false,
            repair: options.repair,
        })),
        names: Arc::new(Mutex::new(HashMap::new())),
    })
}

fn time_of(ts: Timestamp) -> Time {
    Time {
        sec: ts.unix_seconds(),
        nsec: ts.subsec_nanos(),
    }
}

fn now() -> Time {
    time_of(Timestamp::from_system_time(SystemTime::now()))
}

fn invalid_name(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: reason.into(),
    }
}

fn valid_name(name: &str) -> Result<&[u8]> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(invalid_name("a name cannot be empty, \".\" or \"..\""));
    }
    if name.contains(['/', '\0']) {
        return Err(invalid_name("a name cannot hold \"/\""));
    }
    if name.len() > 255 {
        return Err(invalid_name("a name can be 255 bytes long at most"));
    }
    Ok(name.as_bytes())
}

/// The inode of a node a caller named.
fn node(space: &mut Space, id: NodeId) -> Result<Inode> {
    if space.geo.split_ino(id.0).is_err() || !space.inode_used(id.0)? {
        return Err(Error::NotFound { node: id.0 });
    }
    let inode = space.read_inode(id.0)?;
    if inode.mode == 0 {
        return Err(Error::NotFound { node: id.0 });
    }
    Ok(inode)
}

fn folder(space: &mut Space, id: NodeId) -> Result<Inode> {
    let inode = node(space, id)?;
    if !inode.is_dir() {
        return Err(Error::NotADirectory { node: id.0 });
    }
    Ok(inode)
}

fn vacant(space: &mut Space, dir: &Inode, name: &str) -> Result<()> {
    if space.dir_lookup(dir, name.as_bytes())?.is_some() {
        return Err(Error::AlreadyExists { name: name.into() });
    }
    Ok(())
}

/// The entry of `dir` that shows as `shown`; with `want`, the one naming
/// that node. Without it, two names that look the same cannot be picked.
fn entry_shown(
    space: &mut Space,
    dir: &Inode,
    shown: &str,
    want: Option<u64>,
) -> Result<Option<DirEntry>> {
    let wanted = |e: &DirEntry| want.is_none_or(|w| e.ino == w);
    if let Some(e) = space.dir_lookup(dir, shown.as_bytes())?
        && wanted(&e)
    {
        return Ok(Some(e));
    }
    let mut found = space
        .dir_entries(dir)?
        .into_iter()
        .filter(|e| wanted(e) && String::from_utf8_lossy(&e.name) == shown);
    let first = found.next();
    if want.is_none() && found.next().is_some() {
        return Err(invalid_name(
            "two names here look the same: neither can be picked",
        ));
    }
    Ok(first)
}

/// The folder and entry that name `item`: where it was last seen, else what
/// its parent pointers or, for a folder, its ".." say.
fn locate(space: &mut Space, names: &Mutex<Names>, item: &Inode) -> Result<(u64, DirEntry)> {
    if item.ino == space.geo.root_ino {
        return Err(invalid_name("the top folder cannot be changed"));
    }
    let seen = held(names).get(&item.ino).cloned();
    if let Some((dir, shown)) = seen
        && let Ok(parent) = folder(space, NodeId(dir))
        && let Some(e) = entry_shown(space, &parent, &shown, Some(item.ino))?
    {
        return Ok((dir, e));
    }
    if space.geo.parent {
        // A list too long to read leaves the other ways.
        let pointers: Vec<_> = space
            .attr_list(item)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.flags & !LOCAL == PARENT)
            .collect();
        if let [one] = pointers.as_slice() {
            let value = space.attr_value(item, one)?;
            let dir = crate::bytes::be64(&value, 0)?;
            let parent = folder(space, NodeId(dir))?;
            if let Some(e) = space.dir_lookup(&parent, &one.name)?
                && e.ino == item.ino
            {
                return Ok((dir, e));
            }
        }
    }
    if item.is_dir() {
        let dir = space.dir_parent(item)?;
        let parent = folder(space, NodeId(dir))?;
        if let Some(e) = space
            .dir_entries(&parent)?
            .into_iter()
            .find(|e| e.ino == item.ino)
        {
            return Ok((dir, e));
        }
    }
    Err(Error::unsupported(
        "open the folder that holds this item first",
    ))
}

/// Makes `name` in `parent`: a node of `kind`, with the owner, mode and
/// dates asked for, else the folder's owner.
fn make(
    space: &mut Space,
    parent: NodeId,
    name: &str,
    kind: u16,
    unix: Option<UnixMeta>,
    times: &NewTimes,
) -> Result<Inode> {
    let dir = folder(space, parent)?;
    let bytes = valid_name(name)?;
    vacant(space, &dir, name)?;
    let default = match kind {
        S_IFDIR => UnixMeta::FOLDER_MODE,
        S_IFLNK => 0o777,
        _ => UnixMeta::FILE_MODE,
    };
    // Under a folder with a default ACL what the program asks for counts, not
    // that less its umask: with no mode named, what `touch` and `mkdir` ask.
    let asked = match &unix {
        Some(m) => m.mode,
        None if kind == S_IFDIR => 0o777,
        None => 0o666,
    };
    let meta = unix.unwrap_or(UnixMeta {
        mode: default,
        uid: dir.uid,
        gid: dir.gid,
    });
    let mut mode = kind | u16::try_from(meta.mode & UnixMeta::PERMISSIONS).unwrap_or(0);
    let mut gid = meta.gid;
    // A set-group-id folder gives its group, and the bit to folders in it.
    if dir.mode & S_ISGID != 0 {
        gid = dir.gid;
        if kind == S_IFDIR {
            mode |= S_ISGID;
        }
    }
    let at = now();
    let ino = space.create_node(parent.0, bytes, mode, at)?;
    let mut item = space.read_inode(ino)?;
    item.uid = meta.uid;
    item.gid = gid;
    if let Some(t) = times.created {
        item.crtime = time_of(t);
    }
    if let Some(t) = times.modified {
        item.mtime = time_of(t);
        item.atime = time_of(t);
    }
    if kind != S_IFLNK {
        let asked = u16::try_from(asked & 0o777).unwrap_or(0);
        inherit_acl(space, &dir, &mut item, asked)?;
    }
    Ok(item)
}

/// Gives the new `item` what its folder `dir` passes on through its default
/// ACL: the access list cut to the mode asked for, and to a folder the default
/// list itself. A symbolic link gets neither.
fn inherit_acl(space: &mut Space, dir: &Inode, item: &mut Inode, asked: u16) -> Result<()> {
    let Some(found) = space
        .attr_list(dir)?
        .into_iter()
        .find(|a| a.flags == ROOT && a.name == acl::DEFAULT)
    else {
        return Ok(());
    };
    let default = space.attr_value(dir, &found)?;
    let access = acl::inherit(&default, asked)?;
    item.mode = (item.mode & !0o777) | access.bits;
    if !access.minimal {
        space.attr_set(item, ROOT, acl::ACCESS, &access.value)?;
    }
    if item.is_dir() {
        space.attr_set(item, ROOT, acl::DEFAULT, &default)?;
    }
    Ok(())
}

fn stopped() -> Error {
    Error::Cancelled
}

/// Writes `len` bytes of `data` into new blocks of `item` and sets its data
/// fork and size. The blocks it had must be unmapped by the caller, after:
/// the new ones are chosen while the old are still in use.
fn write_data(
    space: &mut Space,
    item: &mut Inode,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
) -> Result<()> {
    let size = u64::from(space.geo.block_size);
    let blocks = len.div_ceil(size);
    let free = space.free_blocks()?;
    if blocks > free {
        return Err(Error::NoSpace {
            needed: blocks,
            free,
            what: "volume full",
        });
    }
    let (agno, _) = space.geo.split_ino(item.ino)?;
    let mut hint = Some(space.geo.fsblock(agno, space.geo.header_blocks));
    let mut map = Mapping::default();
    let chunk = u64::try_from(CHUNK).unwrap_or(u64::MAX).max(size);
    let mut buf = Vec::new();
    let mut off = 0u64;
    let mut done = 0u64;
    while off < blocks {
        let max =
            u32::try_from(blocks.saturating_sub(off).min(u64::from(MAX_LEN))).unwrap_or(MAX_LEN);
        let (start, n) = space.allocate(Request {
            hint,
            min: 1,
            max,
            owner: item.ino,
            offset: off,
        })?;
        map.insert(Ext {
            off,
            start,
            len: n,
            unwritten: false,
        })?;
        let (agno, agbno) = space.geo.split(start)?;
        let mut at = space.geo.offset(agno, agbno)?;
        let mut left = u64::from(n).saturating_mul(size);
        while left > 0 {
            let piece = left.min(chunk);
            let want = len.saturating_sub(done).min(piece);
            let piece_len =
                usize::try_from(piece).map_err(|_| invalid("file data length", piece))?;
            let want_len = usize::try_from(want).map_err(|_| invalid("file data length", want))?;
            buf.resize(piece_len, 0);
            let (head, tail) = buf.split_at_mut(want_len.min(piece_len));
            data.read_exact(head).map_err(|e| {
                Error::io(
                    IoContext::Read {
                        offset: done,
                        len: want,
                    },
                    e,
                )
            })?;
            tail.fill(0);
            space.bufs.forget_range(at, piece);
            space.bufs.target().write_at(at, &buf)?;
            at = at.saturating_add(piece);
            left = left.saturating_sub(piece);
            done = done.saturating_add(want);
            if progress(done).is_break() {
                return Err(stopped());
            }
        }
        off = off.saturating_add(u64::from(n));
        hint = start.checked_add(u64::from(n));
    }
    item.data = Fork::Map(map);
    item.size = len;
    Ok(())
}

fn is_acl(name: &str) -> bool {
    name == acl::ACCESS_NAME || name == acl::DEFAULT_NAME
}

fn stored_len(a: &super::attr::Attr) -> u64 {
    match &a.value {
        super::attr::Value::Bytes(v) => v.len() as u64,
        super::attr::Value::Remote { len, .. } => u64::from(*len),
    }
}

/// The namespace and name of the extended attribute `name`.
fn namespace(name: &str) -> Result<(u8, &[u8])> {
    let (flags, rest) = if let Some(rest) = name.strip_prefix("user.") {
        (0, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (ROOT, rest)
    } else if let Some(rest) = name.strip_prefix("security.") {
        (SECURE, rest)
    } else if name == acl::ACCESS_NAME {
        return Ok((ROOT, acl::ACCESS));
    } else if name == acl::DEFAULT_NAME {
        return Ok((ROOT, acl::DEFAULT));
    } else {
        return Err(Error::unsupported(
            "an XFS attribute is named user., trusted. or security.",
        ));
    };
    // XFS's own names for ACLs are not the caller's to write: the bytes would
    // go in unchecked and the mode would not follow.
    if flags == ROOT && (rest.as_bytes() == acl::ACCESS || rest.as_bytes() == acl::DEFAULT) {
        return Err(Error::unsupported(
            "set an access control list as system.posix_acl_access or system.posix_acl_default",
        ));
    }
    if rest.is_empty() || rest.len() > 255 || rest.contains('\0') {
        return Err(invalid_name("an attribute name is 1 to 255 bytes"));
    }
    Ok((flags, rest.as_bytes()))
}

/// The full name of a stored attribute, `None` for what is not one of the
/// user's (parent pointers).
fn full_name(flags: u8, name: &[u8]) -> Option<String> {
    let prefix = match flags & !LOCAL {
        0 => "user.",
        ROOT if name == acl::ACCESS => return Some(acl::ACCESS_NAME.to_owned()),
        ROOT if name == acl::DEFAULT => return Some(acl::DEFAULT_NAME.to_owned()),
        ROOT => "trusted.",
        SECURE => "security.",
        _ => return None,
    };
    Some(format!("{prefix}{}", String::from_utf8_lossy(name)))
}

impl XfsWrite {
    /// Runs one operation as one transaction.
    fn change<T>(&self, op: impl FnOnce(&mut Space) -> Result<T>) -> Result<T> {
        let mut st = held(&self.state);
        st.usable()?;
        // Only inside a write: the first one the caller asks for.
        if let Some(journal) = st.repair.take() {
            st.space.keep_stale_counts(&*journal)?;
        }
        let done = op(&mut st.space).and_then(|v| {
            st.space.sync_super()?;
            Ok(v)
        });
        match done {
            Err(e) => {
                st.space.discard();
                Err(e)
            }
            Ok(v) => match st.space.commit() {
                Ok(()) => Ok(v),
                Err(e) => {
                    // A change larger than the log is refused before any of
                    // it is written; anything else leaves it to the log.
                    st.poisoned |= !matches!(e, Error::NoSpace { .. });
                    st.space.discard();
                    Err(e)
                }
            },
        }
    }

    /// Reads through the writer's buffers, which hold what the target does
    /// between operations.
    fn look<T>(&self, op: impl FnOnce(&mut Space) -> Result<T>) -> Result<T> {
        op(&mut held(&self.state).space)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        unix: Option<UnixMeta>,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let id = self.change(|s| {
            let mut item = make(s, parent, name, S_IFREG, unix, times)?;
            write_data(s, &mut item, data, len, progress)?;
            s.write_inode(&mut item)?;
            Ok(item.ino)
        })?;
        note(&self.names, id, parent.0, name);
        Ok(NodeId(id))
    }

    fn new_folder(
        &self,
        parent: NodeId,
        name: &str,
        times: &NewTimes,
        unix: Option<UnixMeta>,
    ) -> Result<NodeId> {
        let id = self.change(|s| {
            let mut item = make(s, parent, name, S_IFDIR, unix, times)?;
            s.write_inode(&mut item)?;
            Ok(item.ino)
        })?;
        note(&self.names, id, parent.0, name);
        Ok(NodeId(id))
    }

    /// The log's cycle, head and length in 512 byte units.
    #[cfg(test)]
    pub(super) fn log_position(&self) -> (u32, u64, u64) {
        held(&self.state).space.log.position()
    }

    /// The names that lead to `id`.
    #[cfg(test)]
    pub(super) fn link_count(&self, id: NodeId) -> u32 {
        let _state = held(&self.state);
        self.reader.link_count(id).expect("a node")
    }

    /// Changes the inode of `id` alone.
    fn touch(
        &self,
        id: NodeId,
        f: impl FnOnce(&mut Space, &mut Inode) -> Result<()>,
    ) -> Result<()> {
        self.change(|s| {
            let mut item = node(s, id)?;
            item.ctime = now();
            f(s, &mut item)?;
            s.write_inode(&mut item)
        })
    }
}

/// Takes the name `entry` of folder `dir` away; a folder must be empty.
fn unname(space: &mut Space, dir: u64, entry: &DirEntry) -> Result<()> {
    let item = space.read_inode(entry.ino)?;
    if item.is_dir() && !space.dir_entries(&item)?.is_empty() {
        return Err(Error::NotEmpty);
    }
    space.remove_name(dir, &entry.name, now())?;
    Ok(())
}

/// Moves `entry` of folder `from`, which names `item`, to `new_name` in
/// `new_parent`.
fn move_entry(
    s: &mut Space,
    item: &Inode,
    from: u64,
    entry: &DirEntry,
    new_parent: NodeId,
    new_name: &str,
) -> Result<()> {
    let target = folder(s, new_parent)?;
    let name = valid_name(new_name)?;
    if from == new_parent.0 && entry.name == name {
        return Ok(());
    }
    if item.is_dir() {
        let mut up = target.clone();
        let mut steps = 0u32;
        loop {
            if up.ino == item.ino {
                return Err(invalid_name("a folder cannot move into itself"));
            }
            if up.ino == s.geo.root_ino {
                break;
            }
            steps = steps.saturating_add(1);
            if steps > MAX_DEPTH {
                return Err(other("folders that never reach the top"));
            }
            let next = s.dir_parent(&up)?;
            up = folder(s, NodeId(next))?;
        }
    }
    vacant(s, &target, new_name)?;
    s.rename_node(from, &entry.name, new_parent.0, name, now())
}

/// A folder listing that remembers where it saw each node.
struct Listing {
    inner: Box<dyn DirStream>,
    dir: u64,
    state: Arc<Mutex<State>>,
    names: Arc<Mutex<Names>>,
}

impl DirStream for Listing {
    fn next_batch(&mut self, out: &mut DirBatch, max: usize) -> Result<DirProgress> {
        let from = out.len();
        let progress = {
            // Not while a commit is writing the folder's blocks.
            let _state = held(&self.state);
            self.inner.next_batch(out, max)?
        };
        for e in out.iter().skip(from) {
            note(&self.names, e.node.0, self.dir, e.name);
        }
        Ok(progress)
    }
}

impl FileSystem for XfsWrite {
    fn info(&self) -> VolumeInfo {
        let mut info = self.reader.info();
        let size = u64::from(held(&self.state).space.geo.block_size);
        if let Ok(free) = self.look(Space::free_blocks) {
            info.free_bytes = Some(free.saturating_mul(size));
        }
        info
    }

    fn root(&self) -> NodeId {
        self.reader.root()
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let _state = held(&self.state);
        self.reader.metadata(node)
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        let _state = held(&self.state);
        let found = self.reader.lookup(dir, name)?;
        if let Some(n) = found {
            note(&self.names, n.0, dir.0, name);
        }
        Ok(found)
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        let _state = held(&self.state);
        let inner = self.reader.read_dir(dir)?;
        // A link to a folder lists another node's entries: remember none.
        if self.reader.metadata(dir)?.kind != NodeKind::Directory {
            return Ok(inner);
        }
        Ok(Box::new(Listing {
            inner,
            dir: dir.0,
            state: Arc::clone(&self.state),
            names: Arc::clone(&self.names),
        }))
    }

    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        let _state = held(&self.state);
        self.reader.extents(node, stream)
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        let _state = held(&self.state);
        self.reader.open(node, stream)
    }

    fn xattrs(&self, id: NodeId) -> Result<Vec<XattrInfo>> {
        self.look(|s| {
            let item = node(s, id)?;
            Ok(s.attr_list(&item)?
                .into_iter()
                .filter_map(|a| {
                    let stored = stored_len(&a);
                    full_name(a.flags, &a.name).map(|name| {
                        let size = if is_acl(&name) {
                            acl::posix_len(stored)
                        } else {
                            stored
                        };
                        XattrInfo { name, size }
                    })
                })
                .collect())
        })
    }

    fn read_xattr(&self, id: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        self.look(|s| {
            let item = node(s, id)?;
            let found = s
                .attr_list(&item)?
                .into_iter()
                .find(|a| full_name(a.flags, &a.name).is_some_and(|n| n == name));
            let Some(a) = found else {
                return Ok(None);
            };
            let longer = || Error::unsupported("an attribute value longer than the caller takes");
            if is_acl(name) {
                let value = acl::to_posix(&s.attr_value(&item, &a)?)?;
                return if value.len() > max {
                    Err(longer())
                } else {
                    Ok(Some(value))
                };
            }
            if stored_len(&a) > max as u64 {
                return Err(longer());
            }
            Ok(Some(s.attr_value(&item, &a)?))
        })
    }

    fn identity(&self) -> Option<VolumeIdentity> {
        // The superblock as it is now.
        let state = held(&self.state);
        let source: Arc<dyn BlockSource> = state.space.bufs.target().clone();
        crate::mount(source)
            .ok()
            .and_then(|v| v.identity())
            .or_else(|| self.reader.identity())
    }

    fn writer(&self) -> Option<&dyn FileSystemWrite> {
        Some(self)
    }
}

impl FileSystemWrite for XfsWrite {
    fn write_support(&self, id: NodeId) -> WriteSupport {
        if let Err(e) = held(&self.state).usable() {
            return WriteSupport::none(e.to_string());
        }
        let mut support = WriteSupport::all();
        support.links = Allowed::Yes;
        support.streams = Allowed::Yes;
        support.unix = Allowed::Yes;
        if id == self.root() {
            let no = Allowed::No("the top folder cannot be changed".into());
            support.rename = no.clone();
            support.remove = no;
        }
        support
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        self.new_folder(parent, name, times, None)
    }

    fn create_dir_as(
        &self,
        parent: NodeId,
        name: &str,
        times: &NewTimes,
        owner: Owner,
    ) -> Result<NodeId> {
        self.new_folder(parent, name, times, Some(owner.into()))
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        self.new_file(parent, name, data, len, times, None, progress)
    }

    fn create_file_with(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        spec: &NewFile,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        if !spec.holes.is_empty() {
            return Err(Error::unsupported("sparse files"));
        }
        if spec.compress == Some(true) {
            return Err(Error::unsupported("compressed files"));
        }
        // Owner and mode go into the one transaction that makes the file.
        self.new_file(
            parent,
            name,
            data,
            spec.len,
            &spec.times,
            spec.unix,
            progress,
        )
    }

    fn overwrite(
        &self,
        id: NodeId,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        self.change(|s| {
            let mut item = node(s, id)?;
            if item.is_dir() {
                return Err(Error::IsADirectory { node: id.0 });
            }
            if item.mode & S_IFMT != S_IFREG {
                return Err(Error::unsupported("only a file's contents are replaced"));
            }
            let mut old = match std::mem::replace(&mut item.data, Fork::Map(Mapping::default())) {
                Fork::Map(m) => m,
                _ => return Err(other("a file without a list of blocks")),
            };
            write_data(s, &mut item, data, len, progress)?;
            for e in &old.extents {
                s.free(e.start, e.len, item.ino, e.rmap_offset(Which::Data))?;
            }
            // The new list gets a tree of its own, if it needs one.
            s.drop_bmbt(item.ino, Which::Data, &mut old)?;
            let at = now();
            item.mtime = times.modified.map_or(at, time_of);
            item.ctime = at;
            if let Some(t) = times.created {
                item.crtime = time_of(t);
            }
            s.write_inode(&mut item)
        })
    }

    fn rename(&self, id: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        self.change(|s| {
            let item = node(s, id)?;
            let (from, entry) = locate(s, &self.names, &item)?;
            move_entry(s, &item, from, &entry, new_parent, new_name)
        })?;
        note(&self.names, id.0, new_parent.0, new_name);
        Ok(())
    }

    fn rename_name(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
    ) -> Result<()> {
        let moved = self.change(|s| {
            let dir = folder(s, parent)?;
            let entry =
                entry_shown(s, &dir, name, None)?.ok_or(Error::NotFound { node: parent.0 })?;
            let item = node(s, NodeId(entry.ino))?;
            move_entry(s, &item, parent.0, &entry, new_parent, new_name)?;
            Ok(entry.ino)
        })?;
        note(&self.names, moved, new_parent.0, new_name);
        Ok(())
    }

    fn remove(&self, id: NodeId) -> Result<()> {
        self.change(|s| {
            let item = node(s, id)?;
            let (dir, entry) = locate(s, &self.names, &item)?;
            unname(s, dir, &entry)
        })
    }

    fn remove_name(&self, parent: NodeId, name: &str) -> Result<()> {
        self.change(|s| {
            let dir = folder(s, parent)?;
            let entry =
                entry_shown(s, &dir, name, None)?.ok_or(Error::NotFound { node: parent.0 })?;
            unname(s, parent.0, &entry)
        })
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        valid_name(name)?;
        self.look(|s| {
            let dir = folder(s, parent)?;
            vacant(s, &dir, name)
        })
    }

    fn link(&self, id: NodeId, new_parent: NodeId, name: &str) -> Result<()> {
        self.change(|s| {
            let item = node(s, id)?;
            if item.is_dir() {
                return Err(Error::IsADirectory { node: id.0 });
            }
            let dir = folder(s, new_parent)?;
            let bytes = valid_name(name)?;
            vacant(s, &dir, name)?;
            s.link_node(id.0, new_parent.0, bytes, now())
        })
    }

    fn create_link(
        &self,
        parent: NodeId,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<NodeId> {
        if !matches!(kind, LinkKind::Symlink { .. }) {
            return Err(Error::unsupported("junctions are an NTFS thing"));
        }
        if target.is_empty() || target.len() > super::attr::MAX_LINK || target.contains('\0') {
            return Err(invalid_name("a link's target is 1 to 1024 bytes"));
        }
        let id = self.change(|s| {
            let mut item = make(s, parent, name, S_IFLNK, None, times)?;
            s.link_set(&mut item, target.as_bytes())?;
            s.write_inode(&mut item)?;
            Ok(item.ino)
        })?;
        note(&self.names, id, parent.0, name);
        Ok(NodeId(id))
    }

    fn write_xattr(
        &self,
        id: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let (flags, short) = namespace(name)?;
        if len > MAX_XATTR {
            return Err(Error::unsupported("an XFS attribute holds 64 KiB at most"));
        }
        let mut value = vec![0u8; usize::try_from(len).unwrap_or(0)];
        data.read_exact(&mut value)
            .map_err(|e| Error::io(IoContext::Read { offset: 0, len }, e))?;
        if progress(len).is_break() {
            return Err(stopped());
        }
        if !is_acl(name) {
            return self.touch(id, |s, item| s.attr_set(item, flags, short, &value));
        }
        let stored = acl::from_posix(&value)?;
        let default = name == acl::DEFAULT_NAME;
        self.touch(id, |s, item| {
            if item.mode & S_IFMT == S_IFLNK || (default && !item.is_dir()) {
                return Err(Error::unsupported(
                    "a symbolic link has no access control list, and only a folder a default one",
                ));
            }
            if default {
                return s.attr_set(item, flags, short, &stored.value);
            }
            // As Linux does: the mode follows the list, and a list that says
            // no more than the mode is not kept.
            item.mode = (item.mode & !0o777) | stored.bits;
            if stored.minimal {
                s.attr_remove(item, flags, short, None).map(drop)
            } else {
                s.attr_set(item, flags, short, &stored.value)
            }
        })
    }

    fn remove_xattr(&self, id: NodeId, name: &str) -> Result<()> {
        let (flags, short) = namespace(name)?;
        self.touch(id, |s, item| {
            if !s.attr_remove(item, flags, short, None)? {
                return Err(Error::NoSuchStream { node: id.0 });
            }
            Ok(())
        })
    }

    fn set_times(&self, id: NodeId, times: &SetTimes) -> Result<()> {
        self.touch(id, |_, item| {
            if let Some(t) = times.created {
                item.crtime = time_of(t);
            }
            if let Some(t) = times.modified {
                item.mtime = time_of(t);
            }
            if let Some(t) = times.accessed {
                item.atime = time_of(t);
            }
            if let Some(t) = times.changed {
                item.ctime = time_of(t);
            }
            Ok(())
        })
    }

    fn set_mode(&self, id: NodeId, mode: u32) -> Result<()> {
        let bits = u16::try_from(mode & UnixMeta::PERMISSIONS).unwrap_or(0);
        self.touch(id, |s, item| {
            item.mode = (item.mode & S_IFMT) | bits;
            // The access list follows the mode. The reader reads it in every
            // form, so a file with many attributes and no list keeps working.
            let Some(mut list) = self.reader.read_xattr(id, acl::ACCESS_NAME, usize::MAX)? else {
                return Ok(());
            };
            acl::chmod(&mut list, bits)?;
            let stored = acl::from_posix(&list)?;
            s.attr_set(item, ROOT, acl::ACCESS, &stored.value)
        })
    }

    fn set_owner(&self, id: NodeId, uid: u32, gid: u32) -> Result<()> {
        self.touch(id, |_, item| {
            // As Linux: a file that changes hands loses its set-id bits.
            if !item.is_dir() && (item.uid != uid || item.gid != gid) {
                item.mode &= !(S_ISUID | S_ISGID);
            }
            item.uid = uid;
            item.gid = gid;
            Ok(())
        })
    }

    fn check(&self) -> Result<CheckReport> {
        let found = self.look(|s| {
            // From the target, not from what is cached of it.
            s.discard();
            let mut report = s.check(true)?;
            s.check_tree(&mut report)?;
            Ok(report)
        })?;
        let mut report = CheckReport {
            checked: found.checked,
            ..CheckReport::default()
        };
        for problem in found.problems {
            report.add(ProblemKind::Damage, problem);
        }
        Ok(report)
    }

    fn close(&self) -> Result<()> {
        let mut st = held(&self.state);
        if st.closed {
            return Ok(());
        }
        st.closed = true;
        st.space.bufs.target().flush()
    }
}
