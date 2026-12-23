// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing XFS version 5: the space layer (AG headers, the four space
//! B+trees, the free list), inodes, folders and attributes, the log, and
//! [`mount`], which is the way in.

use atlas_fs_core::error::Result;

use crate::other;

pub(crate) mod ag;
pub(crate) mod alloc;
pub(crate) mod attr;
pub(crate) mod bmap;
pub(crate) mod btree;
pub(crate) mod buf;
pub(crate) mod busy;
pub(crate) mod check;
pub(crate) mod da;
pub(crate) mod dir;
pub(crate) mod dirdata;
pub(crate) mod dirindex;
pub(crate) mod geo;
pub(crate) mod hash;
pub(crate) mod ialloc;
pub(crate) mod inode;
pub(crate) mod log;
pub(crate) mod mount;
pub(crate) mod names;
pub(crate) mod recover;
pub(crate) mod refcount;
mod repair;
pub(crate) mod replay;
pub(crate) mod rmap;
pub(crate) mod shapes;
pub(crate) mod space;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_log;
#[cfg(test)]
mod tests_mount;
#[cfg(test)]
mod tests_names;
#[cfg(test)]
mod tests_outside;
#[cfg(test)]
mod tests_recover;
pub(crate) mod walk;

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    at.checked_add(bytes.len())
        .and_then(|end| buf.get_mut(at..end))
        .ok_or_else(|| other("a structure is shorter than its fields"))?
        .copy_from_slice(bytes);
    Ok(())
}

pub(crate) fn put16(buf: &mut [u8], at: usize, v: u16) -> Result<()> {
    put(buf, at, &v.to_be_bytes())
}

pub(crate) fn put32(buf: &mut [u8], at: usize, v: u32) -> Result<()> {
    put(buf, at, &v.to_be_bytes())
}

pub(crate) fn put64(buf: &mut [u8], at: usize, v: u64) -> Result<()> {
    put(buf, at, &v.to_be_bytes())
}
