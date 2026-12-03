// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing XFS version 5. So far the space layer: the AG headers, the four
//! space B+trees and the free list. Inodes, folders and the log come on top
//! of it; until they do, nothing public reaches this module.

// The operations that call all of this (inodes, folders, the log) are not
// built yet, and some constants and fields are theirs.
#![allow(dead_code)]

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
pub(crate) mod names;
pub(crate) mod refcount;
pub(crate) mod rmap;
pub(crate) mod shapes;
pub(crate) mod space;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_names;
#[cfg(test)]
mod tests_log;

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
