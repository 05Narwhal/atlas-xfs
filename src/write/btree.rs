// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The per-AG B+trees: lookups, inserts and deletes with splits, merges and
//! redistribution, and a whole-tree audit.
//!
//! A node is decoded, changed and written back into its buffer. Every node is
//! checked when it is read (magic, level, owner, address, UUID, record count,
//! order, block ranges), and every walk goes strictly down a level or is
//! counted against the AG's size, so a damaged tree ends in an error.
//!
//! Layout: a 56 byte header, then the records (leaf), or the keys (twice per
//! entry where records overlap: lowest then highest) followed, after room for
//! the most entries a node holds, by the child block numbers.

use atlas_fs_core::error::Result;

use super::ag::Ag;
use super::buf::Kind;
use super::shapes::{Key, Shape};
use super::{put16, put32};
use crate::bytes::{be16, be32, be64, slice};
use crate::{invalid, limit, other};

/// Bytes of a version 5 per-AG B+tree block header.
pub(crate) const HDR: usize = 56;
/// No sibling.
pub(crate) const NULL: u32 = u32::MAX;

/// A node's entry for one child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Child {
    pub low: Key,
    pub high: Key,
    pub ptr: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Item<R> {
    Rec(R),
    Child(Child),
}

pub(crate) struct Node<R> {
    pub level: u32,
    pub left: u32,
    pub right: u32,
    pub items: Vec<Item<R>>,
}

fn low<S: Shape>(item: &Item<S::Rec>) -> Key {
    match item {
        Item::Rec(r) => S::key(r),
        Item::Child(c) => c.low,
    }
}

fn high<S: Shape>(item: &Item<S::Rec>) -> Key {
    match item {
        Item::Rec(r) => S::high(r),
        Item::Child(c) => c.high,
    }
}

/// The lowest and highest key under a node.
pub(crate) fn bounds<S: Shape>(node: &Node<S::Rec>) -> (Key, Key) {
    let first = node.items.first().map(low::<S>).unwrap_or_default();
    let last = node.items.iter().map(high::<S>).max().unwrap_or_default();
    (first, last)
}

fn child_of<S: Shape>(node: &Node<S::Rec>, index: usize) -> Result<Child> {
    match node.items.get(index) {
        Some(Item::Child(c)) => Ok(*c),
        _ => Err(other("a B+tree node without the child it needs")),
    }
}

fn record_of<S: Shape>(item: Option<&Item<S::Rec>>) -> Option<S::Rec> {
    match item {
        Some(Item::Rec(r)) => Some(*r),
        _ => None,
    }
}

/// The child that holds `key`: the last whose lowest key is not above it.
fn child_index<S: Shape>(node: &Node<S::Rec>, key: &Key) -> usize {
    node.items
        .partition_point(|i| low::<S>(i) <= *key)
        .saturating_sub(1)
}

fn set_child<R>(node: &mut Node<R>, index: usize, child: Child) -> Result<()> {
    *node
        .items
        .get_mut(index)
        .ok_or_else(|| other("a B+tree entry out of range"))? = Item::Child(child);
    Ok(())
}

impl Ag<'_> {
    /// The most entries a node of `S` at `level` holds.
    pub fn capacity<S: Shape>(&self, level: u32) -> usize {
        let room = (self.geo.block_size as usize).saturating_sub(HDR);
        let each = if level == 0 {
            S::REC_LEN
        } else {
            Self::slot_len::<S>().saturating_add(4)
        };
        room.checked_div(each).unwrap_or(0)
    }

    /// The fewest a node other than the root may hold.
    fn minimum<S: Shape>(&self, level: u32) -> usize {
        self.capacity::<S>(level) / 2
    }

    fn slot_len<S: Shape>() -> usize {
        if S::OVERLAP {
            S::KEY_LEN.saturating_mul(2)
        } else {
            S::KEY_LEN
        }
    }

    /// Reads and checks the node at `agbno`, which must be at `level`.
    pub fn read_node<S: Shape>(&mut self, agbno: u32, level: u32) -> Result<Node<S::Rec>> {
        self.check_block(agbno)?;
        let offset = self.block_offset(agbno)?;
        let daddr = self.geo.daddr(self.agno, agbno)?;
        let (agno, ag_len, uuid) = (self.agno, self.len, self.geo.uuid);
        let max = self.capacity::<S>(level);
        let size = self.geo.block_size as usize;
        let b = self.bufs.read(offset, size, Kind::Btree)?;
        if be32(b, 0)? != S::MAGIC {
            return Err(invalid("B+tree block magic", u64::from(be32(b, 0)?)));
        }
        if u32::from(be16(b, 4)?) != level {
            return Err(invalid("bb_level", u64::from(be16(b, 4)?)));
        }
        if be64(b, 16)? != daddr || slice(b, 32, 16)? != uuid || be32(b, 48)? != agno {
            return Err(other("a B+tree block that belongs somewhere else"));
        }
        let count = usize::from(be16(b, 6)?);
        if count > max {
            return Err(invalid("bb_numrecs", count as u64));
        }
        let sibling = |v: u32| -> Result<u32> {
            if v != NULL && (v >= ag_len || v == agbno) {
                return Err(invalid("B+tree sibling", u64::from(v)));
            }
            Ok(v)
        };
        let left = sibling(be32(b, 8)?)?;
        let right = sibling(be32(b, 12)?)?;
        let mut items = Vec::with_capacity(count.saturating_add(1));
        let slot = Self::slot_len::<S>();
        let ptrs = max.saturating_mul(slot).saturating_add(HDR);
        let mut previous: Option<Key> = None;
        for i in 0..count {
            let item = if level == 0 {
                let at = i.saturating_mul(S::REC_LEN).saturating_add(HDR);
                let r = S::read_rec(slice(b, at, S::REC_LEN)?)?;
                S::check(&r, ag_len)?;
                Item::Rec(r)
            } else {
                let at = i.saturating_mul(slot).saturating_add(HDR);
                let lo = S::read_key(slice(b, at, S::KEY_LEN)?)?;
                let hi = if S::OVERLAP {
                    S::read_key(slice(b, at.saturating_add(S::KEY_LEN), S::KEY_LEN)?)?
                } else {
                    lo
                };
                let ptr = be32(b, i.saturating_mul(4).saturating_add(ptrs))?;
                if ptr >= ag_len || ptr == agbno || ptr == 0 {
                    return Err(invalid("B+tree pointer", u64::from(ptr)));
                }
                Item::Child(Child {
                    low: lo,
                    high: hi,
                    ptr,
                })
            };
            let key = low::<S>(&item);
            if previous.is_some_and(|p| p >= key) {
                return Err(other("a B+tree node out of order"));
            }
            previous = Some(key);
            items.push(item);
        }
        Ok(Node {
            level,
            left,
            right,
            items,
        })
    }

    /// Writes `node` over the block at `agbno`, keeping the header fields
    /// that do not change.
    pub fn write_node<S: Shape>(&mut self, agbno: u32, node: &Node<S::Rec>) -> Result<()> {
        let offset = self.block_offset(agbno)?;
        let max = self.capacity::<S>(node.level);
        let count = node.items.len();
        if count > max {
            return Err(other("a B+tree node over its capacity"));
        }
        let size = self.geo.block_size as usize;
        let b = self.bufs.change(offset, size, Kind::Btree)?;
        put16(b, 4, u16::try_from(node.level).map_err(|_| other("level"))?)?;
        put16(
            b,
            6,
            u16::try_from(count).map_err(|_| other("record count"))?,
        )?;
        put32(b, 8, node.left)?;
        put32(b, 12, node.right)?;
        let slot = Self::slot_len::<S>();
        let ptrs = max.saturating_mul(slot).saturating_add(HDR);
        for (i, item) in node.items.iter().enumerate() {
            match item {
                Item::Rec(r) if node.level == 0 => {
                    let at = i.saturating_mul(S::REC_LEN).saturating_add(HDR);
                    S::write_rec(r, range(b, at, S::REC_LEN)?)?;
                }
                Item::Child(c) if node.level > 0 => {
                    let at = i.saturating_mul(slot).saturating_add(HDR);
                    S::write_key(&c.low, range(b, at, S::KEY_LEN)?)?;
                    if S::OVERLAP {
                        let high_at = at.saturating_add(S::KEY_LEN);
                        S::write_key(&c.high, range(b, high_at, S::KEY_LEN)?)?;
                    }
                    put32(b, i.saturating_mul(4).saturating_add(ptrs), c.ptr)?;
                }
                _ => return Err(other("a record and a key mixed in one node")),
            }
        }
        Ok(())
    }

    /// Makes a new node of `S` out of a block of the tree's supply.
    fn new_node<S: Shape>(&mut self, node: &Node<S::Rec>) -> Result<u32> {
        let agbno = self.take_tree_block(S::TREE)?;
        let mut data = vec![0u8; self.geo.block_size as usize];
        put32(&mut data, 0, S::MAGIC)?;
        self.stamp_btree_header(agbno, &mut data)?;
        let offset = self.block_offset(agbno)?;
        self.bufs.create(offset, Kind::Btree, data);
        self.write_node::<S>(agbno, node)?;
        Ok(agbno)
    }

    /// Gives a node's block back to the tree's supply.
    fn free_node<S: Shape>(&mut self, agbno: u32) -> Result<()> {
        let offset = self.block_offset(agbno)?;
        self.bufs.forget(offset);
        self.put_tree_block(S::TREE, agbno)
    }

    fn set_left<S: Shape>(&mut self, agbno: u32, level: u32, left: u32) -> Result<()> {
        if agbno == NULL {
            return Ok(());
        }
        let mut node = self.read_node::<S>(agbno, level)?;
        node.left = left;
        self.write_node::<S>(agbno, &node)
    }

    /// Adds a record. A record with the same key is damage.
    pub fn insert<S: Shape>(&mut self, rec: S::Rec) -> Result<()> {
        S::check(&rec, self.len)?;
        let (root, levels) = self.root(S::TREE)?;
        let top = levels.saturating_sub(1);
        let (whole, split) = self.insert_at::<S>(root, top, rec)?;
        let Some(split) = split else {
            return Ok(());
        };
        let node: Node<S::Rec> = Node {
            level: levels,
            left: NULL,
            right: NULL,
            items: vec![
                Item::Child(Child {
                    low: whole.0,
                    high: whole.1,
                    ptr: root,
                }),
                Item::Child(split),
            ],
        };
        let new_root = self.new_node::<S>(&node)?;
        self.set_root(S::TREE, new_root, levels.saturating_add(1))
    }

    /// Inserts below `agbno`; returns the node's new bounds and, when it was
    /// split, the entry for its new right half.
    fn insert_at<S: Shape>(
        &mut self,
        agbno: u32,
        level: u32,
        rec: S::Rec,
    ) -> Result<((Key, Key), Option<Child>)> {
        let mut node = self.read_node::<S>(agbno, level)?;
        let key = S::key(&rec);
        if level == 0 {
            let at = node.items.partition_point(|i| low::<S>(i) < key);
            if node.items.get(at).is_some_and(|i| low::<S>(i) == key) {
                return Err(other("a record that is already in the B+tree"));
            }
            node.items.insert(at, Item::Rec(rec));
        } else {
            let index = child_index::<S>(&node, &key);
            let child = child_of::<S>(&node, index)?;
            let ((lo, hi), split) = self.insert_at::<S>(child.ptr, level.saturating_sub(1), rec)?;
            set_child(
                &mut node,
                index,
                Child {
                    low: lo,
                    high: hi,
                    ptr: child.ptr,
                },
            )?;
            if let Some(split) = split {
                let after = index.saturating_add(1).min(node.items.len());
                node.items.insert(after, Item::Child(split));
            }
        }
        if node.items.len() <= self.capacity::<S>(level) {
            self.write_node::<S>(agbno, &node)?;
            return Ok((bounds::<S>(&node), None));
        }
        let keep = node.items.len().div_ceil(2);
        let right = Node {
            level,
            left: agbno,
            right: node.right,
            items: node.items.split_off(keep),
        };
        let new = self.new_node::<S>(&right)?;
        self.set_left::<S>(node.right, level, new)?;
        node.right = new;
        self.write_node::<S>(agbno, &node)?;
        let (lo, hi) = bounds::<S>(&right);
        Ok((
            bounds::<S>(&node),
            Some(Child {
                low: lo,
                high: hi,
                ptr: new,
            }),
        ))
    }

    /// Removes the record with `key`. A missing record is damage.
    pub fn delete<S: Shape>(&mut self, key: Key) -> Result<()> {
        let (root, levels) = self.root(S::TREE)?;
        self.delete_at::<S>(root, levels.saturating_sub(1), &key)?;
        // A root with one child gives way to it.
        loop {
            let (root, levels) = self.root(S::TREE)?;
            if levels <= 1 {
                return Ok(());
            }
            let node = self.read_node::<S>(root, levels.saturating_sub(1))?;
            if node.items.len() > 1 {
                return Ok(());
            }
            let child = child_of::<S>(&node, 0)?;
            self.set_root(S::TREE, child.ptr, levels.saturating_sub(1))?;
            self.free_node::<S>(root)?;
        }
    }

    fn delete_at<S: Shape>(&mut self, agbno: u32, level: u32, key: &Key) -> Result<()> {
        let mut node = self.read_node::<S>(agbno, level)?;
        if level == 0 {
            let at = node.items.partition_point(|i| low::<S>(i) < *key);
            if node.items.get(at).is_none_or(|i| low::<S>(i) != *key) {
                return Err(other("a record that is missing from the B+tree"));
            }
            node.items.remove(at);
        } else {
            let index = child_index::<S>(&node, key);
            let child = child_of::<S>(&node, index)?;
            let below = level.saturating_sub(1);
            self.delete_at::<S>(child.ptr, below, key)?;
            let after = self.read_node::<S>(child.ptr, below)?;
            if after.items.len() < self.minimum::<S>(below) && node.items.len() > 1 {
                self.rebalance::<S>(&mut node, index, below)?;
            } else {
                let (lo, hi) = bounds::<S>(&after);
                set_child(
                    &mut node,
                    index,
                    Child {
                        low: lo,
                        high: hi,
                        ptr: child.ptr,
                    },
                )?;
            }
        }
        self.write_node::<S>(agbno, &node)
    }

    /// Child `index` of `parent` has too few entries: it is merged with a
    /// neighbour under the same parent, or the two share their entries.
    fn rebalance<S: Shape>(
        &mut self,
        parent: &mut Node<S::Rec>,
        index: usize,
        level: u32,
    ) -> Result<()> {
        let left_at = if index.saturating_add(1) < parent.items.len() {
            index
        } else {
            index.saturating_sub(1)
        };
        let right_at = left_at.saturating_add(1);
        let left_ptr = child_of::<S>(parent, left_at)?.ptr;
        let right_ptr = child_of::<S>(parent, right_at)?.ptr;
        let mut left = self.read_node::<S>(left_ptr, level)?;
        let mut right = self.read_node::<S>(right_ptr, level)?;
        if left.right != right_ptr || right.left != left_ptr {
            return Err(other("B+tree neighbours that do not point at each other"));
        }
        let total = left.items.len().saturating_add(right.items.len());
        left.items.append(&mut right.items);
        if total <= self.capacity::<S>(level) {
            left.right = right.right;
            self.set_left::<S>(right.right, level, left_ptr)?;
            self.write_node::<S>(left_ptr, &left)?;
            let (lo, hi) = bounds::<S>(&left);
            set_child(
                parent,
                left_at,
                Child {
                    low: lo,
                    high: hi,
                    ptr: left_ptr,
                },
            )?;
            if right_at < parent.items.len() {
                parent.items.remove(right_at);
            }
            return self.free_node::<S>(right_ptr);
        }
        right.items = left.items.split_off(total.div_ceil(2));
        for (at, ptr, node) in [(left_at, left_ptr, &left), (right_at, right_ptr, &right)] {
            self.write_node::<S>(ptr, node)?;
            let (lo, hi) = bounds::<S>(node);
            set_child(
                parent,
                at,
                Child {
                    low: lo,
                    high: hi,
                    ptr,
                },
            )?;
        }
        Ok(())
    }

    /// Replaces the record with `key` by `rec`, which must sort at the same
    /// place (between the same neighbours).
    pub fn replace<S: Shape>(&mut self, key: Key, rec: S::Rec) -> Result<()> {
        S::check(&rec, self.len)?;
        let (root, levels) = self.root(S::TREE)?;
        self.replace_at::<S>(root, levels.saturating_sub(1), &key, rec)?;
        Ok(())
    }

    fn replace_at<S: Shape>(
        &mut self,
        agbno: u32,
        level: u32,
        key: &Key,
        rec: S::Rec,
    ) -> Result<(Key, Key)> {
        let mut node = self.read_node::<S>(agbno, level)?;
        if level == 0 {
            let at = node.items.partition_point(|i| low::<S>(i) < *key);
            match node.items.get_mut(at) {
                Some(item) if low::<S>(item) == *key => *item = Item::Rec(rec),
                _ => return Err(other("a record that is missing from the B+tree")),
            }
        } else {
            let index = child_index::<S>(&node, key);
            let child = child_of::<S>(&node, index)?;
            let (lo, hi) = self.replace_at::<S>(child.ptr, level.saturating_sub(1), key, rec)?;
            set_child(
                &mut node,
                index,
                Child {
                    low: lo,
                    high: hi,
                    ptr: child.ptr,
                },
            )?;
        }
        self.write_node::<S>(agbno, &node)?;
        Ok(bounds::<S>(&node))
    }

    /// The leaf that would hold `key`, going down by the last child whose
    /// lowest key is not above it.
    fn leaf_for<S: Shape>(&mut self, key: &Key) -> Result<Node<S::Rec>> {
        let (root, levels) = self.root(S::TREE)?;
        let mut level = levels.saturating_sub(1);
        let mut node = self.read_node::<S>(root, level)?;
        while level > 0 {
            let child = child_of::<S>(&node, child_index::<S>(&node, key))?;
            level = level.saturating_sub(1);
            node = self.read_node::<S>(child.ptr, level)?;
        }
        Ok(node)
    }

    /// The last record whose key is not above `key`.
    pub fn lookup_le<S: Shape>(&mut self, key: Key) -> Result<Option<S::Rec>> {
        let leaf = self.leaf_for::<S>(&key)?;
        let at = leaf.items.partition_point(|i| low::<S>(i) <= key);
        Ok(at
            .checked_sub(1)
            .and_then(|i| record_of::<S>(leaf.items.get(i))))
    }

    /// The last record whose key is below `key`.
    pub fn lookup_lt<S: Shape>(&mut self, key: Key) -> Result<Option<S::Rec>> {
        let leaf = self.leaf_for::<S>(&key)?;
        let at = leaf.items.partition_point(|i| low::<S>(i) < key);
        if let Some(i) = at.checked_sub(1) {
            return Ok(record_of::<S>(leaf.items.get(i)));
        }
        // The key is the first of its leaf: the record is the left one's last.
        if leaf.left == NULL {
            return Ok(None);
        }
        let left = self.read_node::<S>(leaf.left, 0)?;
        Ok(record_of::<S>(left.items.last()))
    }

    /// The first record whose key is not below `key`, or with `above`, the
    /// first above it.
    fn lookup_from<S: Shape>(&mut self, key: Key, above: bool) -> Result<Option<S::Rec>> {
        let leaf = self.leaf_for::<S>(&key)?;
        let at = leaf
            .items
            .partition_point(|i| low::<S>(i) < key || (above && low::<S>(i) == key));
        if at < leaf.items.len() {
            return Ok(record_of::<S>(leaf.items.get(at)));
        }
        if leaf.right == NULL {
            return Ok(None);
        }
        let right = self.read_node::<S>(leaf.right, 0)?;
        let found = record_of::<S>(right.items.first());
        if found.is_some_and(|r| S::key(&r) < key) {
            return Err(other("B+tree leaves out of order"));
        }
        Ok(found)
    }

    /// The first record whose key is not below `key`.
    pub fn lookup_ge<S: Shape>(&mut self, key: Key) -> Result<Option<S::Rec>> {
        self.lookup_from::<S>(key, false)
    }

    /// The first record whose key is above `key`.
    pub fn lookup_gt<S: Shape>(&mut self, key: Key) -> Result<Option<S::Rec>> {
        self.lookup_from::<S>(key, true)
    }

    /// Every record that covers a block of `first..=last`, in key order.
    pub fn overlapping<S: Shape>(&mut self, first: u32, last: u32) -> Result<Vec<S::Rec>> {
        let (root, levels) = self.root(S::TREE)?;
        let mut out = Vec::new();
        let mut budget = self.len;
        self.overlap_at::<S>(
            root,
            levels.saturating_sub(1),
            (first, last),
            &mut budget,
            &mut out,
        )?;
        Ok(out)
    }

    fn overlap_at<S: Shape>(
        &mut self,
        agbno: u32,
        level: u32,
        want: (u32, u32),
        budget: &mut u32,
        out: &mut Vec<S::Rec>,
    ) -> Result<()> {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| limit("B+tree blocks in one search", u64::from(self.len)))?;
        let node = self.read_node::<S>(agbno, level)?;
        let count = node.items.len();
        for (i, item) in node.items.iter().enumerate() {
            match item {
                Item::Rec(r) => {
                    let (start, n) = S::blocks(r);
                    if start <= want.1 && start.saturating_add(n) > want.0 {
                        out.push(*r);
                    }
                }
                Item::Child(c) => {
                    if c.low[0] > u64::from(want.1) {
                        break;
                    }
                    // Without a highest key, a child ends where the next begins.
                    let reaches = if S::OVERLAP {
                        c.high[0] >= u64::from(want.0)
                    } else {
                        i.saturating_add(1) >= count
                            || node
                                .items
                                .get(i.saturating_add(1))
                                .is_some_and(|n| low::<S>(n)[0] > u64::from(want.0))
                    };
                    if reaches {
                        self.overlap_at::<S>(c.ptr, level.saturating_sub(1), want, budget, out)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Walks the whole tree and checks everything a repair tool would: node
    /// fill, sibling links, parent keys and record order. Returns the records
    /// and the tree's blocks.
    pub fn audit<S: Shape>(&mut self) -> Result<(Vec<S::Rec>, Vec<u32>)> {
        let (root, levels) = self.root(S::TREE)?;
        let mut level = levels.saturating_sub(1);
        let mut row: Vec<(u32, Option<Child>)> = vec![(root, None)];
        let mut blocks = Vec::new();
        let mut records: Vec<S::Rec> = Vec::new();
        loop {
            let mut next = Vec::new();
            for (i, &(ptr, entry)) in row.iter().enumerate() {
                if blocks.len() >= self.len as usize {
                    return Err(limit("B+tree blocks", u64::from(self.len)));
                }
                blocks.push(ptr);
                let node = self.read_node::<S>(ptr, level)?;
                let left = i
                    .checked_sub(1)
                    .and_then(|j| row.get(j))
                    .map_or(NULL, |e| e.0);
                let right = row.get(i.saturating_add(1)).map_or(NULL, |e| e.0);
                if node.left != left || node.right != right {
                    return Err(other("B+tree sibling links are wrong"));
                }
                if let Some(entry) = entry {
                    if node.items.len() < self.minimum::<S>(level) {
                        return Err(other("a B+tree node under half full"));
                    }
                    let (lo, hi) = bounds::<S>(&node);
                    if entry.low != lo || (S::OVERLAP && entry.high != hi) {
                        return Err(other("a B+tree key that is not its child's"));
                    }
                } else if level > 0 && node.items.len() < 2 {
                    return Err(other("a B+tree root with one child"));
                }
                for item in &node.items {
                    match item {
                        Item::Rec(r) => {
                            if records.last().is_some_and(|p| S::key(p) >= S::key(r)) {
                                return Err(other("B+tree records out of order"));
                            }
                            records.push(*r);
                        }
                        Item::Child(c) => next.push((c.ptr, Some(*c))),
                    }
                }
            }
            if level == 0 {
                return Ok((records, blocks));
            }
            level = level.saturating_sub(1);
            if next.is_empty() || next.len() > self.len as usize {
                return Err(other("a B+tree level that is empty or too wide"));
            }
            row = next;
        }
    }
}

fn range(b: &mut [u8], at: usize, len: usize) -> Result<&mut [u8]> {
    at.checked_add(len)
        .and_then(|end| b.get_mut(at..end))
        .ok_or_else(|| other("a structure is shorter than its fields"))
}
