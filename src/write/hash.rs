// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name hashes of folders and attributes, measured with `xfs_db hash`.

/// The hash of a name as folder and attribute indexes sort by it: seven bits
/// of rotation per byte, taken four bytes at a time.
pub(crate) fn name_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    let (chunks, rest) = name.as_chunks::<4>();
    for c in chunks {
        let mut word = 0u32;
        for &b in c {
            word = word.wrapping_shl(7) ^ u32::from(b);
        }
        hash = word ^ hash.rotate_left(28);
    }
    if !rest.is_empty() {
        let mut word = 0u32;
        for &b in rest {
            word = word.wrapping_shl(7) ^ u32::from(b);
        }
        let turn = u32::try_from(rest.len()).unwrap_or(0).wrapping_mul(7);
        hash = word ^ hash.rotate_left(turn);
    }
    hash
}

/// The hash of a parent pointer attribute: the entry's name hash with both
/// halves of the parent's inode number (`xfs_db hash -p`).
pub(crate) fn parent_hash(name: &[u8], parent: u64) -> u32 {
    let low = u32::try_from(parent & u64::from(u32::MAX)).unwrap_or(0);
    let high = u32::try_from(parent >> 32).unwrap_or(0);
    name_hash(name) ^ low ^ high
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `xfs_db -c "hash ..."` of xfsprogs 7.2.0.
    #[test]
    fn hashes_equal_xfs_db() {
        for (name, hash) in [
            ("a", 0x61),
            ("ab", 0x30e2),
            ("abc", 0x0018_7163),
            ("abcd", 0x0c38_b1e4),
            ("abcde", 0x1c58_f263),
            ("abcdefgh", 0x4c7a_38f6),
            ("abcdefghi", 0x3d1c_7b4f),
            ("file_number_1", 0xf50c_43ed),
            ("short", 0x3d1b_f973),
            ("a_rather_long_file_name_number_5000", 0x4d2e_82d2),
        ] {
            assert_eq!(name_hash(name.as_bytes()), hash, "{name}");
        }
        for (name, parent, hash) in [
            ("same", 128, 0x0e78_7665),
            ("other_name_here", 128, 0xb556_73d8),
            ("a", 1000, 0x389),
            ("abcd", 1000, 0x0c38_b20c),
            ("a", 0x1_0000_0003, 0x63),
            ("hardlink_number_1", 0x1_0000_0003, 0xd5c4_80a3),
        ] {
            assert_eq!(
                parent_hash(name.as_bytes(), parent),
                hash,
                "{name} {parent}"
            );
        }
    }
}
