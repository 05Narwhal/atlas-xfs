// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! POSIX ACLs as XFS stores them and as programs see them.
//!
//! XFS keeps an ACL in the attributes `SGI_ACL_FILE` and `SGI_ACL_DEFAULT`
//! of the trusted namespace: a count, then entries of a 4-byte tag, a 4-byte
//! id, a 2-byte permission word and 2 bytes of padding, big-endian. Programs,
//! and the other Linux filesystems, use the `posix_acl_xattr` form of
//! `system.posix_acl_access` and `system.posix_acl_default`: a version word
//! of 2, then entries of a tag and a permission word (2 bytes each) and a
//! 4-byte id, little-endian. Measured on a kernel-made volume with `xfs_db`
//! and `getfattr`.

use atlas_fs_core::error::Result;

use crate::bytes::{be16, be32};
use crate::invalid;

/// What XFS calls the access ACL, in the trusted namespace.
pub(crate) const ACCESS: &[u8] = b"SGI_ACL_FILE";
/// What XFS calls a folder's default ACL.
pub(crate) const DEFAULT: &[u8] = b"SGI_ACL_DEFAULT";
/// The names programs know them by.
pub(crate) const ACCESS_NAME: &str = "system.posix_acl_access";
pub(crate) const DEFAULT_NAME: &str = "system.posix_acl_default";

/// Version word of the form programs see.
const POSIX_VERSION: u32 = 2;
/// The most entries XFS stores (a value of 64 KiB).
const MAX_ENTRIES: usize = 5461;
/// The longest value XFS stores an ACL in.
pub(crate) const MAX_STORED: usize = 4 + MAX_ENTRIES * 12;

/// How long the form programs see is, for a stored value of `stored` bytes.
pub(crate) fn posix_len(stored: u64) -> u64 {
    (stored.saturating_sub(4) / 12)
        .saturating_mul(8)
        .saturating_add(4)
}

/// The stored ACL `value` in the form programs see.
pub(crate) fn to_posix(value: &[u8]) -> Result<Vec<u8>> {
    let count = be32(value, 0)? as usize;
    if count > MAX_ENTRIES || value.len() != 4usize.saturating_add(count.saturating_mul(12)) {
        return Err(invalid("ACL entry count", count as u64));
    }
    let mut out = Vec::with_capacity(4usize.saturating_add(count.saturating_mul(8)));
    out.extend_from_slice(&POSIX_VERSION.to_le_bytes());
    for i in 0..count {
        let at = 4usize.saturating_add(i.saturating_mul(12));
        let tag = be32(value, at)?;
        // The owner, a user, the group, a group, the mask, the others.
        if !matches!(tag, 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20) {
            return Err(invalid("ACL tag", u64::from(tag)));
        }
        let tag = u16::try_from(tag).unwrap_or(0);
        // Only a named user or group has an id.
        let id = if matches!(tag, 0x02 | 0x08) {
            be32(value, at.saturating_add(4))?
        } else {
            u32::MAX
        };
        let perm = be16(value, at.saturating_add(8))? & 7;
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    Ok(out)
}
