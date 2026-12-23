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

use atlas_fs_core::error::{Error, Result};

use crate::bytes::{be16, be32, le16, le32};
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

const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// An ACL as it goes to the disk, and what it says about the permission bits.
pub(crate) struct Stored {
    pub value: Vec<u8>,
    /// The `rwxrwxrwx` bits the inode's mode carries for this ACL.
    pub bits: u16,
    /// Whether it says no more than those bits do.
    pub minimal: bool,
}

fn refused() -> Error {
    Error::unsupported("an access control list Linux would not take")
}

/// The stored form of `value`, the form programs see. What Linux refuses is
/// refused: tags out of order, not exactly one entry each for the owner, the
/// owning group and others, named entries without a mask or an id, permission
/// bits above `rwx`.
pub(crate) fn from_posix(value: &[u8]) -> Result<Stored> {
    let body = value.len().checked_sub(4).ok_or_else(refused)?;
    let count = body / 8;
    if le32(value, 0)? != POSIX_VERSION || body % 8 != 0 || count > MAX_ENTRIES {
        return Err(refused());
    }
    let mut out = Vec::with_capacity(4usize.saturating_add(count.saturating_mul(12)));
    out.extend_from_slice(&u32::try_from(count).map_err(|_| refused())?.to_be_bytes());
    let (mut last, mut seen, mut bits, mut mask) = (0u16, 0u16, 0u16, None);
    for i in 0..count {
        let at = 4usize.saturating_add(i.saturating_mul(8));
        let tag = le16(value, at)?;
        let perm = le16(value, at.saturating_add(2))?;
        let named = matches!(tag, USER | GROUP);
        let known = matches!(tag, USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER);
        if !known || tag < last || (tag == last && !named) || perm > 7 {
            return Err(refused());
        }
        let id = if named {
            le32(value, at.saturating_add(4))?
        } else {
            u32::MAX
        };
        if named && id == u32::MAX {
            return Err(refused());
        }
        match tag {
            USER_OBJ => bits |= perm << 6,
            GROUP_OBJ => bits |= perm << 3,
            OTHER => bits |= perm,
            MASK => mask = Some(perm),
            _ => {}
        }
        out.extend_from_slice(&u32::from(tag).to_be_bytes());
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&perm.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        seen |= tag;
        last = tag;
    }
    let required = USER_OBJ | GROUP_OBJ | OTHER;
    if seen & required != required || (seen & (USER | GROUP) != 0 && mask.is_none()) {
        return Err(refused());
    }
    // With a mask, the group bits of the mode are the mask's.
    if let Some(mask) = mask {
        bits = (bits & !0o070) | (mask << 3);
    }
    Ok(Stored {
        value: out,
        bits,
        minimal: count == 3,
    })
}

/// The ACL `value` (the form programs see) after a `chmod` to `bits`: the
/// owner's and the others' entries follow, and the mask, or the owning group's
/// entry where there is no mask.
pub(crate) fn chmod(value: &mut [u8], bits: u16) -> Result<()> {
    let count = value.len().saturating_sub(4) / 8;
    let at = |i: usize| 4usize.saturating_add(i.saturating_mul(8));
    let mut masked = false;
    for i in 0..count {
        masked |= le16(value, at(i))? == MASK;
    }
    for i in 0..count {
        let perm = match le16(value, at(i))? {
            USER_OBJ => bits >> 6,
            GROUP_OBJ if !masked => bits >> 3,
            MASK => bits >> 3,
            OTHER => bits,
            _ => continue,
        } & 7;
        value
            .get_mut(at(i).saturating_add(2)..at(i).saturating_add(4))
            .ok_or_else(refused)?
            .copy_from_slice(&perm.to_le_bytes());
    }
    Ok(())
}

/// What a new item gets from its folder's default list `default` (in the
/// stored form), when the program creating it asks for the permission bits
/// `asked` (the umask does not apply): the list cut down to those bits, as
/// Linux does.
pub(crate) fn inherit(default: &[u8], asked: u16) -> Result<Stored> {
    let mut value = to_posix(default)?;
    let count = value.len().saturating_sub(4) / 8;
    let at = |i: usize| 4usize.saturating_add(i.saturating_mul(8));
    let mut masked = false;
    for i in 0..count {
        masked |= le16(&value, at(i))? == MASK;
    }
    for i in 0..count {
        let keep = match le16(&value, at(i))? {
            USER_OBJ => asked >> 6,
            GROUP_OBJ if !masked => asked >> 3,
            MASK => asked >> 3,
            OTHER => asked,
            _ => continue,
        } & 7;
        let perm = le16(&value, at(i).saturating_add(2))? & keep;
        value
            .get_mut(at(i).saturating_add(2)..at(i).saturating_add(4))
            .ok_or_else(refused)?
            .copy_from_slice(&perm.to_le_bytes());
    }
    from_posix(&value)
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
