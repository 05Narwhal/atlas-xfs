// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const XFS_READ: &[Cell] = &[
        Cell::new(F::Browse, L::GeneratedImages).proof("release:XFS"),
        Cell::new(F::ReadData, L::GeneratedImages).proof("release:XFS"),
        Cell::new(F::Journal, L::GeneratedImages).proof("test:a_linux_log_reads_as_the_kernel_recovers_it").note("an unclosed log is taken in on every mount, in memory: this crate's own and one Linux wrote on a version 5 volume; an unfinished block mapping, attribute or exchange intent makes the state partial; version 4 and external logs are reported, not replayed"),
        Cell::new(F::Xattrs, L::GeneratedImages)
            .proof("test:attributes_and_acls_the_kernel_wrote_read_as_getfattr_shows_them"),
        Cell::new(F::Acls, L::GeneratedImages)
            .proof("test:attributes_and_acls_the_kernel_wrote_read_as_getfattr_shows_them"),
        Cell::new(F::MultiDevice, L::GeneratedImages).proof("test:realtime_files_read_through_the_realtime_device").note("a volume with a realtime section keeps its realtime files on a second device: mount_with_realtime reads them (holes and unwritten extents too); without it the volume mounts and those files are refused by name. Disk Atlas asks for that device in the volume menu"),
        Cell::new(F::Compression, L::NotApplicable),
        Cell::new(F::Encryption, L::NotApplicable).note("XFS has no encryption feature; an encrypted volume is a layer below it (LUKS)"),
];

const XFS_WRITE: &[Cell] = &[
    Cell::new(F::Create, L::GeneratedImages)
        .proof("release:XFS")
        .note("xfs_repair -n and the kernel mount"),
    Cell::new(F::Rename, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::Remove, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::Overwrite, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::HardLinks, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::SymLinks, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::Xattrs, L::GeneratedImages).proof("release:XFS").note("every form is written; a list too large for one leaf block (hundreds of attributes, or about 140 hard links on a volume with parent pointers) goes into the node form, checked by xfs_repair -n and Linux 7.2.15"),
    Cell::new(F::Acls, L::GeneratedImages)
        .proof("test:an_access_list_and_the_mode_stay_in_step")
        .note("set, removed and followed by chmod; a new file or folder inherits its folder's default list, as measured against Linux 7.2.15"),
    Cell::new(F::Metadata, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::Journal, L::GeneratedImages)
        .proof("release:XFS")
        .note(
            "every operation is one logged transaction; the writer replays what it logged itself",
        ),
    Cell::new(F::Check, L::GeneratedImages).proof("release:XFS"),
    Cell::new(F::CrashSafety, L::GeneratedImages)
        .proof("release:XFS")
        .note("144 kernel-replayed cut images"),
    Cell::new(F::VerifyAfterWrite, L::Implemented).proof("test:a_copy_that_reads_back_wrong_stops_and_names_the_file").note("every file copied in is read back after the commit and compared with the source (done by Disk Atlas, not by this crate); a difference stops the job and names the file; on by default except NTFS on Windows"),
    Cell::new(F::MultiDevice, L::NotSupported).proof("test:a_volume_with_a_realtime_section_is_refused_for_writing_and_left_untouched").note("a volume with a realtime section is never written"),
    Cell::new(F::RepairInWrite, L::GeneratedImages).proof("test:stale_counts_are_saved_and_put_right_at_the_first_change").note("stale free block and inode counts in the superblock, with a repair journal that keeps the old sector first; xfs_repair judged"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] = &[
    Capabilities::new("xfs", "XFS", Kind::Filesystem, XFS_READ, XFS_WRITE)
        .crate_name("atlas-xfs")
        .limits(&[
        "Writing opens version 5 volumes without quotas, a realtime section or an external log; the others stay read-only.",
        "Realtime files are read when the volume is opened with its realtime device (`mount_with_realtime`; without it they are refused by name) and have no extents to report; the free-space map and the metadata directory feature of the newest kernels are not supported.",
        ]),
];
