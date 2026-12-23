// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The log: records the kernel and `xfs_logprint` accept, and the writer's own
//! replay of what it logged.

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::io::file::FileTarget;

use super::inode::{S_IFDIR, S_IFREG, Time};
use super::space::Space;

const NOW: Time = Time {
    sec: 1_700_000_000,
    nsec: 5,
};

/// Makes a folder with files in the image named by `XFS_LOG_IMAGE` and stops
/// after the stage of `XFS_LOG_STAGE` (1 log written, 2 blocks in place,
/// 3 clean). The outside checks do the rest: `xfs_logprint`, a kernel
/// mount that replays, `xfs_repair -n`.
#[test]
#[ignore = "writes the image named by XFS_LOG_IMAGE"]
fn log_an_image() {
    let image = std::env::var("XFS_LOG_IMAGE").expect("XFS_LOG_IMAGE");
    let stage: u8 = std::env::var("XFS_LOG_STAGE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let target: Arc<dyn BlockTarget> =
        Arc::new(FileTarget::open(std::path::Path::new(&image)).expect("the image"));
    let mut space = Space::open(target).unwrap();
    space.recover().unwrap();
    let top = space.geo.root_ino;
    let dir = space
        .create_node(top, b"x3log", S_IFDIR | 0o755, NOW)
        .unwrap();
    for n in 0..5 {
        let name = format!("file{n}");
        space
            .create_node(dir, name.as_bytes(), S_IFREG | 0o644, NOW)
            .unwrap();
    }
    space.commit_stage(stage).unwrap();
}

/// What the log of the image named by `XFS_LOG_IMAGE` looks like to the
/// writer: nothing is written.
#[test]
#[ignore = "reads the image named by XFS_LOG_IMAGE"]
#[allow(clippy::print_stdout)]
fn inspect_an_image() {
    let image = std::env::var("XFS_LOG_IMAGE").expect("XFS_LOG_IMAGE");
    let target: Arc<dyn BlockTarget> =
        Arc::new(FileTarget::open(std::path::Path::new(&image)).expect("the image"));
    let mut space = Space::open(target).unwrap();
    match space.log.inspect() {
        Ok(super::log::State::Clean) => println!("clean"),
        Ok(super::log::State::Dirty(txs)) => {
            println!("dirty: {} transactions", txs.len());
            for tx in &txs {
                println!(
                    " tx of {} regions, first at {:?}",
                    tx.len(),
                    tx.first().map(|r| r.offset)
                );
            }
        }
        Err(e) => println!("refused: {e}"),
    }
}

/// A volume whose log the kernel wrote and never closed (`l_dirty`: files,
/// a rename, a link and an attribute, then a shutdown with the log flushed).
fn kernel_dirty() -> Arc<super::tests::Overlay> {
    use crate::test_image::load_packed;
    super::tests::Overlay::new(load_packed(include_bytes!("../fixtures/l_dirty.pack.zst")))
}

/// Y5 A2 found no test that a log only Linux can replay is refused: the
/// refusal is `ReadOnly` with the reason, and not one byte of the volume
/// changes, whichever way it is looked at first.
#[test]
fn a_volume_with_a_log_only_linux_can_replay_is_refused_and_left_untouched() {
    use atlas_fs_core::error::Error;

    let image = kernel_dirty();
    let before = image.copy();
    let refused = |r: atlas_fs_core::error::Result<super::mount::XfsWrite>| match r {
        Err(Error::ReadOnly { reason }) => reason,
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    };
    let target: Arc<dyn BlockTarget> = image.clone();
    let reason = refused(super::mount::mount_writable(
        target,
        super::mount::WriteOptions::default(),
    ));
    assert!(reason.contains("Linux can replay"), "{reason}");
    // Again, as a second attempt after the first: the same answer.
    let target: Arc<dyn BlockTarget> = image.clone();
    refused(super::mount::mount_writable(
        target,
        super::mount::WriteOptions::default(),
    ));
    assert!(
        image.changed_since(&before).is_empty(),
        "the volume changed"
    );
}

/// The reader looks at the log: Linux's unclosed log and this crate's own (a
/// cut after the log was written, before the blocks were) are both taken in,
/// in memory, and not one byte is written.
#[test]
fn the_reader_takes_in_a_linux_log_and_its_own() {
    use atlas_fs_core::fs::{FileSystem, JournalState, Stream};

    let names_of = |fs: &crate::Xfs, dir| {
        let mut stream = fs.read_dir(dir).unwrap();
        let mut batch = atlas_fs_core::fs::DirBatch::new();
        while stream.next_batch(&mut batch, 64).unwrap() == atlas_fs_core::fs::DirProgress::More {}
        let mut names = batch.iter().map(|e| e.name.to_string()).collect::<Vec<_>>();
        names.sort();
        names
    };
    let names = |fs: &crate::Xfs| names_of(fs, fs.root());

    // Linux's: what `make_log_fixtures.sh` did before the shutdown.
    let image = kernel_dirty();
    let before = image.copy();
    let fs = crate::mount(image.clone()).unwrap();
    assert!(
        matches!(fs.info().journal, Some(JournalState::Replayed { .. })),
        "{:?}",
        fs.info().journal
    );
    assert_eq!(names(&fs), ["after", "before"]);
    let after = fs.lookup(fs.root(), "after").unwrap().unwrap();
    assert_eq!(names_of(&fs, after).len(), 22);
    let moved = fs.lookup(after, "moved.txt").unwrap().unwrap();
    let data = fs.open(moved, Stream::Data).unwrap();
    assert_eq!(data.len(), 5);
    let noted = fs.lookup(after, "f2.txt").unwrap().unwrap();
    assert_eq!(
        fs.read_xattr(noted, "user.note", 64).unwrap().as_deref(),
        Some(&b"hello"[..])
    );
    assert!(
        image.changed_since(&before).is_empty(),
        "the volume changed"
    );

    // Ours: the log written, the blocks not.
    let image = super::tests::Overlay::new(super::tests::fixture("w_default"));
    let clean = crate::mount(image.clone()).unwrap();
    assert_eq!(clean.info().journal, Some(JournalState::Clean));
    let before = names(&clean);
    let target: Arc<dyn BlockTarget> = image.clone();
    let mut space = Space::open(target).unwrap();
    space.recover().unwrap();
    let top = space.geo.root_ino;
    space
        .create_node(top, b"logged", S_IFDIR | 0o755, NOW)
        .unwrap();
    space.commit_stage(1).unwrap();
    drop(space);
    let untouched = image.copy();
    let fs = crate::mount(image.clone()).unwrap();
    assert_eq!(
        fs.info().journal,
        Some(JournalState::Replayed {
            transactions: 1,
            stopped_early: false
        })
    );
    let now = names(&fs);
    assert!(now.iter().any(|n| n == "logged"), "{now:?} from {before:?}");
    assert!(
        image.changed_since(&untouched).is_empty(),
        "the reader wrote"
    );
}

/// A record of the log that fails its checksum before the head is damage,
/// not a cut: the writer refuses and leaves the volume as it is, and the
/// reader says the log was not replayed (it must not call it clean).
#[test]
fn a_damaged_record_inside_the_log_is_refused_and_not_cleaned() {
    use atlas_fs_core::error::Error;
    use atlas_fs_core::fs::{FileSystem, JournalState};

    let image = kernel_dirty();
    // The first record sits at log block 2; its data starts at block 3.
    let log_start = 307_256u64 * 512;
    let at = log_start + 3 * 512 + 100;
    let mut piece = [0u8; 512];
    image.read_at(at - at % 512, &mut piece).unwrap();
    piece[(at % 512) as usize] ^= 0x55;
    image.write_at(at - at % 512, &piece).unwrap();
    let before = image.copy();
    let target: Arc<dyn BlockTarget> = image.clone();
    match super::mount::mount_writable(target, super::mount::WriteOptions::default()) {
        Err(Error::ReadOnly { .. }) => {}
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    assert!(
        image.changed_since(&before).is_empty(),
        "the volume changed"
    );
    let fs = crate::mount(image.clone()).unwrap();
    assert!(
        matches!(fs.info().journal, Some(JournalState::NotReplayed { .. })),
        "{:?}",
        fs.info().journal
    );
}

/// Logs closed by a real unmount, which no other fixture holds: the reader
/// calls every one of them clean (a false report would put a warning on every
/// XFS disk), whatever the version, block size and log stripe.
#[test]
fn logs_closed_by_a_real_unmount_are_clean() {
    use crate::test_image::load_packed;
    use atlas_fs_core::fs::{FileSystem, JournalState};

    let all: [(&str, &[u8]); 5] = [
        ("l_clean5", include_bytes!("../fixtures/l_clean5.pack.zst")),
        (
            "l_clean5_su",
            include_bytes!("../fixtures/l_clean5_su.pack.zst"),
        ),
        (
            "l_clean5_4k",
            include_bytes!("../fixtures/l_clean5_4k.pack.zst"),
        ),
        ("l_clean4", include_bytes!("../fixtures/l_clean4.pack.zst")),
        (
            "l_clean4_512",
            include_bytes!("../fixtures/l_clean4_512.pack.zst"),
        ),
    ];
    for (name, bytes) in all {
        let image = super::tests::Overlay::new(load_packed(bytes));
        let fs = crate::mount(image.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(fs.info().journal, Some(JournalState::Clean), "{name}");
        if name.starts_with("l_clean5") {
            let before = image.copy();
            let target: Arc<dyn BlockTarget> = image.clone();
            super::mount::mount_writable(target, super::mount::WriteOptions::default())
                .unwrap_or_else(|e| panic!("{name} for writing: {e}"));
            assert!(
                image.changed_since(&before).is_empty(),
                "{name}: mount wrote"
            );
        }
    }
}

/// A volume with a realtime section is never written: the mount is refused
/// and not one byte changes (the reader reads it, with the realtime device).
#[test]
fn a_volume_with_a_realtime_section_is_refused_for_writing_and_left_untouched() {
    use crate::test_image::load_packed;
    use atlas_fs_core::error::Error;

    let image =
        super::tests::Overlay::new(load_packed(include_bytes!("../fixtures/rt_data.pack.zst")));
    let before = image.copy();
    let target: Arc<dyn BlockTarget> = image.clone();
    match super::mount::mount_writable(target, super::mount::WriteOptions::default()) {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("realtime"), "{reason}"),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    assert!(image.changed_since(&before).is_empty());
}

/// A head whose nearest record header lies further back than any record can
/// reach is not a log of ours: the search stops at its bound, the writer
/// refuses, and the reader does not call the log clean (the real header is
/// still there, far behind).
#[test]
fn a_record_header_beyond_the_search_bound_is_not_taken() {
    use atlas_fs_core::error::Error;
    use atlas_fs_core::fs::{FileSystem, JournalState};

    let image = super::tests::Overlay::new(crate::test_image::load_packed(include_bytes!(
        "../fixtures/l_clean5.pack.zst"
    )));
    let mut head = [0u8; 4096];
    image.read_at(0, &mut head).unwrap();
    let geo = super::geo::Geo::for_log(&head).unwrap();
    let mut first = [0u8; 512];
    image.read_at(geo.log_start, &mut first).unwrap();
    // The cycle number of the first block: in a header it follows the magic.
    assert!(first.iter().any(|b| *b != 0), "the fixture's log is empty");
    let at = if first[..4] == 0xFEED_BABE_u32.to_be_bytes() {
        4
    } else {
        0
    };
    let mut filler = [0u8; 512];
    filler[..4].copy_from_slice(&first[at..at + 4]);
    // The longest a record reaches back (the bound) and some more, ending at
    // the end of the log, which makes that the head.
    let blocks = 2 * (1u64 << 20) / 512 + 512;
    assert!(geo.log_bb > blocks + 1024, "the fixture's log is too small");
    for n in geo.log_bb - blocks..geo.log_bb {
        image.write_at(geo.log_start + n * 512, &filler).unwrap();
    }
    let before = image.copy();
    let target: Arc<dyn BlockTarget> = image.clone();
    match super::mount::mount_writable(target, super::mount::WriteOptions::default()) {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("Linux can replay"), "{reason}"),
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    }
    assert!(image.changed_since(&before).is_empty());
    let fs = crate::mount(image.clone()).unwrap();
    assert!(
        matches!(fs.info().journal, Some(JournalState::NotReplayed { .. })),
        "{:?}",
        fs.info().journal
    );
}
