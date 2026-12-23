// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The log as the reader sees it. `mount` never writes: a log never closed,
//! this crate's own (a cut during a write) or one Linux wrote (a crash), is
//! taken in on the fly, in memory, so that the volume reads as it will after
//! Linux has replayed it. A log that cannot be taken in is reported, and the
//! volume is read as it is on the disk.

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::JournalState;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

use super::geo::{Geo, sb_at};
use super::log::{Log, State};
use super::recover::{self, Outcome};
use super::space::replayed_sectors;
use crate::bytes::{be32, be64};
use crate::invalid;

/// Bytes of a replayed log the reader keeps in memory at most.
const MAX_OVERLAY: u64 = 64 << 20;

/// A source that refuses every write, so that [`Log`] can look at a volume
/// the reader holds.
struct ReadOnly(Arc<dyn BlockSource>);

impl BlockSource for ReadOnly {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_at(offset, buf)
    }
}

impl BlockTarget for ReadOnly {
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(Error::ReadOnly {
            reason: "the volume is mounted for reading".into(),
        })
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// A volume with the sectors of a replayed log laid over it.
struct Replayed {
    base: Arc<dyn BlockSource>,
    unit: u64,
    sectors: BTreeMap<u64, Vec<u8>>,
}

impl BlockSource for Replayed {
    fn len(&self) -> u64 {
        self.base.len()
    }
    fn sector_size(&self) -> u32 {
        self.base.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        self.base.read_at(offset, buf)?;
        let end = offset.saturating_add(buf.len() as u64);
        let first = offset.saturating_sub(offset.checked_rem(self.unit).unwrap_or(0));
        for (&at, sector) in self.sectors.range(first..end) {
            let from = at.max(offset);
            let to = at.saturating_add(sector.len() as u64).min(end);
            let (Some(dst), Some(src)) = (
                usize::try_from(from.saturating_sub(offset))
                    .ok()
                    .zip(usize::try_from(to.saturating_sub(offset)).ok())
                    .and_then(|(a, b)| buf.get_mut(a..b)),
                usize::try_from(from.saturating_sub(at))
                    .ok()
                    .zip(usize::try_from(to.saturating_sub(at)).ok())
                    .and_then(|(a, b)| sector.get(a..b)),
            ) else {
                return Err(invalid("replayed sector", at));
            };
            dst.copy_from_slice(src);
        }
        Ok(())
    }
}

fn reason(e: &Error) -> String {
    match e {
        Error::ReadOnly { reason } => reason.to_string(),
        other => other.to_string(),
    }
}

/// The volume to read, what the log holds, and the sequence number of the
/// last record taken in (0 when none is).
pub(crate) type Opened = (Arc<dyn BlockSource>, JournalState, u64);

/// What the log of the volume in `source` holds, and the volume to read:
/// `source` itself, or with its unclosed log laid over it. `head` holds the
/// first 4096 bytes of the volume, `v5` says which kind it is.
pub(crate) fn open(source: Arc<dyn BlockSource>, head: &[u8], v5: bool) -> Opened {
    let not_replayed = |source, e: &Error| {
        (
            source,
            JournalState::NotReplayed { reason: reason(e) },
            0u64,
        )
    };
    let external = be32(head, sb_at::LOGBLOCKS).is_ok_and(|n| n == 0)
        || be64(head, sb_at::LOGSTART).is_ok_and(|n| n == 0);
    if external {
        return (
            source,
            JournalState::NotReplayed {
                reason: "the log is on another device, which is not read".into(),
            },
            0,
        );
    }
    let geo = match Geo::for_log(head) {
        Ok(geo) => geo,
        Err(e) => return not_replayed(source, &e),
    };
    let target: Arc<dyn BlockTarget> = Arc::new(ReadOnly(Arc::clone(&source)));
    let mut log = Log::new(target, &geo);
    if !v5 {
        log = log.closed_only();
    }
    match log.inspect() {
        Ok(State::Clean) => (source, JournalState::Clean, 0),
        Ok(State::Dirty(txs)) if txs.is_empty() => (source, JournalState::Clean, 0),
        Ok(State::Dirty(txs)) => {
            let count = u32::try_from(txs.len()).unwrap_or(u32::MAX);
            match replayed_sectors(&*source, txs.into_iter().flatten()) {
                Ok(sectors) => {
                    let unit = u64::from(source.sector_size().max(512));
                    // Held in memory for as long as the volume is mounted.
                    if (sectors.len() as u64).saturating_mul(unit) > MAX_OVERLAY {
                        return not_replayed(
                            source,
                            &crate::other("a log with too much to take in"),
                        );
                    }
                    let state = JournalState::Replayed {
                        transactions: count,
                        stopped_early: false,
                    };
                    overlay(source, sectors, state, log.last_lsn())
                }
                Err(e) => not_replayed(source, &e),
            }
        }
        // Not only this crate's own records: the kernel's log.
        Err(e) if v5 => match recover::replay(&*source, &log, &geo) {
            Ok(Outcome::Clean) => (source, JournalState::Clean, 0),
            Ok(Outcome::Own) => not_replayed(source, &e),
            Ok(Outcome::Replayed {
                sectors,
                transactions,
                stopped_early,
                last,
                partial,
            }) => {
                let state = match partial {
                    Some(reason) => JournalState::Partial {
                        transactions,
                        reason: reason.to_owned(),
                    },
                    None => JournalState::Replayed {
                        transactions,
                        stopped_early,
                    },
                };
                overlay(source, sectors, state, last)
            }
            Err(k) => not_replayed(source, &k),
        },
        Err(e) => not_replayed(source, &e),
    }
}

/// `source` with the replayed sectors laid over it.
fn overlay(
    source: Arc<dyn BlockSource>,
    sectors: BTreeMap<u64, Vec<u8>>,
    state: JournalState,
    last: u64,
) -> Opened {
    let unit = u64::from(source.sector_size().max(512));
    (
        Arc::new(Replayed {
            base: source,
            unit,
            sectors,
        }),
        state,
        last,
    )
}
