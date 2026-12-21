//! The ONE canonical spend store (POOL-CORE-SPEC §1.1).
//!
//! Pool spends, unshields, and L1 force-exits all check-and-mark this
//! store. There is deliberately no second spent-note set: a force-exit
//! marks its nullifier key and its note-exit key here, in one place, so
//! either reader sees the other's spends. Keys are fixed-domain binary
//! strings; equality is byte equality.

use std::collections::BTreeSet;

use crate::NoteIndex;

/// Domain tag for a nullifier (key-image) spend key: `0x01 || nullifier`.
pub const TAG_NULLIFIER: u8 = 0x01;
/// Domain tag for a whole-note force-exit key: `0x02 || note_index_be`.
pub const TAG_NOTE_EXIT: u8 = 0x02;

/// Canonical binary key for a nullifier spend.
pub fn nullifier_key(nullifier: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(33);
    k.push(TAG_NULLIFIER);
    k.extend_from_slice(nullifier);
    k
}

/// Canonical binary key for a whole-note force-exit.
pub fn note_exit_key(idx: NoteIndex) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(TAG_NOTE_EXIT);
    k.extend_from_slice(&idx.to_be_bytes());
    k
}

/// The single spent-set shared by pool spends and L1 force-exits.
#[derive(Clone, Debug, Default)]
pub struct CanonicalSpendStore {
    keys: BTreeSet<Vec<u8>>,
}

impl CanonicalSpendStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains_nullifier(&self, nullifier: &[u8; 32]) -> bool {
        self.keys.contains(&nullifier_key(nullifier))
    }

    pub fn contains_note_exit(&self, idx: NoteIndex) -> bool {
        self.keys.contains(&note_exit_key(idx))
    }

    /// Mark a nullifier spent. Returns `true` iff it was absent.
    pub(crate) fn mark_nullifier(&mut self, nullifier: &[u8; 32]) -> bool {
        self.keys.insert(nullifier_key(nullifier))
    }

    /// Mark a note force-exited. Returns `true` iff it was absent.
    pub(crate) fn mark_note_exit(&mut self, idx: NoteIndex) -> bool {
        self.keys.insert(note_exit_key(idx))
    }

    /// Un-mark a nullifier (reorg unwind only).
    pub(crate) fn unmark_nullifier(&mut self, nullifier: &[u8; 32]) {
        self.keys.remove(&nullifier_key(nullifier));
    }

    /// Un-mark a note-exit (reorg unwind only).
    pub(crate) fn unmark_note_exit(&mut self, idx: NoteIndex) {
        self.keys.remove(&note_exit_key(idx));
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// All keys in canonical (sorted byte) order, for the state root.
    pub(crate) fn keys_sorted(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.keys.iter()
    }
}
