//! The SP1 backend, on top of the SHA-256 precompile.
//!
//! Every line here runs for each 64-byte block of input, so check the `prover-perf` report after
//! any change.

use core::array;

#[cfg(not(test))]
use precompile::{syscall_sha256_compress, syscall_sha256_extend};
#[cfg(test)]
use software::{syscall_sha256_compress, syscall_sha256_extend};

/// A SHA-256 state or hash. The precompile takes each 32-bit word in a `u64`.
type State = [u64; 8];

/// A message schedule: the 16 words of a block, and the 48 words derived from them.
type Schedule = [u64; 64];

const BLOCK_SIZE: usize = 64;
const WORD_SIZE: usize = size_of::<u64>();

const INITIAL_STATE: State = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The first word of the padding: a 1 bit, then zeros.
const PADDING_START: u64 = 0x8000_0000;

/// The schedule of the padding block after a 64-byte message. It is the same for every such
/// message.
static PAIR_PADDING: Schedule = {
    let mut schedule = [0; 64];
    schedule[0] = PADDING_START;
    schedule[15] = 2 * 256;
    extend(schedule)
};

#[cfg(not(test))]
mod precompile {
    use super::{Schedule, State};

    // `sp1-zkvm` defines these in the guest binary.
    unsafe extern "C" {
        /// Fills in the last 48 words of `schedule` from the first 16.
        pub(super) fn syscall_sha256_extend(schedule: *mut Schedule);
        /// Runs the compression function on `state`. It only reads `schedule`.
        pub(super) fn syscall_sha256_compress(schedule: *mut Schedule, state: *mut State);
    }
}

/// A double SHA-256 hash.
///
/// It stays in the precompile's format, since most hashes only go into another hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(State);

impl Digest {
    /// Returns the hash as bytes, in the order SHA-256 outputs them.
    pub fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.as_chunks_mut().0.iter_mut().zip(self.0) {
            *chunk = (word as u32).to_be_bytes();
        }
        bytes
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        let words = bytes.as_chunks().0;
        Self(array::from_fn(|i| u32::from_be_bytes(words[i]).into()))
    }
}

/// Computes double SHA-256 hashes. Reuse one for many hashes, since creating one clears its
/// buffers.
#[derive(Debug)]
pub struct Sha256d {
    /// The schedule of a message block.
    message: Schedule,
    /// The schedule of the second SHA-256. Its input is always one hash, so the padding words are
    /// set once.
    outer: Schedule,
    /// The last one or two blocks of a message, as little-endian words. It keeps old words between
    /// hashes, since clearing it each time costs more than overwriting the words a hash uses.
    tail: [u64; 16],
}

impl Sha256d {
    /// Creates a hasher.
    pub fn new() -> Self {
        let mut outer = [0; 64];
        outer[8] = PADDING_START;
        outer[15] = 256;
        Self {
            message: [0; 64],
            outer,
            tail: [0; 16],
        }
    }

    /// Returns `SHA256(SHA256(message))`.
    pub fn hash(&mut self, message: &[u8]) -> Digest {
        // SAFETY: any bit pattern is a valid `u64`.
        let (prefix, words, suffix) = unsafe { message.align_to::<u64>() };
        assert!(
            prefix.len() < WORD_SIZE && suffix.len() < WORD_SIZE,
            "the words must be aligned"
        );

        let mut state = INITIAL_STATE;
        let (blocks, rest) = words.as_chunks::<8>();

        // The suffix has at most 7 bytes, so the 0x80 byte that starts the padding always fits
        // after it. That makes it one more word of input.
        let last_word = le_word(suffix) | (0x80 << (8 * suffix.len()));
        // Joining the last word to the prefix can spill into a second word.
        let spill = if prefix.is_empty() {
            for block in blocks {
                let block = block.iter().map(|&word| u64::from_le(word));
                compress(&mut self.message, &mut state, block);
            }
            for (slot, &word) in self.tail.iter_mut().zip(rest) {
                *slot = u64::from_le(word);
            }
            self.tail[rest.len()] = last_word;
            0
        } else {
            // Each output word joins the end of one aligned word to the start of the next.
            let low_bits = 8 * prefix.len() as u32;
            let mut carry = le_word(prefix);
            let mut join = |word: u64| {
                let joined = carry | (word << low_bits);
                carry = word >> (64 - low_bits);
                joined
            };
            for block in blocks {
                let block = block.iter().map(|&word| join(u64::from_le(word)));
                compress(&mut self.message, &mut state, block);
            }
            for (slot, &word) in self.tail.iter_mut().zip(rest) {
                *slot = join(u64::from_le(word));
            }
            self.tail[rest.len()] = join(last_word);
            carry
        };
        self.tail[rest.len() + 1] = spill;

        // The padding is at least the 0x80 byte and the 8-byte length.
        let tail_len = message.len() - BLOCK_SIZE * blocks.len();
        let block_count = (tail_len + 1 + WORD_SIZE).div_ceil(BLOCK_SIZE);
        let length_idx = 8 * block_count - 1;
        for idx in rest.len() + 2..length_idx {
            self.tail[idx] = 0;
        }
        // If this overwrites the spill, the spill is zero, since the padding fits before it.
        self.tail[length_idx] = (8 * message.len() as u64).swap_bytes();

        for block in &self.tail.as_chunks::<8>().0[..block_count] {
            compress(&mut self.message, &mut state, block.iter().copied());
        }
        self.hash_state(&state)
    }

    /// Returns `SHA256(SHA256(left || right))`, which is how Bitcoin builds a Merkle node.
    #[inline(always)]
    pub fn hash_pair(&mut self, left: &Digest, right: &Digest) -> Digest {
        self.message[..8].copy_from_slice(&left.0);
        self.message[8..16].copy_from_slice(&right.0);
        let mut state = INITIAL_STATE;
        // SAFETY: the pointers are to live values of the right type, and the precompile only reads
        // the schedule in `syscall_sha256_compress`, so `PAIR_PADDING` is not written.
        unsafe {
            syscall_sha256_extend(&mut self.message);
            syscall_sha256_compress(&mut self.message, &mut state);
            syscall_sha256_compress((&raw const PAIR_PADDING).cast_mut(), &mut state);
        }
        self.hash_state(&state)
    }

    /// Runs the second SHA-256, on the result of the first.
    #[inline(always)]
    fn hash_state(&mut self, inner: &State) -> Digest {
        self.outer[..8].copy_from_slice(inner);
        let mut state = INITIAL_STATE;
        // SAFETY: both pointers are to live values of the right type.
        unsafe {
            syscall_sha256_extend(&mut self.outer);
            syscall_sha256_compress(&mut self.outer, &mut state);
        }
        Digest(state)
    }
}

/// Runs one message block, given as 8 little-endian words. `schedule` is only scratch space.
#[inline(always)]
fn compress(schedule: &mut Schedule, state: &mut State, block: impl Iterator<Item = u64>) {
    for (pair, word) in schedule.as_chunks_mut::<2>().0.iter_mut().zip(block) {
        *pair = to_be_words(word);
    }
    // SAFETY: both pointers are to live values of the right type.
    unsafe {
        syscall_sha256_extend(schedule);
        syscall_sha256_compress(schedule, state);
    }
}

/// Reads fewer than 8 bytes as the low bytes of a little-endian word.
#[inline(always)]
fn le_word(bytes: &[u8]) -> u64 {
    let mut word = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        word |= u64::from(byte) << (8 * i);
    }
    word
}

/// Splits 8 bytes, given as a little-endian word, into two big-endian 32-bit words.
///
/// The target has no byte swap instruction. Swapping both halves at once takes half the work.
#[inline(always)]
const fn to_be_words(word: u64) -> [u64; 2] {
    let word = ((word & 0x00ff_00ff_00ff_00ff) << 8) | ((word >> 8) & 0x00ff_00ff_00ff_00ff);
    let word = ((word & 0x0000_ffff_0000_ffff) << 16) | ((word >> 16) & 0x0000_ffff_0000_ffff);
    [word & 0xffff_ffff, word >> 32]
}

/// Fills in the last 48 words of `schedule` from the first 16. The guest only runs this at compile
/// time.
const fn extend(mut schedule: Schedule) -> Schedule {
    let mut i = 16;
    while i < 64 {
        let w15 = schedule[i - 15] as u32;
        let w2 = schedule[i - 2] as u32;
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        schedule[i] = (schedule[i - 16] as u32)
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7] as u32)
            .wrapping_add(s1) as u64;
        i += 1;
    }
    schedule
}

/// Software versions of the precompile, so that tests can run this backend natively.
#[cfg(test)]
mod software {
    use sha2::compress256;

    use super::{Schedule, State, extend};

    pub(super) unsafe fn syscall_sha256_extend(schedule: *mut Schedule) {
        // SAFETY: the caller passes a pointer to a live value.
        unsafe { *schedule = extend(*schedule) }
    }

    pub(super) unsafe fn syscall_sha256_compress(schedule: *mut Schedule, state: *mut State) {
        // SAFETY: the caller passes pointers to live values.
        let (schedule, state) = unsafe { (*schedule, &mut *state) };
        // `sha2` derives its own schedule, so check that the caller passed the full one.
        assert_eq!(schedule, extend(schedule), "the schedule is not extended");

        let to_u32 = |word: u64| u32::try_from(word).expect("words are 32 bits");
        let mut block = [0; 64];
        for (chunk, word) in block.as_chunks_mut().0.iter_mut().zip(schedule) {
            *chunk = to_u32(word).to_be_bytes();
        }
        let mut words = state.map(to_u32);
        compress256(&mut words, &[block.into()]);
        *state = words.map(u64::from);
    }
}
