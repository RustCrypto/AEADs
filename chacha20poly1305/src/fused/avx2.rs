//! ChaCha20 on AVX2 with a scalar Poly1305 in between its rounds.

#![allow(unsafe_code, reason = "vector intrinsics and unchecked buffer access")]
#![allow(unsafe_op_in_unsafe_fn, reason = "the whole file is intrinsics")]

use aead::{Error, inout::InOutBuf};
use chacha20::{
    R20,
    hazmat::avx2::{Interleave, NoWork, ParState},
};
use core::{arch::x86_64::*, cmp, hint::black_box};
use poly1305::hazmat::ScalarPoly1305;

use super::STATE_WORDS;
use crate::Tag;

/// Size of a ChaCha20 block in bytes.
const BLOCK_SIZE: usize = 64;

/// Size of a Poly1305 block in bytes.
const MAC_BLOCK_SIZE: usize = 16;

/// Number of bytes of keystream that a step of the cipher produces.
const STEP: usize = ParState::<R20>::PAR_SIZE;

/// Number of MAC blocks that are run after each of the cipher's first double rounds.
///
/// Three after each of the first eight double rounds covers a whole step, and measured
/// faster than spreading them evenly over all ten.
const MAC_BLOCKS_PER_ROUND: usize = 3;

/// Maximum number of blocks that can be encrypted with ChaCha20 before the counter
/// overflows.
const MAX_BLOCKS: usize = u32::MAX as usize;

/// The MAC blocks that are run in between the rounds of a step of the cipher.
///
/// `ENCRYPT` is not used by this type. It gives encryption and decryption their own
/// instantiations of the cipher's step: when they shared one, decryption of long
/// messages was around 13% slower.
struct MacBlocks<const TOTAL: usize, const ENCRYPT: bool> {
    mac: *mut ScalarPoly1305,
    data: *const u8,
}

impl<const TOTAL: usize, const ENCRYPT: bool> MacBlocks<TOTAL, ENCRYPT> {
    /// # Safety
    ///
    /// Until the returned value is dropped, `mac` must be valid and not otherwise
    /// accessed, and `data` must be valid for reads of `TOTAL` blocks.
    unsafe fn new(mac: *mut ScalarPoly1305, data: *const u8) -> Self {
        Self { mac, data }
    }
}

impl<const TOTAL: usize, const ENCRYPT: bool> Interleave for MacBlocks<TOTAL, ENCRYPT> {
    #[inline(always)]
    fn after_double_round<const ROUND: usize>(&mut self) {
        let start = ROUND * MAC_BLOCKS_PER_ROUND;
        let end = cmp::min(start + MAC_BLOCKS_PER_ROUND, TOTAL);
        for i in start..end {
            // SAFETY: guaranteed by the caller of `Self::new`.
            unsafe {
                (*self.mac).block(&*self.data.add(i * MAC_BLOCK_SIZE).cast());
            }
        }
    }
}

/// Writes the XOR of `len` bytes of `input` and `keystream` to `output`.
///
/// # Safety
///
/// `input` must be valid for reads and `output` for writes of `len` bytes, and they must
/// either be equal or not overlap. `keystream` must be valid for reads of `len` bytes.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn xor(input: *const u8, output: *mut u8, keystream: *const u8, len: usize) {
    let whole = len / 32 * 32;
    for i in (0..whole).step_by(32) {
        let data = _mm256_loadu_si256(input.add(i).cast());
        let keystream = _mm256_loadu_si256(keystream.add(i).cast());
        _mm256_storeu_si256(output.add(i).cast(), _mm256_xor_si256(data, keystream));
    }
    for i in whole..len {
        *output.add(i) = *input.add(i) ^ *keystream.add(i);
    }
}

/// Encrypts or decrypts the buffer, returning the tag of its ciphertext.
///
/// The MAC covers ciphertext. When encrypting, the MAC is therefore one step behind the
/// cipher; when decrypting, it processes the step that the cipher is about to decrypt,
/// which also keeps it correct when the buffer is decrypted in place.
///
/// # Safety
///
/// `input` must be valid for reads and `output` for writes of `len` bytes, and they must
/// either be equal or not overlap.
#[target_feature(enable = "avx2")]
unsafe fn process<const ENCRYPT: bool>(
    state: &[u32; STATE_WORDS],
    associated_data: &[u8],
    input: *const u8,
    output: *mut u8,
    len: usize,
) -> Tag {
    let mut cipher = ParState::<R20>::new(state);
    let mut keystream = [0u8; STEP];

    // The first block of keystream is the MAC key. The rest of the first step is used
    // for the start of the message, so that a short message only takes one step.
    cipher.gen_ks_blocks(keystream.as_mut_ptr(), NoWork);
    let mut mac = ScalarPoly1305::new(
        keystream
            .first_chunk::<32>()
            .expect("a step is longer than the key")
            .into(),
    );
    mac.update_padded(associated_data);

    let first = cmp::min(len, STEP - BLOCK_SIZE);
    // The number of bytes of ciphertext that the MAC has processed.
    let mut hashed = 0;
    if !ENCRYPT {
        // This only pads when the whole message fits in the first step.
        mac.update_padded(core::slice::from_raw_parts(input, first));
        hashed = first;
    }
    xor(input, output, keystream.as_ptr().add(BLOCK_SIZE), first);
    let mut pos = first;

    while len - pos >= STEP {
        if !ENCRYPT {
            let work =
                MacBlocks::<{ STEP / MAC_BLOCK_SIZE }, ENCRYPT>::new(&raw mut mac, input.add(pos));
            cipher.gen_ks_blocks(keystream.as_mut_ptr(), work);
            hashed += STEP;
        } else if pos == first {
            // Only the first, shorter step has been encrypted so far.
            let work = MacBlocks::<{ (STEP - BLOCK_SIZE) / MAC_BLOCK_SIZE }, ENCRYPT>::new(
                &raw mut mac,
                output.cast_const(),
            );
            cipher.gen_ks_blocks(keystream.as_mut_ptr(), work);
            hashed += STEP - BLOCK_SIZE;
        } else {
            let work = MacBlocks::<{ STEP / MAC_BLOCK_SIZE }, ENCRYPT>::new(
                &raw mut mac,
                output.add(hashed).cast_const(),
            );
            cipher.gen_ks_blocks(keystream.as_mut_ptr(), work);
            hashed += STEP;
        }
        xor(input.add(pos), output.add(pos), keystream.as_ptr(), STEP);
        pos += STEP;
    }

    if pos < len {
        if !ENCRYPT {
            mac.update_padded(core::slice::from_raw_parts(input.add(pos), len - pos));
            hashed = len;
        }
        cipher.gen_ks_blocks(keystream.as_mut_ptr(), NoWork);
        xor(
            input.add(pos),
            output.add(pos),
            keystream.as_ptr(),
            len - pos,
        );
    }
    if ENCRYPT {
        mac.update_padded(core::slice::from_raw_parts(
            output.add(hashed).cast_const(),
            len - hashed,
        ));
    }

    #[cfg(feature = "zeroize")]
    {
        use zeroize::Zeroize;
        keystream.zeroize();
    }

    let mut lengths = Tag::default();
    lengths[..8].copy_from_slice(&(associated_data.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(len as u64).to_le_bytes());
    mac.block(&lengths);
    mac.finalize()
}

/// Encrypts the buffer, returning the authentication tag.
pub(super) fn encrypt(
    state: &[u32; STATE_WORDS],
    associated_data: &[u8],
    buffer: InOutBuf<'_, '_, u8>,
) -> Result<Tag, Error> {
    let len = buffer.len();
    if len / BLOCK_SIZE >= MAX_BLOCKS {
        return Err(Error);
    }
    let (input, output) = buffer.into_raw();

    // SAFETY: the caller checked that AVX2 is available, and `InOutBuf` guarantees
    // that its pointers are valid for its length and either equal or not overlapping.
    Ok(unsafe { process::<true>(state, associated_data, input, output, len) })
}

/// Decrypts the buffer if the tag is correct for it; otherwise zeroes its output.
pub(super) fn decrypt(
    state: &[u32; STATE_WORDS],
    associated_data: &[u8],
    mut buffer: InOutBuf<'_, '_, u8>,
    tag: &Tag,
) -> Result<(), Error> {
    let len = buffer.len();
    if len / BLOCK_SIZE >= MAX_BLOCKS {
        return Err(Error);
    }
    let (input, output) = buffer.reborrow().into_raw();

    // SAFETY: as in `encrypt`.
    let expected = unsafe { process::<false>(state, associated_data, input, output, len) };

    let mut difference = 0;
    for (a, b) in expected.iter().zip(tag) {
        difference |= a ^ b;
    }
    if black_box(difference) == 0 {
        Ok(())
    } else {
        buffer.get_out().fill(0);
        Err(Error)
    }
}
