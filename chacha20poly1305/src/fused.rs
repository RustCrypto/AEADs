//! Implementations in which the MAC is computed in between the rounds of the cipher.
//!
//! A vectorized ChaCha20 and a scalar Poly1305 use different execution resources of the
//! CPU, so when their instructions are interleaved finely enough, most of the cost of
//! the MAC disappears into the time the cipher takes anyway. That requires controlling
//! exactly where the MAC's work sits within the cipher's rounds, so these
//! implementations contain their own copy of the cipher's rounds instead of going
//! through the backends of the `chacha20` crate.

use aead::{Error, inout::InOutBuf};
use chacha20::{ChaCha20, XChaCha20};

#[cfg(feature = "reduced-round")]
use chacha20::{ChaCha8, ChaCha12, XChaCha8, XChaCha12};

use crate::{Key, Tag};

#[cfg(target_arch = "x86_64")]
mod avx2;

#[cfg(target_arch = "x86_64")]
cpufeatures::new!(avx2_cpuid, "avx2");

/// Number of words in the ChaCha state.
const STATE_WORDS: usize = 16;

/// Stream ciphers that [`ChaChaPoly1305`](crate::ChaChaPoly1305) can be used with.
///
/// This trait is sealed.
pub trait FusedCipher: sealed::Sealed {
    /// Returns the cipher's state for block 0, if a fused implementation supports the
    /// cipher.
    #[doc(hidden)]
    fn fused_state(key: &Key, nonce: &[u8]) -> Option<[u32; STATE_WORDS]>;
}

mod sealed {
    pub trait Sealed {}
}

/// Returns the ChaCha20 state for block 0 with the given key and 96-bit nonce.
fn chacha20_state(key: &[u8], nonce: &[u8]) -> [u32; STATE_WORDS] {
    let mut state = [0; STATE_WORDS];
    state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for (word, chunk) in state[4..12].iter_mut().zip(key.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("chunk is 4 bytes"));
    }
    for (word, chunk) in state[13..].iter_mut().zip(nonce.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("chunk is 4 bytes"));
    }
    state
}

impl sealed::Sealed for ChaCha20 {}

impl FusedCipher for ChaCha20 {
    fn fused_state(key: &Key, nonce: &[u8]) -> Option<[u32; STATE_WORDS]> {
        Some(chacha20_state(key, nonce))
    }
}

impl sealed::Sealed for XChaCha20 {}

impl FusedCipher for XChaCha20 {
    fn fused_state(key: &Key, nonce: &[u8]) -> Option<[u32; STATE_WORDS]> {
        let (input, rest) = nonce.split_first_chunk::<16>()?;
        let mut subkey = chacha20::hchacha::<chacha20::R20>(key, input.into());
        let mut ietf_nonce = [0; 12];
        ietf_nonce[4..].copy_from_slice(rest);
        let state = chacha20_state(&subkey, &ietf_nonce);
        #[cfg(feature = "zeroize")]
        {
            use zeroize::Zeroize;
            subkey.as_mut_slice().zeroize();
        }
        #[cfg(not(feature = "zeroize"))]
        let _ = &mut subkey;
        Some(state)
    }
}

macro_rules! impl_unsupported {
    ($($cipher:ty),*) => {$(
        #[cfg(feature = "reduced-round")]
        impl sealed::Sealed for $cipher {}

        #[cfg(feature = "reduced-round")]
        impl FusedCipher for $cipher {
            fn fused_state(_: &Key, _: &[u8]) -> Option<[u32; STATE_WORDS]> {
                None
            }
        }
    )*};
}

impl_unsupported!(ChaCha8, ChaCha12, XChaCha8, XChaCha12);

/// Returns the cipher's state for block 0, if a fused implementation supports both the
/// cipher and this CPU.
#[inline]
pub(crate) fn initial_state<C: FusedCipher>(key: &Key, nonce: &[u8]) -> Option<[u32; STATE_WORDS]> {
    #[cfg(target_arch = "x86_64")]
    if avx2_cpuid::get() {
        return C::fused_state(key, nonce);
    }

    let _ = (key, nonce);
    None
}

/// Encrypts the buffer, returning the authentication tag.
///
/// `state` must have come from [`initial_state`].
pub(crate) fn encrypt(
    state: &[u32; STATE_WORDS],
    associated_data: &[u8],
    buffer: InOutBuf<'_, '_, u8>,
) -> Result<Tag, Error> {
    #[cfg(target_arch = "x86_64")]
    {
        avx2::encrypt(state, associated_data, buffer)
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (state, associated_data, buffer);
        unreachable!("no state is returned for this target")
    }
}

/// Decrypts the buffer if the tag is correct for it; otherwise zeroes its output.
///
/// `state` must have come from [`initial_state`].
pub(crate) fn decrypt(
    state: &[u32; STATE_WORDS],
    associated_data: &[u8],
    buffer: InOutBuf<'_, '_, u8>,
    tag: &Tag,
) -> Result<(), Error> {
    #[cfg(target_arch = "x86_64")]
    {
        avx2::decrypt(state, associated_data, buffer, tag)
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (state, associated_data, buffer, tag);
        unreachable!("no state is returned for this target")
    }
}
