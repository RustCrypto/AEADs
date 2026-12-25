#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![allow(clippy::upper_case_acronyms)]

//! # Usage
//!
//! Encrypt a sequence of message segments with [`EncryptorBE32`], passing the
//! same associated data (here, a header) with every segment. All segments
//! except the final one are encrypted with [`Encryptor::encrypt_next_in_place`];
//! the final segment is encrypted with [`Encryptor::encrypt_last_in_place`],
//! which marks it as the end of the stream. [`DecryptorBE32`] decrypts the
//! segments in the same order.
//!
//! The in-place API works without the `alloc` feature. The buffer must
//! implement [`aead::Buffer`] and have room for the authentication tag
//! (16 bytes for AES-GCM). This example uses a small stack buffer whose
//! implementation is hidden.
//!
//! ```
//! # fn main() -> Result<(), aead_stream::aead::Error> {
//! use aead_stream::{
//!     DecryptorBE32, EncryptorBE32, Nonce, StreamBE32,
//!     aead::{Buffer, Error, Key},
//! };
//! use aes_gcm::Aes128Gcm;
//!
//! # /// Fixed-capacity buffer implementing `aead::Buffer`.
//! # struct StackBuf {
//! #     bytes: [u8; 64],
//! #     len: usize,
//! # }
//! #
//! # impl StackBuf {
//! #     fn from_slice(slice: &[u8]) -> Self {
//! #         let mut bytes = [0u8; 64];
//! #         bytes[..slice.len()].copy_from_slice(slice);
//! #         Self {
//! #             bytes,
//! #             len: slice.len(),
//! #         }
//! #     }
//! # }
//! #
//! # impl AsRef<[u8]> for StackBuf {
//! #     fn as_ref(&self) -> &[u8] {
//! #         &self.bytes[..self.len]
//! #     }
//! # }
//! #
//! # impl AsMut<[u8]> for StackBuf {
//! #     fn as_mut(&mut self) -> &mut [u8] {
//! #         &mut self.bytes[..self.len]
//! #     }
//! # }
//! #
//! # impl Buffer for StackBuf {
//! #     fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), Error> {
//! #         let end = self.len + other.len();
//! #         if end > self.bytes.len() {
//! #             return Err(Error);
//! #         }
//! #         self.bytes[self.len..end].copy_from_slice(other);
//! #         self.len = end;
//! #         Ok(())
//! #     }
//! #
//! #     fn truncate(&mut self, len: usize) {
//! #         self.len = self.len.min(len);
//! #     }
//! # }
//! #
//! let key = Key::<Aes128Gcm>::from([0x42; 16]);
//! // STREAM nonce: the AEAD nonce size minus 5 bytes of STREAM overhead.
//! let nonce = Nonce::<Aes128Gcm, StreamBE32<Aes128Gcm>>::from([0x24; 7]);
//! let header = b"header";
//!
//! let mut encryptor = EncryptorBE32::<Aes128Gcm>::new(&key, &nonce);
//! let mut first = StackBuf::from_slice(b"first segment");
//! encryptor.encrypt_next_in_place(header, &mut first)?;
//! let mut last = StackBuf::from_slice(b"last segment");
//! encryptor.encrypt_last_in_place(header, &mut last)?;
//!
//! // `first` and `last` now contain ciphertext followed by a tag.
//! assert_ne!(first.as_ref(), b"first segment");
//!
//! let mut decryptor = DecryptorBE32::<Aes128Gcm>::new(&key, &nonce);
//! decryptor.decrypt_next_in_place(header, &mut first)?;
//! decryptor.decrypt_last_in_place(header, &mut last)?;
//! assert_eq!(first.as_ref(), b"first segment");
//! assert_eq!(last.as_ref(), b"last segment");
//! # Ok(())
//! # }
//! ```
//!
//! ## Allocating API
//!
//! With the `alloc` feature enabled, [`Encryptor::encrypt_next`],
//! [`Encryptor::encrypt_last`], [`Decryptor::decrypt_next`], and
//! [`Decryptor::decrypt_last`] return freshly allocated `Vec`s instead.
//! [`StreamLE31`] is the other supported STREAM flavor; it uses a 31-bit
//! little-endian counter, so its nonce overhead is 4 bytes.
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! # fn main() -> Result<(), aead_stream::aead::Error> {
//! // NOTE: requires the `alloc` feature
//! use aead_stream::{
//!     DecryptorLE31, EncryptorLE31, Nonce, StreamLE31,
//!     aead::{Key, Payload},
//! };
//! use aes_gcm::Aes128Gcm;
//!
//! let key = Key::<Aes128Gcm>::from([0x42; 16]);
//! let nonce = Nonce::<Aes128Gcm, StreamLE31<Aes128Gcm>>::from([0x24; 8]);
//!
//! let mut encryptor = EncryptorLE31::<Aes128Gcm>::new(&key, &nonce);
//! let c0 = encryptor.encrypt_next(Payload {
//!     msg: b"first segment",
//!     aad: b"header",
//! })?;
//! let c1 = encryptor.encrypt_last(&b"last segment"[..])?;
//!
//! let mut decryptor = DecryptorLE31::<Aes128Gcm>::new(&key, &nonce);
//! let p0 = decryptor.decrypt_next(Payload {
//!     msg: &c0,
//!     aad: b"header",
//! })?;
//! let p1 = decryptor.decrypt_last(&c1[..])?;
//! assert_eq!(p0, b"first segment");
//! assert_eq!(p1, b"last segment");
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "alloc")]
extern crate alloc;

use aead::{
    AeadCore, AeadInOut, Buffer, Error, Result,
    array::{
        Array, ArraySize,
        typenum::{U4, U5, Unsigned},
    },
};
use core::ops::{AddAssign, Sub};

pub use aead;

pub use aead::{Key, KeyInit};

#[cfg(feature = "alloc")]
use {aead::Payload, alloc::vec::Vec};

/// Nonce as used by a given AEAD construction and STREAM primitive.
pub type Nonce<A, S> = Array<u8, NonceSize<A, S>>;

/// Size of a nonce as used by a STREAM construction, sans the overhead of
/// the STREAM protocol itself.
pub type NonceSize<A, S> =
    <<A as AeadCore>::NonceSize as Sub<<S as StreamPrimitive<A>>::NonceOverhead>>::Output;

/// Create a new STREAM from the provided AEAD.
pub trait NewStream<A>: StreamPrimitive<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<Self::NonceOverhead>,
    NonceSize<A, Self>: ArraySize,
{
    /// Create a new STREAM with the given key and nonce.
    fn new(key: &Key<A>, nonce: &Nonce<A, Self>) -> Self
    where
        A: KeyInit,
        Self: Sized,
    {
        Self::from_aead(A::new(key), nonce)
    }

    /// Create a new STREAM from the given AEAD cipher.
    fn from_aead(aead: A, nonce: &Nonce<A, Self>) -> Self;
}

/// Low-level STREAM implementation.
///
/// This trait provides a particular "flavor" of STREAM, as there are
/// different ways the specifics of the construction can be implemented.
///
/// Deliberately immutable and stateless to permit parallel operation.
pub trait StreamPrimitive<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<Self::NonceOverhead>,
    NonceSize<A, Self>: ArraySize,
{
    /// Number of bytes this STREAM primitive requires from the nonce.
    type NonceOverhead: ArraySize;

    /// Type used as the STREAM counter.
    type Counter: AddAssign + Copy + Default + Eq;

    /// Value to use when incrementing the STREAM counter (i.e. one)
    const COUNTER_INCR: Self::Counter;

    /// Maximum value of the STREAM counter.
    const COUNTER_MAX: Self::Counter;

    /// Encrypt an AEAD message in-place at the given position in the STREAM.
    ///
    /// # Errors
    /// Propagates errors from the underlying AEAD.
    fn encrypt_in_place(
        &self,
        position: Self::Counter,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()>;

    /// Decrypt an AEAD message in-place at the given position in the STREAM.
    ///
    /// # Errors
    /// Propagates errors from the underlying AEAD.
    fn decrypt_in_place(
        &self,
        position: Self::Counter,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()>;

    /// Encrypt the given plaintext payload, and return the resulting ciphertext as a byte vector.
    ///
    /// # Errors
    /// Propagates errors from the underlying AEAD.
    #[cfg(feature = "alloc")]
    fn encrypt<'msg, 'aad>(
        &self,
        position: Self::Counter,
        last_block: bool,
        plaintext: impl Into<Payload<'msg, 'aad>>,
    ) -> Result<Vec<u8>> {
        let payload = plaintext.into();
        let mut buffer = Vec::with_capacity(payload.msg.len() + A::TagSize::to_usize());
        buffer.extend_from_slice(payload.msg);
        self.encrypt_in_place(position, last_block, payload.aad, &mut buffer)?;
        Ok(buffer)
    }

    /// Decrypt the given ciphertext slice, and return the resulting plaintext as a byte vector.
    ///
    /// # Errors
    /// Propagates errors from the underlying AEAD.
    #[cfg(feature = "alloc")]
    fn decrypt<'msg, 'aad>(
        &self,
        position: Self::Counter,
        last_block: bool,
        ciphertext: impl Into<Payload<'msg, 'aad>>,
    ) -> Result<Vec<u8>> {
        let payload = ciphertext.into();
        let mut buffer = Vec::from(payload.msg);
        self.decrypt_in_place(position, last_block, payload.aad, &mut buffer)?;
        Ok(buffer)
    }

    /// Obtain [`Encryptor`] for this [`StreamPrimitive`].
    fn encryptor(self) -> Encryptor<A, Self>
    where
        Self: Sized,
    {
        Encryptor::from_stream_primitive(self)
    }

    /// Obtain [`Decryptor`] for this [`StreamPrimitive`].
    fn decryptor(self) -> Decryptor<A, Self>
    where
        Self: Sized,
    {
        Decryptor::from_stream_primitive(self)
    }
}

/// Implement a stateful STREAM object (i.e. encryptor or decryptor)
macro_rules! impl_stream_object {
    (
        $name:ident,
        $next_method:tt,
        $next_in_place_method:tt,
        $last_method:tt,
        $last_in_place_method:tt,
        $op:tt,
        $in_place_op:tt,
        $op_desc:expr,
        $obj_desc:expr
    ) => {
        #[doc = "Stateful STREAM object which can"]
        #[doc = $op_desc]
        #[doc = "AEAD messages one-at-a-time."]
        #[doc = ""]
        #[doc = "This corresponds to the "]
        #[doc = $obj_desc]
        #[doc = "object as defined in the paper"]
        #[doc = "[Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance][1]."]
        #[doc = ""]
        #[doc = "[1]: https://eprint.iacr.org/2015/189.pdf"]
        #[derive(Debug)]
        pub struct $name<A, S>
        where
            A: AeadInOut,
            S: StreamPrimitive<A>,
            A::NonceSize: Sub<<S as StreamPrimitive<A>>::NonceOverhead>,
            NonceSize<A, S>: ArraySize,
        {
            /// Underlying STREAM primitive.
            stream: S,

            /// Current position in the STREAM.
            position: S::Counter,
        }

        impl<A, S> $name<A, S>
        where
            A: AeadInOut,
            S: StreamPrimitive<A>,
            A::NonceSize: Sub<<S as StreamPrimitive<A>>::NonceOverhead>,
            NonceSize<A, S>: ArraySize,
        {
            #[doc = "Create a"]
            #[doc = $obj_desc]
            #[doc = "object from the given AEAD key and nonce."]
            pub fn new(key: &Key<A>, nonce: &Nonce<A, S>) -> Self
            where
                A: KeyInit,
                S: NewStream<A>,
            {
                Self::from_stream_primitive(S::new(key, nonce))
            }

            #[doc = "Create a"]
            #[doc = $obj_desc]
            #[doc = "object from the given AEAD primitive."]
            pub fn from_aead(aead: A, nonce: &Nonce<A, S>) -> Self
            where
                S: NewStream<A>,
            {
                Self::from_stream_primitive(S::from_aead(aead, nonce))
            }

            #[doc = "Create a"]
            #[doc = $obj_desc]
            #[doc = "object from the given STREAM primitive."]
            pub fn from_stream_primitive(stream: S) -> Self {
                Self {
                    stream,
                    position: Default::default(),
                }
            }

            #[doc = "Use the underlying AEAD to"]
            #[doc = $op_desc]
            #[doc = "the next AEAD message in this STREAM, returning the"]
            #[doc = "result as a [`Vec`]."]
            #[doc = "\n"]
            #[doc = "# Errors\n"]
            #[doc = "Propagates errors from the underlying AEAD"]
            #[cfg(feature = "alloc")]
            pub fn $next_method<'msg, 'aad>(
                &mut self,
                payload: impl Into<Payload<'msg, 'aad>>,
            ) -> Result<Vec<u8>> {
                if self.position == S::COUNTER_MAX {
                    // Counter overflow. Note that the maximum counter value is
                    // deliberately disallowed, as it would preclude being able
                    // to encrypt a last block (i.e. with `$last_in_place_method`)
                    return Err(Error);
                }

                let result = self.stream.$op(self.position, false, payload)?;

                // Note: overflow checked above
                self.position += S::COUNTER_INCR;
                Ok(result)
            }

            #[doc = "Use the underlying AEAD to"]
            #[doc = $op_desc]
            #[doc = "the next AEAD message in this STREAM in-place."]
            #[doc = "\n"]
            #[doc = "# Errors\n"]
            #[doc = "Propagates errors from the underlying AEAD"]
            pub fn $next_in_place_method(
                &mut self,
                associated_data: &[u8],
                buffer: &mut dyn Buffer,
            ) -> Result<()> {
                if self.position == S::COUNTER_MAX {
                    // Counter overflow. Note that the maximum counter value is
                    // deliberately disallowed, as it would preclude being able
                    // to encrypt a last block (i.e. with `$last_in_place_method`)
                    return Err(Error);
                }

                self.stream
                    .$in_place_op(self.position, false, associated_data, buffer)?;

                // Note: overflow checked above
                self.position += S::COUNTER_INCR;
                Ok(())
            }

            #[doc = "Use the underlying AEAD to"]
            #[doc = $op_desc]
            #[doc = "the last AEAD message in this STREAM,"]
            #[doc = "consuming the "]
            #[doc = $obj_desc]
            #[doc = "object in order to prevent further use."]
            #[doc = "\n"]
            #[doc = "# Errors\n"]
            #[doc = "Propagates errors from the underlying AEAD"]
            #[cfg(feature = "alloc")]
            pub fn $last_method<'msg, 'aad>(
                self,
                payload: impl Into<Payload<'msg, 'aad>>,
            ) -> Result<Vec<u8>> {
                self.stream.$op(self.position, true, payload)
            }

            #[doc = "Use the underlying AEAD to"]
            #[doc = $op_desc]
            #[doc = "the last AEAD message in this STREAM in-place,"]
            #[doc = "consuming the "]
            #[doc = $obj_desc]
            #[doc = "object in order to prevent further use."]
            #[doc = "\n"]
            #[doc = "# Errors\n"]
            #[doc = "Propagates errors from the underlying AEAD"]
            pub fn $last_in_place_method(
                self,
                associated_data: &[u8],
                buffer: &mut dyn Buffer,
            ) -> Result<()> {
                self.stream
                    .$in_place_op(self.position, true, associated_data, buffer)
            }
        }
    };
}

impl_stream_object!(
    Encryptor,
    encrypt_next,
    encrypt_next_in_place,
    encrypt_last,
    encrypt_last_in_place,
    encrypt,
    encrypt_in_place,
    "encrypt",
    "ℰ STREAM encryptor"
);

impl_stream_object!(
    Decryptor,
    decrypt_next,
    decrypt_next_in_place,
    decrypt_last,
    decrypt_last_in_place,
    decrypt,
    decrypt_in_place,
    "decrypt",
    "𝒟 STREAM decryptor"
);

/// STREAM encryptor instantiated with [`StreamBE32`] as the underlying
/// STREAM primitive.
pub type EncryptorBE32<A> = Encryptor<A, StreamBE32<A>>;

/// STREAM decryptor instantiated with [`StreamBE32`] as the underlying
/// STREAM primitive.
pub type DecryptorBE32<A> = Decryptor<A, StreamBE32<A>>;

/// STREAM encryptor instantiated with [`StreamLE31`] as the underlying
/// STREAM primitive.
pub type EncryptorLE31<A> = Encryptor<A, StreamLE31<A>>;

/// STREAM decryptor instantiated with [`StreamLE31`] as the underlying
/// STREAM primitive.
pub type DecryptorLE31<A> = Decryptor<A, StreamLE31<A>>;

/// The original "Rogaway-flavored" STREAM as described in the paper
/// [Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance][1].
///
/// Uses a 32-bit big endian counter and 1-byte "last block" flag stored as
/// the last 5-bytes of the AEAD nonce.
///
/// [1]: https://eprint.iacr.org/2015/189.pdf
#[derive(Debug)]
pub struct StreamBE32<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U5>,
    <<A as AeadCore>::NonceSize as Sub<U5>>::Output: ArraySize,
{
    /// Underlying AEAD cipher
    aead: A,

    /// Nonce (sans STREAM overhead)
    nonce: Nonce<A, Self>,
}

impl<A> NewStream<A> for StreamBE32<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U5>,
    <<A as AeadCore>::NonceSize as Sub<U5>>::Output: ArraySize,
{
    fn from_aead(aead: A, nonce: &Nonce<A, Self>) -> Self {
        Self {
            aead,
            nonce: nonce.clone(),
        }
    }
}

impl<A> StreamPrimitive<A> for StreamBE32<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U5>,
    <<A as AeadCore>::NonceSize as Sub<U5>>::Output: ArraySize,
{
    type NonceOverhead = U5;
    type Counter = u32;
    const COUNTER_INCR: u32 = 1;
    const COUNTER_MAX: u32 = u32::MAX;

    fn encrypt_in_place(
        &self,
        position: u32,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()> {
        let nonce = self.aead_nonce(position, last_block);
        self.aead.encrypt_in_place(&nonce, associated_data, buffer)
    }

    fn decrypt_in_place(
        &self,
        position: Self::Counter,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()> {
        let nonce = self.aead_nonce(position, last_block);
        self.aead.decrypt_in_place(&nonce, associated_data, buffer)
    }
}

impl<A> StreamBE32<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U5>,
    <<A as AeadCore>::NonceSize as Sub<U5>>::Output: ArraySize,
{
    /// Compute the full AEAD nonce including the STREAM counter and last
    /// block flag.
    fn aead_nonce(&self, position: u32, last_block: bool) -> aead::Nonce<A> {
        let mut result = Array::default();

        // TODO(tarcieri): use `generic_array::sequence::Concat` (or const generics)
        let (prefix, tail) = result.split_at_mut(NonceSize::<A, Self>::to_usize());
        prefix.copy_from_slice(&self.nonce);

        let (counter, flag) = tail.split_at_mut(4);
        counter.copy_from_slice(&position.to_be_bytes());
        flag[0] = u8::from(last_block);

        result
    }
}

/// STREAM as instantiated with a 31-bit little endian counter and 1-bit
/// "last block" flag stored as the most significant bit of the counter
/// when interpreted as a 32-bit integer.
///
/// The 31-bit + 1-bit value is stored as the last 4 bytes of the AEAD nonce.
#[derive(Debug)]
pub struct StreamLE31<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U4>,
    <<A as AeadCore>::NonceSize as Sub<U4>>::Output: ArraySize,
{
    /// Underlying AEAD cipher
    aead: A,

    /// Nonce (sans STREAM overhead)
    nonce: Nonce<A, Self>,
}

impl<A> NewStream<A> for StreamLE31<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U4>,
    <<A as AeadCore>::NonceSize as Sub<U4>>::Output: ArraySize,
{
    fn from_aead(aead: A, nonce: &Nonce<A, Self>) -> Self {
        Self {
            aead,
            nonce: nonce.clone(),
        }
    }
}

impl<A> StreamPrimitive<A> for StreamLE31<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U4>,
    <<A as AeadCore>::NonceSize as Sub<U4>>::Output: ArraySize,
{
    type NonceOverhead = U4;
    type Counter = u32;
    const COUNTER_INCR: u32 = 1;
    const COUNTER_MAX: u32 = 0x7fff_ffff;

    fn encrypt_in_place(
        &self,
        position: u32,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()> {
        let nonce = self.aead_nonce(position, last_block)?;
        self.aead.encrypt_in_place(&nonce, associated_data, buffer)
    }

    fn decrypt_in_place(
        &self,
        position: Self::Counter,
        last_block: bool,
        associated_data: &[u8],
        buffer: &mut dyn Buffer,
    ) -> Result<()> {
        let nonce = self.aead_nonce(position, last_block)?;
        self.aead.decrypt_in_place(&nonce, associated_data, buffer)
    }
}

impl<A> StreamLE31<A>
where
    A: AeadInOut,
    A::NonceSize: Sub<U4>,
    <<A as AeadCore>::NonceSize as Sub<U4>>::Output: ArraySize,
{
    /// Compute the full AEAD nonce including the STREAM counter and last
    /// block flag.
    fn aead_nonce(&self, position: u32, last_block: bool) -> Result<aead::Nonce<A>> {
        if position > Self::COUNTER_MAX {
            return Err(Error);
        }

        let mut result = Array::default();

        // TODO(tarcieri): use `generic_array::sequence::Concat` (or const generics)
        let (prefix, tail) = result.split_at_mut(NonceSize::<A, Self>::to_usize());
        prefix.copy_from_slice(&self.nonce);

        let position_with_flag = position | (u32::from(last_block) << 31);
        tail.copy_from_slice(&position_with_flag.to_le_bytes());

        Ok(result)
    }
}
