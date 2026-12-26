#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![allow(clippy::explicit_counter_loop)]

/// Constants used, reexported for convenience.
pub mod consts {
    pub use cipher::consts::{U0, U6, U12, U15, U16};
}

pub use aead::{
    self, AeadCore, AeadInOut, Error, KeyInit, KeySizeUser,
    array::{Array, AsArrayRef, AssocArraySize},
};

use aead::{TagPosition, array::ArraySize, inout::InOutBuf};
use cipher::{
    BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, ParBlocks,
    consts::{U12, U16},
    typenum::Unsigned,
};
use core::{fmt, marker::PhantomData};
use ctutils::CtEq;
use dbl::Dbl;

/// OCB3 nonce
pub type Nonce<NonceSize> = Array<u8, NonceSize>;

/// OCB3 tag
pub type Tag<TagSize> = Array<u8, TagSize>;

type BlockSize = U16;
pub(crate) type Block = Array<u8, BlockSize>;

mod sealed {
    use aead::array::{
        ArraySize,
        typenum::{GrEq, IsGreaterOrEqual, IsLessOrEqual, LeEq, NonZero, U6, U15, U16},
    };

    /// Sealed trait for nonce sizes in the range of `6..=15` bytes.
    pub trait NonceSizes: ArraySize {}

    impl<T> NonceSizes for T
    where
        T: ArraySize + IsGreaterOrEqual<U6> + IsLessOrEqual<U15>,
        GrEq<T, U6>: NonZero,
        LeEq<T, U15>: NonZero,
    {
    }

    /// Sealed trait for tag sizes in the range of `1..=16` bytes.
    pub trait TagSizes: ArraySize {}

    impl<T> TagSizes for T
    where
        T: ArraySize + NonZero + IsLessOrEqual<U16>,
        LeEq<T, U16>: NonZero,
    {
    }
}

/// OCB3: generic over a block cipher implementation, nonce size, and tag size.
///
/// - `NonceSize`: max of 15-bytes, default and recommended size of 12-bytes (96-bits).
///   We further restrict the minimum nonce size to 6-bytes to prevent an attack described in
///   the following paper: <https://eprint.iacr.org/2023/326.pdf>.
/// - `TagSize`: non-zero, max of 16-bytes, default and recommended size of 16-bytes.
///
/// Compilation will fail if the size conditions are not satisfied:
///
/// ```rust,compile_fail
/// # use aes::Aes128;
/// # use ocb3::{aead::{consts::U5, KeyInit}, Ocb3};
/// # let key = [42; 16].into();
/// // Invalid nonce size equal to 5 bytes
/// let cipher = Ocb3::<Aes128, U5>::new(&key);
/// ```
///
/// ```rust,compile_fail
/// # use aes::Aes128;
/// # use ocb3::{aead::{consts::U16, KeyInit}, Ocb3};
/// # let key = [42; 16].into();
/// // Invalid nonce size equal to 16 bytes
/// let cipher = Ocb3::<Aes128, U16>::new(&key);
/// ```
///
/// ```rust,compile_fail
/// # use aes::Aes128;
/// # use ocb3::{aead::{consts::{U12, U0}, KeyInit}, Ocb3};
/// # let key = [42; 16].into();
/// // Invalid tag size equal to 0 bytes
/// let cipher = Ocb3::<Aes128, U12, U0>::new(&key);
/// ```
///
/// ```rust,compile_fail
/// # use aes::Aes128;
/// # use ocb3::{aead::{consts::{U12, U20}, KeyInit}, Ocb3};
/// # let key = [42; 16].into();
/// // Invalid tag size equal to 20 bytes
/// let cipher = Ocb3::<Aes128, U12, U20>::new(&key);
/// ```
///
/// # Maximum plaintext and associated data lengths
///
/// The maximum lengths depend on the `L_TABLE_SIZE` constant which sets
/// number of L values to be precomputed. Precomputing `m` values, allows
/// processing inputs of length up to 2^m blocks (2^m * 16 bytes) without
/// needing to calculate L values at runtime.
///
/// By default `L_TABLE_SIZE` is equal to 26, which allows to handle up to 1 GiB of data.
#[derive(Clone)]
pub struct Ocb3<Cipher, NonceSize = U12, TagSize = U16, const L_TABLE_SIZE: usize = 26>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    cipher: Cipher,
    nonce_size: PhantomData<NonceSize>,
    tag_size: PhantomData<TagSize>,
    // precomputed key-dependent variables
    ll_star: Block,
    ll_dollar: Block,
    // list of pre-computed L values
    ll: [Block; L_TABLE_SIZE],
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> KeySizeUser
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: KeySizeUser,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    type KeySize = Cipher::KeySize;
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> KeyInit
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + KeyInit + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    fn new(key: &aead::Key<Self>) -> Self {
        Cipher::new(key).into()
    }
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> AeadCore
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    type NonceSize = NonceSize;
    type TagSize = TagSize;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> From<Cipher>
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    fn from(cipher: Cipher) -> Self {
        let (ll_star, ll_dollar, ll) = key_dependent_variables(&cipher);

        Self {
            cipher,
            nonce_size: PhantomData,
            tag_size: PhantomData,
            ll_star,
            ll_dollar,
            ll,
        }
    }
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> AeadInOut
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    fn encrypt_inout_detached(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
        let max_len = 1 << (L_TABLE_SIZE + 4);
        if (buffer.len() >= max_len) || (associated_data.len() >= max_len) {
            return Err(Error);
        }

        let mut tag = Tag::<TagSize>::default();
        self.cipher.encrypt_with_backend(EncryptClosure {
            ocb: self,
            nonce,
            associated_data,
            buffer,
            tag: &mut tag,
        });
        Ok(tag)
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        mut buffer: InOutBuf<'_, '_, u8>,
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {
        let expected_tag =
            self.decrypt_inout_return_tag(nonce, associated_data, buffer.reborrow())?;
        if expected_tag.ct_eq(tag).into() {
            Ok(())
        } else {
            buffer.get_out().fill(0);
            Err(Error)
        }
    }
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize>
    Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    /// Decrypts in place and returns expected tag.
    pub(crate) fn decrypt_inout_return_tag(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
        let max_len = 1 << (L_TABLE_SIZE + 4);
        if (buffer.len() > max_len) || (associated_data.len() > max_len) {
            return Err(Error);
        }
        // The initial offset is computed with the encryption direction.
        let mut state = State::new(initial_offset(&self.cipher, nonce, TagSize::to_u32()));

        // Decrypt the full blocks in parallel, using the decryption backend.
        let full_len = buffer.len() / BLOCK_LEN * BLOCK_LEN;
        let (blocks, tail) = buffer.split_at(full_len);
        self.cipher.decrypt_with_backend(DecryptClosure {
            ocb: self,
            blocks,
            state: &mut state,
        });

        // Process any partial block, then compute the tag (including the AAD hash).
        // Both use encryption, so they share a single encryption backend.
        let mut tag = Tag::<TagSize>::default();
        self.cipher.encrypt_with_backend(DecryptFinishClosure {
            ocb: self,
            associated_data,
            tail,
            state: &mut state,
            tag: &mut tag,
        });
        Ok(tag)
    }

    /// Encrypts full plaintext blocks using the encryption backend, processing
    /// `ParBlocksSize` blocks at a time.
    fn encrypt_blocks<B>(&self, backend: &B, blocks: InOutBuf<'_, '_, u8>, state: &mut State)
    where
        B: BlockCipherEncBackend<BlockSize = U16>,
    {
        let (blocks, partial) = blocks.into_chunks::<U16>();
        debug_assert!(partial.is_empty());

        let (chunks, rest) = blocks.into_chunks::<B::ParBlocksSize>();

        for mut chunk in chunks {
            let mut offsets = ParBlocks::<B>::default();
            for (j, offset_j) in offsets.iter_mut().enumerate() {
                state.next_offset(&self.ll);
                *offset_j = state.offset;
                let mut p_ij = chunk.get(j);
                // checksum_i = checksum_{i-1} xor p_i
                inplace_xor(&mut state.checksum, p_ij.get_in());
                // p_i xor offset_i
                p_ij.xor_in2out(offset_j);
            }

            backend.encrypt_par_blocks_inplace(chunk.get_out());

            // c_i = offset_i xor ENCIPHER(K, p_i xor offset_i)
            for (j, offset_j) in offsets.iter().enumerate() {
                inplace_xor(chunk.get(j).get_out(), offset_j);
            }
        }

        // Remaining full blocks (fewer than `ParBlocksSize`).
        for mut p_i in rest {
            state.next_offset(&self.ll);
            // checksum_i = checksum_{i-1} xor p_i
            inplace_xor(&mut state.checksum, p_i.get_in());
            // c_i = offset_i xor ENCIPHER(K, p_i xor offset_i)
            p_i.xor_in2out(&state.offset);
            backend.encrypt_block_inplace(p_i.get_out());
            inplace_xor(p_i.get_out(), &state.offset);
        }
    }

    /// Decrypts full ciphertext blocks using the decryption backend, processing
    /// `ParBlocksSize` blocks at a time.
    fn decrypt_blocks<B>(&self, backend: &B, blocks: InOutBuf<'_, '_, u8>, state: &mut State)
    where
        B: BlockCipherDecBackend<BlockSize = U16>,
    {
        let (blocks, partial) = blocks.into_chunks::<U16>();
        debug_assert!(partial.is_empty());

        let (chunks, rest) = blocks.into_chunks::<B::ParBlocksSize>();

        for mut chunk in chunks {
            let mut offsets = ParBlocks::<B>::default();
            for (j, offset_j) in offsets.iter_mut().enumerate() {
                state.next_offset(&self.ll);
                *offset_j = state.offset;
                // c_i xor offset_i
                chunk.get(j).xor_in2out(offset_j);
            }

            backend.decrypt_par_blocks_inplace(chunk.get_out());

            for (j, offset_j) in offsets.iter().enumerate() {
                // p_i = offset_i xor DECIPHER(K, c_i xor offset_i)
                let mut p_ij = chunk.get(j);
                let p_ij = p_ij.get_out();
                inplace_xor(p_ij, offset_j);
                // checksum_i = checksum_{i-1} xor p_i
                inplace_xor(&mut state.checksum, p_ij);
            }
        }

        // Remaining full blocks (fewer than `ParBlocksSize`).
        for mut c_i in rest {
            state.next_offset(&self.ll);
            // p_i = offset_i xor DECIPHER(K, c_i xor offset_i)
            c_i.xor_in2out(&state.offset);
            backend.decrypt_block_inplace(c_i.get_out());
            let p_i = c_i.get_out();
            inplace_xor(p_i, &state.offset);
            // checksum_i = checksum_{i-1} xor p_i
            inplace_xor(&mut state.checksum, p_i);
        }
    }

    /// Processes any partial plaintext block (encryption).
    fn encrypt_partial<B>(&self, backend: &B, mut tail: InOutBuf<'_, '_, u8>, state: &mut State)
    where
        B: BlockCipherEncBackend<BlockSize = U16>,
    {
        if tail.is_empty() {
            return;
        }
        let remaining_bytes = tail.len();

        // offset_* = offset_m xor L_*
        inplace_xor(&mut state.offset, &self.ll_star);
        // Pad = ENCIPHER(K, offset_*)
        let mut pad = state.offset;
        backend.encrypt_block_inplace(&mut pad);
        // checksum_* = checksum_m xor (P_* || 1 || zeros(127-bitlen(P_*)))
        let mut checksum_rhs = Block::default();
        checksum_rhs[..remaining_bytes].copy_from_slice(tail.get_in());
        checksum_rhs[remaining_bytes] = 0b1000_0000;
        inplace_xor(&mut state.checksum, &checksum_rhs);
        // C_* = P_* xor Pad[1..bitlen(P_*)]
        tail.xor_in2out(&pad[..remaining_bytes]);
    }

    /// Processes any partial ciphertext block (decryption uses encryption for the pad).
    fn decrypt_partial<B>(&self, backend: &B, mut tail: InOutBuf<'_, '_, u8>, state: &mut State)
    where
        B: BlockCipherEncBackend<BlockSize = U16>,
    {
        if tail.is_empty() {
            return;
        }
        let remaining_bytes = tail.len();

        // offset_* = offset_m xor L_*
        inplace_xor(&mut state.offset, &self.ll_star);
        // Pad = ENCIPHER(K, offset_*)
        let mut pad = state.offset;
        backend.encrypt_block_inplace(&mut pad);
        // P_* = C_* xor Pad[1..bitlen(C_*)]
        tail.xor_in2out(&pad[..remaining_bytes]);
        // checksum_* = checksum_m xor (P_* || 1 || zeros(127-bitlen(P_*)))
        let mut checksum_rhs = Block::default();
        checksum_rhs[..remaining_bytes].copy_from_slice(tail.get_out());
        checksum_rhs[remaining_bytes] = 0b1000_0000;
        inplace_xor(&mut state.checksum, &checksum_rhs);
    }

    /// Computes HASH function defined in <https://www.rfc-editor.org/rfc/rfc7253.html#section-4.1>,
    /// processing `ParBlocksSize` AAD blocks at a time.
    fn hash<B>(&self, backend: &B, associated_data: &[u8]) -> Block
    where
        B: BlockCipherEncBackend<BlockSize = U16>,
    {
        let mut offset_i = Block::default();
        let mut sum_i = Block::default();

        let mut i = 1;
        let (blocks, remaining) = Block::slice_as_chunks(associated_data);

        let par = B::ParBlocksSize::USIZE;
        let num_chunks = blocks.len() / par;
        let (chunks, rest) = blocks.split_at(num_chunks * par);

        for chunk in chunks.chunks_exact(par.max(1)) {
            let mut tmp = ParBlocks::<B>::default();
            for (a_ij, tmp_j) in chunk.iter().zip(tmp.iter_mut()) {
                // offset_i = offset_{i-1} xor L_{ntz(i)}
                inplace_xor(&mut offset_i, &self.ll[ntz(i)]);
                // A_i xor offset_i
                *tmp_j = *a_ij;
                inplace_xor(tmp_j, &offset_i);
                i += 1;
            }

            backend.encrypt_par_blocks_inplace(&mut tmp);

            // Sum_i = Sum_{i-1} xor ENCIPHER(K, A_i xor offset_i)
            for tmp_j in &tmp {
                inplace_xor(&mut sum_i, tmp_j);
            }
        }

        for a_i in rest {
            // offset_i = offset_{i-1} xor L_{ntz(i)}
            inplace_xor(&mut offset_i, &self.ll[ntz(i)]);
            // Sum_i = Sum_{i-1} xor ENCIPHER(K, A_i xor offset_i)
            let mut a_i = *a_i;
            inplace_xor(&mut a_i, &offset_i);
            backend.encrypt_block_inplace(&mut a_i);
            inplace_xor(&mut sum_i, &a_i);

            i += 1;
        }

        // Process any partial blocks.
        if !remaining.is_empty() {
            let remaining_bytes = remaining.len();

            // offset_* = offset_m xor L_*
            inplace_xor(&mut offset_i, &self.ll_star);
            // CipherInput = (A_* || 1 || zeros(127-bitlen(A_*))) xor offset_*
            let mut cipher_input = Block::default();
            cipher_input[..remaining_bytes].copy_from_slice(remaining);
            cipher_input[remaining_bytes] = 0b1000_0000;
            inplace_xor(&mut cipher_input, &offset_i);
            // Sum = Sum_m xor ENCIPHER(K, CipherInput)
            backend.encrypt_block_inplace(&mut cipher_input);
            inplace_xor(&mut sum_i, &cipher_input);
        }

        sum_i
    }

    fn compute_tag<B>(
        &self,
        backend: &B,
        associated_data: &[u8],
        checksum_m: &mut Block,
        offset_m: &Block,
    ) -> Tag<TagSize>
    where
        B: BlockCipherEncBackend<BlockSize = U16>,
    {
        // Tag = ENCIPHER(K, checksum_m xor offset_m xor L_$) xor HASH(K,A)
        let full_tag = checksum_m;
        inplace_xor(full_tag, offset_m);
        inplace_xor(full_tag, &self.ll_dollar);
        backend.encrypt_block_inplace(full_tag);
        inplace_xor(full_tag, &self.hash(backend, associated_data));

        // truncate the tag to the required length
        Tag::try_from(&full_tag[..TagSize::to_usize()]).expect("tag size mismatch")
    }
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> fmt::Debug
    for Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: KeySizeUser,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ocb3").finish_non_exhaustive()
    }
}

/// Computes key-dependent variables defined in
/// https://www.rfc-editor.org/rfc/rfc7253.html#section-4.1
fn key_dependent_variables<Cipher, const L_TABLE_SIZE: usize>(
    cipher: &Cipher,
) -> (Block, Block, [Block; L_TABLE_SIZE])
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt,
{
    let mut ll_star = Block::default();
    cipher.encrypt_block(&mut ll_star);
    let ll_dollar = ll_star.dbl();

    let mut ll = [Block::default(); L_TABLE_SIZE];
    let mut ll_i = ll_dollar;
    #[allow(clippy::needless_range_loop)]
    for i in 0..L_TABLE_SIZE {
        ll_i = ll_i.dbl();
        ll[i] = ll_i;
    }
    (ll_star, ll_dollar, ll)
}

/// Computes nonce-dependent variables as defined
/// in <https://www.rfc-editor.org/rfc/rfc7253.html#section-4.2>
#[allow(clippy::cast_possible_truncation, reason = "TODO")]
fn nonce_dependent_variables<NonceSize: sealed::NonceSizes>(
    encrypt_block: impl FnOnce(&mut Block),
    nn: &Nonce<NonceSize>,
    tag_len: u32,
) -> (usize, [u8; 24]) {
    // Nonce = num2str(TAGLEN mod 128,7) || zeros(120-bitlen(N)) || 1 || N
    let mut nonce = [0u8; 16];
    nonce[0] = (((tag_len * 8) % 128) << 1) as u8;

    let start = 16 - NonceSize::to_usize();
    nonce[start..16].copy_from_slice(nn.as_slice());
    nonce[16 - NonceSize::to_usize() - 1] |= 1;

    // Separate the last 6 bits into `bottom`, and the rest into `top`.
    let bottom = nonce[15] & 0b111111;

    let nonce = u128::from_be_bytes(nonce);
    let top = nonce & !0b111111;

    let mut ktop = Block::from(top.to_be_bytes());
    encrypt_block(&mut ktop);
    let ktop = ktop.as_mut_slice();

    // stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])
    let mut stretch = [0u8; 24];
    stretch[..16].copy_from_slice(ktop);
    for i in 0..8 {
        ktop[i] ^= ktop[i + 1];
    }
    stretch[16..].copy_from_slice(&ktop[..8]);

    (bottom as usize, stretch)
}

/// Computes the initial offset as defined
/// in <https://www.rfc-editor.org/rfc/rfc7253.html#section-4.2>
#[allow(clippy::unwrap_used)]
fn initial_offset<
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt,
    NonceSize: sealed::NonceSizes,
>(
    cipher: &Cipher,
    nn: &Nonce<NonceSize>,
    tag_size: u32,
) -> Block {
    initial_offset_with(|block| cipher.encrypt_block(block), nn, tag_size)
}

/// Computes the initial offset using an encryption backend.
#[inline]
fn initial_offset_with_backend<B, NonceSize>(
    backend: &B,
    nn: &Nonce<NonceSize>,
    tag_size: u32,
) -> Block
where
    B: BlockCipherEncBackend<BlockSize = U16>,
    NonceSize: sealed::NonceSizes,
{
    initial_offset_with(|block| backend.encrypt_block_inplace(block), nn, tag_size)
}

#[allow(clippy::unwrap_used)]
fn initial_offset_with<NonceSize: sealed::NonceSizes>(
    encrypt_block: impl FnOnce(&mut Block),
    nn: &Nonce<NonceSize>,
    tag_size: u32,
) -> Block {
    let (bottom, stretch) = nonce_dependent_variables(encrypt_block, nn, tag_size);
    let stretch_low = u128::from_be_bytes((&stretch[..16]).try_into().unwrap());
    let stretch_hi = u64::from_be_bytes((&stretch[16..24]).try_into().unwrap());
    let stretch_hi = u128::from(stretch_hi);

    // offset_0 = stretch[1+bottom..128+bottom]
    let offset = (stretch_low << bottom) | (stretch_hi >> (64 - bottom));
    offset.to_be_bytes().into()
}

#[inline]
pub(crate) fn inplace_xor<T, U>(a: &mut Array<T, U>, b: &Array<T, U>)
where
    U: ArraySize,
    T: core::ops::BitXor<Output = T> + Copy,
{
    for (aa, bb) in a.as_mut_slice().iter_mut().zip(b.as_slice()) {
        *aa = *aa ^ *bb;
    }
}

/// Counts the number of non-trailing zeros in the binary representation.
///
/// Defined in https://www.rfc-editor.org/rfc/rfc7253.html#section-2
#[inline]
pub(crate) fn ntz(n: usize) -> usize {
    n.trailing_zeros() as usize
}

/// Block length in bytes.
const BLOCK_LEN: usize = 16;

/// Running offset, checksum, and block index.
struct State {
    i: usize,
    offset: Block,
    checksum: Block,
}

impl State {
    fn new(offset_0: Block) -> Self {
        Self {
            i: 1,
            offset: offset_0,
            checksum: Block::default(),
        }
    }

    /// `offset_i = offset_{i-1} xor L_{ntz(i)}`
    #[inline]
    fn next_offset<const L_TABLE_SIZE: usize>(&mut self, ll: &[Block; L_TABLE_SIZE]) {
        inplace_xor(&mut self.offset, &ll[ntz(self.i)]);
        self.i += 1;
    }
}

/// [`BlockCipherEncClosure`] which encrypts a message and computes its tag.
struct EncryptClosure<'a, 'i, 'o, Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    ocb: &'a Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>,
    nonce: &'a Nonce<NonceSize>,
    associated_data: &'a [u8],
    buffer: InOutBuf<'i, 'o, u8>,
    tag: &'a mut Tag<TagSize>,
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockSizeUser
    for EncryptClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    type BlockSize = U16;
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockCipherEncClosure
    for EncryptClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    #[inline]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let Self {
            ocb,
            nonce,
            associated_data,
            buffer,
            tag,
        } = self;

        let offset_0 =
            initial_offset_with_backend::<B, NonceSize>(backend, nonce, TagSize::to_u32());
        let mut state = State::new(offset_0);

        let full_len = buffer.len() / BLOCK_LEN * BLOCK_LEN;
        let (blocks, partial) = buffer.split_at(full_len);
        ocb.encrypt_blocks(backend, blocks, &mut state);
        ocb.encrypt_partial(backend, partial, &mut state);

        *tag = ocb.compute_tag(backend, associated_data, &mut state.checksum, &state.offset);
    }
}

/// [`BlockCipherDecClosure`] which decrypts the full blocks of a message.
struct DecryptClosure<'a, 'i, 'o, Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    ocb: &'a Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>,
    blocks: InOutBuf<'i, 'o, u8>,
    state: &'a mut State,
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockSizeUser
    for DecryptClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    type BlockSize = U16;
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockCipherDecClosure
    for DecryptClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    #[inline]
    fn call<B: BlockCipherDecBackend<BlockSize = U16>>(self, backend: &B) {
        let Self { ocb, blocks, state } = self;
        ocb.decrypt_blocks(backend, blocks, state);
    }
}

/// [`BlockCipherEncClosure`] which finishes decryption: partial block and tag.
struct DecryptFinishClosure<'a, 'i, 'o, Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    ocb: &'a Ocb3<Cipher, NonceSize, TagSize, L_TABLE_SIZE>,
    associated_data: &'a [u8],
    tail: InOutBuf<'i, 'o, u8>,
    state: &'a mut State,
    tag: &'a mut Tag<TagSize>,
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockSizeUser
    for DecryptFinishClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    type BlockSize = U16;
}

impl<Cipher, NonceSize, TagSize, const L_TABLE_SIZE: usize> BlockCipherEncClosure
    for DecryptFinishClosure<'_, '_, '_, Cipher, NonceSize, TagSize, L_TABLE_SIZE>
where
    Cipher: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt,
    NonceSize: sealed::NonceSizes,
    TagSize: sealed::TagSizes,
{
    #[inline]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let Self {
            ocb,
            associated_data,
            tail,
            state,
            tag,
        } = self;
        ocb.decrypt_partial(backend, tail, state);
        *tag = ocb.compute_tag(backend, associated_data, &mut state.checksum, &state.offset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aead::array::Array;
    use dbl::Dbl;
    use hex_literal::hex;

    #[test]
    fn double_basic_test() {
        let zero = Block::from(hex!("00000000000000000000000000000000"));
        assert_eq!(zero, zero.dbl());
        let one = Block::from(hex!("00000000000000000000000000000001"));
        let two = Block::from(hex!("00000000000000000000000000000002"));
        assert_eq!(two, one.dbl());
    }

    #[test]
    fn rfc7253_key_dependent_constants() {
        // Test vector from page 17 of https://www.rfc-editor.org/rfc/rfc7253.html
        let key = hex!("000102030405060708090A0B0C0D0E0F");
        let expected_ll_star = Block::from(hex!("C6A13B37878F5B826F4F8162A1C8D879"));
        let expected_ll_dollar = Block::from(hex!("8D42766F0F1EB704DE9F02C54391B075"));
        let expected_ll0 = Block::from(hex!("1A84ECDE1E3D6E09BD3E058A8723606D"));
        let expected_ll1 = Block::from(hex!("3509D9BC3C7ADC137A7C0B150E46C0DA"));

        let cipher = aes::Aes128::new(&Array(key));
        let (ll_star, ll_dollar, ll) = key_dependent_variables::<_, 2>(&cipher);

        assert_eq!(ll_star, expected_ll_star);
        assert_eq!(ll_dollar, expected_ll_dollar);
        assert_eq!(ll[0], expected_ll0);
        assert_eq!(ll[1], expected_ll1);
    }

    #[test]
    fn rfc7253_nonce_dependent_constants() {
        // Test vector from page 17 of https://www.rfc-editor.org/rfc/rfc7253.html
        let key = hex!("000102030405060708090A0B0C0D0E0F");
        let nonce = hex!("BBAA9988776655443322110F");
        let expected_bottom = usize::try_from(15).unwrap();
        let expected_stretch = hex!("9862B0FDEE4E2DD56DBA6433F0125AA2FAD24D13A063F8B8");
        let expected_offset_0 = Block::from(hex!("587EF72716EAB6DD3219F8092D517D69"));

        const TAGLEN: u32 = 16;

        let cipher = aes::Aes128::new(&Array(key));
        let (bottom, stretch) = nonce_dependent_variables::<U12>(
            |block| cipher.encrypt_block(block),
            &Nonce::from(nonce),
            TAGLEN,
        );
        let offset_0 = initial_offset::<aes::Aes128, U12>(&cipher, &Nonce::from(nonce), TAGLEN);

        assert_eq!(bottom, expected_bottom, "bottom");
        assert_eq!(stretch, expected_stretch, "stretch");
        assert_eq!(offset_0, expected_offset_0, "offset");
    }
}
