//! Differential tests for the parallel backend implementation (#706).
//!
//! Compares the crate against an independent, strictly single-block reference
//! implementation of RFC 7253 across many message and AAD lengths, key sizes,
//! tag sizes, nonce sizes, and both in-place and separate-buffer operation.
//! Also checks that failed decryption still wipes the output buffer (#897).

#![allow(clippy::unwrap_used, reason = "tests")]

use aead::inout::InOutBuf;
use aead::{
    AeadInOut, KeyInit,
    consts::{U1, U6, U8, U12, U14, U15, U16},
};
use aes::{Aes128, Aes192, Aes256};
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser};
use ocb3::Ocb3;

const L_TABLE: usize = 26;

fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (b[i] << 1) | carry;
        carry = b[i] >> 7;
    }
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn xor(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

/// Independent single-block reference implementation of RFC 7253 OCB3.
struct Ref<C> {
    cipher: C,
    l_star: [u8; 16],
    l_dollar: [u8; 16],
    l: Vec<[u8; 16]>,
}

impl<C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt> Ref<C> {
    fn new(cipher: C) -> Self {
        let mut l_star = [0u8; 16];
        cipher.encrypt_block((&mut l_star).into());
        let l_dollar = dbl(&l_star);
        let mut l = Vec::new();
        let mut cur = l_dollar;
        for _ in 0..L_TABLE {
            cur = dbl(&cur);
            l.push(cur);
        }
        Self {
            cipher,
            l_star,
            l_dollar,
            l,
        }
    }

    fn enc(&self, b: &mut [u8; 16]) {
        self.cipher.encrypt_block(b.into());
    }

    fn dec(&self, b: &mut [u8; 16]) {
        self.cipher.decrypt_block(b.into());
    }

    fn offset0(&self, nonce: &[u8], tag_len: usize) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[0] = u8::try_from(((tag_len * 8) % 128) << 1).unwrap();
        let start = 16 - nonce.len();
        n[start..].copy_from_slice(nonce);
        n[start - 1] |= 1;
        let bottom = u32::from(n[15] & 0x3f);
        let top = u128::from_be_bytes(n) & !0x3f;
        let mut ktop = top.to_be_bytes();
        self.enc(&mut ktop);
        let mut stretch = [0u8; 24];
        stretch[..16].copy_from_slice(&ktop);
        for i in 0..8 {
            stretch[16 + i] = ktop[i] ^ ktop[i + 1];
        }
        let lo = u128::from_be_bytes(stretch[..16].try_into().unwrap());
        let hi = u128::from(u64::from_be_bytes(stretch[16..].try_into().unwrap()));
        ((lo << bottom) | (hi >> (64 - bottom))).to_be_bytes()
    }

    fn hash(&self, aad: &[u8]) -> [u8; 16] {
        let mut offset = [0u8; 16];
        let mut sum = [0u8; 16];
        let full = aad.len() / 16;
        for i in 1..=full {
            xor(&mut offset, &self.l[i.trailing_zeros() as usize]);
            let mut t = [0u8; 16];
            t.copy_from_slice(&aad[(i - 1) * 16..i * 16]);
            xor(&mut t, &offset);
            self.enc(&mut t);
            xor(&mut sum, &t);
        }
        let rest = &aad[full * 16..];
        if !rest.is_empty() {
            xor(&mut offset, &self.l_star);
            let mut t = [0u8; 16];
            t[..rest.len()].copy_from_slice(rest);
            t[rest.len()] = 0x80;
            xor(&mut t, &offset);
            self.enc(&mut t);
            xor(&mut sum, &t);
        }
        sum
    }

    fn encrypt(&self, nonce: &[u8], aad: &[u8], pt: &[u8], tag_len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut offset = self.offset0(nonce, tag_len);
        let mut checksum = [0u8; 16];
        let mut ct = pt.to_vec();
        let full = pt.len() / 16;
        for i in 1..=full {
            xor(&mut offset, &self.l[i.trailing_zeros() as usize]);
            let mut p = [0u8; 16];
            p.copy_from_slice(&pt[(i - 1) * 16..i * 16]);
            xor(&mut checksum, &p);
            let mut t = p;
            xor(&mut t, &offset);
            self.enc(&mut t);
            xor(&mut t, &offset);
            ct[(i - 1) * 16..i * 16].copy_from_slice(&t);
        }
        let rest = &pt[full * 16..];
        if !rest.is_empty() {
            xor(&mut offset, &self.l_star);
            let mut pad = offset;
            self.enc(&mut pad);
            let mut t = [0u8; 16];
            t[..rest.len()].copy_from_slice(rest);
            t[rest.len()] = 0x80;
            xor(&mut checksum, &t);
            for j in 0..rest.len() {
                ct[full * 16 + j] = rest[j] ^ pad[j];
            }
        }
        let mut tag = checksum;
        xor(&mut tag, &offset);
        xor(&mut tag, &self.l_dollar);
        self.enc(&mut tag);
        xor(&mut tag, &self.hash(aad));
        (ct, tag[..tag_len].to_vec())
    }

    fn decrypt(&self, nonce: &[u8], aad: &[u8], ct: &[u8], tag_len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut offset = self.offset0(nonce, tag_len);
        let mut checksum = [0u8; 16];
        let mut pt = ct.to_vec();
        let full = ct.len() / 16;
        for i in 1..=full {
            xor(&mut offset, &self.l[i.trailing_zeros() as usize]);
            let mut t = [0u8; 16];
            t.copy_from_slice(&ct[(i - 1) * 16..i * 16]);
            xor(&mut t, &offset);
            self.dec(&mut t);
            xor(&mut t, &offset);
            xor(&mut checksum, &t);
            pt[(i - 1) * 16..i * 16].copy_from_slice(&t);
        }
        let rest = &ct[full * 16..];
        if !rest.is_empty() {
            xor(&mut offset, &self.l_star);
            let mut pad = offset;
            self.enc(&mut pad);
            let mut p = [0u8; 16];
            for j in 0..rest.len() {
                p[j] = rest[j] ^ pad[j];
                pt[full * 16 + j] = p[j];
            }
            p[rest.len()] = 0x80;
            xor(&mut checksum, &p);
        }
        let mut tag = checksum;
        xor(&mut tag, &offset);
        xor(&mut tag, &self.l_dollar);
        self.enc(&mut tag);
        xor(&mut tag, &self.hash(aad));
        (pt, tag[..tag_len].to_vec())
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24).to_le_bytes()[0]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next()).collect()
    }
}

fn lengths() -> Vec<usize> {
    let mut v: Vec<usize> = (0..=512).collect();
    v.extend([1023, 1024, 1025, 2047, 2048, 4095, 4096, 4097]);
    v
}

const AAD_LENS: [usize; 11] = [0, 1, 15, 16, 17, 63, 64, 65, 128, 256, 513];

macro_rules! check {
    ($c:ty, $n:ty, $t:ty, $kl:expr, $nl:expr, $tl:expr, $label:expr) => {{
        let key_len: usize = $kl;
        let nonce_len: usize = $nl;
        let tag_len: usize = $tl;
        let label: &str = $label;
        type C = $c;
        type N = $n;
        type T = $t;
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15
            ^ (key_len as u64)
            ^ ((tag_len as u64) << 8)
            ^ (nonce_len as u64));
        let key = rng.bytes(key_len);
        let ocb = Ocb3::<C, N, T>::new(key.as_slice().try_into().unwrap());
        let reference = Ref::new(C::new(key.as_slice().try_into().unwrap()));
        let nonce = rng.bytes(nonce_len);

        let mut cases = 0usize;
        for &mlen in &lengths() {
            for &alen in &AAD_LENS {
                let pt = rng.bytes(mlen);
                let aad = rng.bytes(alen);
                let (exp_ct, exp_tag) = reference.encrypt(&nonce, &aad, &pt, tag_len);

                // in-place encryption
                let mut buf = pt.clone();
                let tag = ocb
                    .encrypt_inout_detached(
                        nonce.as_slice().try_into().unwrap(),
                        &aad,
                        buf.as_mut_slice().into(),
                    )
                    .unwrap();
                assert_eq!(
                    buf, exp_ct,
                    "{label}: in-place ct mismatch len={mlen} aad={alen}"
                );
                assert_eq!(
                    &tag[..],
                    &exp_tag[..],
                    "{label}: tag mismatch len={mlen} aad={alen}"
                );

                // separate-buffer encryption (output pre-filled with garbage)
                let mut out = vec![0xA5u8; mlen];
                let tag2 = ocb
                    .encrypt_inout_detached(
                        nonce.as_slice().try_into().unwrap(),
                        &aad,
                        InOutBuf::new(&pt, &mut out).unwrap(),
                    )
                    .unwrap();
                assert_eq!(
                    out, exp_ct,
                    "{label}: sep ct mismatch len={mlen} aad={alen}"
                );
                assert_eq!(
                    &tag2[..],
                    &exp_tag[..],
                    "{label}: sep tag mismatch len={mlen} aad={alen}"
                );

                // in-place decryption
                let mut buf = exp_ct.clone();
                ocb.decrypt_inout_detached(
                    nonce.as_slice().try_into().unwrap(),
                    &aad,
                    buf.as_mut_slice().into(),
                    &tag,
                )
                .unwrap();
                assert_eq!(
                    buf, pt,
                    "{label}: in-place pt mismatch len={mlen} aad={alen}"
                );

                // separate-buffer decryption
                let mut out = vec![0x5Au8; mlen];
                ocb.decrypt_inout_detached(
                    nonce.as_slice().try_into().unwrap(),
                    &aad,
                    InOutBuf::new(&exp_ct, &mut out).unwrap(),
                    &tag,
                )
                .unwrap();
                assert_eq!(out, pt, "{label}: sep pt mismatch len={mlen} aad={alen}");

                let (ref_pt, ref_tag) = reference.decrypt(&nonce, &aad, &exp_ct, tag_len);
                assert_eq!(ref_pt, pt);
                assert_eq!(ref_tag, exp_tag);
                cases += 1;
            }
        }
        println!("{label}: {cases} (msg, aad) length pairs checked");
    }};
}

#[test]
fn differential_aes128_tag16_nonce12() {
    check!(Aes128, U12, U16, 16, 12, 16, "AES-128/T16/N12");
}

#[test]
fn differential_aes256_tag16_nonce12() {
    check!(Aes256, U12, U16, 32, 12, 16, "AES-256/T16/N12");
}

#[test]
fn differential_aes192_tag16_nonce12() {
    check!(Aes192, U12, U16, 24, 12, 16, "AES-192/T16/N12");
}

#[test]
fn differential_aes128_tag12() {
    check!(Aes128, U12, U12, 16, 12, 12, "AES-128/T12/N12");
}

#[test]
fn differential_aes256_tag8() {
    check!(Aes256, U12, U8, 32, 12, 8, "AES-256/T8/N12");
}

#[test]
fn differential_aes128_tag1() {
    check!(Aes128, U12, U1, 16, 12, 1, "AES-128/T1/N12");
}

#[test]
fn differential_aes256_nonce15_tag16() {
    check!(Aes256, U15, U16, 32, 15, 16, "AES-256/T16/N15");
}

#[test]
fn differential_aes128_nonce6_tag14() {
    check!(Aes128, U6, U14, 16, 6, 14, "AES-128/T14/N6");
}

fn wipe_check<
    C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
>(
    key_len: usize,
) {
    let key = vec![0x42u8; key_len];
    let ocb = Ocb3::<C>::new(key.as_slice().try_into().unwrap());
    let nonce = [7u8; 12];
    for &mlen in &[
        0usize, 1, 15, 16, 17, 31, 32, 33, 64, 127, 128, 129, 1000, 1024, 4097,
    ] {
        for &alen in &[0usize, 5, 16, 40] {
            let pt: Vec<u8> = (0..mlen).map(|i| (i * 7 + 3).to_le_bytes()[0]).collect();
            let aad: Vec<u8> = (0..alen).map(|i| (i * 3 + 1).to_le_bytes()[0]).collect();
            let mut ct = pt.clone();
            let tag = ocb
                .encrypt_inout_detached(&nonce.into(), &aad, ct.as_mut_slice().into())
                .unwrap();

            // sanity: untampered succeeds
            let mut ok = ct.clone();
            ocb.decrypt_inout_detached(&nonce.into(), &aad, ok.as_mut_slice().into(), &tag)
                .unwrap();
            assert_eq!(ok, pt);

            // tampered tag, in place
            let mut bad_tag = tag;
            bad_tag[0] ^= 1;
            let mut buf = ct.clone();
            assert!(
                ocb.decrypt_inout_detached(
                    &nonce.into(),
                    &aad,
                    buf.as_mut_slice().into(),
                    &bad_tag
                )
                .is_err()
            );
            assert!(
                buf.iter().all(|&b| b == 0),
                "tag tamper not wiped len={mlen}"
            );

            // tampered tag, separate buffer
            let mut out = vec![0xEEu8; mlen];
            assert!(
                ocb.decrypt_inout_detached(
                    &nonce.into(),
                    &aad,
                    InOutBuf::new(&ct, &mut out).unwrap(),
                    &bad_tag
                )
                .is_err()
            );
            assert!(
                out.iter().all(|&b| b == 0),
                "sep tag tamper not wiped len={mlen}"
            );

            // tampered AAD
            let mut bad_aad = aad.clone();
            bad_aad.push(0x99);
            let mut buf = ct.clone();
            assert!(
                ocb.decrypt_inout_detached(
                    &nonce.into(),
                    &bad_aad,
                    buf.as_mut_slice().into(),
                    &tag
                )
                .is_err()
            );
            assert!(
                buf.iter().all(|&b| b == 0),
                "aad tamper not wiped len={mlen}"
            );

            // tampered nonce
            let mut bad_nonce = nonce;
            bad_nonce[11] ^= 0x80;
            let mut buf = ct.clone();
            assert!(
                ocb.decrypt_inout_detached(
                    &bad_nonce.into(),
                    &aad,
                    buf.as_mut_slice().into(),
                    &tag
                )
                .is_err()
            );
            assert!(
                buf.iter().all(|&b| b == 0),
                "nonce tamper not wiped len={mlen}"
            );

            // tampered ciphertext (only if non-empty)
            if mlen > 0 {
                for pos in [0, mlen / 2, mlen - 1] {
                    let mut bad_ct = ct.clone();
                    bad_ct[pos] ^= 0x01;
                    let mut buf = bad_ct.clone();
                    assert!(
                        ocb.decrypt_inout_detached(
                            &nonce.into(),
                            &aad,
                            buf.as_mut_slice().into(),
                            &tag
                        )
                        .is_err()
                    );
                    assert!(
                        buf.iter().all(|&b| b == 0),
                        "ct tamper not wiped len={mlen}"
                    );
                    let mut out = vec![0xEEu8; mlen];
                    assert!(
                        ocb.decrypt_inout_detached(
                            &nonce.into(),
                            &aad,
                            InOutBuf::new(&bad_ct, &mut out).unwrap(),
                            &tag
                        )
                        .is_err()
                    );
                    assert!(
                        out.iter().all(|&b| b == 0),
                        "sep ct tamper not wiped len={mlen}"
                    );
                }
            }
        }
    }
}

#[test]
fn tag_failure_wipes_output_aes128() {
    wipe_check::<Aes128>(16);
}

#[test]
fn tag_failure_wipes_output_aes256() {
    wipe_check::<Aes256>(32);
}
