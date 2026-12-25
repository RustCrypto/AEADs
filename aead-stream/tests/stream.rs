//! Tests for the STREAM construction (`StreamBE32` and `StreamLE31`).

#[cfg(feature = "alloc")]
use aead_stream::aead::Payload;
use aead_stream::{
    DecryptorBE32, DecryptorLE31, EncryptorBE32, EncryptorLE31, Nonce, StreamBE32, StreamLE31,
    aead::KeyInit,
    aead::{Buffer, Error, Key},
};
use aes_gcm::Aes128Gcm;

const AAD: &[u8] = b"header";

/// Plaintext segments of varying sizes, including empty ones.
const SEGMENTS: [&[u8]; 6] = [
    b"first segment",
    b"",
    b"0123456789abcdef",
    b"x",
    b"",
    b"the last segment is a bit longer than the others",
];

fn key() -> Key<Aes128Gcm> {
    Key::<Aes128Gcm>::from([0x42; 16])
}

/// Fixed-capacity stack buffer implementing [`Buffer`], so the in-place API
/// can be tested without the `alloc` feature.
struct StackBuf {
    bytes: [u8; 128],
    len: usize,
}

impl StackBuf {
    fn from_slice(slice: &[u8]) -> Self {
        let mut bytes = [0u8; 128];
        bytes[..slice.len()].copy_from_slice(slice);
        Self {
            bytes,
            len: slice.len(),
        }
    }
}

impl AsRef<[u8]> for StackBuf {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsMut<[u8]> for StackBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl Buffer for StackBuf {
    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), Error> {
        let end = self.len + other.len();
        if end > self.bytes.len() {
            return Err(Error);
        }
        self.bytes[self.len..end].copy_from_slice(other);
        self.len = end;
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

/// Generates a test module for one STREAM flavor.
macro_rules! stream_tests {
    ($mod_name:ident, $stream:ty, $encryptor:ty, $decryptor:ty, $nonce_len:literal) => {
        mod $mod_name {
            use super::*;

            type Stream = $stream;
            type Enc = $encryptor;
            type Dec = $decryptor;

            fn nonce() -> Nonce<Aes128Gcm, Stream> {
                Nonce::<Aes128Gcm, Stream>::from([0x24; $nonce_len])
            }

            fn encryptor() -> Enc {
                Enc::from_aead(Aes128Gcm::new(&key()), &nonce())
            }

            fn decryptor() -> Dec {
                Dec::from_aead(Aes128Gcm::new(&key()), &nonce())
            }

            /// Encrypt `segments` in place with `aad` on every segment.
            fn seal(segments: &[&[u8]], aad: &[u8]) -> Vec<Vec<u8>> {
                let mut encryptor = encryptor();
                let (last, rest) = segments.split_last().expect("at least one segment");
                let mut out = Vec::new();
                for segment in rest {
                    let mut buf = StackBuf::from_slice(segment);
                    encryptor
                        .encrypt_next_in_place(aad, &mut buf)
                        .expect("encrypt_next_in_place");
                    out.push(buf.as_ref().to_vec());
                }
                let mut buf = StackBuf::from_slice(last);
                encryptor
                    .encrypt_last_in_place(aad, &mut buf)
                    .expect("encrypt_last_in_place");
                out.push(buf.as_ref().to_vec());
                out
            }

            /// Decrypt `chunks` in place with `aad`, treating the final chunk as last.
            fn open(chunks: &[Vec<u8>], aad: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
                let mut decryptor = decryptor();
                let (last, rest) = chunks.split_last().expect("at least one chunk");
                let mut out = Vec::new();
                for chunk in rest {
                    let mut buf = StackBuf::from_slice(chunk);
                    decryptor.decrypt_next_in_place(aad, &mut buf)?;
                    out.push(buf.as_ref().to_vec());
                }
                let mut buf = StackBuf::from_slice(last);
                decryptor.decrypt_last_in_place(aad, &mut buf)?;
                out.push(buf.as_ref().to_vec());
                Ok(out)
            }

            fn expected(segments: &[&[u8]]) -> Vec<Vec<u8>> {
                segments.iter().map(|s| s.to_vec()).collect()
            }

            #[test]
            fn in_place_round_trip() {
                let chunks = seal(&SEGMENTS, AAD);
                assert_eq!(chunks.len(), SEGMENTS.len());
                for (chunk, segment) in chunks.iter().zip(SEGMENTS) {
                    assert_eq!(chunk.len(), segment.len() + 16);
                }
                assert_eq!(open(&chunks, AAD).expect("decrypt"), expected(&SEGMENTS));
            }

            #[test]
            fn in_place_single_empty_last_segment() {
                let chunks = seal(&[b""], b"");
                assert_eq!(chunks[0].len(), 16);
                assert_eq!(open(&chunks, b"").expect("decrypt"), vec![Vec::<u8>::new()]);
            }

            #[test]
            fn in_place_rejects_modified_ciphertext() {
                for index in 0..SEGMENTS.len() {
                    let mut chunks = seal(&SEGMENTS, AAD);
                    chunks[index][0] ^= 1;
                    assert!(open(&chunks, AAD).is_err(), "chunk {index}");

                    let mut chunks = seal(&SEGMENTS, AAD);
                    let tag_byte = chunks[index].len() - 1;
                    chunks[index][tag_byte] ^= 1;
                    assert!(open(&chunks, AAD).is_err(), "tag of chunk {index}");
                }
            }

            #[test]
            fn in_place_rejects_aad_mismatch() {
                let chunks = seal(&SEGMENTS, AAD);
                assert!(open(&chunks, b"other header").is_err());
                assert!(open(&chunks, b"").is_err());
            }

            #[test]
            fn in_place_rejects_wrong_nonce() {
                let chunks = seal(&SEGMENTS, AAD);
                let other = Nonce::<Aes128Gcm, Stream>::from([0x25; $nonce_len]);
                let mut decryptor = Dec::from_aead(Aes128Gcm::new(&key()), &other);
                let mut buf = StackBuf::from_slice(&chunks[0]);
                assert!(decryptor.decrypt_next_in_place(AAD, &mut buf).is_err());
            }

            #[test]
            fn in_place_rejects_reordered_chunks() {
                let mut chunks = seal(&SEGMENTS, AAD);
                chunks.swap(1, 3);
                assert!(open(&chunks, AAD).is_err());
            }

            #[test]
            fn in_place_rejects_truncated_stream() {
                // Dropping the final segment and treating the previous one as
                // last must fail: that segment was encrypted without the last flag.
                let mut chunks = seal(&SEGMENTS, AAD);
                chunks.pop();
                assert!(open(&chunks, AAD).is_err());
            }

            #[test]
            fn in_place_last_segment_is_not_accepted_as_next() {
                let chunks = seal(&SEGMENTS, AAD);
                let mut decryptor = decryptor();
                let (last, rest) = chunks.split_last().unwrap();
                for chunk in rest {
                    let mut buf = StackBuf::from_slice(chunk);
                    decryptor.decrypt_next_in_place(AAD, &mut buf).unwrap();
                }
                // The final segment only authenticates with `decrypt_last`.
                let mut buf = StackBuf::from_slice(last);
                assert!(decryptor.decrypt_next_in_place(AAD, &mut buf).is_err());
            }

            #[test]
            fn in_place_rejects_replayed_chunk() {
                let chunks = seal(&SEGMENTS, AAD);
                let mut decryptor = decryptor();
                let mut buf = StackBuf::from_slice(&chunks[0]);
                decryptor.decrypt_next_in_place(AAD, &mut buf).unwrap();

                // Replaying the first chunk at position 1 must fail.
                let mut buf = StackBuf::from_slice(&chunks[0]);
                assert!(decryptor.decrypt_next_in_place(AAD, &mut buf).is_err());

                // The failure does not advance the counter: chunk 1 still opens.
                let mut buf = StackBuf::from_slice(&chunks[1]);
                decryptor.decrypt_next_in_place(AAD, &mut buf).unwrap();
                assert_eq!(buf.as_ref(), SEGMENTS[1]);
            }

            #[test]
            fn in_place_rejects_trailing_chunk_as_last() {
                // A chunk appended after the end of the stream cannot be
                // authenticated in the position that follows the last segment.
                let chunks = seal(&SEGMENTS, AAD);
                let mut decryptor = decryptor();
                for chunk in &chunks[..chunks.len() - 1] {
                    let mut buf = StackBuf::from_slice(chunk);
                    decryptor.decrypt_next_in_place(AAD, &mut buf).unwrap();
                }
                let mut buf = StackBuf::from_slice(&chunks[0]);
                assert!(decryptor.decrypt_last_in_place(AAD, &mut buf).is_err());
            }

            #[test]
            fn repeated_plaintext_encrypts_differently_by_position() {
                let chunks = seal(&[b"same", b"same", b"same"], b"");
                assert_ne!(chunks[0], chunks[1]);
                assert_ne!(chunks[1], chunks[2]);
                assert_ne!(chunks[0], chunks[2]);
            }

            #[cfg(feature = "alloc")]
            mod alloc_api {
                use super::*;
                use aead_stream::{NewStream, StreamPrimitive};

                fn seal_alloc(segments: &[&[u8]], aad: &[u8]) -> Vec<Vec<u8>> {
                    let mut encryptor = encryptor();
                    let (last, rest) = segments.split_last().expect("at least one segment");
                    let mut out: Vec<Vec<u8>> = rest
                        .iter()
                        .map(|segment| {
                            encryptor
                                .encrypt_next(Payload { msg: segment, aad })
                                .expect("encrypt_next")
                        })
                        .collect();
                    out.push(
                        encryptor
                            .encrypt_last(Payload { msg: last, aad })
                            .expect("encrypt_last"),
                    );
                    out
                }

                fn open_alloc(chunks: &[Vec<u8>], aad: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
                    let mut decryptor = decryptor();
                    let (last, rest) = chunks.split_last().expect("at least one chunk");
                    let mut out = Vec::new();
                    for chunk in rest {
                        out.push(decryptor.decrypt_next(Payload { msg: chunk, aad })?);
                    }
                    out.push(decryptor.decrypt_last(Payload { msg: last, aad })?);
                    Ok(out)
                }

                #[test]
                fn alloc_round_trip() {
                    let chunks = seal_alloc(&SEGMENTS, AAD);
                    assert_eq!(
                        open_alloc(&chunks, AAD).expect("decrypt"),
                        expected(&SEGMENTS)
                    );
                }

                #[test]
                fn alloc_and_in_place_agree() {
                    assert_eq!(seal_alloc(&SEGMENTS, AAD), seal(&SEGMENTS, AAD));
                }

                #[test]
                fn alloc_rejects_tampering_reordering_and_truncation() {
                    let mut chunks = seal_alloc(&SEGMENTS, AAD);
                    chunks[2][3] ^= 0x80;
                    assert!(open_alloc(&chunks, AAD).is_err());

                    let mut chunks = seal_alloc(&SEGMENTS, AAD);
                    chunks.swap(0, 2);
                    assert!(open_alloc(&chunks, AAD).is_err());

                    let mut chunks = seal_alloc(&SEGMENTS, AAD);
                    chunks.pop();
                    assert!(open_alloc(&chunks, AAD).is_err());

                    let chunks = seal_alloc(&SEGMENTS, AAD);
                    assert!(open_alloc(&chunks, b"wrong").is_err());
                }

                #[test]
                fn alloc_rejects_replayed_and_trailing_chunks() {
                    let chunks = seal_alloc(&SEGMENTS, AAD);
                    let mut extended = chunks.clone();
                    extended.push(chunks[chunks.len() - 1].clone());
                    assert!(open_alloc(&extended, AAD).is_err());

                    let mut decryptor = decryptor();
                    decryptor
                        .decrypt_next(Payload {
                            msg: &chunks[0],
                            aad: AAD,
                        })
                        .unwrap();
                    assert!(
                        decryptor
                            .decrypt_next(Payload {
                                msg: &chunks[0],
                                aad: AAD,
                            })
                            .is_err()
                    );
                    let pt = decryptor
                        .decrypt_next(Payload {
                            msg: &chunks[1],
                            aad: AAD,
                        })
                        .unwrap();
                    assert_eq!(pt, SEGMENTS[1]);
                }

                #[test]
                fn stream_primitive_position_and_last_flag() {
                    let stream = Stream::from_aead(Aes128Gcm::new(&key()), &nonce());
                    let a = stream.encrypt(0, false, &b"msg"[..]).unwrap();
                    let b = stream.encrypt(1, false, &b"msg"[..]).unwrap();
                    let c = stream.encrypt(0, true, &b"msg"[..]).unwrap();
                    assert_ne!(a, b);
                    assert_ne!(a, c);
                    assert_eq!(stream.decrypt(0, false, &a[..]).unwrap(), b"msg");
                    assert!(stream.decrypt(1, false, &a[..]).is_err());
                    assert!(stream.decrypt(0, true, &a[..]).is_err());
                }
            }
        }
    };
}

stream_tests!(
    be32,
    StreamBE32<Aes128Gcm>,
    EncryptorBE32<Aes128Gcm>,
    DecryptorBE32<Aes128Gcm>,
    7
);

stream_tests!(
    le31,
    StreamLE31<Aes128Gcm>,
    EncryptorLE31<Aes128Gcm>,
    DecryptorLE31<Aes128Gcm>,
    8
);

#[test]
fn be32_and_le31_produce_different_streams() {
    let nonce_be = Nonce::<Aes128Gcm, StreamBE32<Aes128Gcm>>::from([0x24; 7]);
    let nonce_le = Nonce::<Aes128Gcm, StreamLE31<Aes128Gcm>>::from([0x24; 8]);
    let mut be = EncryptorBE32::<Aes128Gcm>::from_aead(Aes128Gcm::new(&key()), &nonce_be);
    let mut le = EncryptorLE31::<Aes128Gcm>::from_aead(Aes128Gcm::new(&key()), &nonce_le);

    let mut be_buf = StackBuf::from_slice(b"same segment");
    let mut le_buf = StackBuf::from_slice(b"same segment");
    be.encrypt_next_in_place(AAD, &mut be_buf).unwrap();
    le.encrypt_next_in_place(AAD, &mut le_buf).unwrap();
    assert_ne!(be_buf.as_ref(), le_buf.as_ref());

    // A BE32 stream cannot be opened by an LE31 decryptor.
    let mut dec = DecryptorLE31::<Aes128Gcm>::from_aead(Aes128Gcm::new(&key()), &nonce_le);
    let mut buf = StackBuf::from_slice(be_buf.as_ref());
    assert!(dec.decrypt_next_in_place(AAD, &mut buf).is_err());
}
