//! The ciphers: which OpenSSL cipher a request means, and how it is run.
//!
//! Nothing here is cryptography of ours. A request is checked, an OpenSSL
//! cipher is chosen for it, and OpenSSL does the rest.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, PaddingMethod};
use kmipkit_plugin::{BackendError, Crypt, Direction, ErrorKind, KeyClass, KeySpec};
use openssl::error::ErrorStack;
use openssl::symm::{Cipher, Crypter, Mode};
use zeroize::Zeroizing;

/// The symmetric keys the plugin makes, keeps and encrypts with: the
/// algorithm, and each size in bits with the bytes of its material.
///
/// A 3DES key of 168 bits is 24 bytes: KMIP counts the bits of the key, and
/// each byte carries one bit of parity. One of 112 bits is kept and wrapped, and
/// encrypts nothing here: NIST SP 800-131A Rev. 2, section 2, disallows it.
pub(crate) const KEYS: [(CryptographicAlgorithm, &[(u32, usize)]); 4] = [
    (
        CryptographicAlgorithm::Aes,
        &[(128, 16), (192, 24), (256, 32)],
    ),
    (CryptographicAlgorithm::TripleDes, &[(168, 24), (112, 16)]),
    (CryptographicAlgorithm::ChaCha20, &[(256, 32)]),
    (CryptographicAlgorithm::ChaCha20Poly1305, &[(256, 32)]),
];

/// The bytes of the material of a symmetric key the plugin has, or `None`
/// for a key it does not have.
pub(crate) fn key_bytes(spec: &KeySpec) -> Option<usize> {
    let algorithm = spec.algorithm.and_then(Enumerated::known)?;
    let (_, sizes) = KEYS.iter().find(|(known, _)| *known == algorithm)?;
    let (_, bytes) = sizes.iter().find(|(bits, _)| *bits == spec.length_bits)?;
    (spec.class == KeyClass::Symmetric && spec.curve.is_none()).then_some(*bytes)
}

/// Whether the plugin encrypts and decrypts with a key like this one.
pub(crate) fn encrypts(algorithm: CryptographicAlgorithm, bits: u32) -> bool {
    (algorithm, bits) != (CryptographicAlgorithm::TripleDes, 112)
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

/// The bytes of the tag that the plugin takes. For GCM, the lengths NIST SP
/// 800-38D allows for any use. ChaCha20-Poly1305 has a tag of 16 (RFC 8439),
/// and the OASIS cases CS-BC-M-CHACHA20POLY1305-1 of KMIP 2.0 and 2.1 decrypt
/// with its first 12: it is held to the same lengths.
const TAGS: std::ops::RangeInclusive<usize> = 12..=16;
/// The longest IV of GCM, in bytes: what OpenSSL takes.
const GCM_MOST_IV: usize = 128;
/// The IV the plugin chooses for GCM and for ChaCha20, in bytes.
const NONCE: usize = 12;

/// How a cipher takes its IV.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A block cipher with no IV.
    Ecb,
    /// A block cipher whose IV is one block.
    Cbc,
    Gcm,
    ChaCha20,
    ChaCha20Poly1305,
}

/// A request, checked: the OpenSSL cipher it means and what to give it.
pub(crate) struct Plan {
    cipher: Cipher,
    /// The IV, as OpenSSL takes it.
    iv: Option<Vec<u8>>,
    padding: bool,
    /// The bytes of the tag, for a cipher that authenticates.
    tag: Option<usize>,
    /// The IV the plugin chose, to give in the answer.
    pub(crate) chosen: Option<Vec<u8>>,
}

/// The cipher of a key in a mode. `None`: the plugin does not have it.
fn cipher(
    algorithm: CryptographicAlgorithm,
    bits: u32,
    mode: Option<BlockCipherMode>,
) -> Option<(Shape, Cipher)> {
    use BlockCipherMode as M;
    use CryptographicAlgorithm as A;
    Some(match (algorithm, bits, mode?) {
        (A::Aes, 128, M::Ecb) => (Shape::Ecb, Cipher::aes_128_ecb()),
        (A::Aes, 192, M::Ecb) => (Shape::Ecb, Cipher::aes_192_ecb()),
        (A::Aes, 256, M::Ecb) => (Shape::Ecb, Cipher::aes_256_ecb()),
        (A::Aes, 128, M::Cbc) => (Shape::Cbc, Cipher::aes_128_cbc()),
        (A::Aes, 192, M::Cbc) => (Shape::Cbc, Cipher::aes_192_cbc()),
        (A::Aes, 256, M::Cbc) => (Shape::Cbc, Cipher::aes_256_cbc()),
        (A::Aes, 128, M::Gcm) => (Shape::Gcm, Cipher::aes_128_gcm()),
        (A::Aes, 192, M::Gcm) => (Shape::Gcm, Cipher::aes_192_gcm()),
        (A::Aes, 256, M::Gcm) => (Shape::Gcm, Cipher::aes_256_gcm()),
        (A::TripleDes, 168, M::Ecb) => (Shape::Ecb, Cipher::des_ede3()),
        (A::TripleDes, 168, M::Cbc) => (Shape::Cbc, Cipher::des_ede3_cbc()),
        _ => return None,
    })
}

/// The block cipher of a key in CBC, which a MAC is made with.
pub(crate) fn cbc(algorithm: CryptographicAlgorithm, bits: u32) -> Option<Cipher> {
    cipher(algorithm, bits, Some(BlockCipherMode::Cbc)).map(|(_, cipher)| cipher)
}

/// Checks a request against the key it names, and chooses its cipher.
///
/// The request is the whole data or the first piece of long data: the
/// later pieces are checked against what the first one began.
pub(crate) fn plan(spec: &KeySpec, req: &Crypt<'_>) -> Result<Plan, BackendError> {
    let parameters = req.parameters;
    let algorithm = spec
        .algorithm
        .and_then(Enumerated::known)
        .filter(|_| key_bytes(spec).is_some())
        .ok_or_else(|| unsupported("the plugin does not encrypt with a key of this kind"))?;
    if parameters
        .cryptographic_algorithm
        .is_some_and(|named| Some(named) != spec.algorithm)
    {
        return Err(bad("the parameters name another algorithm than the key's"));
    }
    // What says how the IV is built or counted, and the plugin would not
    // apply: refused, never ignored.
    if parameters.fixed_field_length.is_some()
        || parameters.invocation_field_length.is_some()
        || parameters.counter_length.is_some()
        || parameters.initial_counter_value.is_some()
    {
        return Err(unsupported(
            "the plugin does not build an IV from fields, nor start a counter elsewhere than at \
             zero",
        ));
    }

    let mode = parameters.block_cipher_mode;
    let (shape, cipher) = match algorithm {
        CryptographicAlgorithm::ChaCha20 if mode.is_none() => (Shape::ChaCha20, Cipher::chacha20()),
        CryptographicAlgorithm::ChaCha20Poly1305
            if mode.is_none_or(|mode| mode == Enumerated::Known(BlockCipherMode::Aead)) =>
        {
            (Shape::ChaCha20Poly1305, Cipher::chacha20_poly1305())
        }
        CryptographicAlgorithm::ChaCha20 | CryptographicAlgorithm::ChaCha20Poly1305 => {
            return Err(bad("this cipher has no block cipher mode"));
        }
        _ => {
            let mode = mode.ok_or_else(|| bad("a block cipher needs a block cipher mode"))?;
            cipher(algorithm, spec.length_bits, mode.known()).ok_or_else(|| {
                unsupported(format!(
                    "the plugin does not have {algorithm:?} in the mode {mode:?}"
                ))
            })?
        }
    };

    let blocks = matches!(shape, Shape::Ecb | Shape::Cbc);
    let padding = match parameters.padding_method.map(Enumerated::known) {
        None | Some(Some(PaddingMethod::None)) => false,
        Some(Some(PaddingMethod::Pkcs5)) if blocks => true,
        Some(_) if blocks => {
            return Err(unsupported("the plugin pads with PKCS5, or not at all"));
        }
        Some(_) => return Err(bad("this cipher takes no padding")),
    };

    let has_tag = matches!(shape, Shape::Gcm | Shape::ChaCha20Poly1305);
    let tag = match (has_tag, parameters.tag_length) {
        (false, None) => None,
        (false, Some(_)) => return Err(bad("this cipher has no tag, and a tag length is given")),
        (true, None) => Some(16),
        (true, Some(bytes)) => Some(
            usize::try_from(bytes)
                .ok()
                .filter(|bytes| TAGS.contains(bytes))
                .ok_or_else(|| {
                    bad(format!(
                        "a tag of {bytes} bytes: this cipher takes from {} to {}",
                        TAGS.start(),
                        TAGS.end()
                    ))
                })?,
        ),
    };
    if tag.is_none() && req.aad.is_some() {
        return Err(bad(
            "this cipher authenticates nothing, and additional data is given",
        ));
    }

    let block = cipher.block_size();
    let fits = |iv: &[u8]| match shape {
        Shape::Ecb => false,
        Shape::Cbc => iv.len() == block,
        Shape::Gcm => (1..=GCM_MOST_IV).contains(&iv.len()),
        Shape::ChaCha20 => [8, NONCE].contains(&iv.len()),
        Shape::ChaCha20Poly1305 => iv.len() == NONCE,
    };
    let (given, chosen) = match (req.iv, shape, req.direction) {
        (Some(iv), _, _) if fits(iv) => (Some(iv.to_vec()), None),
        (Some(_), Shape::Ecb, _) => return Err(bad("ECB takes no IV, and one is given")),
        (Some(iv), _, _) => {
            return Err(bad(format!(
                "an IV of {} bytes is not one this cipher takes",
                iv.len()
            )));
        }
        (None, Shape::Ecb, _) => (None, None),
        (None, _, Direction::Decrypt) => return Err(bad("to decrypt, this cipher needs its IV")),
        (None, _, Direction::Encrypt) => {
            let mut iv = vec![0; if shape == Shape::Cbc { block } else { NONCE }];
            openssl::rand::rand_bytes(&mut iv).map_err(|_| no_random())?;
            (Some(iv.clone()), Some(iv))
        }
    };
    let iv_bits = given.as_ref().map_or(0, |iv| iv.len() * 8);
    if parameters
        .iv_length
        .is_some_and(|bits| usize::try_from(bits) != Ok(iv_bits))
    {
        let whose = match chosen {
            Some(_) => format!("the plugin makes an IV of {iv_bits} bits"),
            None => format!("the IV has {iv_bits} bits"),
        };
        return Err(bad(format!(
            "{whose}, and the parameters say another length"
        )));
    }
    // OpenSSL takes the counter and the nonce of ChaCha20 as one IV of 16
    // bytes: the counter first, which starts at zero, then the nonce. A
    // nonce of 8 bytes leaves 8 to the counter, as the cipher was first
    // published; one of 12 leaves 4, as in RFC 8439.
    let iv = match (shape, given) {
        (Shape::ChaCha20, Some(nonce)) => {
            let mut iv = vec![0; 16];
            iv[16 - nonce.len()..].copy_from_slice(&nonce);
            Some(iv)
        }
        (_, given) => given,
    };

    check_tag(
        req.direction,
        tag,
        req.step == kmipkit_plugin::Step::Whole,
        req.tag,
    )?;
    Ok(Plan {
        cipher,
        iv,
        padding,
        tag,
        chosen,
    })
}

/// The tag of a request is there when it must be, and only then: with the
/// last piece of what is decrypted by a cipher that authenticates.
fn check_tag(
    direction: Direction,
    length: Option<usize>,
    last: bool,
    tag: Option<&[u8]>,
) -> Result<(), BackendError> {
    match (direction, length, last, tag) {
        (Direction::Decrypt, Some(length), true, Some(tag)) if tag.len() == length => Ok(()),
        (Direction::Decrypt, Some(length), true, Some(tag)) => Err(bad(format!(
            "the tag has {} bytes, and the parameters say {length}",
            tag.len()
        ))),
        (Direction::Decrypt, Some(_), true, None) => {
            Err(bad("to decrypt, this cipher needs the tag"))
        }
        (_, _, _, None) => Ok(()),
        (_, _, _, Some(_)) => Err(bad("a tag is given where none is verified")),
    }
}

fn no_random() -> BackendError {
    error(ErrorKind::Internal, "OpenSSL gave no random bytes")
}

/// One run of an OpenSSL cipher, from its first byte to its last. Its
/// output is erased from memory on every way out; so is what OpenSSL holds
/// of the key, by OpenSSL, when the run is dropped.
pub(crate) struct Run {
    crypter: Crypter,
    block: usize,
}

impl Run {
    pub(crate) fn start(
        cipher: Cipher,
        mode: Mode,
        key: &[u8],
        iv: Option<&[u8]>,
        padding: bool,
        aad: &[u8],
    ) -> Result<Run, ErrorStack> {
        // `Crypter::new` would panic.
        if iv.is_none() && cipher.iv_len().is_some() {
            return Err(ErrorStack::get());
        }
        let mut crypter = Crypter::new(cipher, mode, key, iv)?;
        crypter.pad(padding);
        if !aad.is_empty() {
            crypter.aad_update(aad)?;
        }
        Ok(Run {
            crypter,
            block: cipher.block_size(),
        })
    }

    /// The next bytes: what OpenSSL gives for them now.
    pub(crate) fn update(&mut self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
        self.feed(data, None, false)
    }

    /// The last bytes, and the tag to verify if there is one.
    pub(crate) fn finish(
        &mut self,
        data: &[u8],
        tag: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
        self.feed(data, tag, true)
    }

    fn feed(
        &mut self,
        data: &[u8],
        tag: Option<&[u8]>,
        last: bool,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
        // Room for what OpenSSL held back, and for the padding.
        let mut output = Zeroizing::new(vec![0; data.len() + 2 * self.block]);
        let mut written = 0;
        if !data.is_empty() {
            written = self.crypter.update(data, &mut output)?;
        }
        if last {
            if let Some(tag) = tag {
                self.crypter.set_tag(tag)?;
            }
            written += self.crypter.finalize(&mut output[written..])?;
        }
        output.truncate(written);
        Ok(output)
    }

    /// The tag, after the last bytes of an encryption.
    pub(crate) fn tag(&self, bytes: usize) -> Result<Vec<u8>, ErrorStack> {
        let mut tag = vec![0; bytes];
        self.crypter.get_tag(&mut tag)?;
        Ok(tag)
    }
}

/// An encryption or a decryption that has begun: the whole data of a
/// request, or long data between its pieces.
pub(crate) struct Work {
    run: Run,
    pub(crate) direction: Direction,
    tag: Option<usize>,
}

/// The one thing a request learns when the data does not encrypt or
/// decrypt: not whether it was the tag, the padding or the length.
fn failed(direction: Direction) -> BackendError {
    let what = match direction {
        Direction::Encrypt => "the data did not encrypt",
        Direction::Decrypt => "the data did not decrypt",
    };
    error(ErrorKind::CryptoFailure, what)
}

fn secret(mut bytes: Zeroizing<Vec<u8>>) -> Secret<Vec<u8>> {
    // Moved, not copied: the buffer goes on being erased when dropped.
    Secret::new(std::mem::take(&mut *bytes))
}

/// What the end of an encryption gives: the output, and the tag.
pub(crate) type Ended = (Secret<Vec<u8>>, Option<Vec<u8>>);

impl Work {
    /// Begins: the cipher is given its key, its IV and the additional data.
    pub(crate) fn begin(
        plan: &Plan,
        key: &[u8],
        direction: Direction,
        aad: Option<&[u8]>,
    ) -> Result<Work, BackendError> {
        let mode = match direction {
            Direction::Encrypt => Mode::Encrypt,
            Direction::Decrypt => Mode::Decrypt,
        };
        let aad = aad.unwrap_or_default();
        let run = Run::start(
            plan.cipher,
            mode,
            key,
            plan.iv.as_deref(),
            plan.padding,
            aad,
        )
        .map_err(|refused| unsupported(format!("OpenSSL does not begin this cipher: {refused}")))?;
        Ok(Work {
            run,
            direction,
            tag: plan.tag,
        })
    }

    /// A piece that is not the last.
    pub(crate) fn piece(&mut self, req: &Crypt<'_>) -> Result<Secret<Vec<u8>>, BackendError> {
        check_tag(self.direction, self.tag, false, req.tag)?;
        let output = self.run.update(req.data);
        output.map(secret).map_err(|_| failed(self.direction))
    }

    /// The last piece, or the whole data: the output, and the tag of what
    /// was encrypted by a cipher that authenticates.
    pub(crate) fn end(mut self, req: &Crypt<'_>) -> Result<Ended, BackendError> {
        check_tag(self.direction, self.tag, true, req.tag)?;
        let direction = self.direction;
        let output = self.run.finish(req.data, req.tag);
        let output = output.map_err(|_| failed(direction))?;
        let tag = match (direction, self.tag) {
            (Direction::Encrypt, Some(bytes)) => {
                Some(self.run.tag(bytes).map_err(|_| failed(direction))?)
            }
            _ => None,
        };
        Ok((secret(output), tag))
    }
}
