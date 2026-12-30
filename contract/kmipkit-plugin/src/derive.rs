//! Keys that are derived from others. Since 0.5.

use std::fmt;

use kmipkit::protocol::attributes::CryptographicParameters;

use crate::types::{CreateKey, Length};

/// How a key is derived from another, to declare it in
/// [`Capabilities::derives`](crate::Capabilities::derives). Since 0.5.
///
/// The first ten are the *Derivation Method* of KMIP, but for *AWS Signature Version 4*. The
/// rest are of payments, and KMIP has no value for them. **Each makes a key**: none gives a
/// cryptogram, a PIN or a value of a card.
///
/// | Method | The base | *Cryptographic Parameters* | [`data`](DeriveKey::data) | The most it gives |
/// |---|---|---|---|---|
/// | `Encrypt` | A key of a block cipher | Its *Cryptographic Algorithm*, and *Block Cipher Mode* `ECB` or `CBC` | What is encrypted: whole blocks, with no padding. With `CBC`, the [`iv`](DeriveKey::iv) too | As much as the data |
/// | `Hash` | Any secret | *Hashing Algorithm* | None: the hash is of the base | The hash |
/// | `Hmac` | Any secret | *Hashing Algorithm* | What the HMAC is of | The hash |
/// | `Counter`, `Feedback`, `DoublePipeline` | Any secret | *Hashing Algorithm*, for an HMAC; or the *Cryptographic Algorithm* of the key and *Block Cipher Mode* `CMAC` | The fixed input data of NIST SP 800-108, whole. `Feedback` takes the `iv`, which may be missing | Any |
/// | `Hkdf` | Any secret | *Hashing Algorithm* | The `info` of RFC 5869, which may be empty; and the [`salt`](DeriveKey::salt), which may be missing | 255 hashes |
/// | `Pbkdf2` | A password: secret data | *Hashing Algorithm*, of the HMAC | None. The `salt` and the [`iterations`](DeriveKey::iterations) | Any |
/// | `Agree` | A private key on a curve | None | None. The [`public_key`](DeriveKey::public_key) of the other party | All that ECDH gives, and nothing less: the coordinate *x*, 32 bytes on P-256 and 66 on P-521. It is secret data |
/// | `DukptInitialKey` | A base derivation key: usage `B0` | None | With 3DES the *Key Serial Number*, of 10 bytes and with its counter at zero (ASC X9.24-1); with AES the *Initial Key ID*, of 8 bytes (ASC X9.24-3) | A key like the base |
/// | `EmvCardKeyA`, `EmvCardKeyB` | A key of 3DES of an issuer: usage `E0` to `E6` | None | The account number and its sequence number of two digits, one after the other, two digits in a byte. If they are odd, an `F` ends them | A key like the base: of EMV Book 2, annex A1.4. With an account of 16 digits or fewer, `EmvCardKeyB` is `EmvCardKeyA` |
/// | `EmvCardKeyC` | The same, of AES | None | The same | The same |
/// | `EmvSessionKey` | The key of a card | None | The diversification value `R` of EMV Book 2, annex A1.3: a block of the cipher | A key like the base |
///
/// The counter of SP 800-108 has 32 bits, the high byte first, and goes before the fixed input
/// data; in the other two modes, after the value that is iterated. **The backend adds
/// nothing to the data**: neither a length nor a separator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeriveMethod {
    /// The data, encrypted with the base: `ENCRYPT`.
    Encrypt,
    /// The hash of the base: `HASH`.
    Hash,
    /// The HMAC of the data, with the base: `HMAC`.
    Hmac,
    /// NIST SP 800-108 in counter mode: `NIST800-108-C`.
    Counter,
    /// In feedback mode: `NIST800-108-F`.
    Feedback,
    /// In double pipeline iteration mode: `NIST800-108-DPI`.
    DoublePipeline,
    /// HKDF, of RFC 5869.
    Hkdf,
    /// PBKDF2, of RFC 8018.
    Pbkdf2,
    /// What ECDH gives, with nothing done to it: `Asymmetric Key`.
    Agree,
    /// The initial key of a terminal that uses DUKPT.
    DukptInitialKey,
    /// The key of a card, by the option A of EMV.
    EmvCardKeyA,
    /// By the option B.
    EmvCardKeyB,
    /// By the option C, of AES.
    EmvCardKeyC,
    /// The key of a session of a card: the *common session key* of EMV.
    EmvSessionKey,
}

impl DeriveMethod {
    /// Whether the method takes the bytes of the base whatever they are a key of, with these
    /// parameters: the same bytes derive the same as a key of AES, of HMAC or as secret data. Since 0.5.
    pub fn takes_any_bytes(self, parameters: &CryptographicParameters) -> bool {
        use DeriveMethod as M;
        match self {
            M::Hash | M::Hmac | M::Hkdf | M::Pbkdf2 => true,
            M::Counter | M::Feedback | M::DoublePipeline => {
                PseudorandomFunction::of(parameters) == PseudorandomFunction::Hmac
            }
            _ => false,
        }
    }
}

/// The function that a mode of NIST SP 800-108 iterates. Since 0.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PseudorandomFunction {
    /// An HMAC, with the *Hashing Algorithm* that the parameters say.
    Hmac,
    /// The CMAC of the cipher of the base: *Block Cipher Mode* `CMAC`.
    Cmac,
}

impl PseudorandomFunction {
    /// The one that these parameters say.
    pub fn of(parameters: &CryptographicParameters) -> PseudorandomFunction {
        match parameters.block_cipher_mode {
            Some(_) => PseudorandomFunction::Cmac,
            None => PseudorandomFunction::Hmac,
        }
    }
}

/// The request of [`derive_key`](crate::Backend::derive_key): a new key of the backend, made
/// from another. Since 0.5.
///
/// The server has settled it: what the table of [`DeriveMethod`] does not say of a method
/// is not there. A backend that does not apply something that is there answers
/// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters).
///
/// `Debug` shows the length of the data, of the salt and of the rest: the data may be the
/// number of an account.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeriveKey<'a> {
    /// The new key, a symmetric one or secret data: the first bytes of what the method gives,
    /// as many as it has.
    ///
    /// **Of a key of DES or 3DES, the last bit of each byte is not the key.** A backend may set it to
    /// make the parity odd, as others expect, or leave what the method gave: both are the same key,
    /// and nobody compares those bits.
    pub new: CreateKey,
    /// How.
    pub method: DeriveMethod,
    /// The hash, the mode or the pseudorandom function of the method.
    pub parameters: &'a CryptographicParameters,
    /// What it is derived with.
    pub data: &'a [u8],
    /// The IV.
    pub iv: Option<&'a [u8]>,
    /// The salt.
    pub salt: Option<&'a [u8]>,
    /// How many times, of `Pbkdf2`. 0 in any other.
    pub iterations: u32,
    /// The public key of the other party, of `Agree`: a DER *SubjectPublicKeyInfo*, on the
    /// curve of the base.
    pub public_key: Option<&'a [u8]>,
}

impl<'a> DeriveKey<'a> {
    /// A request with this data and nothing besides.
    pub fn new(
        new: CreateKey,
        method: DeriveMethod,
        parameters: &'a CryptographicParameters,
        data: &'a [u8],
    ) -> DeriveKey<'a> {
        DeriveKey {
            new,
            method,
            parameters,
            data,
            iv: None,
            salt: None,
            iterations: 0,
            public_key: None,
        }
    }
}

impl fmt::Debug for DeriveKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeriveKey")
            .field("new", &self.new)
            .field("method", &self.method)
            .field("parameters", &self.parameters)
            .field("data", &Length(self.data))
            .field("iv", &self.iv.map(Length))
            .field("salt", &self.salt.map(Length))
            .field("iterations", &self.iterations)
            .field("public_key", &self.public_key.map(Length))
            .finish()
    }
}
