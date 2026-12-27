//! *Hash* (KMIP 2.0, section 6.1.23; 2.1, section 6.1.24; 3.0, section
//! 6.1.30): the digest of data, whole or in pieces (decision 0079).
//!
//! No key is used, so the backend is not asked: OpenSSL hashes here. The
//! data and its digest are written nowhere but in the answer. `Hashing` has
//! no `Debug`.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::operations::{HashRequest, HashResponse, Payload};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{HashingAlgorithm as H, ResultReason};
use kmipkit::ttlv::Ttlv;
use openssl::hash::{Hasher, MessageDigest};

use super::crypt::{Correlation, Part, Place, given, name_of, too_much};
use super::operations::{invalid, refusal, too_large};
use super::{Core, Settings, catalogue_refusal};
use crate::door::{Call, Operations};

/// Long data that is hashed, between two of its requests.
pub(super) struct Hashing {
    /// Whose it is: no other client goes on with it.
    client: String,
    hash: Enumerated<H>,
    hasher: Hasher,
    /// How much data has come, in all its requests.
    bytes: usize,
    /// When its last request came.
    pub(super) touched: Instant,
    _place: Place,
}

/// The answer to a request, and the data that goes on after it, if any does.
type Answered = (Vec<Ttlv>, Option<(Correlation, Hashing)>);

/// The hash a request names, as OpenSSL has it. *Unsupported Cryptographic
/// Parameters* is not among the errors of *Hash* in any version (KMIP 2.1,
/// table 237).
fn digest_of(named: Enumerated<H>, settings: &Settings) -> Result<MessageDigest, Refusal> {
    let digest = match named.known() {
        Some(H::Md5) if settings.hash_md5 => Some(MessageDigest::md5()),
        Some(H::Sha1) if settings.hash_sha1 => Some(MessageDigest::sha1()),
        Some(H::Sha224) => Some(MessageDigest::sha224()),
        Some(H::Sha256) => Some(MessageDigest::sha256()),
        Some(H::Sha384) => Some(MessageDigest::sha384()),
        Some(H::Sha512) => Some(MessageDigest::sha512()),
        Some(H::Sha512_224) => MessageDigest::from_name("SHA512-224"),
        Some(H::Sha512_256) => MessageDigest::from_name("SHA512-256"),
        Some(H::Sha3_224) => Some(MessageDigest::sha3_224()),
        Some(H::Sha3_256) => Some(MessageDigest::sha3_256()),
        Some(H::Sha3_384) => Some(MessageDigest::sha3_384()),
        Some(H::Sha3_512) => Some(MessageDigest::sha3_512()),
        _ => None,
    };
    digest.ok_or_else(|| {
        let why = format!("this server does not hash with {named}");
        refusal(ResultReason::FeatureNotSupported, why)
    })
}

/// OpenSSL did not: a provider without this hash, for one.
fn failed(_: openssl::error::ErrorStack) -> Refusal {
    refusal(ResultReason::CryptographicFailure, "the hash failed")
}

/// The one answer to a *Correlation Value* that is not good, which does not
/// say why.
fn no_such_data() -> Refusal {
    let why = "no data of this client that is hashed goes on with this Correlation Value";
    refusal(ResultReason::InvalidCorrelationValue, why)
}

impl Core {
    /// *Hash*.
    pub(super) fn hash(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let (payload, goes_on) = match self.hash_part(call) {
            Ok(done) => done,
            Err(refused) => return self.refuse(call, refused),
        };
        self.audit(call, None)?;
        // Only now: a request that is not answered ends its data.
        if let Some((name, hashing)) = goes_on {
            self.streams().hashing.insert(name, hashing);
        }
        Ok(payload)
    }

    fn hash_part(&self, call: &Call<'_>) -> Result<Answered, Refusal> {
        let request = HashRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        let named = request.cryptographic_parameters.hashing_algorithm;
        let named = named.ok_or_else(|| {
            let why = "a Hash needs a Hashing Algorithm in its Cryptographic Parameters";
            refusal(ResultReason::InvalidField, why)
        })?;
        let data = given(request.data, &part)?;

        let (digest, goes_on) = match &part {
            Part::Whole => {
                let digest = openssl::hash::hash(digest_of(named, &self.settings)?, &data);
                (Some(digest.map_err(failed)?), None)
            }
            Part::First => {
                let hashing = Hashing {
                    client: call.client.to_owned(),
                    hash: named,
                    hasher: Hasher::new(digest_of(named, &self.settings)?).map_err(failed)?,
                    bytes: 0,
                    touched: Instant::now(),
                    _place: self.place(call, data.len())?,
                };
                (None, Some((name_of(None)?, hashing)))
            }
            // Out of the table: a request that fails from here on ends the
            // data, and two at once do not both use it.
            Part::Next(value) | Part::Last(value) => {
                let name = Correlation::try_from(value.as_slice()).map_err(|_| no_such_data())?;
                let mut streams = self.streams();
                let good = |hashing: &&Hashing| hashing.client == call.client;
                let found = streams.hashing.get(&name).filter(good);
                if found.is_some_and(|hashing| hashing.hash != named) {
                    let why = "the Hashing Algorithm is that of the request that began";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
                let mine = found.is_some();
                let hashing = mine.then(|| streams.hashing.remove(&name)).flatten();
                (None, Some((name, hashing.ok_or_else(no_such_data)?)))
            }
        };
        let (digest, goes_on) = match goes_on {
            None => (digest, None),
            Some((name, mut hashing)) => {
                let bytes = hashing.bytes.saturating_add(data.len());
                if bytes > self.settings.stream_max_bytes {
                    return Err(too_much());
                }
                hashing.hasher.update(&data).map_err(failed)?;
                (hashing.bytes, hashing.touched) = (bytes, Instant::now());
                match part {
                    Part::Last(_) => (Some(hashing.hasher.finish().map_err(failed)?), None),
                    _ => (None, Some((name, hashing))),
                }
            }
        };
        let answer = HashResponse {
            data: digest.map(|digest| Secret::new(digest.to_vec())),
            correlation_value: goes_on.as_ref().map(|(name, _)| name.to_vec()),
            ..HashResponse::default()
        };
        let payload = answer.encode(call.version);
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok((payload, goes_on)),
            false => Err(too_large()),
        }
    }
}
