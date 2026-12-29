//! *RNG Retrieve* and *RNG Seed* (KMIP 2.0, sections 6.1.45 and 6.1.46;
//! 2.1, sections 6.1.49 and 6.1.50; 3.0, sections 6.1.56 and 6.1.57;
//! decision 0079).
//!
//! The bytes are the backend's if it gives any, and OpenSSL's if it does
//! not. They are written nowhere but in the answer.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::operations::{
    Payload, Raw, RngRetrieveRequest, RngRetrieveResponse, RngSeedRequest,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{ResultReason, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_plugin::Call as Declared;

use super::crypt::server_limit;
use super::operations::{invalid, refusal, too_large};
use super::{Core, backend_refusal, catalogue_refusal, journal};
use crate::door::{Call, Operations};

impl Core {
    /// *RNG Retrieve*.
    pub(super) fn rng_retrieve(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let answer = self.random(call).and_then(|data| {
            let answer = RngRetrieveResponse {
                data,
                extensions: Vec::new(),
                raw_ttlv: Raw::default(),
                raw_json: Raw::default(),
                raw_xml: Raw::default(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            let payload = answer.encode(call.version);
            let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
            match call.fits(&payload) {
                true => Ok(payload),
                false => Err(too_large()),
            }
        });
        self.audit(call, answer.as_ref().err())?;
        answer
    }

    fn random(&self, call: &Call<'_>) -> Result<Secret<Vec<u8>>, Refusal> {
        let request =
            RngRetrieveRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let bytes = u32::try_from(request.data_length).unwrap_or_default();
        if bytes == 0 {
            let why = "the Data Length is of one byte or more";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        let most = self.settings.random_most_bytes;
        if bytes > most {
            let why = format!("this server gives at most {most} random bytes at a time");
            return Err(server_limit(&why));
        }
        if self.gate.capabilities().declares(Declared::Random) {
            let deadline = Instant::now() + self.settings.call_timeout;
            let asker = journal::Asked::of(call);
            let context = asker.context(deadline);
            // If it fails the client is told so, and is not given the bytes
            // of another generator in their place.
            return self
                .gate
                .call(deadline, |backend| backend.random(&context, bytes))
                .map_err(|error| backend_refusal(&error, false));
        }
        let mut data = vec![0; bytes as usize];
        openssl::rand::rand_bytes(&mut data).map_err(|_| {
            let why = "the server has no random bytes";
            refusal(ResultReason::CryptographicFailure, why)
        })?;
        Ok(data.into())
    }

    /// *RNG Seed*. "The server MAY elect to ignore the information provided
    /// by the client ... and MAY indicate this to the client by returning
    /// zero" (KMIP 2.1, section 6.1.50), which is what this server does: the
    /// generator gives the keys of every client.
    pub(super) fn rng_seed(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = RngSeedRequest::decode(&call.item.payload, call.version).map_err(invalid);
        let answer = read.map(|_ignored| vec![Ttlv::new(Tag::DataLength, Value::Integer(0))]);
        self.audit(call, answer.as_ref().err())?;
        answer
    }
}
