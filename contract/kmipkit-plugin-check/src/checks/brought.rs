//! Keys whose bytes the checker knows, for a backend that may take none in the clear; and keys
//! of the backend alone, compared with each other.

use kmipkit_plugin::{KeyBlockHeader, UnwrapKey, UnwrapWith, WrapForm};

use super::*;

/// How a key with bytes that the checker knows gets to the backend.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum How {
    Clear,
    WithRsa,
}

impl How {
    /// For the report.
    pub(super) fn text(self) -> &'static str {
        match self {
            How::Clear => "with a key that the checker brought in the clear",
            How::WithRsa => "with a key that the checker brought wrapped with RSA",
        }
    }
}

/// Said in the report when the backend takes no key that the checker knows.
pub(super) const BY_WHAT_THEY_DO: &str = "with keys that the backend made, compared with each other: it \
     takes none, so nobody saw that what they do is what the standard says";

/// A pair of the backend that unwraps, and its public half.
#[derive(Clone)]
pub(super) struct Opener {
    id: ObjectId,
    key: KeyRef,
    public: PKey<Public>,
    way: Oaep,
}

/// A key to bring.
pub(super) struct Known<'a> {
    pub spec: &'a KeySpec,
    pub bytes: &'a [u8],
    pub way: &'a Way,
    pub header: Option<KeyBlockHeader>,
    pub extractable: bool,
    /// How it is brought: what [`Run::brings`] says, or another way that is declared.
    pub how: How,
}

impl Run<'_> {
    /// How a key like this is brought, if it can be: the first way that is declared.
    pub(super) fn brings(&self, spec: &KeySpec) -> Option<How> {
        [How::Clear, How::WithRsa]
            .into_iter()
            .find(|how| self.brings_so(spec, *how))
    }

    /// Whether the backend declares that it takes a key like this so. That it takes one for what
    /// it is wanted for, only it says.
    pub(super) fn brings_so(&self, spec: &KeySpec, how: How) -> bool {
        let unwraps = self.capabilities.unwraps.contains(&WrapForm::Rsa)
            && spec.class == KeyClass::Symmetric
            && self.declares_for(Call::UnwrapKey, spec)
            && self.declares_for(Call::CreateKeyPair, &KeyKind::Rsa.spec());
        match how {
            How::Clear => self.declares_for(Call::ImportKey, spec),
            How::WithRsa => unwraps,
        }
    }

    /// The pair that unwraps what the checker brings. One is made, for all of a check.
    fn opener(&mut self) -> Result<Opener, Stop> {
        if let Some(opener) = &self.opener
            && self.made.iter().any(|(id, _)| *id == opener.id)
        {
            return Ok(opener.clone());
        }
        let sha256 = HashingAlgorithm::Sha256;
        let first = self.capabilities.oaep.first().copied();
        let way = first.unwrap_or_else(|| Oaep::new(sha256, sha256));
        let id = self.id();
        let asked = Way::new(CryptographicUsageMask::UNWRAP_KEY, undone_by(&way));
        let spec = KeyKind::Rsa.spec();
        let asked = (Call::CreateKeyPair, &spec, &asked);
        let created = self.ask(&self.ctx(), &id, asked, false, None);
        let created = ok("create_key_pair, of a key that unwraps,", created)?;
        self.made_to_use(&id, &created)?;
        let public = public_half(KeyKind::Rsa, "create_key_pair", &created.facts)?;
        let opener = Opener {
            id,
            key: created.key,
            public,
            way,
        };
        self.opener = Some(opener.clone());
        Ok(opener)
    }

    /// Brings a key to the backend.
    pub(super) fn bring(
        &mut self,
        id: &ObjectId,
        known: &Known<'_>,
    ) -> Result<Result<Created, BackendError>, Stop> {
        let Known { spec, bytes, .. } = known;
        if known.how == How::Clear {
            let material = Material::clear(spec.class, bytes.to_vec());
            let (usage, leaves) = (known.way.usage, known.extractable);
            let mut request = ImportKey::new(id.clone(), (*spec).clone(), usage, leaves, material);
            request.parameters.clone_from(&known.way.parameters);
            request.header.clone_from(&known.header);
            return Ok(self.backend.import_key(&self.ctx(), &request));
        }
        let opener = self.opener()?;
        self.backend.hide("the material of a wrapped key", bytes);
        let Some(wrapped) = sealed(&opener.public, &opener.way, None, bytes)? else {
            return fail("the checker does not know the way of OAEP that the backend says first");
        };
        let with = UnwrapWith::Rsa {
            id: opener.id,
            key: opener.key,
            parameters: undone_by(&opener.way),
        };
        let (usage, leaves) = (known.way.usage, known.extractable);
        let mut request = UnwrapKey::new(id.clone(), spec.class, usage, leaves, with, wrapped);
        request.spec = Some((*spec).clone());
        request.parameters.clone_from(&known.way.parameters);
        request.header.clone_from(&known.header);
        Ok(self.backend.unwrap_key(&self.ctx(), &request))
    }

    /// The MACs of a backend that takes no key: what they are is not seen, and what a MAC has to
    /// be is. Whether it was tried.
    pub(super) fn macs_by_what_they_do(
        &mut self,
        name: &str,
        specs: &[KeySpec],
        parameters: &CryptographicParameters,
        bytes: usize,
    ) -> Result<bool, Stop> {
        let made = |run: &Self, spec: &&KeySpec| run.declares_for(Call::CreateKey, spec);
        let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        let way = Way::new(usage, parameters.clone());
        if !self.declares(Call::Mac) {
            return Ok(false);
        }
        for spec in specs
            .iter()
            .filter(|spec| made(self, spec))
            .cloned()
            .collect::<Vec<_>>()
        {
            let mut two = Vec::new();
            for _ in 0..2 {
                let id = self.id();
                let created = self.ask(
                    &self.ctx(),
                    &id,
                    (Call::CreateKey, &spec, &way),
                    false,
                    None,
                );
                match created {
                    Err(error) if error.kind == ErrorKind::UnsupportedParameters => break,
                    other => {
                        let created = ok(&format!("create_key, a key for {name},"), other)?;
                        self.made_to_use(&id, &created)?;
                        two.push((id, created.key));
                    }
                }
            }
            let [one, other] = &two[..] else {
                continue;
            };
            let make = |(id, key): &(ObjectId, KeyRef), data: &[u8]| {
                let request = Mac::new(parameters, data);
                self.backend.mac(&self.ctx(), id, key, &request)
            };
            let data = pattern(64);
            let first = match make(one, &data) {
                Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
                other => ok(&format!("mac, {name},"), other)?,
            };
            let first = first.mac.map(|mac| mac.to_vec()).unwrap_or_default();
            ensure!(
                first.len() == bytes,
                "mac, {name}, gives {} bytes, and that MAC has {bytes}",
                first.len()
            );
            for (what, key, data, same) in [
                ("of the same data again", one, &data[..], true),
                ("of other data", one, &data[..48], false),
                ("with another key", other, &data[..], false),
            ] {
                let again = ok(&format!("mac, {name}, {what},"), make(key, data))?;
                let is = again.mac.is_some_and(|mac| *mac == first);
                ensure!(
                    is == same,
                    "mac, {name}, {what}, gives {} MAC",
                    if is { "the same" } else { "another" }
                );
            }
            if self.declares(Call::VerifyMac) {
                let mut changed = first.clone();
                changed[bytes - 1] ^= 1;
                for (what, key, data, mac, valid) in [
                    ("a right MAC", one, &data[..], &first, true),
                    ("a MAC with a bit changed", one, &data[..], &changed, false),
                    ("the MAC of other data", one, &data[..48], &first, false),
                    ("the MAC of another key", other, &data[..], &first, false),
                ] {
                    let request = VerifyMac::new(parameters, data, mac);
                    let answer = self
                        .backend
                        .verify_mac(&self.ctx(), &key.0, &key.1, &request);
                    let answer = ok(&format!("verify_mac, {name}, {what},"), answer)?;
                    ensure!(
                        answer.valid == Some(valid),
                        "verify_mac, {name}, says of {what} that it is{} valid",
                        if valid { " not" } else { "" }
                    );
                }
            }
            self.note(format!("{name}: tried {BY_WHAT_THEY_DO}"));
            return Ok(true);
        }
        Ok(false)
    }
}
