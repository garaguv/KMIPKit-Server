//! The contract between KMIPKit-Server and a plugin.
//!
//! KMIPKit-Server is a KMIP server that a vendor adapts to its product with
//! a plugin. The server carries the protocol, the clients, the permissions,
//! the catalogue of objects, their states and the audit trail. The plugin
//! keeps the keys and does the cryptography with them, in its *backend*: an
//! HSM, another key manager, an encrypted file.
//!
//! **This is contract 0.5.** Contract 0.1 was closed when two plugins
//! written against real backends had met it, a KMIP server and a PKCS#11
//! token. 0.2 adds five calls to it, [`create_key_pair`], [`sign`],
//! [`verify`], [`mac`] and [`verify_mac`], and 0.3 two, [`encapsulate`] and
//! [`decapsulate`]. 0.4 adds no call. It is what services that keep keys for
//! others asked for: how a new key is going to be used
//! ([`CreateKey::parameters`]), the ways a backend undoes RSA with OAEP
//! ([`Capabilities::oaep`]), and what counts in
//! [`Capabilities::max_message_bytes`]. 0.5 adds three: [`wrap_key`] and [`unwrap_key`], for
//! the keys that leave and come wrapped, with what a key block says of a
//! key ([`KeyBlockHeader`]); [`derive_key`]; and [`join_key`]. A server of 0.5 works with a plugin
//! process of an older one, and offers its clients nothing of what is new. A
//! change to the contract takes a written decision of the project.
//!
//! [`create_key_pair`]: Backend::create_key_pair
//! [`sign`]: Backend::sign
//! [`verify`]: Backend::verify
//! [`mac`]: Backend::mac
//! [`verify_mac`]: Backend::verify_mac
//! [`encapsulate`]: Backend::encapsulate
//! [`decapsulate`]: Backend::decapsulate
//! [`wrap_key`]: Backend::wrap_key
//! [`unwrap_key`]: Backend::unwrap_key
//! [`derive_key`]: Backend::derive_key
//! [`join_key`]: Backend::join_key
//!
//! # What a plugin writes
//!
//! Two traits, and nothing else: the server knows no other definition.
//!
//! - [`Plugin`] says who the plugin is and opens the backend.
//! - [`Backend`] is the open backend. Four of its calls are required. The
//!   others answer [`ErrorKind::NotSupported`] until the plugin writes
//!   them, and the plugin declares the ones it wrote in [`Capabilities`].
//!
//! The contract is synchronous. It knows nothing of KMIP versions: the
//! server speaks KMIP 2.0, 2.1 or 3.0 with its client, and always the same
//! with the plugin. What is KMIP in it (algorithms, masks, attributes) is a
//! type of [`kmipkit`], which this package re-exports.
//!
//! # The rules, in short
//!
//! - **The server decides first.** A backend may refuse
//!   ([`ErrorKind::Denied`]); nothing lets it allow what the server refused.
//! - **A reference is for ever.** The backend gives the server a
//!   [`KeyRef`] for each key, and the server gives it back in every call
//!   about that key, together with the [`ObjectId`] of the object.
//! - **An error says whether something changed.** Every [`ErrorKind`] but
//!   [`ErrorKind::OutcomeUnknown`] promises that the backend did nothing.
//! - **The deadline is the backend's to keep** ([`Context::deadline`]).
//! - **[`checked`] enforces what does not depend on the plugin**, and
//!   [`Plugin::open`] returns the backend wrapped in it.
//! - **A secret is a [`kmipkit::Secret`]**: erased from memory when dropped,
//!   and never shown by `Debug`.
//!
//! The package `kmipkit-plugin-check` has the checker a plugin must pass,
//! and `kmipkit-plugin-fake` a backend in memory that passes it.
//!
//! # Example
//!
//! A plugin whose backend keeps imported secrets in memory. A real backend
//! keeps them where they survive a restart: a reference is for ever.
//!
//! ```
//! use std::collections::HashMap;
//! use std::sync::Mutex;
//! use std::time::{Duration, Instant};
//!
//! use kmipkit_plugin::kmipkit::Secret;
//! use kmipkit_plugin::kmipkit::spec::{CryptographicUsageMask, ProtectionStorageMask};
//! use kmipkit_plugin::{
//!     checked, Backend, BackendError, Call, Capabilities, Config, Context, Created, Destroyed,
//!     ErrorKind, Health, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Material, ObjectId,
//!     Plugin, PluginInfo, RequestId, Storage, Support,
//! };
//!
//! struct Vault;
//!
//! impl Plugin for Vault {
//!     fn info(&self) -> PluginInfo {
//!         PluginInfo::new("vault", "Example Corp", "0.1.0")
//!     }
//!
//!     fn open(&self, _config: &Config) -> Result<Box<dyn Backend>, BackendError> {
//!         // Wrapped: what the backend does not declare never reaches it.
//!         Ok(checked(Box::new(OpenVault { keys: Mutex::new(HashMap::new()) })))
//!     }
//! }
//!
//! struct OpenVault {
//!     keys: Mutex<HashMap<Vec<u8>, (KeySpec, Secret<Vec<u8>>)>>,
//! }
//!
//! impl OpenVault {
//!     /// A call that arrives after its deadline does nothing.
//!     fn in_time(ctx: &Context<'_>) -> Result<(), BackendError> {
//!         if ctx.remaining().is_zero() {
//!             return Err(BackendError::new(ErrorKind::Unavailable, "the deadline had passed"));
//!         }
//!         Ok(())
//!     }
//! }
//!
//! impl Backend for OpenVault {
//!     fn capabilities(&self) -> Capabilities {
//!         let mut capabilities =
//!             Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 4, 1 << 20);
//!         capabilities.supports = vec![Support::new(Call::ImportKey)];
//!         capabilities
//!     }
//!
//!     fn health(&self, _deadline: Instant) -> Health {
//!         Health::Ok
//!     }
//!
//!     fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
//!         Self::in_time(ctx)?;
//!         // The first byte of a reference is the version of its format.
//!         let mut reference = vec![1];
//!         reference.extend_from_slice(req.id.0.as_bytes());
//!         let mut keys = self.keys.lock().unwrap();
//!         keys.insert(reference.clone(), (req.spec.clone(), req.material.bytes.clone()));
//!         Ok(Created::new(KeyRef(reference), KeyFacts::new(req.spec.clone(), false)))
//!     }
//!
//!     fn describe_key(
//!         &self,
//!         ctx: &Context<'_>,
//!         _id: &ObjectId,
//!         key: &KeyRef,
//!     ) -> Result<KeyFacts, BackendError> {
//!         Self::in_time(ctx)?;
//!         match self.keys.lock().unwrap().get(&key.0) {
//!             Some((spec, _)) => Ok(KeyFacts::new(spec.clone(), false)),
//!             None => Err(BackendError::new(ErrorKind::KeyNotFound, "no such key")),
//!         }
//!     }
//!
//!     fn destroy_key(
//!         &self,
//!         ctx: &Context<'_>,
//!         _id: &ObjectId,
//!         key: &KeyRef,
//!     ) -> Result<Destroyed, BackendError> {
//!         Self::in_time(ctx)?;
//!         // Destroying a key that is gone already is not an error.
//!         self.keys.lock().unwrap().remove(&key.0);
//!         Ok(Destroyed::Now)
//!     }
//! }
//!
//! // What the server does with it.
//! let backend = Vault.open(&Config::new("{}"))?;
//! let ctx = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10));
//! let id = ObjectId("3f6c".to_owned());
//! let request = ImportKey::new(
//!     id.clone(),
//!     KeySpec::new(KeyClass::SecretData, None, 64),
//!     CryptographicUsageMask::default(),
//!     false,
//!     Material::clear(KeyClass::SecretData, b"password"),
//! );
//!
//! let created = backend.import_key(&ctx, &request)?;
//! assert_eq!(backend.describe_key(&ctx, &id, &created.key)?, created.facts);
//! // Not written, so not declared, so refused before the backend sees it.
//! assert_eq!(backend.random(&ctx, 16).unwrap_err().kind, ErrorKind::NotSupported);
//! // A secret does not show in a debug text.
//! assert!(format!("{:?}", request.material).contains("bytes: <redacted>"));
//!
//! assert_eq!(backend.destroy_key(&ctx, &id, &created.key)?, Destroyed::Now);
//! assert_eq!(backend.destroy_key(&ctx, &id, &created.key)?, Destroyed::Now);
//! let gone = backend.describe_key(&ctx, &id, &created.key).unwrap_err();
//! assert_eq!(gone.kind, ErrorKind::KeyNotFound);
//! # Ok::<(), BackendError>(())
//! ```

mod backend;
mod checked;
mod derive;
mod error;
mod join;
mod key_block;
mod types;

pub use kmipkit;

pub use backend::{Backend, Plugin};
pub use checked::checked;
pub use derive::{DeriveKey, DeriveMethod, PseudorandomFunction};
pub use error::{BackendError, ErrorKind};
pub use join::{JoinKey, KeyPart, MOST_PARTS};
pub use key_block::{CheckMethod, CheckValue, KeyBlock, KeyBlockHeader, OptionalBlock};
pub use types::*;

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use kmipkit::protocol::attributes::CryptographicParameters;
    use kmipkit::spec::{CryptographicUsageMask, ProtectionStorageMask};

    use super::*;

    /// A backend with the four required calls and nothing else.
    struct Bare;

    impl Backend for Bare {
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1024)
        }
        fn health(&self, _: Instant) -> Health {
            Health::Ok
        }
        fn describe_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<KeyFacts, BackendError> {
            Err(BackendError::new(ErrorKind::KeyNotFound, "no keys"))
        }
        fn destroy_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Destroyed, BackendError> {
            Ok(Destroyed::Now)
        }
    }

    fn secret_key() -> Material {
        Material::clear(KeyClass::Symmetric, vec![0xA5; 32])
    }

    /// 0xA5 is 165: neither form may appear in a debug text.
    fn shows_the_secret(text: &str) -> bool {
        text.contains("165") || text.to_lowercase().contains("a5")
    }

    #[test]
    fn the_calls_a_plugin_did_not_write_are_not_supported() {
        let ctx = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(5));
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let spec = KeySpec::new(KeyClass::Symmetric, None, 256);
        let usage = CryptographicUsageMask::default();
        let create = CreateKey::new(id.clone(), spec.clone(), usage, false);
        let import = ImportKey::new(id.clone(), spec, usage, false, secret_key());
        let parameters = CryptographicParameters::new();
        let crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let data = ToSign::Data(b"data");
        let attributes = AttributeChange::new(Vec::new(), Vec::new());
        fn kind<T>(result: Result<T, BackendError>) -> Option<ErrorKind> {
            result.err().map(|error| error.kind)
        }
        let kinds = [
            kind(Bare.create_key(&ctx, &create)),
            kind(Bare.import_key(&ctx, &import)),
            kind(Bare.export_key(&ctx, &id, &key)),
            kind(Bare.set_state(&ctx, &id, &key, &StateChange::Activate)),
            kind(Bare.set_attributes(&ctx, &id, &key, &attributes)),
            kind(Bare.crypt(&ctx, &id, &key, &crypt)),
            kind(Bare.create_key_pair(&ctx, &create)),
            kind(Bare.sign(&ctx, &id, &key, &Sign::new(&parameters, data))),
            kind(Bare.verify(&ctx, &Verify::new(b"key", &parameters, data, b"signature"))),
            kind(Bare.mac(&ctx, &id, &key, &Mac::new(&parameters, b"data"))),
            kind(Bare.verify_mac(
                &ctx,
                &id,
                &key,
                &VerifyMac::new(&parameters, b"data", b"mac"),
            )),
            kind(Bare.encapsulate(&ctx, &Encapsulate::new(create.clone(), &parameters, b"key"))),
            kind(Bare.derive_key(
                &ctx,
                &id,
                &key,
                &DeriveKey::new(create.clone(), DeriveMethod::Hash, &parameters, b""),
            )),
            kind(Bare.join_key(&ctx, &JoinKey::new(create.clone(), Vec::new()))),
            kind(Bare.decapsulate(
                &ctx,
                &id,
                &key,
                &Decapsulate::new(create, &parameters, b"data"),
            )),
            kind(Bare.wrap_key(&ctx, &id, &key, &WrapKey::new(WrapWith::AsKept))),
            kind(Bare.unwrap_key(
                &ctx,
                &UnwrapKey::new(
                    id.clone(),
                    KeyClass::Symmetric,
                    usage,
                    false,
                    UnwrapWith::AsKept,
                    b"key",
                ),
            )),
            kind(Bare.random(&ctx, 8)),
            kind(Bare.list_keys(&ctx, None, 10)),
            kind(Bare.find_key(&ctx, &id)),
            kind(Bare.refresh_ref(&ctx, &id, &key)),
        ];
        assert_eq!(kinds, [Some(ErrorKind::NotSupported); 21]);
    }

    #[test]
    fn debug_shows_no_secret() {
        let spec = KeySpec::new(KeyClass::Symmetric, None, 256);
        let usage = CryptographicUsageMask::default();
        let import = ImportKey::new(ObjectId("id".to_owned()), spec, usage, true, secret_key());
        assert!(!shows_the_secret(&format!("{import:?}")));
        assert!(format!("{import:?}").contains("<redacted>"));

        let mut crypted = Crypted::new(vec![0xA5; 32]);
        crypted.iv = Some(vec![0xA5; 12]);
        crypted.tag = Some(vec![0xA5; 16]);
        let text = format!("{crypted:?}");
        assert!(!shows_the_secret(&text), "{text}");
        assert!(text.contains("<16 bytes>"), "{text}");

        let parameters = CryptographicParameters::new();
        let data = [0xA5; 32];
        let mut crypt = Crypt::new(Direction::Encrypt, &parameters, &data);
        crypt.aad = Some(&data);
        (crypt.iv, crypt.tag) = (Some(&data[..12]), Some(&data[..16]));
        let text = format!("{crypt:?}");
        assert!(!shows_the_secret(&text), "{text}");
        for length in ["<32 bytes>", "<12 bytes>", "<16 bytes>"] {
            assert!(text.contains(length), "{text}");
        }

        // What is signed, a signature and a MAC show their length, and what
        // gives a shared secret too.
        let spec = KeySpec::new(KeyClass::SecretData, None, 256);
        let created = Created::new(KeyRef(vec![1]), KeyFacts::new(spec.clone(), true));
        let secret = CreateKey::new(ObjectId("id".to_owned()), spec, usage, true);
        for text in [
            format!("{:?}", Sign::new(&parameters, ToSign::Data(&data))),
            format!("{:?}", Sign::new(&parameters, ToSign::Digest(&data))),
            format!("{:?}", Signed::new(data.to_vec())),
            format!(
                "{:?}",
                Verify::new(&data, &parameters, ToSign::Data(&data), &data)
            ),
            format!("{:?}", Mac::new(&parameters, &data)),
            format!("{:?}", Wrapped::new(data)),
            format!(
                "{:?}",
                UnwrapKey::new(
                    ObjectId("id".to_owned()),
                    KeyClass::Symmetric,
                    usage,
                    true,
                    UnwrapWith::AsKept,
                    data,
                )
            ),
            format!(
                "{:?}",
                WrapWith::Rsa {
                    public_key: data.to_vec(),
                    parameters: parameters.clone(),
                }
            ),
            format!("{:?}", VerifyMac::new(&parameters, &data, &data)),
            format!("{:?}", Encapsulate::new(secret.clone(), &parameters, &data)),
            format!("{:?}", Encapsulated::new(created, data.to_vec())),
            format!("{:?}", Decapsulate::new(secret.clone(), &parameters, &data)),
            format!(
                "{:?}",
                DeriveKey {
                    iv: Some(&data),
                    salt: Some(&data),
                    ..DeriveKey::new(secret, DeriveMethod::Hkdf, &parameters, &data)
                }
            ),
        ] {
            assert!(!shows_the_secret(&text), "{text}");
            assert!(text.contains("<32 bytes>"), "{text}");
        }
        assert!(!shows_the_secret(&format!(
            "{:?}",
            Maced::new(data.to_vec())
        )));

        // The settings of a plugin may hold a password.
        let config = Config::new(r#"{"pin": "a5a5"}"#);
        assert!(!shows_the_secret(&format!("{config:?}")));
        assert_eq!(config.settings.as_str(), r#"{"pin": "a5a5"}"#);

        // What only the plugin understands shows its length: a reference
        // may be a wrapped key.
        assert_eq!(
            format!("{:?}", KeyRef(vec![0xA5; 40])),
            "KeyRef(<40 bytes>)"
        );
        assert_eq!(
            format!("{:?}", StreamRef(vec![0xA5; 8])),
            "StreamRef(<8 bytes>)"
        );
        assert_eq!(format!("{:?}", Cursor(vec![0xA5; 2])), "Cursor(<2 bytes>)");
    }

    #[test]
    fn a_context_starts_as_the_server_itself_and_counts_down() {
        let ctx = Context::new(
            RequestId([0xAB; 16]),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(ctx.tenant, "default");
        assert_eq!(ctx.client, None);
        assert!(ctx.must.is_empty());
        assert!(ctx.remaining() > Duration::from_secs(50));
        assert_eq!(ctx.request.to_string(), "ab".repeat(16));

        let late = Context::new(RequestId([0; 16]), Instant::now());
        assert_eq!(late.remaining(), Duration::ZERO);
    }

    #[test]
    fn this_package_is_contract_0_5() {
        assert_eq!(CONTRACT.to_string(), "0.5");
        assert_eq!(PluginInfo::new("p", "v", "1").contract, [CONTRACT]);
        assert_eq!(Config::new("{}").core, CONTRACT);
    }
}
