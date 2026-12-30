//! The backend of the server, with every call to it counted by its
//! function, how it went and how long it took.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::time::Instant;

use kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Capabilities, Context, CreateKey, Created, Crypt,
    Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated, ErrorKind,
    Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId,
    Sign, Signed, StateChange, UnwrapKey, Verified, Verify, VerifyMac, WrapKey, Wrapped,
};

use crate::counts::{Done, SUCCESS};

/// The functions of [`Backend`] that are counted: all but `capabilities`,
/// which is asked once.
const FUNCTIONS: [&str; 24] = [
    "health",
    "describe_key",
    "destroy_key",
    "create_key",
    "import_key",
    "export_key",
    "wrap_key",
    "unwrap_key",
    "set_state",
    "set_attributes",
    "crypt",
    "create_key_pair",
    "sign",
    "verify",
    "mac",
    "verify_mac",
    "encapsulate",
    "decapsulate",
    "derive_key",
    "join_key",
    "random",
    "list_keys",
    "find_key",
    "refresh_ref",
];

/// How a call may fail, as [`ErrorKind`] names it. One that is not here yet
/// is counted as `other`.
const KINDS: [&str; 15] = [
    "NotSupported",
    "MustUnderstand",
    "UnsupportedParameters",
    "BadParameters",
    "Denied",
    "WrongState",
    "NotExtractable",
    "KeyNotFound",
    "AlreadyExists",
    "NoSpace",
    "Unavailable",
    "OutcomeUnknown",
    "CryptoFailure",
    "BadSettings",
    "Internal",
];

pub(super) fn calls() -> Done {
    Done::new(FUNCTIONS, KINDS)
}

pub(super) struct Counted {
    pub(super) inner: Box<dyn Backend>,
    pub(super) calls: Arc<Done>,
}

impl Counted {
    fn count<T>(
        &self,
        function: &str,
        call: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let began = Instant::now();
        let answer = catch_unwind(AssertUnwindSafe(call));
        let kind = match &answer {
            Ok(Ok(_)) => None,
            Ok(Err(error)) => Some(error.kind),
            // As the gate answers it.
            Err(_) => Some(ErrorKind::OutcomeUnknown),
        };
        let result = kind.map_or_else(|| SUCCESS.to_owned(), |kind| format!("{kind:?}"));
        self.calls.count(function, &result, began.elapsed());
        answer.unwrap_or_else(|panic| resume_unwind(panic))
    }
}

impl Backend for Counted {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    /// A backend that says it is down answered.
    fn health(&self, deadline: Instant) -> Health {
        self.count("health", || Ok(self.inner.health(deadline)))
            .unwrap_or_else(|error| Health::Down(error.detail))
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.count("describe_key", || self.inner.describe_key(ctx, id, key))
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.count("destroy_key", || self.inner.destroy_key(ctx, id, key))
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.count("create_key", || self.inner.create_key(ctx, req))
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.count("import_key", || self.inner.import_key(ctx, req))
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.count("export_key", || self.inner.export_key(ctx, id, key))
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.count("set_state", || self.inner.set_state(ctx, id, key, change))
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        self.count("set_attributes", || {
            self.inner.set_attributes(ctx, id, key, change)
        })
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.count("crypt", || self.inner.crypt(ctx, id, key, req))
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.count("create_key_pair", || self.inner.create_key_pair(ctx, req))
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.count("sign", || self.inner.sign(ctx, id, key, req))
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.count("verify", || self.inner.verify(ctx, req))
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.count("mac", || self.inner.mac(ctx, id, key, req))
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.count("verify_mac", || self.inner.verify_mac(ctx, id, key, req))
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.count("encapsulate", || self.inner.encapsulate(ctx, req))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.count("decapsulate", || self.inner.decapsulate(ctx, id, key, req))
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.count("derive_key", || self.inner.derive_key(ctx, id, key, req))
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.count("join_key", || self.inner.join_key(ctx, req))
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.count("wrap_key", || self.inner.wrap_key(ctx, id, key, req))
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.count("unwrap_key", || self.inner.unwrap_key(ctx, req))
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.count("random", || self.inner.random(ctx, bytes))
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.count("list_keys", || self.inner.list_keys(ctx, after, limit))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.count("find_key", || self.inner.find_key(ctx, id))
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.count("refresh_ref", || self.inner.refresh_ref(ctx, id, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A function this file does not pass on would answer that the plugin
    /// does not have it.
    #[test]
    fn every_function_of_the_contract_is_passed_on_and_every_kind_is_known() {
        let contract = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/kmipkit-plugin/src/"
        );
        let read = |name: &str| std::fs::read_to_string(format!("{contract}{name}")).unwrap();
        let backend = read("backend.rs");
        let (_, backend) = backend.split_once("pub trait Backend").unwrap();
        let names = backend.split("\n    fn ").skip(1);
        let names: Vec<_> = names.map(|rest| rest.split('(').next().unwrap()).collect();
        assert_eq!(names[0], "capabilities");
        assert_eq!(names[1..], FUNCTIONS);
        let here = include_str!("counted.rs");
        for name in FUNCTIONS {
            assert!(here.contains(&format!("self.inner.{name}(")), "{name}");
        }
        let errors = read("error.rs");
        let (_, kinds) = errors.split_once("pub enum ErrorKind {").unwrap();
        let (kinds, _) = kinds.split_once("\n}").unwrap();
        let kinds = kinds.lines().map(str::trim);
        let kinds = kinds.filter(|line| !line.is_empty() && !line.starts_with("//"));
        let kinds: Vec<_> = kinds.map(|line| line.trim_end_matches(',')).collect();
        assert_eq!(kinds, KINDS);
    }
}
