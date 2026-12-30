//! The whole checker of the contract with every call and every answer gone
//! through the bytes of a message: the plugin must not notice.

use std::fmt::Debug;
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, CONTRACT, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated,
    Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId,
    Plugin, PluginInfo, Sign, Signed, StateChange, UnwrapKey, Verified, Verify, VerifyMac, WrapKey,
    Wrapped,
};
use kmipkit_plugin_check::{Outcome, check};
use kmipkit_plugin_fake::{FakePlugin, Fault};
use kmipkit_plugin_grpc::{SPOKEN, WireError, agree, proto};
use prost::Message;

/// A message as the other side receives it.
fn sent<M: Message + Default>(message: Result<M, WireError>) -> M {
    let bytes = message.expect("the message is written").encode_to_vec();
    M::decode(&bytes[..]).expect("the message is decoded")
}

fn read<T: Debug>(value: Result<T, WireError>) -> T {
    value.expect("the message is read")
}

/// A plugin at the other end of a channel that is only its messages.
struct Far(FakePlugin);

impl Plugin for Far {
    fn info(&self) -> PluginInfo {
        let theirs = read(sent(proto::GreetRequest::new()).read());
        assert_eq!(agree(&self.0.info().contract, &theirs), Ok(CONTRACT));
        let info = read(sent(proto::GreetReply::new(self.0.info())).read());
        assert_eq!(agree(&SPOKEN, &info.contract), Ok(CONTRACT));
        info
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let config = read(sent(proto::OpenRequest::new(config)).read());
        let (opened, backend) = match self.0.open(&config) {
            Ok(backend) => (Ok(()), Some(backend)),
            Err(error) => (Err(error), None),
        };
        read(sent(proto::OpenReply::new(opened)).read())?;
        Ok(Box::new(FarBackend(backend.unwrap())))
    }
}

struct FarBackend(Box<dyn Backend>);

/// A call: the request there, the call of the backend, and the answer back.
macro_rules! call {
    ($self:ident.$call:ident($ctx:ident $(, $arg:ident)*) $request:ident $reply:ident) => {{
        let (ctx, $($arg),*) = read(sent(proto::$request::new($ctx $(, $arg)*)).read());
        let answer = $self.0.$call(&ctx.as_context() $(, &$arg)*);
        read(sent(proto::$reply::new(answer)).read())
    }};
}

impl Backend for FarBackend {
    fn capabilities(&self) -> Capabilities {
        read(sent(proto::CapabilitiesReply::new(self.0.capabilities())).read())
    }
    fn health(&self, deadline: Instant) -> Health {
        let deadline = read(sent(Ok(proto::HealthRequest::new(deadline))).read());
        read(sent(proto::HealthReply::new(self.0.health(deadline))).read())
    }
    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        call!(self.describe_key(ctx, id, key) DescribeKeyRequest DescribeKeyReply)
    }
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        call!(self.destroy_key(ctx, id, key) DestroyKeyRequest DestroyKeyReply)
    }
    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        call!(self.create_key(ctx, req) CreateKeyRequest CreateKeyReply)
    }
    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        call!(self.import_key(ctx, req) ImportKeyRequest ImportKeyReply)
    }
    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        call!(self.export_key(ctx, id, key) ExportKeyRequest ExportKeyReply)
    }
    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        call!(self.set_state(ctx, id, key, change) SetStateRequest SetStateReply)
    }
    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        call!(self.set_attributes(ctx, id, key, change) SetAttributesRequest SetAttributesReply)
    }
    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let (ctx, id, key, req) = read(sent(proto::CryptRequest::new(ctx, id, key, req)).read());
        let answer = self.0.crypt(&ctx.as_context(), &id, &key, &req.as_crypt());
        read(sent(proto::CryptReply::new(answer)).read())
    }
    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        call!(self.create_key_pair(ctx, req) CreateKeyPairRequest CreateKeyPairReply)
    }
    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        let (ctx, id, key, req) = read(sent(proto::SignRequest::new(ctx, id, key, req)).read());
        let answer = self.0.sign(&ctx.as_context(), &id, &key, &req.as_sign());
        read(sent(proto::SignReply::new(answer)).read())
    }
    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        let (ctx, req) = read(sent(proto::VerifyRequest::new(ctx, req)).read());
        let answer = self.0.verify(&ctx.as_context(), &req.as_verify());
        read(sent(proto::VerifyReply::new(answer)).read())
    }
    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        let (ctx, id, key, req) = read(sent(proto::MacRequest::new(ctx, id, key, req)).read());
        let answer = self.0.mac(&ctx.as_context(), &id, &key, &req.as_mac());
        read(sent(proto::MacReply::new(answer)).read())
    }
    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        let request = proto::VerifyMacRequest::new(ctx, id, key, req);
        let (ctx, id, key, req) = read(sent(request).read());
        let ctx = ctx.as_context();
        let answer = self.0.verify_mac(&ctx, &id, &key, &req.as_verify_mac());
        read(sent(proto::VerifyMacReply::new(answer)).read())
    }
    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        let (ctx, req) = read(sent(proto::EncapsulateRequest::new(ctx, req)).read());
        let answer = self.0.encapsulate(&ctx.as_context(), &req.as_encapsulate());
        read(sent(proto::EncapsulateReply::new(answer)).read())
    }
    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        let request = proto::DecapsulateRequest::new(ctx, id, key, req);
        let (ctx, id, key, req) = read(sent(request).read());
        let ctx = ctx.as_context();
        let answer = self.0.decapsulate(&ctx, &id, &key, &req.as_decapsulate());
        read(sent(proto::DecapsulateReply::new(answer)).read())
    }
    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        let request = proto::DeriveKeyRequest::new(ctx, id, key, req);
        let (ctx, id, key, req) = read(sent(request).read());
        let ctx = ctx.as_context();
        let answer = self.0.derive_key(&ctx, &id, &key, &req.as_derive_key());
        read(sent(proto::DeriveKeyReply::new(answer)).read())
    }
    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        call!(self.wrap_key(ctx, id, key, req) WrapKeyRequest WrapKeyReply)
    }
    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        call!(self.join_key(ctx, req) JoinKeyRequest JoinKeyReply)
    }
    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        call!(self.unwrap_key(ctx, req) UnwrapKeyRequest UnwrapKeyReply)
    }
    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let (ctx, bytes) = read(sent(proto::RandomRequest::new(ctx, bytes)).read());
        let answer = self.0.random(&ctx.as_context(), bytes);
        read(sent(proto::RandomReply::new(answer)).read())
    }
    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let request = proto::ListKeysRequest::new(ctx, after, limit);
        let (ctx, after, limit) = read(sent(request).read());
        let answer = self.0.list_keys(&ctx.as_context(), after.as_ref(), limit);
        read(sent(proto::ListKeysReply::new(answer)).read())
    }
    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        call!(self.find_key(ctx, id) FindKeyRequest FindKeyReply)
    }
    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        call!(self.refresh_ref(ctx, id, key) RefreshRefRequest RefreshRefReply)
    }
}

#[test]
fn the_fake_passes_the_checker_through_the_messages() {
    let report = check(&Far(FakePlugin::new()), &Config::new("{}"));
    // The rest is the endurance part, which nobody asked for.
    for check in &report.checks[..14] {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
    }
    // The last of them says how much it read; the MACs and what is derived, with which keys they
    // were tried; and no other has a thing to say.
    let notes = report.checks.iter().flat_map(|check| &check.notes);
    let notes = notes.filter(|note| !note.ends_with("that the checker brought in the clear"));
    assert_eq!(notes.count(), 1, "{report}");
}

/// The messages hide no defect of a plugin either.
#[test]
fn a_faulty_plugin_fails_the_same_checks_through_the_messages() {
    let outcomes = |plugin: &dyn Plugin| -> Vec<bool> {
        let report = check(plugin, &Config::new("{}"));
        let failed = |outcome: &Outcome| matches!(outcome, Outcome::Failed(_));
        report.checks.iter().map(|c| failed(&c.outcome)).collect()
    };
    // All but one: a reference of more than 64 KiB is not written in a
    // message at all.
    let faults = Fault::ALL.into_iter();
    for fault in faults.filter(|fault| *fault != Fault::HugeReference) {
        let near = outcomes(&FakePlugin::new().with_fault(fault));
        assert!(near.contains(&true), "{fault:?}");
        let far = outcomes(&Far(FakePlugin::new().with_fault(fault)));
        assert_eq!(near, far, "{fault:?}");
    }
}
