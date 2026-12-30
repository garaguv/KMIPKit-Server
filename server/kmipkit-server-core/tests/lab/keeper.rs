//! A backend that keeps one attribute a client may change, around the
//! fake one, which keeps none of those: *Description* (the contract,
//! `Capabilities::keeps` and `set_attributes`). What it holds is what a
//! real backend would after each cut.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::Tag;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Capabilities, Context, CreateKey, Created, Crypt,
    Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated, ErrorKind,
    Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId,
    Sign, Signed, StateChange, UnwrapKey, UnwrapWith, Verified, Verify, VerifyMac, WrapKey,
    WrapWith, Wrapped,
};

/// The descriptions the backend has, by the identifier of the object:
/// they outlive the server, as the keys of the fake do.
pub type Descriptions = Arc<Mutex<HashMap<String, String>>>;

pub struct Keeper {
    pub inner: Box<dyn Backend>,
    pub descriptions: Descriptions,
}

impl Keeper {
    fn descriptions(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.descriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes the tenant of a call about a key, as a backend that keeps the keys of
    /// each tenant apart would: it is always the same one, or [`ASTRAY`] says so.
    fn of_tenant(&self, ctx: &Context<'_>, id: &ObjectId) {
        let mut all = self.descriptions();
        let tenant = all.entry(format!("the tenant of {}", id.0));
        let tenant = tenant.or_insert_with(|| ctx.tenant.to_owned()).clone();
        if tenant != ctx.tenant {
            let what = format!("{}: {tenant} and {}", id.0, ctx.tenant);
            all.insert(ASTRAY.to_owned(), what);
        }
    }
}

/// Where the descriptions have a key that was asked for as that of two tenants.
pub const ASTRAY: &str = "of two tenants";

impl Backend for Keeper {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = self.inner.capabilities();
        capabilities.keeps.push(Tag::Description);
        capabilities
    }

    fn health(&self, deadline: Instant) -> Health {
        self.inner.health(deadline)
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.of_tenant(ctx, id);
        let mut facts = self.inner.describe_key(ctx, id, key)?;
        if let Some(description) = self.descriptions().get(&id.0) {
            facts.kept.push(Attribute::Description(description.clone()));
        }
        Ok(facts)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.destroy_key(ctx, id, key)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.of_tenant(ctx, &req.id);
        self.inner.create_key(ctx, req)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.of_tenant(ctx, &req.id);
        self.inner.import_key(ctx, req)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.export_key(ctx, id, key)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.of_tenant(ctx, id);
        self.inner.set_state(ctx, id, key, change)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        self.of_tenant(ctx, id);
        // The key is there, or the fake says how it is not.
        self.inner.describe_key(ctx, id, key)?;
        let mut descriptions = self.descriptions();
        for attribute in &change.set {
            match attribute {
                // What this backend will not have, to try a refusal.
                Attribute::Description(text) if text == "no" => {
                    return Err(BackendError::new(ErrorKind::Denied, "not that one"));
                }
                Attribute::Description(text) => descriptions.insert(id.0.clone(), text.clone()),
                other => panic!("the keeper does not keep {:?}", other.tag()),
            };
        }
        for tag in &change.delete {
            assert_eq!(*tag, Tag::Description);
            descriptions.remove(&id.0);
        }
        Ok(())
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.crypt(ctx, id, key, req)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.of_tenant(ctx, &req.id);
        self.inner.create_key_pair(ctx, req)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.sign(ctx, id, key, req)
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.inner.verify(ctx, req)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.mac(ctx, id, key, req)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.verify_mac(ctx, id, key, req)
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.inner.encapsulate(ctx, req)
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.decapsulate(ctx, id, key, req)
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.derive_key(ctx, id, key, req)
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.of_tenant(ctx, &req.new.id);
        for part in &req.parts {
            self.of_tenant(ctx, &part.id);
        }
        self.inner.join_key(ctx, req)
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.of_tenant(ctx, id);
        if let WrapWith::KeyBlock { id, .. } = &req.with {
            self.of_tenant(ctx, id);
        }
        self.inner.wrap_key(ctx, id, key, req)
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.of_tenant(ctx, &req.id);
        if let UnwrapWith::KeyBlock { id, .. } | UnwrapWith::Rsa { id, .. } = &req.with {
            self.of_tenant(ctx, id);
        }
        self.inner.unwrap_key(ctx, req)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.inner.random(ctx, bytes)
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.inner.list_keys(ctx, after, limit)
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.find_key(ctx, id)
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.of_tenant(ctx, id);
        self.inner.refresh_ref(ctx, id, key)
    }
}
