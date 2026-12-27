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
    Crypted, Cursor, Decapsulate, Destroyed, Encapsulate, Encapsulated, ErrorKind, Found, Health,
    ImportKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId, Sign, Signed,
    StateChange, Verified, Verify, VerifyMac,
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
}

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
        self.inner.destroy_key(ctx, id, key)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.inner.create_key(ctx, req)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.inner.import_key(ctx, req)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.inner.export_key(ctx, id, key)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.inner.set_state(ctx, id, key, change)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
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
        self.inner.crypt(ctx, id, key, req)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.inner.create_key_pair(ctx, req)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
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
        self.inner.mac(ctx, id, key, req)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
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
        self.inner.decapsulate(ctx, id, key, req)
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
        self.inner.find_key(ctx, id)
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.inner.refresh_ref(ctx, id, key)
    }
}
