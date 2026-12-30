//! A backend that fails on purpose, to test what a failure leaves behind.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Capabilities, Context, CreateKey, Created, Crypt,
    Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated, ErrorKind,
    Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId,
    Sign, Signed, StateChange, UnwrapKey, Verified, Verify, VerifyMac, WrapKey, Wrapped,
};

/// How a call to the backend is cut.
#[derive(Debug, Clone)]
pub enum Cut {
    /// The backend is not called, and the answer is this kind of error: a
    /// failure that promises nothing changed.
    Refused(ErrorKind),
    /// The call is lost on its way: the backend does nothing, and nobody
    /// knows (`OutcomeUnknown`).
    RequestLost,
    /// The backend does its work and its answer is lost: `OutcomeUnknown`.
    AnswerLost,
    /// The backend does its work, and answers this much later.
    Slow(Duration),
    /// The caller is answered `OutcomeUnknown` at once, and the backend
    /// does its work this much later: a creation that arrives after the
    /// plugin gave up, as a real server was seen to do
    /// (`docs/contract-notes.md`). For `create_key`; any other call is
    /// lost.
    Late(Duration),
    /// The plugin panics.
    Panic,
    /// The backend makes the pair and does not say its public key: a
    /// plugin that is wrong. For `create_key_pair`; any other call is made.
    NoPublicKey,
    /// The call is made, cut as the next cut of its name says if there is
    /// one, and its answer waits until the test lets it go: one side of a
    /// race, stopped where it matters.
    Stopped(Stop),
}

/// Where a call cut with [`Cut::Stopped`] waits, and what lets it go.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<(Mutex<(bool, bool)>, Condvar)>);

impl Stop {
    /// Waits until the call has been made and is stopped.
    pub fn wait(&self) {
        let (state, changed) = &*self.0;
        let state = state.lock().unwrap_or_else(PoisonError::into_inner);
        drop(changed.wait_while(state, |(there, _)| !*there));
    }

    /// Lets the call answer.
    pub fn go(&self) {
        let (state, changed) = &*self.0;
        state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        changed.notify_all();
    }

    /// The call is here: says so, and waits to be let go.
    fn here(&self) {
        let (state, changed) = &*self.0;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = true;
        changed.notify_all();
        drop(changed.wait_while(state, |(_, go)| !*go));
    }
}

/// A [`Backend`] around another one, which cuts the calls it is told to.
/// The other backend is the truth of the test: what it holds afterwards is
/// what a real failure would have left.
pub struct FailingBackend {
    inner: Arc<dyn Backend>,
    cuts: Cuts,
}

/// The cuts a [`FailingBackend`] has been told, to tell it more while the
/// server holds it, and the calls it was made.
#[derive(Clone, Default)]
pub struct Cuts(Arc<Mutex<Told>>);

#[derive(Default)]
struct Told {
    cuts: Vec<(&'static str, Cut)>,
    calls: Vec<&'static str>,
}

impl Cuts {
    /// Cuts the next call of this name, such as `"create_key"`. Told
    /// twice, the next two.
    pub fn next(&self, call: &'static str, cut: Cut) {
        self.lock().cuts.push((call, cut));
    }

    /// Forgets the cuts that no call has come for.
    pub fn forget(&self) {
        self.lock().cuts.clear();
    }

    /// The calls the server has made since this was last asked, but for
    /// `health`, in their order: the steps there are to cut.
    pub fn calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.lock().calls)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Told> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cut of a call that has arrived.
    fn arrived(&self, call: &'static str) -> Option<Cut> {
        self.lock().calls.push(call);
        self.take(call)
    }

    fn take(&self, call: &str) -> Option<Cut> {
        let cuts = &mut self.lock().cuts;
        let at = cuts.iter().position(|(name, _)| *name == call)?;
        Some(cuts.remove(at).1)
    }
}

fn unknown() -> BackendError {
    BackendError::new(ErrorKind::OutcomeUnknown, "cut on purpose")
}

impl FailingBackend {
    /// Around `inner`, cutting nothing yet.
    pub fn new(inner: impl Into<Arc<dyn Backend>>) -> (FailingBackend, Cuts) {
        let cuts = Cuts::default();
        let backend = FailingBackend {
            inner: inner.into(),
            cuts: cuts.clone(),
        };
        (backend, cuts)
    }

    fn cut<T>(
        &self,
        call: &'static str,
        work: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        self.cut_as(self.cuts.arrived(call), call, work)
    }

    fn cut_as<T>(
        &self,
        cut: Option<Cut>,
        call: &'static str,
        work: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        match cut {
            Some(Cut::Stopped(stop)) => {
                let answer = Self::apply(self.cuts.take(call), work);
                stop.here();
                answer
            }
            cut => Self::apply(cut, work),
        }
    }

    fn apply<T>(
        cut: Option<Cut>,
        work: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        match cut {
            None | Some(Cut::NoPublicKey | Cut::Stopped(_)) => work(),
            Some(Cut::Refused(kind)) => Err(BackendError::new(kind, "refused on purpose")),
            Some(Cut::RequestLost | Cut::Late(_)) => Err(unknown()),
            Some(Cut::AnswerLost) => {
                let _ = work();
                Err(unknown())
            }
            Some(Cut::Slow(time)) => {
                let answer = work();
                std::thread::sleep(time);
                answer
            }
            Some(Cut::Panic) => panic!("the plugin panics on purpose"),
        }
    }
}

impl Backend for FailingBackend {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn health(&self, deadline: Instant) -> Health {
        let cut = self.cuts.take("health");
        if let Some(Cut::Stopped(stop)) = &cut {
            stop.here();
        }
        match cut {
            Some(_) => Health::Down("down on purpose".to_owned()),
            None => self.inner.health(deadline),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.cut("describe_key", || self.inner.describe_key(ctx, id, key))
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.cut("destroy_key", || self.inner.destroy_key(ctx, id, key))
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        match self.cuts.arrived("create_key") {
            Some(Cut::Late(after)) => {
                let (inner, req, request) = (Arc::clone(&self.inner), req.clone(), ctx.request);
                std::thread::spawn(move || {
                    std::thread::sleep(after);
                    let ctx = Context::new(request, Instant::now() + Duration::from_secs(10));
                    let _ = inner.create_key(&ctx, &req);
                });
                Err(unknown())
            }
            cut => self.cut_as(cut, "create_key", || self.inner.create_key(ctx, req)),
        }
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.cut("import_key", || self.inner.import_key(ctx, req))
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.cut("export_key", || self.inner.export_key(ctx, id, key))
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.cut("set_state", || self.inner.set_state(ctx, id, key, change))
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        self.cut("set_attributes", || {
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
        self.cut("crypt", || self.inner.crypt(ctx, id, key, req))
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let cut = self.cuts.arrived("create_key_pair");
        let silent = matches!(cut, Some(Cut::NoPublicKey));
        let mut created = Self::apply(cut, || self.inner.create_key_pair(ctx, req))?;
        if silent {
            created.facts.public_key = None;
        }
        Ok(created)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.cut("sign", || self.inner.sign(ctx, id, key, req))
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.cut("verify", || self.inner.verify(ctx, req))
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.cut("mac", || self.inner.mac(ctx, id, key, req))
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.cut("verify_mac", || self.inner.verify_mac(ctx, id, key, req))
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.cut("encapsulate", || self.inner.encapsulate(ctx, req))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.cut("decapsulate", || self.inner.decapsulate(ctx, id, key, req))
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.cut("derive_key", || self.inner.derive_key(ctx, id, key, req))
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.cut("join_key", || self.inner.join_key(ctx, req))
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.cut("wrap_key", || self.inner.wrap_key(ctx, id, key, req))
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.cut("unwrap_key", || self.inner.unwrap_key(ctx, req))
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.cut("random", || self.inner.random(ctx, bytes))
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.cut("list_keys", || self.inner.list_keys(ctx, after, limit))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.cut("find_key", || self.inner.find_key(ctx, id))
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.cut("refresh_ref", || self.inner.refresh_ref(ctx, id, key))
    }
}
