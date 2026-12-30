//! The two traits a plugin writes.

use std::time::Instant;

use kmipkit::Secret;

use crate::derive::DeriveKey;
use crate::error::{BackendError, ErrorKind};
use crate::join::JoinKey;
use crate::types::{
    AttributeChange, Capabilities, Config, Context, CreateKey, Created, Crypt, Crypted, Cursor,
    Decapsulate, Destroyed, Encapsulate, Encapsulated, Found, Health, ImportKey, KeyFacts, KeyPage,
    KeyRef, Mac, Maced, Material, ObjectId, PluginInfo, Sign, Signed, StateChange, UnwrapKey,
    Verified, Verify, VerifyMac, WrapKey, Wrapped,
};

/// The code that knows how to speak to one kind of backend. A server has
/// one.
pub trait Plugin: Send + Sync + 'static {
    /// Who the plugin is, and the versions of the contract it speaks.
    fn info(&self) -> PluginInfo;

    /// Opens the backend.
    ///
    /// The server calls it once, when it starts. If it fails, the server
    /// does not start, and shows the error. The checker opens a backend
    /// several times, one after the other, never two at once.
    ///
    /// Settings the plugin cannot use answer
    /// [`BadSettings`](ErrorKind::BadSettings), and so does a backend that
    /// refuses what they say, such as a PIN. A backend that cannot be
    /// reached now answers [`Unavailable`](ErrorKind::Unavailable). An
    /// `open` that fails leaves nothing open.
    ///
    /// **Return the backend wrapped in [`checked`](crate::checked)**: it
    /// refuses, before they reach the backend, the calls the backend did not
    /// declare, the features it does not understand and the messages that
    /// are too large for it. The checker fails a plugin that does not.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError>;
}

/// The answer of an optional call that the plugin did not write.
fn not_supported<T>(call: &str) -> Result<T, BackendError> {
    Err(BackendError::new(
        ErrorKind::NotSupported,
        format!("the plugin does not have {call}"),
    ))
}

/// An open backend. Dropping it closes it.
///
/// Four calls are required. The others have a body that answers
/// [`NotSupported`](ErrorKind::NotSupported): a plugin writes the ones its
/// backend can do, and declares them in [`Capabilities`].
///
/// # What holds for every call
///
/// - **The server decided first.** The client is known, has permission, and
///   the state of the object allows the operation. A backend may still say
///   no; it never needs to say yes.
/// - **The deadline.** After [`Context::deadline`] the answer is of no use.
///   Inside the server nothing can cut a call short: a backend that does not
///   look at the deadline makes the client wait. A call that arrives with
///   the deadline already passed answers at once, and does nothing:
///   [`Unavailable`](ErrorKind::Unavailable). A call the deadline cuts half
///   way answers [`OutcomeUnknown`](ErrorKind::OutcomeUnknown).
/// - **Errors.** Every [`ErrorKind`] but
///   [`OutcomeUnknown`](ErrorKind::OutcomeUnknown) promises that nothing
///   changed in the backend.
/// - **At the same time.** The server sends at most
///   [`Capabilities::max_concurrent`] calls at once, and never two changes
///   of the same key at once. Uses of one key ([`crypt`](Backend::crypt),
///   [`sign`](Backend::sign), [`mac`](Backend::mac),
///   [`decapsulate`](Backend::decapsulate)) may come together.
/// - **The identifier.** Each call about a key gives the [`KeyRef`] the
///   backend made for it and the [`ObjectId`] the server knows it by. A
///   backend that only needs the reference ignores the identifier. A plugin
///   that tied the reference to its object, so that a reference copied to
///   another object is of no use, checks it, and answers
///   [`Denied`](ErrorKind::Denied) when they do not match.
/// - **Memory.** A plugin remembers nothing about an operation between
///   calls, except long data ([`Step`](crate::Step)). What must survive a
///   restart is in the backend or in the reference. It may keep what it has read,
///   to ask the backend less, if losing it costs time and nothing more.
/// - **A backend that is asked too much**, or that is busy, is waited for: the
///   plugin asks again while the deadline lets it, and then answers
///   [`NoSpace`](ErrorKind::NoSpace). The server does not ask again for a
///   client.
pub trait Backend: Send + Sync {
    // --- Required --------------------------------------------------------------

    /// What the backend can do. It must not change while the backend is
    /// open.
    fn capabilities(&self) -> Capabilities;

    /// How the backend is. It answers by `deadline`.
    ///
    /// The server asks it every few seconds. A plugin whose backend charges for
    /// each request, or counts them, need not make one: while the calls are
    /// answered the backend works, and it is asked when the last one was not.
    fn health(&self, deadline: Instant) -> Health;

    /// What is really behind a reference.
    ///
    /// The answer is the same [`KeyFacts`] the creation gave, unless
    /// something changed since. A key that is not there, or was destroyed,
    /// is [`KeyNotFound`](ErrorKind::KeyNotFound).
    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError>;

    /// Destroys a key.
    ///
    /// Repeating it is not an error: if the key is gone already, the answer
    /// is [`Destroyed::Now`]. Once this call succeeds the key is gone for
    /// the contract, even in a backend that erases it later
    /// ([`Destroyed::Scheduled`]): every other call about it answers
    /// [`KeyNotFound`](ErrorKind::KeyNotFound). Until it is erased, a repeat
    /// answers `Scheduled` too, with the date: the server may have lost the first
    /// answer, and its audit trail is not to say that the key is gone.
    ///
    /// A backend that keeps the material inside the reference
    /// ([`Storage::InReference`](crate::Storage::InReference)) has nothing
    /// to erase, and answers [`Destroyed::Now`].
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError>;

    // --- Optional: each answers `NotSupported` until a plugin writes it --------

    /// Creates a key in the backend. Declared with
    /// [`Call::CreateKey`](crate::Call::CreateKey).
    ///
    /// The answer says what was really created. If the request says
    /// `extractable: false`, the key must never leave the backend.
    ///
    /// A backend with labels writes [`CreateKey::id`] as the label of the
    /// key. There, a repeat with the same identifier creates nothing and
    /// answers [`AlreadyExists`](ErrorKind::AlreadyExists). A backend that
    /// cannot look and create in one step looks first: the rule holds
    /// between two calls, one after the other, which is how the server
    /// makes them.
    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let _ = (ctx, req);
        not_supported("create_key")
    }

    /// Keeps a key made elsewhere. Declared with
    /// [`Call::ImportKey`](crate::Call::ImportKey).
    ///
    /// The rules of [`create_key`](Backend::create_key) hold. The material
    /// comes in the one format of its class ([`Material`]).
    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        let _ = (ctx, req);
        not_supported("import_key")
    }

    /// Gives the material of a key, in the one format of its class.
    /// Declared with [`Call::ExportKey`](crate::Call::ExportKey).
    ///
    /// A key that must not leave answers
    /// [`NotExtractable`](ErrorKind::NotExtractable).
    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        let _ = (ctx, id, key);
        not_supported("export_key")
    }

    /// Gives a key wrapped: under another key of the backend, with a public key, or
    /// as the backend keeps it. Declared with
    /// [`Call::WrapKey`](crate::Call::WrapKey) and the forms in
    /// [`Capabilities::wraps`]. Since 0.5.
    ///
    /// - The key never leaves the backend in the clear, not even to the plugin if its
    ///   backend can do it whole.
    /// - A key made with `extractable: false`, and one whose key block says that it is
    ///   not to be exported, answer [`NotExtractable`](ErrorKind::NotExtractable) in
    ///   every form but [`AsKept`](crate::WrapWith::AsKept), which only the backend
    ///   opens.
    /// - A key that is weaker than the one it would wrap, or that is not for wrapping,
    ///   is [`UnsupportedParameters`](ErrorKind::UnsupportedParameters).
    /// - Of a key that has no header ([`KeyFacts::header`]), a key block would have
    ///   nothing to say: `UnsupportedParameters`.
    /// - A key that is not there is [`KeyNotFound`](ErrorKind::KeyNotFound), if it is
    ///   the one that is asked for; if it is the one that wraps, `BadParameters`: the
    ///   server would believe that the first is gone.
    /// - [`Wrapped::header`] is what the key block that was made says. The server refuses
    ///   one that gives more than the key has.
    /// - The server has decided whether the key that wraps is to be trusted.
    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("wrap_key")
    }

    /// Keeps a key that comes wrapped. Declared with
    /// [`Call::UnwrapKey`](crate::Call::UnwrapKey) and the forms in
    /// [`Capabilities::unwraps`]. Since 0.5.
    ///
    /// The rules of [`create_key`](Backend::create_key) hold for the new key, a
    /// repeat included. [`Created::facts`] says what the wrapped key says of itself,
    /// and the server refuses what the client said against it.
    ///
    /// - A wrapped key that does not open is [`CryptoFailure`](ErrorKind::CryptoFailure)
    ///   with one detail, whatever was wrong: its MAC, its padding, its length.
    /// - What the client said and the wrapped key denies is
    ///   [`BadParameters`](ErrorKind::BadParameters).
    /// - The key that unwraps, when it is not there, is `BadParameters`.
    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        let _ = (ctx, req);
        not_supported("unwrap_key")
    }

    /// Takes a change of state to a backend that has states of its own.
    /// Declared with [`Tag::State`](kmipkit::spec::Tag::State) in
    /// [`Capabilities::keeps`].
    ///
    /// The server calls it before it changes the state in its catalogue. If
    /// the backend refuses, the request of the client fails and the
    /// catalogue does not change. A step the state of the key does not allow
    /// is [`WrongState`](ErrorKind::WrongState). Afterwards,
    /// [`describe_key`](Backend::describe_key) shows the new state in
    /// [`KeyFacts::kept`].
    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let _ = (ctx, id, key, change);
        not_supported("set_state")
    }

    /// Takes a change of attributes to a backend that keeps and applies
    /// them. Declared with the tags of those attributes in
    /// [`Capabilities::keeps`]; the change only has attributes that are
    /// there.
    ///
    /// The server calls it before it changes its catalogue, as with
    /// [`set_state`](Backend::set_state).
    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        let _ = (ctx, id, key, change);
        not_supported("set_attributes")
    }

    /// Encrypts or decrypts with a key. Declared with
    /// [`Call::Crypt`](crate::Call::Crypt).
    ///
    /// Parameters the backend does not have are
    /// [`UnsupportedParameters`](ErrorKind::UnsupportedParameters);
    /// parameters that cannot be are
    /// [`BadParameters`](ErrorKind::BadParameters); a tag that does not
    /// verify is [`CryptoFailure`](ErrorKind::CryptoFailure).
    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("crypt")
    }

    /// Creates a key pair. Declared with
    /// [`Call::CreateKeyPair`](crate::Call::CreateKeyPair). Since 0.2.
    ///
    /// **For the server a pair is one key of the backend: the private
    /// one.** The request describes it, with the class
    /// [`KeyClass::Private`](crate::KeyClass::Private), and the rules of
    /// [`create_key`](Backend::create_key) hold for it. The answer is its
    /// reference and its facts, and the public key is
    /// [`KeyFacts::public_key`], without which there is no pair.
    ///
    /// The server keeps the public key in its catalogue and never asks the
    /// backend for it by a reference. If the backend keeps an object for
    /// it, as a token or another KMIP server does, that is its own affair:
    /// it goes with the private key in
    /// [`destroy_key`](Backend::destroy_key), and neither
    /// [`find_key`](Backend::find_key) nor
    /// [`list_keys`](Backend::list_keys) shows it. So a creation leaves
    /// either the pair or nothing, and is undone by destroying one key.
    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let _ = (ctx, req);
        not_supported("create_key_pair")
    }

    /// Signs with a private key. Declared with
    /// [`Call::Sign`](crate::Call::Sign). Since 0.2.
    ///
    /// The errors are those of [`crypt`](Backend::crypt). A digest whose
    /// length is not that of its hash is
    /// [`BadParameters`](ErrorKind::BadParameters).
    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("sign")
    }

    /// Verifies a signature with a public key. Declared with
    /// [`Call::Verify`](crate::Call::Verify). Since 0.2.
    ///
    /// The public key comes in the request, and there is no reference: it
    /// may be of a pair of this backend, of one it destroyed, or of nobody
    /// here. It is not a secret, so a backend that cannot do it well may do
    /// it in the plugin.
    ///
    /// A signature that is wrong is
    /// [`Verified::valid`](crate::Verified::valid) `false`, never an error.
    /// An error is a call that could not be answered: a key or parameters
    /// the backend does not have.
    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        let _ = (ctx, req);
        not_supported("verify")
    }

    /// Makes a MAC with a symmetric key. Declared with
    /// [`Call::Mac`](crate::Call::Mac). Since 0.2.
    ///
    /// The errors are those of [`crypt`](Backend::crypt).
    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("mac")
    }

    /// Verifies a MAC with a symmetric key. Declared with
    /// [`Call::VerifyMac`](crate::Call::VerifyMac). Since 0.2.
    ///
    /// The backend compares in constant time: how long it takes says
    /// nothing of where two MACs differ. A MAC that is wrong, or that is
    /// not whole, is [`Verified::valid`](crate::Verified::valid) `false`,
    /// never an error.
    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("verify_mac")
    }

    /// Makes a secret to share with the owner of a public key, and the data
    /// that gives it to them: a key encapsulation mechanism, a KEM. Declared
    /// with [`Call::Encapsulate`](crate::Call::Encapsulate). Since 0.3.
    ///
    /// **The secret is a new key of the backend.** The request describes it
    /// in [`Encapsulate::secret`](crate::Encapsulate::secret), and the rules
    /// of [`create_key`](Backend::create_key) hold for it: its label, a
    /// repeat, whether it may leave. The answer is its reference and its
    /// facts. The server never sees the secret: a backend that has it in its
    /// hands and not in a device keeps it by itself, as its
    /// [`import_key`](Backend::import_key) would.
    ///
    /// The public key comes in the request, as in
    /// [`verify`](Backend::verify), and there is no reference: it is of the
    /// other party. One that the mechanism cannot use is
    /// [`BadParameters`](ErrorKind::BadParameters).
    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        let _ = (ctx, req);
        not_supported("encapsulate")
    }

    /// Recovers with a private key the secret that somebody encapsulated for
    /// it. Declared with [`Call::Decapsulate`](crate::Call::Decapsulate).
    /// Since 0.3.
    ///
    /// `id` and `key` are of the private key. The secret is a new key of the
    /// backend, as in [`encapsulate`](Backend::encapsulate), with the
    /// identifier of [`Decapsulate::secret`](crate::Decapsulate::secret).
    ///
    /// **Data that is wrong has one answer.** Data that no encapsulation for
    /// this key gives (of another length, a point that is not on the curve, a
    /// number out of range) is
    /// [`CryptoFailure`](ErrorKind::CryptoFailure), whatever the cause, and
    /// makes no key. With ML-KEM only the length is: any other
    /// data gives the secret of the *implicit rejection* of FIPS 203, section
    /// 7.3, with no error, and nothing says that it was one. With the three,
    /// data that was made for another key gives another secret and no error.
    ///
    /// KMIP has no bit of the *Cryptographic Usage Mask* for this. A backend
    /// that applies the mask of its keys takes *Key Agreement* or *Unwrap
    /// Key*, as the server does.
    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("decapsulate")
    }

    /// Makes a key from another one, in the backend. Declared with
    /// [`Call::DeriveKey`](crate::Call::DeriveKey), and each method in
    /// [`Capabilities::derives`]. Since 0.5.
    ///
    /// `id` and `key` are of the base. **The new key is one more of the backend**: the
    /// request describes it in [`DeriveKey::new`](field@crate::DeriveKey::new), and the rules of
    /// [`create_key`](Backend::create_key) hold for it, with its label, a repeat and its header. The
    /// answer is its reference and its facts, and **never its bytes**.
    ///
    /// - **What comes of a key that was made to stay stays**, whatever the request says.
    /// - A new key that is longer than what the method gives is
    ///   [`BadParameters`](ErrorKind::BadParameters), and so is one of 3DES that has the same key
    ///   of DES twice: whoever asks chooses the data. Nothing is made.
    /// - The data may be the number of an account: do not write it, nor in the detail of an
    ///   error.
    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        let _ = (ctx, id, key, req);
        not_supported("derive_key")
    }

    /// Makes a key of its parts, which are keys of the backend: their exclusive or. Declared with
    /// [`Call::JoinKey`](crate::Call::JoinKey) for the keys that the backend joins, apart from
    /// everything else: not all that have [`Capabilities::headers`], which it needs, do it. Since 0.5.
    ///
    /// **A part** is a key that was made with [`create_key`](Backend::create_key), at random as any other, or
    /// that came in a key block, and whose header says which part it is
    /// ([`KeyBlockHeader::part`](crate::KeyBlockHeader::part)). Its usage mask is empty: a part does nothing but to be joined
    /// and to leave in a key block, and a call that uses it for anything else is refused.
    ///
    /// The rules of `create_key` hold for the new key, with its label, a repeat and its header. The
    /// answer is its reference and its facts, and **never its bytes**.
    ///
    /// - **The parts come in their order**: the first is `c1` and the rest follow. All have the algorithm,
    ///   the length, the *Key Usage*, the *Mode of Use* and the *Exportability* of the new key, which the server looks at
    ///   before it calls: a backend that cannot give the new key others has not to. The *Key Version Number* of the new one is
    ///   `00`. Its optional blocks are those that the backend puts, and not those of the parts. What is not
    ///   so is [`BadParameters`](ErrorKind::BadParameters), and nothing is made.
    /// - **Two parts with the same bytes cancel each other**, and with 3DES two halves alike are a key
    ///   of DES. A backend that sees it answers `BadParameters`. The server looks at the
    ///   parts too, by their [`fingerprint`](crate::KeyFacts::fingerprint) or their check value.
    /// - The bits of parity of a key of 3DES are not the key: what is joined may have them in any way.
    /// - What is made of a part that was made to stay stays, whatever the request says.
    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        let _ = (ctx, req);
        not_supported("join_key")
    }

    /// Gives random bytes from the backend: exactly `bytes` of them.
    /// Declared with [`Call::Random`](crate::Call::Random).
    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let _ = (ctx, bytes);
        not_supported("random")
    }

    /// Lists what is in the backend, a page at a time. Declared with
    /// [`Call::ListKeys`](crate::Call::ListKeys) and
    /// [`Capabilities::listing`].
    ///
    /// `after` is the [`KeyPage::next`] of the page before, or `None` to
    /// start. A page has at most `limit` keys, and `limit` is at least 1.
    ///
    /// **Which keys:** those the plugin made, all of them. Where others keep
    /// theirs in the same backend, those are here only if the operator asked for
    /// it in the settings of the plugin. Whoever runs the server can take what is
    /// listed for its own, and a client can destroy it then.
    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let _ = (ctx, after, limit);
        not_supported("list_keys")
    }

    /// Finds the keys that have this label. Declared with
    /// [`Call::FindKey`](crate::Call::FindKey), by a backend with labels.
    ///
    /// The server uses it after a creation whose outcome it does not know:
    /// it destroys every key the answer has. Empty: the backend has no key
    /// with this label.
    ///
    /// The answer has more than one key when the backend let two take the
    /// same label. A KMIP server or an HSM does not keep a label unique,
    /// and the backend is not the only one that writes there: so the
    /// answer is every key with the label, never the first one. A key that
    /// was destroyed is not in it.
    ///
    /// Empty is what the backend has now. A creation whose answer was lost
    /// may still be going on there: the key can appear later.
    ///
    /// A search that does not end before the deadline, because the backend has
    /// many keys and does not look by label, is
    /// [`Unavailable`](crate::ErrorKind::Unavailable) and never empty. The server
    /// asks again, for as long as it takes: the plugin goes on from what it had
    /// read, which it may keep.
    ///
    /// The label of a key that the server made has the form of an [`ObjectId`] of
    /// its own. That of another may be any text that
    /// [`list_keys`](Backend::list_keys) gave.
    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let _ = (ctx, id);
        not_supported("find_key")
    }

    /// Gives the newer reference of a key, if there is one. Declared with
    /// [`Call::RefreshRef`](crate::Call::RefreshRef).
    ///
    /// `None`: the reference is the current one. With an answer, the server
    /// replaces the reference in its catalogue; the old one stays good.
    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        let _ = (ctx, id, key);
        not_supported("refresh_ref")
    }
}
