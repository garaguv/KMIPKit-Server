//! A connection of the server, from its first byte until nothing of it is
//! left.
//!
//! The backend that is open belongs to the connection that opened it. When
//! the connection ends, its calls are left to end, the backend is closed, and
//! only then is another connection served. So whoever comes next finds
//! nothing half way: a key that a cut call was still making is there, or will
//! never be.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use hyper::body::Incoming;
use hyper::{Request, Response};
use kmipkit_plugin::{
    Backend, BackendError, Capabilities, Context, Cursor, ErrorKind, Health, KeyPage, Plugin,
    PluginInfo, checked,
};
use kmipkit_plugin_grpc::{OwnedContext, ROOM, Reply, WireError, agree, largest_message, proto};
use prost::Message;
use tokio::sync::{OwnedRwLockReadGuard, RwLock, Semaphore};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use crate::frame::{self, Answer, Status};
use crate::line;

/// The most calls at once, whatever the backend takes: each has a thread.
pub(crate) const MOST_CALLS: u32 = 512;

/// What a call does, as the server sees it (decision 0030).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// It changes nothing.
    Reads,
    /// It changes nothing, and its answer has data.
    Gives,
    /// It changes something in the backend. It is never left half way.
    Changes,
}

/// The backend, open.
struct Open {
    backend: Box<dyn Backend>,
    capabilities: Capabilities,
    /// A permit for each call it takes at once.
    places: Arc<Semaphore>,
}

type Sent = Result<Zeroizing<Vec<u8>>, Status>;

pub(crate) struct Session {
    plugin: Arc<dyn Plugin>,
    info: PluginInfo,
    /// Read by each call for as long as it runs, so that who writes, which
    /// is to open and to close, waits for all of them.
    backend: Arc<RwLock<Option<Open>>>,
    /// Whether the server has greeted, with a version in common.
    greeted: AtomicBool,
    /// Read by each call that changes something, of any connection.
    changes: Arc<RwLock<()>>,
}

fn unavailable(why: &str) -> BackendError {
    BackendError::new(ErrorKind::Unavailable, why)
}

/// What the gate of the server says of a plugin that is compiled in.
fn panicked() -> BackendError {
    BackendError::new(
        ErrorKind::OutcomeUnknown,
        "the plugin panicked during the call",
    )
}

impl Session {
    pub(crate) fn new(plugin: Arc<dyn Plugin>, info: PluginInfo, changes: Arc<RwLock<()>>) -> Self {
        Session {
            plugin,
            info,
            backend: Arc::default(),
            greeted: AtomicBool::new(false),
            changes,
        }
    }

    /// Answers one request of HTTP/2, which is one call.
    pub(crate) async fn answer(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<Answer>, Infallible> {
        let arrived = Instant::now();
        let (head, body) = request.into_parts();
        let name = head.uri.path().strip_prefix("/kmipkit.plugin.Plugin/");
        let done = self.serve(name.unwrap_or_default(), arrived, body).await;
        if let Err(status) = &done {
            // Its texts are ours, and have nothing of the request.
            log::warn!("a call was not served: {status:?}");
        }
        Ok(frame::respond(done))
    }

    /// **Every call of the contract is here, and nowhere else in this
    /// package**: its name, what the server takes it for, its messages, and
    /// the function of [`Backend`] it is.
    async fn serve(&self, name: &str, arrived: Instant, body: Incoming) -> Sent {
        macro_rules! call {
            (
                $kind:ident $request:ident $reply:ident,
                |$backend:ident, $ctx:ident $(, $arg:ident)*| $call:expr
            ) => {
                self.call(
                    (stringify!($request), Kind::$kind),
                    arrived,
                    body,
                    |request: proto::$request| {
                        let ($ctx $(, $arg)*) = request.read()?;
                        Ok(($ctx, ($($arg,)*)))
                    },
                    |$backend, $ctx, ($($arg,)*)| $call,
                    proto::$reply::new,
                )
                .await
            };
        }
        match name {
            "Greet" => self.greet(body).await,
            "Open" => self.open(body).await,
            "Close" => {
                self.request::<proto::CloseRequest>(body).await?;
                self.close().await;
                sent(Ok(proto::CloseReply {}))
            }
            "Capabilities" => {
                self.request::<proto::CapabilitiesRequest>(body).await?;
                let open = self.backend.read().await;
                let open = open.as_ref().ok_or(frame::NOT_OPEN)?;
                sent(proto::CapabilitiesReply::new(open.capabilities.clone()))
            }
            "Health" => self.health(arrived, body).await,
            "DescribeKey" => {
                call!(Reads DescribeKeyRequest DescribeKeyReply, |backend, ctx, id, key| {
                    backend.describe_key(ctx, &id, &key)
                })
            }
            "DestroyKey" => {
                call!(Changes DestroyKeyRequest DestroyKeyReply, |backend, ctx, id, key| {
                    backend.destroy_key(ctx, &id, &key)
                })
            }
            "CreateKey" => {
                call!(Changes CreateKeyRequest CreateKeyReply, |backend, ctx, req| {
                    backend.create_key(ctx, &req)
                })
            }
            "ImportKey" => {
                call!(Changes ImportKeyRequest ImportKeyReply, |backend, ctx, req| {
                    backend.import_key(ctx, &req)
                })
            }
            "ExportKey" => {
                call!(Gives ExportKeyRequest ExportKeyReply, |backend, ctx, id, key| {
                    backend.export_key(ctx, &id, &key)
                })
            }
            "SetState" => {
                call!(Changes SetStateRequest SetStateReply, |backend, ctx, id, key, change| {
                    backend.set_state(ctx, &id, &key, &change)
                })
            }
            "SetAttributes" => {
                call!(
                    Changes SetAttributesRequest SetAttributesReply,
                    |backend, ctx, id, key, change| {
                        backend.set_attributes(ctx, &id, &key, &change)
                    }
                )
            }
            "Crypt" => {
                call!(Gives CryptRequest CryptReply, |backend, ctx, id, key, req| {
                    backend.crypt(ctx, &id, &key, &req.as_crypt())
                })
            }
            "CreateKeyPair" => {
                call!(Changes CreateKeyPairRequest CreateKeyPairReply, |backend, ctx, req| {
                    backend.create_key_pair(ctx, &req)
                })
            }
            // Signatures and MACs change nothing, and are small: they need no
            // more room than an answer without data has.
            "Sign" => {
                call!(Reads SignRequest SignReply, |backend, ctx, id, key, req| {
                    backend.sign(ctx, &id, &key, &req.as_sign())
                })
            }
            "Verify" => {
                call!(Reads VerifyRequest VerifyReply, |backend, ctx, req| {
                    backend.verify(ctx, &req.as_verify())
                })
            }
            "Mac" => {
                call!(Reads MacRequest MacReply, |backend, ctx, id, key, req| {
                    backend.mac(ctx, &id, &key, &req.as_mac())
                })
            }
            "VerifyMac" => {
                call!(Reads VerifyMacRequest VerifyMacReply, |backend, ctx, id, key, req| {
                    backend.verify_mac(ctx, &id, &key, &req.as_verify_mac())
                })
            }
            // Both make a key. What gives the secret is as small as a signature.
            "Encapsulate" => {
                call!(Changes EncapsulateRequest EncapsulateReply, |backend, ctx, req| {
                    backend.encapsulate(ctx, &req.as_encapsulate())
                })
            }
            "Decapsulate" => {
                call!(Changes DecapsulateRequest DecapsulateReply, |backend, ctx, id, key, req| {
                    backend.decapsulate(ctx, &id, &key, &req.as_decapsulate())
                })
            }
            "DeriveKey" => {
                call!(Changes DeriveKeyRequest DeriveKeyReply, |backend, ctx, id, key, req| {
                    backend.derive_key(ctx, &id, &key, &req.as_derive_key())
                })
            }
            "JoinKey" => {
                call!(Changes JoinKeyRequest JoinKeyReply, |backend, ctx, req| {
                    backend.join_key(ctx, &req)
                })
            }
            "WrapKey" => {
                call!(Gives WrapKeyRequest WrapKeyReply, |backend, ctx, id, key, req| {
                    backend.wrap_key(ctx, &id, &key, &req)
                })
            }
            "UnwrapKey" => {
                call!(Changes UnwrapKeyRequest UnwrapKeyReply, |backend, ctx, req| {
                    backend.unwrap_key(ctx, &req)
                })
            }
            "Random" => {
                call!(Gives RandomRequest RandomReply, |backend, ctx, bytes| {
                    backend.random(ctx, bytes)
                })
            }
            "ListKeys" => {
                call!(Reads ListKeysRequest ListKeysReply, |backend, ctx, after, limit| {
                    page_that_fits(backend, ctx, after.as_ref(), limit)
                })
            }
            "FindKey" => {
                call!(Reads FindKeyRequest FindKeyReply, |backend, ctx, id| {
                    backend.find_key(ctx, &id)
                })
            }
            "RefreshRef" => {
                call!(Reads RefreshRefRequest RefreshRefReply, |backend, ctx, id, key| {
                    backend.refresh_ref(ctx, &id, &key)
                })
            }
            _ => Err(frame::NO_SUCH_CALL),
        }
    }

    /// Refuses what comes before a greeting that ended well.
    fn greeted(&self) -> Result<(), Status> {
        match self.greeted.load(Ordering::Relaxed) {
            true => Ok(()),
            false => Err(frame::NOT_GREETED),
        }
    }

    /// A request that has no data of the contract, and comes after the
    /// greeting.
    async fn request<Q: Message + Default>(&self, body: Incoming) -> Result<Q, Status> {
        self.greeted()?;
        frame::decode(&frame::read(body, ROOM).await?)
    }

    async fn greet(&self, body: Incoming) -> Sent {
        let request: proto::GreetRequest = frame::decode(&frame::read(body, ROOM).await?)?;
        let theirs = request.read().map_err(unread)?;
        match agree(&self.info.contract, &theirs) {
            Ok(_) => self.greeted.store(true, Ordering::Relaxed),
            Err(error) => log::error!("the server is not served: {}", line(&error.to_string())),
        }
        // It is answered all the same: the server reads there what we speak.
        sent(proto::GreetReply::new(self.info.clone()))
    }

    async fn open(&self, body: Incoming) -> Sent {
        let request: proto::OpenRequest = self.request(body).await?;
        let config = request.read().map_err(unread)?;
        let mut open = Arc::clone(&self.backend).write_owned().await;
        let plugin = Arc::clone(&self.plugin);
        let opened = spawn_blocking(move || {
            if open.is_some() {
                let why = "it is open already: Close comes first";
                return Err(BackendError::new(ErrorKind::Internal, why));
            }
            // Again, if the plugin did it: it changes nothing.
            let backend = checked(plugin.open(&config)?);
            let mut capabilities = backend.capabilities();
            // The server keeps to this number. More would wait outside, and
            // a change that waits there until its deadline has no answer.
            capabilities.max_concurrent = capabilities.max_concurrent.min(MOST_CALLS);
            let most = capabilities.max_concurrent as usize;
            *open = Some(Open {
                backend,
                capabilities,
                places: Arc::new(Semaphore::new(most)),
            });
            Ok(())
        });
        let opened = opened.await.unwrap_or_else(|_| Err(panicked()));
        match &opened {
            Ok(()) => log::info!("the backend is open"),
            // Its detail goes to the log of the server.
            Err(error) => log::error!("the backend does not open: {:?}", error.kind),
        }
        sent(proto::OpenReply::new(opened))
    }

    /// Closes the backend, if it is open, once the calls in it have ended.
    pub(crate) async fn close(&self) {
        let mut open = Arc::clone(&self.backend).write_owned().await;
        let closed = spawn_blocking(move || open.take().map(drop).is_some());
        match closed.await {
            Ok(true) => log::info!("the backend is closed"),
            Ok(false) => {}
            Err(_) => log::error!("the plugin panicked as its backend was closed"),
        }
    }

    async fn health(&self, arrived: Instant, body: Incoming) -> Sent {
        let request: proto::HealthRequest = self.request(body).await?;
        let deadline = since(request.read().map_err(unread)?, arrived);
        let open = Arc::clone(&self.backend).read_owned().await;
        let asked = self.inside(open, deadline, Kind::Reads, move |open| {
            open.backend.health(deadline)
        });
        let health = asked.await.unwrap_or_else(|error| match error.kind {
            // Nobody asked the backend: the server would stop using it.
            ErrorKind::NoSpace => Health::Degraded(error.detail),
            _ => Health::Down(error.detail),
        });
        sent(proto::HealthReply::new(health))
    }

    /// A call about keys: reads it, does it and writes its answer.
    async fn call<Q, A, T, R>(
        &self,
        (name, kind): (&'static str, Kind),
        arrived: Instant,
        body: Incoming,
        read: impl FnOnce(Q) -> Result<(OwnedContext, A), WireError>,
        perform: impl FnOnce(&dyn Backend, &Context<'_>, A) -> Result<T, BackendError> + Send + 'static,
        write: fn(Result<T, BackendError>) -> Result<R, WireError>,
    ) -> Sent
    where
        Q: Message + Default,
        A: Send + 'static,
        T: 'static,
        R: Reply + 'static,
    {
        self.greeted()?;
        let refuse = |error| sent(write(Err(error)));
        let open = Arc::clone(&self.backend).read_owned().await;
        let most = open
            .as_ref()
            .map_or(0, |open| open.capabilities.max_message_bytes);
        let message = match frame::read(body, largest_message(most)).await {
            // The contract has an error for it, which says that nothing
            // changed.
            Err(frame::TOO_LARGE) => {
                log::warn!("{name}: larger than the backend takes");
                let why = "the request is larger than the plugin takes";
                return refuse(BackendError::new(ErrorKind::NoSpace, why));
            }
            read => read?,
        };
        let received = message.len();
        let (mut ctx, arguments) = read(frame::decode(&message)?).map_err(unread)?;
        drop(message);
        ctx.deadline = since(ctx.deadline, arrived);

        let largest = largest_message(if kind == Kind::Gives { most } else { 0 });
        let done = self.inside(open, ctx.deadline, kind, move |open| {
            let answer = perform(&*open.backend, &ctx.as_context(), arguments);
            let error = answer.as_ref().err().map(|error| error.kind);
            (frame::encode(write(answer), largest), error)
        });
        let (answer, error) = match done.await {
            Ok((Ok(answer), error)) => (Ok(answer), error),
            Ok((Err(why), _)) => {
                log::error!("{name}: its answer cannot be sent: {why}");
                let kind = match kind {
                    Kind::Changes => ErrorKind::OutcomeUnknown,
                    Kind::Reads | Kind::Gives => ErrorKind::Unavailable,
                };
                let why = "the plugin did it, and its answer cannot be sent";
                (refuse(BackendError::new(kind, why)), Some(kind))
            }
            Err(error) => {
                let kind = error.kind;
                (refuse(error), Some(kind))
            }
        };
        // Sizes, times and kinds: never what is in a message.
        log::debug!(
            "{name}: {received} bytes received, {} sent, {} in {} ms",
            answer.as_ref().map_or(0, |answer| answer.len()),
            error.map_or("done".to_owned(), |kind| format!("{kind:?}")),
            arrived.elapsed().as_millis()
        );
        answer
    }

    /// Does something with the backend in a thread of its own, when there is
    /// a place for it, or says why it did not. Once it begins, it ends,
    /// whatever becomes of who asked.
    async fn inside<T: Send + 'static>(
        &self,
        open: OwnedRwLockReadGuard<Option<Open>>,
        deadline: Instant,
        kind: Kind,
        work: impl FnOnce(&Open) -> T + Send + 'static,
    ) -> Result<T, BackendError> {
        let late = || unavailable("the deadline had passed: the plugin did nothing");
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        let places = match &*open {
            Some(open) => Arc::clone(&open.places),
            None => return Err(unavailable("the backend is not open")),
        };
        // More than the server sends at once can be here: it forgets a call
        // that changes nothing at its deadline, and the backend may not. It
        // is told while it still listens, with a tenth of the time left, as
        // its own gate does: a change with no answer costs the connection.
        let place = tokio::time::timeout(left - left / 10, places.acquire_owned()).await;
        let Ok(Ok(place)) = place else {
            let why = "no place in time among the calls in the backend";
            return Err(BackendError::new(ErrorKind::NoSpace, why));
        };
        let changing = match kind {
            Kind::Changes => Some(Arc::clone(&self.changes).read_owned().await),
            Kind::Reads | Kind::Gives => None,
        };
        let done = spawn_blocking(move || {
            let _held = (place, changing);
            let open = open
                .as_ref()
                .filter(|_| Instant::now() < deadline)
                .ok_or_else(late)?;
            Ok(work(open))
        });
        // The text of a panic is not written anywhere: it may be of a request.
        done.await.unwrap_or_else(|_| Err(panicked()))
    }
}

/// An answer that has no data.
fn sent<R: Reply>(reply: Result<R, WireError>) -> Sent {
    frame::encode(reply, ROOM).map_err(|why| {
        log::error!("an answer cannot be sent: {why}");
        frame::NOT_SAID
    })
}

/// A request that can be read and does not say what the contract asks. The
/// error names the field, and nothing of what is in it.
fn unread(error: WireError) -> Status {
    log::warn!(
        "a request is not of the contract: {}",
        line(&error.to_string())
    );
    frame::MALFORMED
}

/// The deadline of a message, which was counted from when it was read: from
/// when it began to arrive.
fn since(deadline: Instant, arrived: Instant) -> Instant {
    deadline.checked_sub(arrived.elapsed()).unwrap_or(arrived)
}

/// A page of keys, or a shorter one if that does not fit in an answer: the
/// contract lets a page have fewer keys than were asked for (decision 0029).
fn page_that_fits(
    backend: &dyn Backend,
    ctx: &Context<'_>,
    after: Option<&Cursor>,
    mut limit: u32,
) -> Result<KeyPage, BackendError> {
    loop {
        let page = backend.list_keys(ctx, after, limit)?;
        let keys = u32::try_from(page.keys.len()).unwrap_or(u32::MAX);
        limit = limit.min(keys) / 2;
        if limit == 0 || frame::encode(proto::ListKeysReply::new(Ok(page.clone())), ROOM).is_ok() {
            return Ok(page);
        }
    }
}
