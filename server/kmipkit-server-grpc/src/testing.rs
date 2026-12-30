//! The smallest plugin process there can be: any [`Plugin`] behind a Unix
//! socket, which can be told to be wrong. For tests, ours and those of the
//! packages that use this one.
//!
//! It writes the frames of gRPC itself, five bytes and the message, and not
//! with the library the server reads them with: so the two do not agree
//! only with themselves, and a test can answer any bytes.
//!
//! The library for the author of a plugin is another thing, and this is not
//! its beginning.

use std::convert::Infallible;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::http::{HeaderMap, HeaderValue};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kmipkit_plugin::{Backend, BackendError, ErrorKind, Plugin};
use kmipkit_plugin_grpc::proto;
use prost::Message;
use prost::bytes::Bytes;
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::task::AbortHandle;

/// How a plugin is wrong, once.
#[derive(Debug, Clone)]
pub enum Fault {
    /// It does the call, and the connection is cut before it answers.
    Cuts,
    /// It does not do the call, and never answers.
    Hangs,
    /// It does the call, and answers, this much later.
    Late(Duration),
    /// It does the call, and answers these bytes in the place of its answer.
    Answers(Vec<u8>),
    /// It does the call, and says that its answer has this many bytes.
    Claims(u32),
    /// It does the call, and answers a status of gRPC that is an error.
    Status,
}

/// A call that was made: its name, and the messages of its request and of
/// its answer.
pub type Exchange = (String, Vec<u8>, Vec<u8>);

/// A plugin at a socket, in this process, until it is dropped.
pub struct Served {
    state: Arc<State>,
    socket: PathBuf,
    runtime: Option<Runtime>,
}

struct State {
    plugin: Arc<dyn Plugin>,
    backend: Mutex<Option<Arc<dyn Backend>>>,
    faults: Mutex<Vec<(&'static str, Fault)>>,
    calls: Mutex<Vec<String>>,
    exchanges: Mutex<Vec<Exchange>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Served {
    /// Listens at `socket`, whose folder is there and is private. What is
    /// left there of another run is taken away.
    pub fn new(plugin: Arc<dyn Plugin>, socket: &Path) -> std::io::Result<Served> {
        let runtime = Runtime::new()?;
        let state = Arc::new(State {
            plugin,
            backend: Mutex::default(),
            faults: Mutex::default(),
            calls: Mutex::default(),
            exchanges: Mutex::default(),
        });
        match std::fs::remove_file(socket) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let listener = {
            let _runtime = runtime.enter();
            UnixListener::bind(socket)?
        };
        std::fs::set_permissions(socket, Permissions::from_mode(0o600))?;
        let shared = Arc::clone(&state);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                attend(Arc::clone(&shared), stream);
            }
        });
        Ok(Served {
            state,
            socket: socket.to_owned(),
            runtime: Some(runtime),
        })
    }

    /// Is wrong in the next call of this name, such as `"CreateKey"`. Told
    /// twice, in the next two.
    pub fn next(&self, call: &'static str, fault: Fault) {
        lock(&self.state.faults).push((call, fault));
    }

    /// Forgets how it was to be wrong in calls that nobody made.
    pub fn forget(&self) {
        lock(&self.state.faults).clear();
    }

    /// The names of the calls that arrived, in their order, and forgets
    /// them.
    pub fn calls(&self) -> Vec<String> {
        self.exchanges();
        std::mem::take(&mut lock(&self.state.calls))
    }

    /// The calls the plugin did, with what it read and wrote, and forgets
    /// them.
    pub fn exchanges(&self) -> Vec<Exchange> {
        std::mem::take(&mut lock(&self.state.exchanges))
    }
}

/// The plugin falls: every connection is cut, and nobody listens. The
/// socket stays, as when a process is killed.
impl Drop for Served {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // Waits for the listener to be closed: one that still is there takes
            // a connection and resets it, and the test expects a refusal.
            runtime.shutdown_timeout(std::time::Duration::from_secs(1));
        }
        log::debug!("nobody listens at {}", self.socket.display());
    }
}

/// Serves until the process ends.
pub fn serve(plugin: Arc<dyn Plugin>, socket: &Path) -> std::io::Result<()> {
    let _served = Served::new(plugin, socket)?;
    loop {
        std::thread::park();
    }
}

fn attend(state: Arc<State>, stream: UnixStream) {
    let cut: Arc<OnceLock<AbortHandle>> = Arc::default();
    let own = Arc::clone(&cut);
    let service = service_fn(move |request| answer(Arc::clone(&state), Arc::clone(&own), request));
    let connection =
        http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), service);
    let task = tokio::spawn(async move {
        connection.await.ok();
    });
    cut.set(task.abort_handle()).ok();
}

type Answer = http_body_util::combinators::UnsyncBoxBody<Bytes, Infallible>;

async fn answer(
    state: Arc<State>,
    cut: Arc<OnceLock<AbortHandle>>,
    request: Request<Incoming>,
) -> hyper::Result<Response<Answer>> {
    let name = request.uri().path().rsplit('/').next();
    let name = name.unwrap_or_default().to_owned();
    lock(&state.calls).push(name.clone());
    let body = request.into_body().collect().await?.to_bytes();
    let fault = {
        let mut faults = lock(&state.faults);
        let at = faults.iter().position(|(call, _)| *call == name);
        at.map(|at| faults.remove(at).1)
    };
    match fault {
        Some(Fault::Hangs) => std::future::pending().await,
        Some(Fault::Late(time)) => tokio::time::sleep(time).await,
        _ => {}
    }
    let done = tokio::task::spawn_blocking(move || {
        let reply = perform(&state, &name, &body[5..]);
        let exchange = (name, body[5..].to_vec(), reply.clone());
        lock(&state.exchanges).push(exchange);
        reply
    });
    let done = done.await;
    let message = match (done, fault) {
        (_, Some(Fault::Cuts)) => {
            if let Some(connection) = cut.get() {
                connection.abort();
            }
            std::future::pending().await
        }
        (_, Some(Fault::Status)) | (Err(_), _) => return Ok(respond(Bytes::new(), "13")),
        (_, Some(Fault::Answers(bytes))) => bytes,
        (_, Some(Fault::Claims(bytes))) => {
            let head = [&[0][..], &bytes.to_be_bytes()].concat();
            return Ok(respond(head.into(), "0"));
        }
        (Ok(message), _) => message,
    };
    let length = (message.len() as u32).to_be_bytes();
    let frame = [&[0][..], &length, &message].concat();
    Ok(respond(frame.into(), "0"))
}

fn respond(frame: Bytes, status: &'static str) -> Response<Answer> {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(status));
    let body = Full::new(frame).with_trailers(std::future::ready(Some(Ok(trailers))));
    let mut response = Response::new(body.boxed_unsync());
    let kind = HeaderValue::from_static("application/grpc");
    response.headers_mut().insert("content-type", kind);
    response
}

/// The call, on the plugin: the bytes of its request, and of its answer. It
/// panics at a request that cannot be read, which is a defect of the server
/// and fails the test.
fn perform(state: &State, name: &str, request: &[u8]) -> Vec<u8> {
    let backend = || {
        let backend = lock(&state.backend).clone();
        backend.expect("the backend is open")
    };
    /// Reads the request, calls and writes the answer.
    macro_rules! call {
        ($request:ident $reply:ident, |$($arg:pat_param),*| $call:expr) => {{
            let request = proto::$request::decode(request).unwrap();
            #[allow(unused_parens)]
            let ($($arg),*) = request.read().unwrap();
            proto::$reply::new($call).unwrap().encode_to_vec()
        }};
    }
    match name {
        "Greet" => call!(GreetRequest GreetReply, |_| state.plugin.info()),
        "Open" => call!(OpenRequest OpenReply, |config| {
            let mut open = lock(&state.backend);
            match open.is_some() {
                true => Err(BackendError::new(ErrorKind::Internal, "it is open already")),
                false => state.plugin.open(&config).map(|backend| {
                    *open = Some(Arc::from(backend));
                }),
            }
        }),
        "Close" => {
            *lock(&state.backend) = None;
            proto::CloseReply {}.encode_to_vec()
        }
        "Capabilities" => {
            let capabilities = backend().capabilities();
            proto::CapabilitiesReply::new(capabilities)
                .unwrap()
                .encode_to_vec()
        }
        "Health" => call!(HealthRequest HealthReply, |deadline| backend().health(deadline)),
        "DescribeKey" => call!(DescribeKeyRequest DescribeKeyReply, |ctx, id, key| {
            backend().describe_key(&ctx.as_context(), &id, &key)
        }),
        "DestroyKey" => call!(DestroyKeyRequest DestroyKeyReply, |ctx, id, key| {
            backend().destroy_key(&ctx.as_context(), &id, &key)
        }),
        "CreateKey" => call!(CreateKeyRequest CreateKeyReply, |ctx, req| {
            backend().create_key(&ctx.as_context(), &req)
        }),
        "ImportKey" => call!(ImportKeyRequest ImportKeyReply, |ctx, req| {
            backend().import_key(&ctx.as_context(), &req)
        }),
        "ExportKey" => call!(ExportKeyRequest ExportKeyReply, |ctx, id, key| {
            backend().export_key(&ctx.as_context(), &id, &key)
        }),
        "SetState" => call!(SetStateRequest SetStateReply, |ctx, id, key, change| {
            backend().set_state(&ctx.as_context(), &id, &key, &change)
        }),
        "SetAttributes" => call!(SetAttributesRequest SetAttributesReply, |ctx, id, key, change| {
            backend().set_attributes(&ctx.as_context(), &id, &key, &change)
        }),
        "Crypt" => call!(CryptRequest CryptReply, |ctx, id, key, req| {
            backend().crypt(&ctx.as_context(), &id, &key, &req.as_crypt())
        }),
        "CreateKeyPair" => call!(CreateKeyPairRequest CreateKeyPairReply, |ctx, req| {
            backend().create_key_pair(&ctx.as_context(), &req)
        }),
        "Sign" => call!(SignRequest SignReply, |ctx, id, key, req| {
            backend().sign(&ctx.as_context(), &id, &key, &req.as_sign())
        }),
        "Verify" => call!(VerifyRequest VerifyReply, |ctx, req| {
            backend().verify(&ctx.as_context(), &req.as_verify())
        }),
        "Mac" => call!(MacRequest MacReply, |ctx, id, key, req| {
            backend().mac(&ctx.as_context(), &id, &key, &req.as_mac())
        }),
        "VerifyMac" => call!(VerifyMacRequest VerifyMacReply, |ctx, id, key, req| {
            backend().verify_mac(&ctx.as_context(), &id, &key, &req.as_verify_mac())
        }),
        "Encapsulate" => call!(EncapsulateRequest EncapsulateReply, |ctx, req| {
            backend().encapsulate(&ctx.as_context(), &req.as_encapsulate())
        }),
        "Decapsulate" => call!(DecapsulateRequest DecapsulateReply, |ctx, id, key, req| {
            backend().decapsulate(&ctx.as_context(), &id, &key, &req.as_decapsulate())
        }),
        "DeriveKey" => call!(DeriveKeyRequest DeriveKeyReply, |ctx, id, key, req| {
            backend().derive_key(&ctx.as_context(), &id, &key, &req.as_derive_key())
        }),
        "JoinKey" => call!(JoinKeyRequest JoinKeyReply, |ctx, req| {
            backend().join_key(&ctx.as_context(), &req)
        }),
        "WrapKey" => call!(WrapKeyRequest WrapKeyReply, |ctx, id, key, req| {
            backend().wrap_key(&ctx.as_context(), &id, &key, &req)
        }),
        "UnwrapKey" => call!(UnwrapKeyRequest UnwrapKeyReply, |ctx, req| {
            backend().unwrap_key(&ctx.as_context(), &req)
        }),
        "Random" => call!(RandomRequest RandomReply, |ctx, bytes| {
            backend().random(&ctx.as_context(), bytes)
        }),
        "ListKeys" => call!(ListKeysRequest ListKeysReply, |ctx, after, limit| {
            backend().list_keys(&ctx.as_context(), after.as_ref(), limit)
        }),
        "FindKey" => call!(FindKeyRequest FindKeyReply, |ctx, id| {
            backend().find_key(&ctx.as_context(), &id)
        }),
        "RefreshRef" => call!(RefreshRefRequest RefreshRefReply, |ctx, id, key| {
            backend().refresh_ref(&ctx.as_context(), &id, &key)
        }),
        other => panic!("no call {other}"),
    }
}
