//! The two sides of `include/kmipkit_plugin.h`, and **every `unsafe` of this
//! package**.
//!
//! What each `unsafe` rests on is one of these:
//!
//! - **What the header asks of the library**: a pointer that is not null
//!   leads to what the header says, for as long as the header says. Nobody can
//!   check that. What can be seen is looked at first: null, the size of a
//!   structure, a length over its limit, a text that does not end.
//! - **What this file gives to the library** lives until the library returns:
//!   it is in the frame that calls it, or was lent by the caller of that.
//!
//! A structure of the library is copied byte by byte, wherever it is, before
//! anything in it is read. So a `bool` of C is a `u8` here: a Rust `bool` that
//! is neither 0 nor 1 must not exist.

#![allow(non_camel_case_types)]

use std::ffi::{CString, c_char, c_void};
use std::path::Path;
use std::ptr::{self, null, null_mut};
use std::time::Instant;

use ::kmipkit_plugin::kmipkit::Secret;
use ::kmipkit_plugin::kmipkit::protocol::Enumerated;
use ::kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use ::kmipkit_plugin::kmipkit::spec::{Enumeration, Mask, Tag};
use ::kmipkit_plugin::{
    AttributeChange, Backend, BackendError, CONTRACT, Call, Capabilities, CheckMethod, CheckValue,
    CipherMac, Config, Context, ContractVersion, CreateKey, Created, Crypt, Crypted, Cursor,
    Decapsulate, DeriveKey, DeriveMethod, DestroyKind, Destroyed, Direction, Encapsulate,
    Encapsulated, ErrorKind, Feature, Found, Health, ImportKey, JoinKey, KeyBlockHeader, KeyClass,
    KeyFacts, KeyPage, KeyRef, KeySpec, Listing, LoadedLibrary, Mac, Maced, Material, MaterialForm,
    Oaep, ObjectId, OptionalBlock, PluginInfo, PseudorandomFunction, Sign, Signed, StateChange,
    Step, Storage, StreamRef, Support, ToSign, UnwrapKey, UnwrapWith, Verified, Verify, VerifyMac,
    WrapForm, WrapKey, WrapWith, Wrapped,
};
use kmipkit_plugin_grpc::{MOST_ENTRIES, ROOM, proto};
use libloading::os::unix;

/// The version of the header.
const ABI: u32 = 1;
/// The most of anything that is not data: what a message of gRPC has for all
/// of it together.
const ROOM_BYTES: usize = ROOM as usize;
/// The longest text, and the longest detail that is read.
const MOST_TEXT: usize = 64 * 1024;
const MOST_DETAIL: usize = 4 * 1024;
/// More than any structure of the header has: a size over it was never set.
const MOST_STRUCTURE: usize = 64 * 1024;

// --- The structures -------------------------------------------------------------

/// Each as the header has it. A test compiles the header with the place and
/// the size of every field here.
macro_rules! of_the_header {
    ($( struct $name:ident { $($field:ident: $type:ty,)* } )*) => {
        $(
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct $name { $($field: $type,)* }
        )*

        #[cfg(test)]
        fn layout() -> Vec<String> {
            let mut lines = Vec::new();
            $(
                let name = stringify!($name);
                lines.push(format!("sizeof({name}) == {}", size_of::<$name>()));
                $(
                    let field = stringify!($field);
                    let at = std::mem::offset_of!($name, $field);
                    lines.push(format!("offsetof({name}, {field}) == {at}"));
                    let size = size_of::<$type>();
                    lines.push(format!("sizeof((({name} *)0)->{field}) == {size}"));
                )*
            )*
            lines
        }
    };
}

type Text = *const c_char;
type OnBackend = unsafe extern "C" fn(*mut c_void, *mut kmipkit_call) -> u32;
type OnKey = unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, Text, kmipkit_bytes) -> u32;
type OnKeyWith<T> =
    unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, Text, kmipkit_bytes, *const T) -> u32;
type OnRequest<T> = unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, *const T) -> u32;

of_the_header! {
    struct kmipkit_bytes {
        data: *const u8,
        length: usize,
    }
    struct kmipkit_key_spec {
        key_class: u32,
        algorithm: u32,
        length_bits: u32,
        curve: u32,
    }
    struct kmipkit_digest {
        hashing_algorithm: u32,
        key_format_type: u32,
        value: kmipkit_bytes,
    }
    struct kmipkit_attribute {
        kmip_major: u32,
        kmip_minor: u32,
        ttlv: kmipkit_bytes,
    }
    struct kmipkit_client {
        size: usize,
        name: Text,
        certificate_sha256: [u8; 32],
        subject: Text,
        issuer: Text,
        username: Text,
    }
    struct kmipkit_context {
        size: usize,
        request: [u8; 16],
        tenant: Text,
        client: *const kmipkit_client,
        must: *const Text,
        must_count: usize,
    }
    struct kmipkit_call {
        size: usize,
        program: *mut c_void,
        context: *const kmipkit_context,
        remaining_ms: unsafe extern "C" fn(*const kmipkit_call) -> u32,
        detail: unsafe extern "C" fn(*mut kmipkit_call, Text),
        capabilities: unsafe extern "C" fn(*mut kmipkit_call, *const kmipkit_capabilities),
        created: unsafe extern "C" fn(*mut kmipkit_call, kmipkit_bytes, *const kmipkit_facts),
        facts: unsafe extern "C" fn(*mut kmipkit_call, *const kmipkit_facts),
        found: unsafe extern "C" fn(*mut kmipkit_call, kmipkit_bytes, Text, *const kmipkit_facts),
        material: unsafe extern "C" fn(*mut kmipkit_call, *const kmipkit_material),
        scheduled: unsafe extern "C" fn(*mut kmipkit_call, i64),
        valid: unsafe extern "C" fn(*mut kmipkit_call, u8),
        bytes: unsafe extern "C" fn(*mut kmipkit_call, u32, kmipkit_bytes),
        wrapped: unsafe extern "C" fn(
            *mut kmipkit_call,
            kmipkit_bytes,
            *const kmipkit_key_block_header,
        ),
    }
    struct kmipkit_config {
        size: usize,
        settings: Text,
        contract_major: u32,
        contract_minor: u32,
        understands: *const Text,
        understands_count: usize,
    }
    struct kmipkit_support {
        call: u32,
        key_class: u32,
        algorithm: u32,
        lengths: *const u32,
        length_count: usize,
    }
    struct kmipkit_loaded {
        path: Text,
        sha256: [u8; 32],
    }
    struct kmipkit_oaep {
        hash: u32,
        mask_hash: u32,
        p_source: u8,
    }
    struct kmipkit_limit {
        call: u32,
        bytes: u32,
    }
    struct kmipkit_cipher_mac {
        algorithm: u32,
        mode: u32,
        role: u32,
    }
    struct kmipkit_derive_with {
        method: u32,
        function: u32,
    }
    struct kmipkit_capabilities {
        size: usize,
        understands: *const Text,
        understands_count: usize,
        storage: u32,
        protection: u32,
        max_concurrent: u32,
        max_message_bytes: u32,
        labels: u8,
        listing: u32,
        keeps: *const u32,
        keeps_count: usize,
        destroy: u32,
        supports: *const kmipkit_support,
        supports_count: usize,
        loaded: *const kmipkit_loaded,
        loaded_count: usize,
        oaep: *const kmipkit_oaep,
        oaep_count: usize,
        limits: *const kmipkit_limit,
        limits_count: usize,
        makes_iv: *const u32,
        makes_iv_count: usize,
        identity: Text,
        wraps: *const u32,
        wraps_count: usize,
        unwraps: *const u32,
        unwraps_count: usize,
        headers: u8,
        cipher_macs: *const kmipkit_cipher_mac,
        cipher_macs_count: usize,
        derives: *const u32,
        derives_count: usize,
        derives_with: *const kmipkit_derive_with,
        derives_with_count: usize,
        curves: *const u32,
        curves_count: usize,
    }
    struct kmipkit_material {
        size: usize,
        key_class: u32,
        form: u32,
        bytes: kmipkit_bytes,
    }
    struct kmipkit_optional_block {
        id: Text,
        data: Text,
    }
    struct kmipkit_key_block_header {
        size: usize,
        usage: Text,
        mode_of_use: Text,
        version_number: Text,
        exportability: Text,
        optional_blocks: *const kmipkit_optional_block,
        optional_count: usize,
    }
    struct kmipkit_new_key {
        size: usize,
        id: Text,
        spec: kmipkit_key_spec,
        usage: u32,
        extractable: bool,
        material: *const kmipkit_material,
        parameters: *const *const kmipkit_parameters,
        parameters_count: usize,
        header: *const kmipkit_key_block_header,
    }
    struct kmipkit_facts {
        size: usize,
        spec: kmipkit_key_spec,
        extractable: u8,
        public_key: kmipkit_bytes,
        digests: *const kmipkit_digest,
        digest_count: usize,
        backend_id: Text,
        kept: *const kmipkit_attribute,
        kept_count: usize,
        parameters: *const *const kmipkit_parameters,
        parameters_count: usize,
        wrappable: u8,
        header: *const kmipkit_key_block_header,
        check_method: u32,
        check_value: kmipkit_bytes,
        fingerprint: kmipkit_bytes,
    }
    struct kmipkit_state_change {
        size: usize,
        change: u32,
        reason: u32,
        compromised_at: *const i64,
        message: Text,
    }
    struct kmipkit_attribute_change {
        size: usize,
        set: *const kmipkit_attribute,
        set_count: usize,
        remove: *const u32,
        remove_count: usize,
    }
    struct kmipkit_parameters {
        size: usize,
        block_cipher_mode: u32,
        padding_method: u32,
        hashing_algorithm: u32,
        key_role_type: u32,
        digital_signature_algorithm: u32,
        cryptographic_algorithm: u32,
        random_iv: *const bool,
        iv_length: *const i32,
        tag_length: *const i32,
        fixed_field_length: *const i32,
        invocation_field_length: *const i32,
        counter_length: *const i32,
        initial_counter_value: *const i32,
        salt_length: *const i32,
        mask_generator: u32,
        mask_generator_hashing_algorithm: u32,
        p_source: kmipkit_bytes,
        trailer_field: *const i32,
        kem_algorithm: u32,
        deterministic: *const bool,
        context_string: kmipkit_bytes,
        input_key_material: kmipkit_bytes,
        internal: *const bool,
        external_mu: *const bool,
        random: kmipkit_bytes,
    }
    struct kmipkit_crypt {
        size: usize,
        direction: u32,
        step: u32,
        stream: kmipkit_bytes,
        parameters: *const kmipkit_parameters,
        data: kmipkit_bytes,
        iv: kmipkit_bytes,
        aad: kmipkit_bytes,
        tag: kmipkit_bytes,
    }
    struct kmipkit_sign {
        size: usize,
        step: u32,
        stream: kmipkit_bytes,
        parameters: *const kmipkit_parameters,
        data: kmipkit_bytes,
        is_digest: bool,
        public_key: kmipkit_bytes,
        signature: kmipkit_bytes,
    }
    struct kmipkit_mac {
        size: usize,
        step: u32,
        stream: kmipkit_bytes,
        parameters: *const kmipkit_parameters,
        data: kmipkit_bytes,
        mac: kmipkit_bytes,
    }
    struct kmipkit_kem {
        size: usize,
        secret: *const kmipkit_new_key,
        parameters: *const kmipkit_parameters,
        public_key: kmipkit_bytes,
        data: kmipkit_bytes,
    }
    struct kmipkit_wrapping {
        size: usize,
        form: u32,
        wrapping_id: Text,
        wrapping_key: kmipkit_bytes,
        public_key: kmipkit_bytes,
        parameters: *const kmipkit_parameters,
        wrapped: kmipkit_bytes,
        new_key: *const kmipkit_new_key,
        mode_of_use: Text,
    }
    struct kmipkit_derivation {
        size: usize,
        method: u32,
        new_key: *const kmipkit_new_key,
        parameters: *const kmipkit_parameters,
        data: kmipkit_bytes,
        iv: kmipkit_bytes,
        salt: kmipkit_bytes,
        iterations: u32,
        public_key: kmipkit_bytes,
    }
    struct kmipkit_key_part {
        id: Text,
        key: kmipkit_bytes,
    }
    struct kmipkit_joining {
        size: usize,
        new_key: *const kmipkit_new_key,
        parts: *const kmipkit_key_part,
        parts_count: usize,
    }
    struct kmipkit_plugin {
        size: usize,
        abi: u32,
        contract_major: u32,
        contract_minor: u32,
        name: Text,
        vendor: Text,
        version: Text,
        open: Option<
            unsafe extern "C" fn(*const kmipkit_config, *mut kmipkit_call, *mut *mut c_void) -> u32,
        >,
        close: Option<unsafe extern "C" fn(*mut c_void)>,
        capabilities: Option<OnBackend>,
        health: Option<OnBackend>,
        describe_key: Option<OnKey>,
        destroy_key: Option<OnKey>,
        create_key: Option<OnRequest<kmipkit_new_key>>,
        import_key: Option<OnRequest<kmipkit_new_key>>,
        export_key: Option<OnKey>,
        set_state: Option<OnKeyWith<kmipkit_state_change>>,
        set_attributes: Option<OnKeyWith<kmipkit_attribute_change>>,
        crypt: Option<OnKeyWith<kmipkit_crypt>>,
        create_key_pair: Option<OnRequest<kmipkit_new_key>>,
        sign: Option<OnKeyWith<kmipkit_sign>>,
        verify: Option<OnRequest<kmipkit_sign>>,
        mac: Option<OnKeyWith<kmipkit_mac>>,
        verify_mac: Option<OnKeyWith<kmipkit_mac>>,
        random: Option<unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, u32) -> u32>,
        list_keys:
            Option<unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, kmipkit_bytes, u32) -> u32>,
        find_key: Option<unsafe extern "C" fn(*mut c_void, *mut kmipkit_call, Text) -> u32>,
        refresh_ref: Option<OnKey>,
        encapsulate: Option<OnRequest<kmipkit_kem>>,
        decapsulate: Option<OnKeyWith<kmipkit_kem>>,
        wrap_key: Option<OnKeyWith<kmipkit_wrapping>>,
        unwrap_key: Option<OnRequest<kmipkit_wrapping>>,
        derive_key: Option<OnKeyWith<kmipkit_derivation>>,
        join_key: Option<OnRequest<kmipkit_joining>>,
    }
}

// --- The numbers ----------------------------------------------------------------

/// Each enumeration of the header that begins at 1, in its order.
const ERRORS: [ErrorKind; 15] = [
    ErrorKind::NotSupported,
    ErrorKind::MustUnderstand,
    ErrorKind::UnsupportedParameters,
    ErrorKind::BadParameters,
    ErrorKind::Denied,
    ErrorKind::WrongState,
    ErrorKind::NotExtractable,
    ErrorKind::KeyNotFound,
    ErrorKind::AlreadyExists,
    ErrorKind::NoSpace,
    ErrorKind::Unavailable,
    ErrorKind::OutcomeUnknown,
    ErrorKind::CryptoFailure,
    ErrorKind::BadSettings,
    ErrorKind::Internal,
];
const CLASSES: [KeyClass; 4] = [
    KeyClass::Symmetric,
    KeyClass::Private,
    KeyClass::SecretData,
    KeyClass::Opaque,
];
const FORMS: [MaterialForm; 1] = [MaterialForm::Clear];
const STORAGES: [Storage; 2] = [Storage::Resident, Storage::InReference];
const CALLS: [Call; 19] = [
    Call::CreateKey,
    Call::ImportKey,
    Call::ExportKey,
    Call::Crypt,
    Call::CreateKeyPair,
    Call::Sign,
    Call::Verify,
    Call::Mac,
    Call::VerifyMac,
    Call::Random,
    Call::ListKeys,
    Call::FindKey,
    Call::RefreshRef,
    Call::Encapsulate,
    Call::Decapsulate,
    Call::WrapKey,
    Call::UnwrapKey,
    Call::DeriveKey,
    Call::JoinKey,
];
const WRAPS: [WrapForm; 4] = [
    WrapForm::KeyBlock,
    WrapForm::Rsa,
    WrapForm::AsKept,
    WrapForm::Pkcs8,
];
const CHECKS: [CheckMethod; 3] = [CheckMethod::Zeros, CheckMethod::Cmac, CheckMethod::Hmac];
const FUNCTIONS: [PseudorandomFunction; 2] =
    [PseudorandomFunction::Hmac, PseudorandomFunction::Cmac];
const METHODS: [DeriveMethod; 14] = [
    DeriveMethod::Encrypt,
    DeriveMethod::Hash,
    DeriveMethod::Hmac,
    DeriveMethod::Counter,
    DeriveMethod::Feedback,
    DeriveMethod::DoublePipeline,
    DeriveMethod::Hkdf,
    DeriveMethod::Pbkdf2,
    DeriveMethod::Agree,
    DeriveMethod::DukptInitialKey,
    DeriveMethod::EmvCardKeyA,
    DeriveMethod::EmvCardKeyB,
    DeriveMethod::EmvCardKeyC,
    DeriveMethod::EmvSessionKey,
];

fn of<T: Copy>(table: &[T], number: u32) -> Option<T> {
    table.get((number as usize).checked_sub(1)?).copied()
}

/// The number of a value, or 0 if this header has none for it.
fn number_of<T: PartialEq>(table: &[T], value: &T) -> u32 {
    let at = table.iter().position(|one| one == value);
    at.map_or(0, |at| at as u32 + 1)
}

/// A number of KMIP, where 0 is that there is none.
fn enumerated<T: Enumeration>(number: u32) -> Option<Enumerated<T>> {
    (number != 0).then(|| Enumerated::from_value(number))
}

// --- What the library is given --------------------------------------------------

fn unsupported(why: &str) -> BackendError {
    BackendError::new(ErrorKind::UnsupportedParameters, why)
}

/// A number of KMIP for C. No value of KMIP is 0, but a client may send it.
fn number<T: Enumeration>(value: Option<Enumerated<T>>) -> Result<u32, BackendError> {
    match value.map(Enumerated::value) {
        Some(0) => Err(unsupported("a number of KMIP that is 0")),
        value => Ok(value.unwrap_or(0)),
    }
}

/// Bytes the library may read until it returns. Those that are there and are
/// none have a pointer too, as every slice of Rust.
fn lend(bytes: &[u8]) -> kmipkit_bytes {
    kmipkit_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn lend_if(bytes: Option<&[u8]>) -> kmipkit_bytes {
    let none = kmipkit_bytes {
        data: null(),
        length: 0,
    };
    bytes.map_or(none, lend)
}

fn point<T>(value: Option<&T>) -> *const T {
    value.map_or(null(), ptr::from_ref)
}

/// A text for C, which ends at its first zero: one with a zero inside would be
/// taken for another.
fn text(text: &str) -> Result<CString, BackendError> {
    CString::new(text).map_err(|_| unsupported("a text with a zero in it has no way to C"))
}

fn text_if(given: Option<&str>) -> Result<Option<CString>, BackendError> {
    given.map(text).transpose()
}

fn texts(features: &[Feature]) -> Result<Vec<CString>, BackendError> {
    features.iter().map(|feature| text(&feature.0)).collect()
}

fn point_text(text: Option<&CString>) -> Text {
    text.map_or(null(), |text| text.as_ptr())
}

fn spec_for_c(spec: &KeySpec) -> Result<kmipkit_key_spec, BackendError> {
    Ok(kmipkit_key_spec {
        key_class: match number_of(&CLASSES, &spec.class) {
            0 => return Err(unsupported("a class of key this program does not know")),
            class => class,
        },
        algorithm: number(spec.algorithm)?,
        length_bits: spec.length_bits,
        curve: number(spec.curve)?,
    })
}

/// The texts of a header, for as long as the library reads them.
struct HeaderTexts {
    fields: [CString; 4],
    optional: Vec<(CString, CString)>,
}

impl HeaderTexts {
    fn new(header: &KeyBlockHeader) -> Result<HeaderTexts, BackendError> {
        let optional = |block: &OptionalBlock| Ok((text(&block.id)?, text(&block.data)?));
        Ok(HeaderTexts {
            fields: [
                text(&header.usage)?,
                text(&header.mode_of_use.to_string())?,
                text(&header.version_number)?,
                text(&header.exportability.to_string())?,
            ],
            optional: header
                .optional
                .iter()
                .map(optional)
                .collect::<Result<_, _>>()?,
        })
    }

    fn blocks(&self) -> Vec<kmipkit_optional_block> {
        let block = |(id, data): &(CString, CString)| kmipkit_optional_block {
            id: id.as_ptr(),
            data: data.as_ptr(),
        };
        self.optional.iter().map(block).collect()
    }

    /// It points into this, and into its `blocks`.
    fn for_c(&self, blocks: &[kmipkit_optional_block]) -> kmipkit_key_block_header {
        let [usage, mode_of_use, version_number, exportability] = &self.fields;
        kmipkit_key_block_header {
            size: size_of::<kmipkit_key_block_header>(),
            usage: usage.as_ptr(),
            mode_of_use: mode_of_use.as_ptr(),
            version_number: version_number.as_ptr(),
            exportability: exportability.as_ptr(),
            optional_blocks: blocks.as_ptr(),
            optional_count: blocks.len(),
        }
    }
}

fn step_for_c(step: &Step) -> (u32, kmipkit_bytes) {
    match step {
        Step::Whole => (1, lend_if(None)),
        Step::Begin => (2, lend_if(None)),
        Step::Continue(stream) => (3, lend(&stream.0)),
        Step::Finish(stream) => (4, lend(&stream.0)),
    }
}

/// It points into `parameters`.
fn parameters_for_c(
    parameters: &CryptographicParameters,
) -> Result<kmipkit_parameters, BackendError> {
    // Every field by its name: one that is added does not compile until it
    // goes through.
    let CryptographicParameters {
        block_cipher_mode,
        padding_method,
        hashing_algorithm,
        key_role_type,
        digital_signature_algorithm,
        cryptographic_algorithm,
        random_iv,
        iv_length,
        tag_length,
        fixed_field_length,
        invocation_field_length,
        counter_length,
        initial_counter_value,
        salt_length,
        mask_generator,
        mask_generator_hashing_algorithm,
        p_source,
        trailer_field,
        kem_algorithm,
        deterministic,
        context_string,
        input_key_material,
        internal,
        external_mu,
        random,
    } = parameters;
    Ok(kmipkit_parameters {
        size: size_of::<kmipkit_parameters>(),
        block_cipher_mode: number(*block_cipher_mode)?,
        padding_method: number(*padding_method)?,
        hashing_algorithm: number(*hashing_algorithm)?,
        key_role_type: number(*key_role_type)?,
        digital_signature_algorithm: number(*digital_signature_algorithm)?,
        cryptographic_algorithm: number(*cryptographic_algorithm)?,
        random_iv: point(random_iv.as_ref()),
        iv_length: point(iv_length.as_ref()),
        tag_length: point(tag_length.as_ref()),
        fixed_field_length: point(fixed_field_length.as_ref()),
        invocation_field_length: point(invocation_field_length.as_ref()),
        counter_length: point(counter_length.as_ref()),
        initial_counter_value: point(initial_counter_value.as_ref()),
        salt_length: point(salt_length.as_ref()),
        mask_generator: number(*mask_generator)?,
        mask_generator_hashing_algorithm: number(*mask_generator_hashing_algorithm)?,
        p_source: lend_if(p_source.as_deref()),
        trailer_field: point(trailer_field.as_ref()),
        kem_algorithm: number(*kem_algorithm)?,
        deterministic: point(deterministic.as_ref()),
        context_string: lend_if(context_string.as_deref()),
        input_key_material: lend_if(input_key_material.as_ref().map(AsRef::as_ref)),
        internal: point(internal.as_ref()),
        external_mu: point(external_mu.as_ref()),
        random: lend_if(random.as_ref().map(AsRef::as_ref)),
    })
}

// --- What the library gives -----------------------------------------------------

/// Why what the library gave makes no sense. It names what it is, and quotes
/// nothing of it.
type Read<T> = Result<T, String>;

/// A structure that begins with its size. What an older header does not have
/// is zero, which is "not there"; what a newer one has more must be zero.
///
/// # Safety
/// If `given` is not null it leads to as many bytes as its first field says,
/// and any bytes are a `T`.
unsafe fn sized<T: Copy>(given: *const T, what: &str) -> Read<T> {
    if given.is_null() {
        return Err(format!("{what}: a null pointer"));
    }
    // SAFETY: every structure of the header that has a size begins with it.
    let size = unsafe { given.cast::<usize>().read_unaligned() };
    if !(size_of::<usize>()..=MOST_STRUCTURE).contains(&size) {
        return Err(format!("{what}: {size} is not its size"));
    }
    let known = size_of::<T>();
    let byte = |at| {
        // SAFETY: `at` is under `size`, and that many bytes are there.
        unsafe { given.cast::<u8>().add(at).read() }
    };
    if (known..size).any(|at| byte(at) != 0) {
        return Err(format!(
            "{what}: it has a field that this program does not know: the library was built with a \
             newer header"
        ));
    }
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    // SAFETY: both have `size.min(known)` bytes, and one of them is new. The
    // rest is zero, and any bytes are a `T`.
    unsafe {
        ptr::copy_nonoverlapping(
            given.cast::<u8>(),
            value.as_mut_ptr().cast(),
            size.min(known),
        );
        Ok(value.assume_init())
    }
}

/// The items of a list.
///
/// # Safety
/// If `given` is not null it leads to `count` items, and any bytes are a `T`.
unsafe fn list<T: Copy>(given: *const T, count: usize, what: &str) -> Read<Vec<T>> {
    if count > MOST_ENTRIES {
        return Err(format!("{what}: {count} are too many"));
    }
    if given.is_null() && count > 0 {
        return Err(format!("{what}: {count}, and a null pointer"));
    }
    // SAFETY: there are `count` of them.
    let item = |at| unsafe { given.add(at).read_unaligned() };
    Ok((0..count).map(item).collect())
}

/// Bytes, or that there are none.
///
/// # Safety
/// If `given.data` is not null it leads to `given.length` bytes.
unsafe fn read_bytes(given: kmipkit_bytes, most: usize, what: &str) -> Read<Option<Vec<u8>>> {
    match given.length {
        0 if given.data.is_null() => Ok(None),
        length if given.data.is_null() => Err(format!("{what}: {length} bytes at a null pointer")),
        length if length > most => {
            Err(format!("{what}: {length} bytes, and it has {most} at most"))
        }
        // SAFETY: they are there, and are copied at once.
        length => Ok(Some(
            unsafe { std::slice::from_raw_parts(given.data, length) }.to_vec(),
        )),
    }
}

/// The bytes of a text without its zero, or `most` of them if it is longer.
///
/// # Safety
/// `given` is not null, and leads to bytes that end in a zero.
unsafe fn until_zero(given: Text, most: usize) -> Vec<u8> {
    let given = given.cast::<u8>();
    // SAFETY: no byte after the first zero is read.
    let bytes = (0..most).map(|at| unsafe { given.add(at).read() });
    bytes.take_while(|byte| *byte != 0).collect()
}

/// A text, or that there is none.
///
/// # Safety
/// If `given` is not null it leads to bytes that end in a zero.
unsafe fn read_text(given: Text, what: &str) -> Read<Option<String>> {
    if given.is_null() {
        return Ok(None);
    }
    // SAFETY: it is not null.
    let bytes = unsafe { until_zero(given, MOST_TEXT) };
    if bytes.len() == MOST_TEXT {
        return Err(format!("{what}: a text that does not end"));
    }
    let text = String::from_utf8(bytes);
    text.map(Some)
        .map_err(|_| format!("{what}: a text that is not UTF-8"))
}

fn needed<T>(value: Option<T>, what: &str) -> Read<T> {
    value.ok_or_else(|| format!("{what}: it is not there"))
}

fn truth(given: u8, what: &str) -> Read<bool> {
    match given {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(format!("{what}: a bool that is neither true nor false")),
    }
}

/// One of the values of a table.
fn one_of<T: Copy>(table: &[T], number: u32, what: &str) -> Read<T> {
    of(table, number).ok_or_else(|| format!("{what}: {number} is none"))
}

fn read_tags(numbers: Vec<u32>, what: &str) -> Read<Vec<Tag>> {
    let known = |number| Tag::from_value(number).ok_or(format!("{what}: {number:#x} is no tag"));
    numbers.into_iter().map(known).collect()
}

/// # Safety
/// The list and its texts are as the header says.
unsafe fn read_texts(given: *const Text, count: usize, what: &str) -> Read<Vec<Feature>> {
    // SAFETY: what the caller promises.
    let texts = unsafe { list(given, count, what) }?;
    // SAFETY: the same.
    let read = |text| needed(unsafe { read_text(text, what) }?, what).map(Feature);
    texts.into_iter().map(read).collect()
}

/// # Safety
/// `given` is as the header says.
unsafe fn read_parameters(given: *const kmipkit_parameters) -> Read<CryptographicParameters> {
    // SAFETY: what the caller promises; its fields are numbers and pointers.
    let given = unsafe { sized(given, "the parameters") }?;
    let number = |from: *const i32| {
        // SAFETY: what the caller promises, here and in the two below.
        (!from.is_null()).then(|| unsafe { from.read_unaligned() })
    };
    let flag = |from: *const bool, what| match from.is_null() {
        true => Ok(None),
        // SAFETY: as above. It is read as a byte, which it may be any of.
        false => truth(unsafe { from.cast::<u8>().read() }, what).map(Some),
    };
    // SAFETY: as above.
    let bytes = |from, what| unsafe { read_bytes(from, ROOM_BYTES, what) };
    Ok(CryptographicParameters {
        block_cipher_mode: enumerated(given.block_cipher_mode),
        padding_method: enumerated(given.padding_method),
        hashing_algorithm: enumerated(given.hashing_algorithm),
        key_role_type: enumerated(given.key_role_type),
        digital_signature_algorithm: enumerated(given.digital_signature_algorithm),
        cryptographic_algorithm: enumerated(given.cryptographic_algorithm),
        random_iv: flag(given.random_iv, "random_iv")?,
        iv_length: number(given.iv_length),
        tag_length: number(given.tag_length),
        fixed_field_length: number(given.fixed_field_length),
        invocation_field_length: number(given.invocation_field_length),
        counter_length: number(given.counter_length),
        initial_counter_value: number(given.initial_counter_value),
        salt_length: number(given.salt_length),
        mask_generator: enumerated(given.mask_generator),
        mask_generator_hashing_algorithm: enumerated(given.mask_generator_hashing_algorithm),
        p_source: bytes(given.p_source, "p_source")?,
        trailer_field: number(given.trailer_field),
        kem_algorithm: enumerated(given.kem_algorithm),
        deterministic: flag(given.deterministic, "deterministic")?,
        context_string: bytes(given.context_string, "context_string")?,
        input_key_material: bytes(given.input_key_material, "input_key_material")?.map(Into::into),
        internal: flag(given.internal, "internal")?,
        external_mu: flag(given.external_mu, "external_mu")?,
        random: bytes(given.random, "random")?.map(Into::into),
    })
}

/// # Safety
/// `given` is as the header says.
unsafe fn read_header(given: *const kmipkit_key_block_header) -> Read<KeyBlockHeader> {
    // SAFETY: what the caller promises; its fields are numbers and pointers.
    let given = unsafe { sized(given, "the header") }?;
    // SAFETY: as above, here and below.
    let text = |from, what: &str| needed(unsafe { read_text(from, what) }?, what);
    let one = |from, what: &str| {
        let text = text(from, what)?;
        let mut all = text.chars();
        match (all.next(), all.next()) {
            (Some(one), None) => Ok(one),
            _ => Err(format!("{what}: it is not one character")),
        }
    };
    let mode_of_use = one(given.mode_of_use, "header.mode_of_use")?;
    let mut header = KeyBlockHeader::new(text(given.usage, "header.usage")?, mode_of_use);
    header.version_number = text(given.version_number, "header.version_number")?;
    header.exportability = one(given.exportability, "header.exportability")?;
    let what = "header.optional_blocks";
    // SAFETY: as above.
    for block in unsafe { list(given.optional_blocks, given.optional_count, what) }? {
        header.optional.push(OptionalBlock {
            id: text(block.id, what)?,
            data: text(block.data, what)?,
        });
    }
    match header.is_well_formed() {
        true => Ok(header),
        false => Err("the header: a key block cannot say it".to_owned()),
    }
}

/// # Safety
/// `given` is as the header says.
unsafe fn read_facts(given: *const kmipkit_facts) -> Read<KeyFacts> {
    // SAFETY: what the caller promises; its fields are numbers and pointers.
    let given = unsafe { sized(given, "the facts") }?;
    let mut spec = KeySpec::new(
        one_of(&CLASSES, given.spec.key_class, "spec.key_class")?,
        enumerated(given.spec.algorithm),
        given.spec.length_bits,
    );
    spec.curve = enumerated(given.spec.curve);
    let mut facts = KeyFacts::new(spec, truth(given.extractable, "extractable")?);
    // SAFETY: what the caller promises, here and in the three below.
    facts.public_key = unsafe { read_bytes(given.public_key, ROOM_BYTES, "public_key") }?;
    // SAFETY: as above.
    facts.backend_id = unsafe { read_text(given.backend_id, "backend_id") }?;
    // SAFETY: as above.
    for digest in unsafe { list(given.digests, given.digest_count, "digests") }? {
        facts.digests.push(Digest {
            hashing_algorithm: needed(enumerated(digest.hashing_algorithm), "hashing_algorithm")?,
            // SAFETY: as above.
            digest_value: unsafe { read_bytes(digest.value, ROOM_BYTES, "digests") }?,
            key_format_type: enumerated(digest.key_format_type),
        });
    }
    // SAFETY: as above.
    for attribute in unsafe { list(given.kept, given.kept_count, "kept") }? {
        // SAFETY: as above.
        let ttlv = unsafe { read_bytes(attribute.ttlv, ROOM_BYTES, "kept") }?;
        let attribute = proto::Attribute {
            kmip_major: Some(attribute.kmip_major),
            kmip_minor: Some(attribute.kmip_minor),
            ttlv: ttlv.map(|ttlv| proto::Secret(ttlv.into())),
        };
        let read = attribute.read().map_err(|error| format!("kept: {error}"));
        facts.kept.push(read?);
    }
    // SAFETY: as above.
    for way in unsafe { list(given.parameters, given.parameters_count, "parameters") }? {
        // SAFETY: as above.
        facts.parameters.push(unsafe { read_parameters(way) }?);
    }
    facts.wrappable = truth(given.wrappable, "wrappable")?;
    if !given.header.is_null() {
        // SAFETY: as above.
        facts.header = Some(unsafe { read_header(given.header) }?);
    }
    // SAFETY: as above.
    let value = unsafe { read_bytes(given.check_value, ROOM_BYTES, "check_value") }?;
    if given.check_method != 0 || value.is_some() {
        let method = one_of(&CHECKS, given.check_method, "check_method")?;
        facts.check_value = Some(CheckValue::new(method, needed(value, "check_value")?));
    }
    // SAFETY: as above.
    facts.fingerprint = unsafe { read_bytes(given.fingerprint, ROOM_BYTES, "fingerprint") }?;
    Ok(facts)
}

/// # Safety
/// `given` is as the header says.
unsafe fn read_capabilities(given: *const kmipkit_capabilities) -> Read<Capabilities> {
    // SAFETY: what the caller promises; its fields are numbers and pointers.
    let given = unsafe { sized(given, "the capabilities") }?;
    if given.max_concurrent == 0 || given.max_message_bytes == 0 {
        return Err("max_concurrent and max_message_bytes are at least 1".to_owned());
    }
    let mut capabilities = Capabilities::new(
        one_of(&STORAGES, given.storage, "storage")?,
        Mask::from_bits(given.protection),
        given.max_concurrent,
        given.max_message_bytes,
    );
    capabilities.understands =
        // SAFETY: what the caller promises, here and in all below.
        unsafe { read_texts(given.understands, given.understands_count, "understands") }?;
    capabilities.labels = truth(given.labels, "labels")?;
    capabilities.listing = match given.listing {
        0 => Listing::No,
        1 => Listing::Full,
        2 => Listing::Since,
        other => return Err(format!("listing: {other} is none")),
    };
    capabilities.destroy = match given.destroy {
        0 => DestroyKind::Immediate,
        1 => DestroyKind::Scheduled,
        other => return Err(format!("destroy: {other} is none")),
    };
    // SAFETY: as above.
    let keeps = unsafe { list(given.keeps, given.keeps_count, "keeps") }?;
    capabilities.keeps = read_tags(keeps, "keeps")?;
    // SAFETY: as above.
    for one in unsafe { list(given.supports, given.supports_count, "supports") }? {
        let mut support = Support::new(one_of(&CALLS, one.call, "supports.call")?);
        if one.key_class != 0 {
            support.class = Some(one_of(&CLASSES, one.key_class, "supports.key_class")?);
        }
        support.algorithm = enumerated(one.algorithm);
        // SAFETY: as above.
        support.lengths = unsafe { list(one.lengths, one.length_count, "supports.lengths") }?;
        capabilities.supports.push(support);
    }
    // SAFETY: as above.
    for one in unsafe { list(given.loaded, given.loaded_count, "loaded") }? {
        capabilities.loaded.push(LoadedLibrary {
            // SAFETY: as above.
            path: needed(unsafe { read_text(one.path, "loaded") }?, "loaded.path")?,
            sha256: one.sha256,
        });
    }
    // SAFETY: as above.
    for one in unsafe { list(given.oaep, given.oaep_count, "oaep") }? {
        capabilities.oaep.push(Oaep {
            hash: needed(enumerated(one.hash), "oaep.hash")?,
            mask_hash: needed(enumerated(one.mask_hash), "oaep.mask_hash")?,
            p_source: truth(one.p_source, "oaep.p_source")?,
        });
    }
    // SAFETY: as above.
    for one in unsafe { list(given.limits, given.limits_count, "limits") }? {
        let call = one_of(&CALLS, one.call, "limits.call")?;
        capabilities.limits.push((call, one.bytes));
    }
    // SAFETY: as above.
    for mode in unsafe { list(given.makes_iv, given.makes_iv_count, "makes_iv") }? {
        let mode = needed(enumerated(mode), "makes_iv")?;
        capabilities.makes_iv.push(mode);
    }
    // SAFETY: as above.
    capabilities.identity = unsafe { read_text(given.identity, "identity") }?;
    let forms = |from, count, what| {
        // SAFETY: as above.
        let numbers = unsafe { list(from, count, what) }?.into_iter();
        let forms = numbers.map(|number| one_of(&WRAPS, number, what));
        forms.collect::<Read<Vec<_>>>()
    };
    capabilities.wraps = forms(given.wraps, given.wraps_count, "wraps")?;
    capabilities.unwraps = forms(given.unwraps, given.unwraps_count, "unwraps")?;
    capabilities.headers = truth(given.headers, "headers")?;
    // SAFETY: as above.
    for mac in unsafe { list(given.cipher_macs, given.cipher_macs_count, "cipher_macs") }? {
        capabilities.cipher_macs.push(CipherMac {
            algorithm: needed(enumerated(mac.algorithm), "cipher_macs.algorithm")?,
            mode: needed(enumerated(mac.mode), "cipher_macs.mode")?,
            role: enumerated(mac.role),
        });
    }
    // SAFETY: as above.
    for method in unsafe { list(given.derives, given.derives_count, "derives") }? {
        let method = one_of(&METHODS, method, "derives")?;
        capabilities.derives.push(method);
    }
    // SAFETY: as above.
    for curve in unsafe { list(given.curves, given.curves_count, "curves") }? {
        capabilities
            .curves
            .push(needed(enumerated(curve), "curves")?);
    }
    let with = (given.derives_with, given.derives_with_count);
    // SAFETY: as above.
    for one in unsafe { list(with.0, with.1, "derives_with") }? {
        capabilities.derives_with.push((
            one_of(&METHODS, one.method, "derives_with.method")?,
            one_of(&FUNCTIONS, one.function, "derives_with.function")?,
        ));
    }
    Ok(capabilities)
}

// --- A call ---------------------------------------------------------------------

/// What the library gave in a call. Each call takes from it what is its own,
/// and nothing may be left.
#[derive(Default, PartialEq)]
struct Given {
    capabilities: Option<Capabilities>,
    created: Option<Created>,
    facts: Option<KeyFacts>,
    found: Vec<Found>,
    material: Option<Material>,
    wrapped: Option<Wrapped>,
    scheduled: Option<i64>,
    valid: Option<bool>,
    data: Option<Secret<Vec<u8>>>,
    iv: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
    stream: Option<StreamRef>,
    signature: Option<Vec<u8>>,
    mac: Option<Secret<Vec<u8>>>,
    key: Option<KeyRef>,
    cursor: Option<Cursor>,
}

/// What is behind `kmipkit_call.program`.
struct Slot {
    deadline: Option<Instant>,
    /// The most data the library says it gives.
    most: usize,
    detail: Option<String>,
    given: Given,
    /// The first thing that made no sense.
    wrong: Option<String>,
}

/// Keeps something the library gave, once.
fn put<T>(place: &mut Option<T>, value: T) -> Read<()> {
    match place.replace(value) {
        None => Ok(()),
        Some(_) => Err("an answer that is given twice".to_owned()),
    }
}

/// Does something with the slot of a call.
///
/// # Safety
/// `call` is null or the one the library was given, and it has not returned.
unsafe fn with(call: *mut kmipkit_call, give: impl FnOnce(&mut Slot) -> Read<()>) {
    // SAFETY: `enter` made both, and they are in its frame. It does not touch
    // the slot while the library has the call, which is of one thread.
    let slot = unsafe {
        call.as_ref()
            .and_then(|call| call.program.cast::<Slot>().as_mut())
    };
    if let Some(slot) = slot
        && let Err(why) = give(slot)
    {
        slot.wrong.get_or_insert(why);
    }
}

// The functions of `kmipkit_call`. For all: the library calls them with the call
// it was given and before it returns, and what it gives is as the header says.
// None of them can panic, which would end the process.

unsafe extern "C" fn remaining_ms(call: *const kmipkit_call) -> u32 {
    let mut left = u32::MAX;
    // SAFETY: as every function here. The slot is only read.
    unsafe {
        with(call.cast_mut(), |slot| {
            if let Some(deadline) = slot.deadline {
                let time = deadline.saturating_duration_since(Instant::now());
                left = u32::try_from(time.as_millis()).unwrap_or(u32::MAX);
            }
            Ok(())
        });
    }
    left
}

unsafe extern "C" fn detail(call: *mut kmipkit_call, text: Text) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            if !text.is_null() {
                let text = until_zero(text, MOST_DETAIL);
                slot.detail = Some(String::from_utf8_lossy(&text).into_owned());
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn capabilities(call: *mut kmipkit_call, given: *const kmipkit_capabilities) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            put(&mut slot.given.capabilities, read_capabilities(given)?)
        });
    }
}

/// # Safety
/// `key` is as the header says.
unsafe fn read_key(key: kmipkit_bytes) -> Read<KeyRef> {
    // SAFETY: what the caller promises.
    match unsafe { read_bytes(key, KeyRef::MAX_BYTES, "the reference") }? {
        Some(key) if !key.is_empty() => Ok(KeyRef(key)),
        _ => Err("the reference: it is empty".to_owned()),
    }
}

unsafe extern "C" fn created(
    call: *mut kmipkit_call,
    key: kmipkit_bytes,
    facts: *const kmipkit_facts,
) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            let created = Created::new(read_key(key)?, read_facts(facts)?);
            put(&mut slot.given.created, created)
        });
    }
}

unsafe extern "C" fn facts(call: *mut kmipkit_call, facts: *const kmipkit_facts) {
    // SAFETY: as every function here.
    unsafe { with(call, |slot| put(&mut slot.given.facts, read_facts(facts)?)) }
}

unsafe extern "C" fn found(
    call: *mut kmipkit_call,
    key: kmipkit_bytes,
    id: Text,
    facts: *const kmipkit_facts,
) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            if slot.given.found.len() == MOST_ENTRIES {
                return Err("too many keys".to_owned());
            }
            let id = read_text(id, "id")?.map(ObjectId);
            let found = Found::new(read_key(key)?, id, read_facts(facts)?);
            slot.given.found.push(found);
            Ok(())
        });
    }
}

unsafe extern "C" fn material(call: *mut kmipkit_call, given: *const kmipkit_material) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            let given = sized(given, "the material")?;
            let bytes = read_bytes(given.bytes, slot.most, "the material")?.map(Secret::new);
            let class = one_of(&CLASSES, given.key_class, "key_class")?;
            let mut material = Material::clear(class, needed(bytes, "the material")?);
            material.form = one_of(&FORMS, given.form, "form")?;
            put(&mut slot.given.material, material)
        });
    }
}

unsafe extern "C" fn wrapped(
    call: *mut kmipkit_call,
    bytes: kmipkit_bytes,
    header: *const kmipkit_key_block_header,
) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            let bytes = read_bytes(bytes, slot.most, "the wrapped key")?;
            let mut wrapped = Wrapped::new(needed(bytes, "the wrapped key")?);
            if !header.is_null() {
                wrapped.header = Some(read_header(header)?);
            }
            put(&mut slot.given.wrapped, wrapped)
        });
    }
}

unsafe extern "C" fn scheduled(call: *mut kmipkit_call, at: i64) {
    // SAFETY: as every function here.
    unsafe { with(call, |slot| put(&mut slot.given.scheduled, at)) }
}

unsafe extern "C" fn valid(call: *mut kmipkit_call, valid: u8) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            put(&mut slot.given.valid, truth(valid, "valid")?)
        })
    }
}

unsafe extern "C" fn give_bytes(call: *mut kmipkit_call, what: u32, bytes: kmipkit_bytes) {
    // SAFETY: as every function here.
    unsafe {
        with(call, |slot| {
            let most = slot.most;
            let given = &mut slot.given;
            let read = |most, what| needed(read_bytes(bytes, most, what)?, what);
            match what {
                1 => put(&mut given.data, read(most, "the data")?.into()),
                2 => put(&mut given.iv, read(ROOM_BYTES, "the IV")?),
                3 => put(&mut given.tag, read(ROOM_BYTES, "the tag")?),
                4 => put(
                    &mut given.stream,
                    StreamRef(read(StreamRef::MAX_BYTES, "the stream")?),
                ),
                5 => put(&mut given.signature, read(ROOM_BYTES, "the signature")?),
                6 => put(&mut given.mac, read(ROOM_BYTES, "the MAC")?.into()),
                7 => put(&mut given.key, read_key(bytes)?),
                8 => put(
                    &mut given.cursor,
                    Cursor(read(Cursor::MAX_BYTES, "the cursor")?),
                ),
                _ => Err(format!("bytes: {what} is nothing that is given")),
            }
        });
    }
}

/// Calls the library with a `kmipkit_call`, which is good until `perform`
/// returns.
fn enter(
    context: Option<&Context<'_>>,
    deadline: Option<Instant>,
    most: usize,
    perform: impl FnOnce(*mut kmipkit_call) -> u32,
) -> Result<(u32, Slot), BackendError> {
    let mut kept = Vec::new();
    let mut keep = |given: &str| -> Result<Text, BackendError> {
        kept.push(text(given)?);
        // What it points at does not move when the list grows.
        Ok(point_text(kept.last()))
    };
    let client = match context.and_then(|context| context.client) {
        None => None,
        Some(client) => Some(kmipkit_client {
            size: size_of::<kmipkit_client>(),
            name: keep(&client.name)?,
            certificate_sha256: client.certificate_sha256,
            subject: keep(&client.subject)?,
            issuer: keep(&client.issuer)?,
            username: client.username.as_deref().map_or(Ok(null()), &mut keep)?,
        }),
    };
    let must = context.map_or(&[][..], |context| context.must);
    let must = must.iter().map(|feature| keep(&feature.0));
    let must: Vec<Text> = must.collect::<Result<_, _>>()?;
    let context = match context {
        None => None,
        Some(context) => Some(kmipkit_context {
            size: size_of::<kmipkit_context>(),
            request: context.request.0,
            tenant: keep(context.tenant)?,
            client: point(client.as_ref()),
            must: must.as_ptr(),
            must_count: must.len(),
        }),
    };
    let mut slot = Slot {
        deadline,
        most,
        detail: None,
        given: Given::default(),
        wrong: None,
    };
    let mut call = kmipkit_call {
        size: size_of::<kmipkit_call>(),
        program: (&raw mut slot).cast(),
        context: point(context.as_ref()),
        remaining_ms,
        detail,
        capabilities,
        created,
        facts,
        found,
        material,
        scheduled,
        valid,
        bytes: give_bytes,
        wrapped,
    };
    let status = perform(&raw mut call);
    Ok((status, slot))
}

/// The answer of a call, or its error. `changes`: it changes something in the
/// backend, so nobody knows whether it did if it makes no sense.
fn leave<T>(
    changes: bool,
    (status, slot): (u32, Slot),
    read: impl FnOnce(&mut Given) -> Option<T>,
) -> Result<T, BackendError> {
    let mut given = slot.given;
    let nonsense = |why: &str| {
        let kind = match changes {
            true => ErrorKind::OutcomeUnknown,
            false => ErrorKind::Internal,
        };
        BackendError::new(kind, format!("the library makes no sense: {why}"))
    };
    if let Some(why) = slot.wrong {
        return Err(nonsense(&why));
    }
    if status == 0 {
        let answer = read(&mut given).ok_or_else(|| nonsense("it returned OK with no answer"))?;
        return match given == Given::default() {
            true => Ok(answer),
            false => Err(nonsense("an answer that is not of this call")),
        };
    }
    let kind = of(&ERRORS, status).ok_or_else(|| nonsense(&format!("it returned {status}")))?;
    if given != Given::default() {
        return Err(nonsense("an error and an answer in one call"));
    }
    let why = slot.detail;
    let why = why.unwrap_or_else(|| "the library does not say why".to_owned());
    Err(BackendError::new(kind, why))
}

// --- The library ----------------------------------------------------------------

/// The table of a library, which was looked at.
#[derive(Clone, Copy)]
pub(crate) struct Table(kmipkit_plugin);

// SAFETY: it is a copy that nobody changes. Its functions may be called from
// any thread, as the header says, and its texts are read before it is made.
unsafe impl Send for Table {}
// SAFETY: as above.
unsafe impl Sync for Table {}

/// Loads the library at a path and reads its table.
pub(crate) fn load(path: &Path) -> Result<(Table, PluginInfo), String> {
    // Every symbol now, and not in the middle of a call; and none of them for
    // another library.
    let flags = unix::RTLD_NOW | unix::RTLD_LOCAL;
    // SAFETY: it runs what the library does when it is loaded. Whoever starts
    // this program chose the file, and nobody else can write it.
    let library = unsafe { unix::Library::open(Some(path), flags) };
    let library = library.map_err(|error| format!("it cannot be loaded: {error}"))?;
    type Entry = unsafe extern "C" fn() -> *const kmipkit_plugin;
    // SAFETY: the header declares the symbol of this name so.
    let entry = unsafe { library.get::<Entry>(b"kmipkit_plugin_entry\0") };
    let entry = entry.map_err(|_| {
        "it is not a plugin: it does not export kmipkit_plugin_entry, or not as a function of C"
    })?;
    // SAFETY: as above. It takes nothing.
    let table = unsafe { entry() };
    // Never unloaded: the table is in it, and it may have threads.
    let _ = library.into_raw();
    // SAFETY: the table is good for as long as the process lives.
    unsafe { read_table(table) }
}

/// # Safety
/// `given` is as the header says, for ever.
unsafe fn read_table(given: *const kmipkit_plugin) -> Result<(Table, PluginInfo), String> {
    // The first fields are in every version. They are read before the rest,
    // whose places are only of this one.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct First {
        size: usize,
        abi: u32,
    }
    if given.is_null() {
        return Err("kmipkit_plugin_entry gave a null pointer".to_owned());
    }
    // SAFETY: what the caller promises.
    let first = unsafe { given.cast::<First>().read_unaligned() };
    if first.abi != ABI {
        return Err(format!(
            "it is of the version {} of the ABI, and this program is of the version {ABI}: build \
             it with the header of this program, or load it with the program of its header",
            first.abi
        ));
    }
    // SAFETY: as above, and its fields are numbers, pointers and functions.
    let table = unsafe { sized(given, "the table") }?;
    let contract = |number: u32| u16::try_from(number).unwrap_or(u16::MAX);
    let contract = ContractVersion {
        major: contract(table.contract_major),
        minor: contract(table.contract_minor),
    };
    if contract > CONTRACT {
        return Err(format!(
            "it was made for the contract {contract}, and this program speaks {CONTRACT}: use a \
             newer kmipkit-plugin-c"
        ));
    }
    let required = [
        ("open", table.open.is_some()),
        ("close", table.close.is_some()),
        ("capabilities", table.capabilities.is_some()),
        ("health", table.health.is_some()),
        ("describe_key", table.describe_key.is_some()),
        ("destroy_key", table.destroy_key.is_some()),
    ];
    if let Some((name, _)) = required.iter().find(|(_, there)| !there) {
        return Err(format!("its table has no {name}, which is required"));
    }
    let read = |text, what| {
        // SAFETY: what the caller promises.
        needed(unsafe { read_text(text, what) }?, what)
    };
    let mut info = PluginInfo::new(
        read(table.name, "name")?,
        read(table.vendor, "vendor")?,
        read(table.version, "version")?,
    );
    info.contract = vec![contract];
    Ok((Table(table), info))
}

/// What the library opened. It is closed when this is dropped.
struct Opened {
    table: kmipkit_plugin,
    backend: *mut c_void,
}

// SAFETY: the pointer is of the library, which says with its table that its
// functions take it from many threads at once. `close` is called once, when
// nobody has this.
unsafe impl Send for Opened {}
// SAFETY: as above.
unsafe impl Sync for Opened {}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(close) = self.table.close {
            // SAFETY: `open` gave it, and no other call has it.
            unsafe { close(self.backend) }
        }
    }
}

/// The backend of a library.
pub(crate) struct Library {
    opened: Opened,
    capabilities: Capabilities,
}

/// Opens the backend, and asks what it can do. `file` is the library itself.
pub(crate) fn open(
    Table(table): Table,
    config: &Config,
    file: &LoadedLibrary,
) -> Result<Library, BackendError> {
    if config.settings.contains('\0') {
        let why = "the settings are not JSON: they have a zero";
        return Err(BackendError::new(ErrorKind::BadSettings, why));
    }
    // Of its size from the start: growing would leave a copy behind.
    let mut settings = Vec::with_capacity(config.settings.len() + 1);
    settings.extend_from_slice(config.settings.as_bytes());
    settings.push(0);
    let settings = Secret::new(settings);
    let understands = texts(&config.core_understands)?;
    let understands: Vec<Text> = understands.iter().map(|text| text.as_ptr()).collect();
    let given = kmipkit_config {
        size: size_of::<kmipkit_config>(),
        settings: settings.as_ptr().cast(),
        contract_major: config.core.major.into(),
        contract_minor: config.core.minor.into(),
        understands: understands.as_ptr(),
        understands_count: understands.len(),
    };
    let mut backend = null_mut();
    let function = table.open.ok_or_else(|| missing("open"))?;
    let done = enter(None, None, 0, |call| {
        // SAFETY: all three are in this frame and in that of `enter`.
        unsafe { function(&raw const given, call, &raw mut backend) }
    })?;
    // From here on it is closed, whatever else goes wrong.
    let opened = (done.0 == 0).then_some(Opened { table, backend });
    leave(false, done, |_| Some(()))?;
    let opened = opened.ok_or_else(|| missing("open"))?;

    let function = table.capabilities.ok_or_else(|| missing("capabilities"))?;
    let done = enter(None, None, 0, |call| {
        // SAFETY: the backend is open, and the call is in the frame of `enter`.
        unsafe { function(opened.backend, call) }
    })?;
    let mut capabilities = leave(false, done, |given| given.capabilities.take())?;
    capabilities.loaded.insert(0, file.clone());
    Ok(Library {
        opened,
        capabilities,
    })
}

fn missing(name: &str) -> BackendError {
    BackendError::new(
        ErrorKind::NotSupported,
        format!("the library does not have {name}"),
    )
}

impl Library {
    /// A call with a context.
    fn ask<T>(
        &self,
        changes: bool,
        ctx: &Context<'_>,
        perform: impl FnOnce(*mut c_void, *mut kmipkit_call) -> u32,
        read: impl FnOnce(&mut Given) -> Option<T>,
    ) -> Result<T, BackendError> {
        let most = self.capabilities.max_message_bytes as usize;
        let done = enter(Some(ctx), Some(ctx.deadline), most, |call| {
            perform(self.opened.backend, call)
        })?;
        leave(changes, done, read)
    }

    /// A call about a key and nothing more.
    fn on_key<T>(
        &self,
        (name, function): (&str, Option<OnKey>),
        changes: bool,
        ctx: &Context<'_>,
        (id, key): (&ObjectId, &KeyRef),
        read: impl FnOnce(&mut Given) -> Option<T>,
    ) -> Result<T, BackendError> {
        let function = function.ok_or_else(|| missing(name))?;
        let id = text(&id.0)?;
        let perform = |backend, call| {
            // SAFETY: the backend is open, and everything else outlives the
            // call: it is in this frame or was lent to it.
            unsafe { function(backend, call, id.as_ptr(), lend(&key.0)) }
        };
        self.ask(changes, ctx, perform, read)
    }

    /// The same, with a request.
    fn on_key_with<R, T>(
        &self,
        (name, function): (&str, Option<OnKeyWith<R>>),
        changes: bool,
        ctx: &Context<'_>,
        (id, key): (&ObjectId, &KeyRef),
        request: &R,
        read: impl FnOnce(&mut Given) -> Option<T>,
    ) -> Result<T, BackendError> {
        let function = function.ok_or_else(|| missing(name))?;
        let id = text(&id.0)?;
        let perform = |backend, call| {
            // SAFETY: as in `on_key`. What the request points at was lent to
            // whoever made it, for longer than this.
            unsafe { function(backend, call, id.as_ptr(), lend(&key.0), request) }
        };
        self.ask(changes, ctx, perform, read)
    }

    /// The three calls that leave a new key.
    #[allow(clippy::too_many_arguments)]
    fn new_key(
        &self,
        (name, function): (&str, Option<OnRequest<kmipkit_new_key>>),
        ctx: &Context<'_>,
        id: &ObjectId,
        given: (&KeySpec, u32, bool),
        parameters: &[CryptographicParameters],
        header: Option<&KeyBlockHeader>,
        material: Option<&Material>,
    ) -> Result<Created, BackendError> {
        let function = function.ok_or_else(|| missing(name))?;
        let id = text(&id.0)?;
        let material = match material {
            None => None,
            Some(material) => Some(kmipkit_material {
                size: size_of::<kmipkit_material>(),
                key_class: spec_for_c(&KeySpec::new(material.class, None, 0))?.key_class,
                form: match number_of(&FORMS, &material.form) {
                    0 => return Err(unsupported("a form this program does not know")),
                    form => form,
                },
                bytes: lend(&material.bytes),
            }),
        };
        let parameters = all_for_c(parameters)?;
        let parameters = each(&parameters);
        let texts = header.map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let mut request = new_key_for_c(&id, given, &parameters, material.as_ref())?;
        request.header = point(header.as_ref());
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, &raw const request) }
        };
        self.ask(true, ctx, perform, |given| given.created.take())
    }
}

/// A piece of long data answers how to go on, and the last one the result.
fn verified(given: &mut Given) -> Option<Verified> {
    match (given.valid.take(), given.stream.take()) {
        (Some(valid), None) => Some(Verified::new(valid)),
        (None, Some(stream)) => Some(Verified::more(stream)),
        _ => None,
    }
}

impl Backend for Library {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        let Some(function) = self.opened.table.health else {
            return Health::Down(missing("health").detail);
        };
        let done = enter(None, Some(deadline), 0, |call| {
            // SAFETY: as in `on_key`.
            unsafe { function(self.opened.backend, call) }
        });
        let (status, slot) = match done {
            Ok(done) => done,
            Err(error) => return Health::Down(error.detail),
        };
        let why = slot.detail;
        let why = why.unwrap_or_else(|| "the library does not say why".to_owned());
        match status {
            _ if slot.wrong.is_some() || slot.given != Given::default() => {
                Health::Down("the library makes no sense: an answer to health".to_owned())
            }
            0 => Health::Ok,
            1 => Health::Degraded(why),
            2 => Health::Down(why),
            _ => Health::Down(format!(
                "the library makes no sense: its health is {status}"
            )),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        let function = ("describe_key", self.opened.table.describe_key);
        self.on_key(function, false, ctx, (id, key), |given| given.facts.take())
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        let function = ("destroy_key", self.opened.table.destroy_key);
        self.on_key(function, true, ctx, (id, key), |given| {
            let later = given.scheduled.take();
            Some(later.map_or(Destroyed::Now, |at| Destroyed::Scheduled { at }))
        })
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let function = ("create_key", self.opened.table.create_key);
        let given = (&req.spec, req.usage.bits(), req.extractable);
        let header = req.header.as_ref();
        self.new_key(function, ctx, &req.id, given, &req.parameters, header, None)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        let function = ("import_key", self.opened.table.import_key);
        let given = (&req.spec, req.usage.bits(), req.extractable);
        let material = Some(&req.material);
        let (id, header) = (&req.id, req.header.as_ref());
        self.new_key(function, ctx, id, given, &req.parameters, header, material)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        let function = ("export_key", self.opened.table.export_key);
        self.on_key(function, false, ctx, (id, key), |given| {
            given.material.take()
        })
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let mut request = kmipkit_state_change {
            size: size_of::<kmipkit_state_change>(),
            change: 0,
            reason: 0,
            compromised_at: null(),
            message: null(),
        };
        let kept;
        match change {
            StateChange::Activate => request.change = 1,
            StateChange::Deactivate => request.change = 2,
            StateChange::Revoke {
                reason,
                compromised_at,
                message,
            } => {
                request.change = 3;
                request.reason = number(Some(*reason))?;
                request.compromised_at = point(compromised_at.as_ref());
                kept = text_if(message.as_deref())?;
                request.message = point_text(kept.as_ref());
            }
            _ => return Err(unsupported("a change of state this program does not know")),
        }
        let function = ("set_state", self.opened.table.set_state);
        self.on_key_with(function, true, ctx, (id, key), &request, |_| Some(()))
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        let write = |attribute: &Attribute| {
            proto::Attribute::new(attribute.clone())
                .map_err(|error| unsupported(&error.to_string()))
        };
        let written: Vec<_> = change.set.iter().map(write).collect::<Result<_, _>>()?;
        let lent = written.iter().map(|attribute| kmipkit_attribute {
            kmip_major: attribute.kmip_major.unwrap_or(0),
            kmip_minor: attribute.kmip_minor.unwrap_or(0),
            ttlv: lend_if(attribute.ttlv.as_ref().map(|ttlv| ttlv.0.as_ref())),
        });
        let set: Vec<_> = lent.collect();
        let remove: Vec<u32> = change.delete.iter().map(|tag| tag.value()).collect();
        let request = kmipkit_attribute_change {
            size: size_of::<kmipkit_attribute_change>(),
            set: set.as_ptr(),
            set_count: set.len(),
            remove: remove.as_ptr(),
            remove_count: remove.len(),
        };
        let function = ("set_attributes", self.opened.table.set_attributes);
        self.on_key_with(function, true, ctx, (id, key), &request, |_| Some(()))
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let parameters = parameters_for_c(req.parameters)?;
        let (step, stream) = step_for_c(&req.step);
        let request = kmipkit_crypt {
            size: size_of::<kmipkit_crypt>(),
            direction: match req.direction {
                Direction::Encrypt => 1,
                Direction::Decrypt => 2,
            },
            step,
            stream,
            parameters: &raw const parameters,
            data: lend(req.data),
            iv: lend_if(req.iv),
            aad: lend_if(req.aad),
            tag: lend_if(req.tag),
        };
        let function = ("crypt", self.opened.table.crypt);
        self.on_key_with(function, false, ctx, (id, key), &request, |given| {
            let mut crypted = Crypted::new(given.data.take()?);
            crypted.iv = given.iv.take();
            crypted.tag = given.tag.take();
            crypted.stream = given.stream.take();
            Some(crypted)
        })
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let function = ("create_key_pair", self.opened.table.create_key_pair);
        let given = (&req.spec, req.usage.bits(), req.extractable);
        let header = req.header.as_ref();
        self.new_key(function, ctx, &req.id, given, &req.parameters, header, None)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        let parameters = parameters_for_c(req.parameters)?;
        let request = sign_for_c(&req.step, &parameters, req.input, None, None)?;
        let function = ("sign", self.opened.table.sign);
        self.on_key_with(function, false, ctx, (id, key), &request, |given| {
            match (given.signature.take(), given.stream.take()) {
                (Some(signature), None) => Some(Signed::new(signature)),
                (None, Some(stream)) => Some(Signed::more(stream)),
                _ => None,
            }
        })
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        let function = self.opened.table.verify.ok_or_else(|| missing("verify"))?;
        let parameters = parameters_for_c(req.parameters)?;
        let public = Some(req.public_key);
        let request = sign_for_c(&req.step, &parameters, req.input, public, req.signature)?;
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, &raw const request) }
        };
        self.ask(false, ctx, perform, verified)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        let parameters = parameters_for_c(req.parameters)?;
        let request = mac_for_c(&req.step, &parameters, req.data, None);
        let function = ("mac", self.opened.table.mac);
        self.on_key_with(function, false, ctx, (id, key), &request, |given| {
            match (given.mac.take(), given.stream.take()) {
                (Some(mac), None) => Some(Maced::new(mac)),
                (None, Some(stream)) => Some(Maced::more(stream)),
                _ => None,
            }
        })
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        let parameters = parameters_for_c(req.parameters)?;
        let request = mac_for_c(&req.step, &parameters, req.data, req.mac);
        let function = ("verify_mac", self.opened.table.verify_mac);
        self.on_key_with(function, false, ctx, (id, key), &request, verified)
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        let function = self.opened.table.encapsulate;
        let function = function.ok_or_else(|| missing("encapsulate"))?;
        let (id, secret) = (text(&req.secret.id.0)?, &req.secret);
        let given = (&secret.spec, secret.usage.bits(), secret.extractable);
        let ways = all_for_c(&secret.parameters)?;
        let ways = each(&ways);
        let texts = secret.header.as_ref().map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let mut secret = new_key_for_c(&id, given, &ways, None)?;
        secret.header = point(header.as_ref());
        let parameters = parameters_for_c(req.parameters)?;
        let request = kem_for_c(&secret, &parameters, Some(req.public_key), None);
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, &raw const request) }
        };
        self.ask(true, ctx, perform, |given| {
            let data = given.data.take()?;
            Some(Encapsulated::new(given.created.take()?, data.to_vec()))
        })
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        let (own, secret) = (text(&req.secret.id.0)?, &req.secret);
        let given = (&secret.spec, secret.usage.bits(), secret.extractable);
        let ways = all_for_c(&secret.parameters)?;
        let ways = each(&ways);
        let texts = secret.header.as_ref().map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let mut secret = new_key_for_c(&own, given, &ways, None)?;
        secret.header = point(header.as_ref());
        let parameters = parameters_for_c(req.parameters)?;
        let request = kem_for_c(&secret, &parameters, None, Some(req.data));
        let function = ("decapsulate", self.opened.table.decapsulate);
        self.on_key_with(function, true, ctx, (id, key), &request, |given| {
            given.created.take()
        })
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        let method = match number_of(&METHODS, &req.method) {
            0 => return Err(unsupported("a method this program does not know")),
            method => method,
        };
        let (own, new) = (text(&req.new.id.0)?, &req.new);
        let given = (&new.spec, new.usage.bits(), new.extractable);
        let ways = all_for_c(&new.parameters)?;
        let ways = each(&ways);
        let texts = new.header.as_ref().map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let mut new = new_key_for_c(&own, given, &ways, None)?;
        new.header = point(header.as_ref());
        let parameters = parameters_for_c(req.parameters)?;
        let request = kmipkit_derivation {
            size: size_of::<kmipkit_derivation>(),
            method,
            new_key: &raw const new,
            parameters: &raw const parameters,
            data: lend(req.data),
            iv: lend_if(req.iv),
            salt: lend_if(req.salt),
            iterations: req.iterations,
            public_key: lend_if(req.public_key),
        };
        let function = ("derive_key", self.opened.table.derive_key);
        self.on_key_with(function, true, ctx, (id, key), &request, |given| {
            given.created.take()
        })
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        let function = self.opened.table.join_key;
        let function = function.ok_or_else(|| missing("join_key"))?;
        let (own, new) = (text(&req.new.id.0)?, &req.new);
        let given = (&new.spec, new.usage.bits(), new.extractable);
        let ways = all_for_c(&new.parameters)?;
        let ways = each(&ways);
        let texts = new.header.as_ref().map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let mut new = new_key_for_c(&own, given, &ways, None)?;
        new.header = point(header.as_ref());
        let ids = req.parts.iter().map(|part| text(&part.id.0));
        let ids = ids.collect::<Result<Vec<_>, _>>()?;
        let parts = ids.iter().zip(&req.parts);
        let parts: Vec<_> = parts
            .map(|(id, part)| kmipkit_key_part {
                id: id.as_ptr(),
                key: lend(&part.key.0),
            })
            .collect();
        let request = kmipkit_joining {
            size: size_of::<kmipkit_joining>(),
            new_key: &raw const new,
            parts: parts.as_ptr(),
            parts_count: parts.len(),
        };
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, &raw const request) }
        };
        self.ask(true, ctx, perform, |given| given.created.take())
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        let form = form_for_c(req.with.form())?;
        let (wrapping, public_key, parameters) = match &req.with {
            WrapWith::KeyBlock { id, key } | WrapWith::Pkcs8 { id, key } => {
                (Some((text(&id.0)?, key)), None, None)
            }
            WrapWith::Rsa {
                public_key,
                parameters,
            } => (None, Some(&public_key[..]), Some(parameters)),
            _ => (None, None, None),
        };
        let parameters = parameters.map(parameters_for_c).transpose()?;
        let wrapping = wrapping.as_ref().map(|(id, key)| (id, *key));
        let mut request = wrapping_for_c(form, wrapping, parameters.as_ref());
        request.public_key = lend_if(public_key);
        let mode = req.mode_of_use.map(|mode| text(&mode.to_string()));
        let mode = mode.transpose()?;
        request.mode_of_use = point_text(mode.as_ref());
        let function = ("wrap_key", self.opened.table.wrap_key);
        self.on_key_with(function, false, ctx, (id, key), &request, |given| {
            given.wrapped.take()
        })
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        let function = self.opened.table.unwrap_key;
        let function = function.ok_or_else(|| missing("unwrap_key"))?;
        let form = form_for_c(req.with.form())?;
        let (wrapping, parameters) = match &req.with {
            UnwrapWith::KeyBlock { id, key } | UnwrapWith::Pkcs8 { id, key } => {
                (Some((text(&id.0)?, key)), None)
            }
            UnwrapWith::Rsa {
                id,
                key,
                parameters,
            } => (Some((text(&id.0)?, key)), Some(parameters)),
            _ => (None, None),
        };
        let parameters = parameters.map(parameters_for_c).transpose()?;

        let id = text(&req.id.0)?;
        // What the client did not say is zero, but for the class.
        let nothing = KeySpec::new(req.class, None, 0);
        let spec = req.spec.as_ref().unwrap_or(&nothing);
        let ways = all_for_c(&req.parameters)?;
        let ways = each(&ways);
        let texts = req.header.as_ref().map(HeaderTexts::new).transpose()?;
        let blocks = texts.as_ref().map(HeaderTexts::blocks).unwrap_or_default();
        let header = texts.as_ref().map(|texts| texts.for_c(&blocks));
        let given = (spec, req.usage.bits(), req.extractable);
        let mut new_key = new_key_for_c(&id, given, &ways, None)?;
        new_key.header = point(header.as_ref());

        let wrapping = wrapping.as_ref().map(|(id, key)| (id, *key));
        let mut request = wrapping_for_c(form, wrapping, parameters.as_ref());
        (request.wrapped, request.new_key) = (lend(&req.wrapped), &raw const new_key);
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, &raw const request) }
        };
        self.ask(true, ctx, perform, |given| given.created.take())
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let function = self.opened.table.random.ok_or_else(|| missing("random"))?;
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, bytes) }
        };
        self.ask(false, ctx, perform, |given| given.data.take())
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let function = self.opened.table.list_keys;
        let function = function.ok_or_else(|| missing("list_keys"))?;
        let after = lend_if(after.map(|after| &after.0[..]));
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, after, limit) }
        };
        self.ask(false, ctx, perform, |given| {
            let keys = std::mem::take(&mut given.found);
            Some(KeyPage::new(keys, given.cursor.take()))
        })
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let function = self.opened.table.find_key;
        let function = function.ok_or_else(|| missing("find_key"))?;
        let id = text(&id.0)?;
        let perform = |backend, call| {
            // SAFETY: as in `on_key`.
            unsafe { function(backend, call, id.as_ptr()) }
        };
        self.ask(false, ctx, perform, |given| {
            Some(std::mem::take(&mut given.found))
        })
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        let function = ("refresh_ref", self.opened.table.refresh_ref);
        self.on_key(function, false, ctx, (id, key), |given| {
            Some(given.key.take())
        })
    }
}

/// Each points into its own of `parameters`.
fn all_for_c(
    parameters: &[CryptographicParameters],
) -> Result<Vec<kmipkit_parameters>, BackendError> {
    parameters.iter().map(parameters_for_c).collect()
}

/// Where each is, and not one after the other: a library with an older header
/// does not know how far the next one is.
fn each<T>(values: &[T]) -> Vec<*const T> {
    values.iter().map(ptr::from_ref).collect()
}

/// It points at the identifier, the parameters and the material.
fn new_key_for_c(
    id: &CString,
    (spec, usage, extractable): (&KeySpec, u32, bool),
    parameters: &[*const kmipkit_parameters],
    material: Option<&kmipkit_material>,
) -> Result<kmipkit_new_key, BackendError> {
    Ok(kmipkit_new_key {
        size: size_of::<kmipkit_new_key>(),
        id: id.as_ptr(),
        spec: spec_for_c(spec)?,
        usage,
        extractable,
        material: point(material),
        parameters: parameters.as_ptr(),
        parameters_count: parameters.len(),
        header: null(),
    })
}

fn kem_for_c(
    secret: &kmipkit_new_key,
    parameters: &kmipkit_parameters,
    public_key: Option<&[u8]>,
    data: Option<&[u8]>,
) -> kmipkit_kem {
    kmipkit_kem {
        size: size_of::<kmipkit_kem>(),
        secret,
        parameters,
        public_key: lend_if(public_key),
        data: lend_if(data),
    }
}

fn form_for_c(form: WrapForm) -> Result<u32, BackendError> {
    match number_of(&WRAPS, &form) {
        0 => Err(unsupported("a form this program does not know")),
        form => Ok(form),
    }
}

/// It points at the key that wraps and at the parameters.
fn wrapping_for_c(
    form: u32,
    wrapping: Option<(&CString, &KeyRef)>,
    parameters: Option<&kmipkit_parameters>,
) -> kmipkit_wrapping {
    kmipkit_wrapping {
        size: size_of::<kmipkit_wrapping>(),
        form,
        wrapping_id: point_text(wrapping.map(|(id, _)| id)),
        wrapping_key: lend_if(wrapping.map(|(_, key)| &key.0[..])),
        public_key: lend_if(None),
        parameters: point(parameters),
        wrapped: lend_if(None),
        new_key: null(),
        mode_of_use: null(),
    }
}

fn sign_for_c(
    step: &Step,
    parameters: &kmipkit_parameters,
    input: ToSign<'_>,
    public_key: Option<&[u8]>,
    signature: Option<&[u8]>,
) -> Result<kmipkit_sign, BackendError> {
    let is_digest = match input {
        ToSign::Data(_) => false,
        ToSign::Digest(_) => true,
        _ => {
            let why = "the header of C has no such kind of input";
            return Err(BackendError::new(ErrorKind::UnsupportedParameters, why));
        }
    };
    let (step, stream) = step_for_c(step);
    Ok(kmipkit_sign {
        size: size_of::<kmipkit_sign>(),
        step,
        stream,
        parameters,
        data: lend(input.bytes()),
        is_digest,
        public_key: lend_if(public_key),
        signature: lend_if(signature),
    })
}

fn mac_for_c(
    step: &Step,
    parameters: &kmipkit_parameters,
    data: &[u8],
    mac: Option<&[u8]>,
) -> kmipkit_mac {
    let (step, stream) = step_for_c(step);
    kmipkit_mac {
        size: size_of::<kmipkit_mac>(),
        step,
        stream,
        parameters,
        data: lend(data),
        mac: lend_if(mac),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::*;

    /// `NotSupported`, as the header writes it.
    fn shouted(name: impl std::fmt::Debug) -> String {
        let mut out = String::new();
        for c in format!("{name:?}").chars() {
            if c.is_ascii_uppercase() && !out.is_empty() {
                out.push('_');
            }
            out.push(c.to_ascii_uppercase());
        }
        out
    }

    fn numbers<T: std::fmt::Debug>(prefix: &str, table: &[T]) -> Vec<String> {
        let one = |(at, value)| format!("KMIPKIT_{prefix}_{} == {}", shouted(value), at + 1);
        table.iter().enumerate().map(one).collect()
    }

    /// The compiler of C reads the header and says whether each structure has
    /// every field in the place and of the size it has here, and each value its
    /// number.
    #[test]
    fn the_header_is_what_is_here() {
        let mut lines = layout();
        lines.extend(numbers("ERROR", &ERRORS));
        lines.extend(numbers("CLASS", &CLASSES));
        lines.extend(numbers("FORM", &FORMS));
        lines.extend(numbers("STORAGE", &STORAGES));
        lines.extend(numbers("CALL", &CALLS));
        lines.extend(numbers("WRAP", &WRAPS));
        lines.extend(numbers("CHECK", &CHECKS));
        lines.extend(numbers("DERIVE", &METHODS));
        lines.push(format!("KMIPKIT_PLUGIN_ABI == {ABI}"));
        lines.push(format!("KMIPKIT_CONTRACT_MAJOR == {}", CONTRACT.major));
        lines.push(format!("KMIPKIT_CONTRACT_MINOR == {}", CONTRACT.minor));
        assert!(lines.len() > 300, "{}", lines.len());
        let mut source = "#include \"kmipkit_plugin.h\"\n".to_owned();
        for line in lines {
            source.push_str(&format!("_Static_assert({line}, \"\");\n"));
        }
        let mut compiler = Command::new("cc")
            .args(["-std=c11", "-fsyntax-only", "-x", "c", "-I"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/include"))
            .arg("-")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = compiler.stdin.take().unwrap();
        input.write_all(source.as_bytes()).unwrap();
        drop(input);
        assert!(compiler.wait().unwrap().success());
    }
}
