//! What an error of the PKCS#11 library is in the contract.

use std::cell::Cell;

use cryptoki::context::Function;
use cryptoki::error::{Error, RvError};
use kmipkit_plugin::{BackendError, ErrorKind};

pub(crate) fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

pub(crate) fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

pub(crate) fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

/// Whether a function begins an operation with a key and a mechanism: it is
/// the one that says no to both.
fn begins(function: Function) -> bool {
    matches!(
        function,
        Function::EncryptInit | Function::DecryptInit | Function::SignInit | Function::VerifyInit
    )
}

thread_local! {
    /// Why the call of this thread wants the library started again, once it
    /// has left it (`token::Turn`). It is here because every code of the
    /// library comes through here, whatever the call was doing.
    pub(crate) static START_AGAIN: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// `CKR_AEAD_DECRYPT_FAILED` of PKCS#11 3.0, which the crate has no name for.
const AEAD_DECRYPT_FAILED: u64 = 0x42;

/// The table.
///
/// `changes`: the function that failed changes the token. Every kind but
/// `OutcomeUnknown` promises that it changed nothing, and nobody looks for a
/// key then. So in one of those, a code keeps that promise only if it says no
/// to what was asked. One that says that the device failed, or that the
/// library, the token or the session is not there, is an outcome nobody knows
/// (decision 0091).
fn failure(failed: &Error, changes: bool) -> BackendError {
    use RvError as R;
    if matches!(failed, Error::NullFunctionPointer) {
        // Nothing was called.
        return unsupported("the library of the token does not have this function");
    }
    let Error::Pkcs11(reason, function) = failed else {
        // An answer the crate could not read: the function had its effect.
        let kind = match changes {
            true => ErrorKind::OutcomeUnknown,
            false => ErrorKind::Internal,
        };
        return error(kind, failed.to_string());
    };
    if matches!(reason, R::CryptokiNotInitialized) {
        START_AGAIN.set(Some("it says that it is not initialized"));
    }
    let kind = match reason {
        R::DeviceMemory => ErrorKind::NoSpace,
        R::ActionProhibited
        | R::AttributeReadOnly
        | R::KeyFunctionNotPermitted
        | R::TokenWriteProtected
        | R::SessionReadOnly => ErrorKind::Denied,
        R::AttributeSensitive | R::KeyUnextractable => ErrorKind::NotExtractable,
        R::MechanismInvalid
        | R::KeySizeRange
        | R::KeyTypeInconsistent
        | R::CurveNotSupported
        | R::DomainParamsInvalid
        | R::FunctionNotSupported
        | R::AttributeTypeInvalid
        | R::TemplateIncomplete
        | R::TemplateInconsistent => ErrorKind::UnsupportedParameters,
        // The plugin checked the parameters before: what a token refuses in
        // them is what it does not do.
        R::MechanismParamInvalid | R::ArgumentsBad if begins(*function) => {
            ErrorKind::UnsupportedParameters
        }
        R::MechanismParamInvalid
        | R::DataLenRange
        | R::DataInvalid
        | R::AttributeValueInvalid
        | R::ArgumentsBad => ErrorKind::BadParameters,
        R::EncryptedDataInvalid | R::EncryptedDataLenRange => ErrorKind::CryptoFailure,
        // The function did nothing: it had no key to do it with, nobody was
        // logged in, or it is the one that opens a session.
        //
        // The handle of a key is looked for in every call, just before it
        // is used. One that is not good a moment later says that the key
        // was destroyed meanwhile, or that the login ended, and with it
        // "any of the application's handles to private objects" (5.6.8,
        // C_Logout). The token does not say which, so it is not "the key is
        // gone": the next call looks for it again, and that says it.
        R::ObjectHandleInvalid | R::KeyHandleInvalid | R::UserNotLoggedIn | R::SessionCount => {
            ErrorKind::Unavailable
        }
        R::OperationActive | R::RandomNoRng => ErrorKind::Internal,
        // Any other, one of a vendor among them. Also those that PKCS#11 has
        // for "the time that the function was invoked": a library "may not be
        // able to make a distinction between a token being removed before a
        // function invocation and a token being removed during" it (2.40,
        // section 5.1.8).
        _ if changes => ErrorKind::OutcomeUnknown,
        R::CryptokiNotInitialized
        | R::SessionHandleInvalid
        | R::SessionClosed
        | R::TokenNotPresent
        | R::TokenNotRecognized
        | R::SlotIdInvalid
        | R::DeviceError
        | R::DeviceRemoved
        | R::HostMemory => ErrorKind::Unavailable,
        _ => ErrorKind::Internal,
    };
    // The names of PKCS#11, not the paragraph the crate has for each.
    error(kind, format!("C_{function:?} answered CKR {reason:?}"))
}

/// The failure of a function that changes nothing.
pub(crate) fn read(failed: Error) -> BackendError {
    failure(&failed, false)
}

/// The failure of a function that changes the token.
pub(crate) fn change(failed: Error) -> BackendError {
    failure(&failed, true)
}

/// The failure of a function that encrypts or decrypts. A client learns one
/// thing of data that does not decrypt, and it is the same for a tag, a
/// padding and a length.
///
/// `CKR_FUNCTION_FAILED` is not one of the data: a token that is busy says it
/// too, and a client would believe that its data is damaged.
pub(crate) fn crypting(failed: Error) -> BackendError {
    use RvError as R;
    match failed {
        // INTEROP 2026-12-22, SoftHSM 2.6.1.
        // Change:   CKR_GENERAL_ERROR of C_Decrypt and C_DecryptFinal is a
        //           failure of the cryptography.
        // Reason:   it answers that to a GCM tag that does not verify.
        // Standard: PKCS#11 2.40 has CKR_ENCRYPTED_DATA_INVALID for it.
        //           C_DecryptInit took the key and the mechanism before, so
        //           what is left to be wrong is the data.
        Error::Pkcs11(
            R::GeneralError,
            Function::Decrypt | Function::DecryptUpdate | Function::DecryptFinal,
        )
        | Error::Pkcs11(
            R::DataLenRange
            | R::DataInvalid
            | R::EncryptedDataInvalid
            | R::EncryptedDataLenRange
            | R::UnknownErrorCode(AEAD_DECRYPT_FAILED),
            _,
        )
        // INTEROP 2026-12-26, no token in particular.
        // Change:   CKR_SIGNATURE_INVALID of a function that decrypts is a
        //           failure of the cryptography.
        // Reason:   a token may say that of a GCM tag that does not verify.
        // Standard: PKCS#11 2.40 has it for C_Verify, and
        //           CKR_ENCRYPTED_DATA_INVALID for this.
        | Error::Pkcs11(
            R::SignatureInvalid | R::SignatureLenRange,
            Function::Decrypt | Function::DecryptUpdate | Function::DecryptFinal,
        ) => undecrypted(),
        other => read(other),
    }
}

fn undecrypted() -> BackendError {
    error(
        ErrorKind::CryptoFailure,
        "the token did not take the data: its tag, its padding or its length",
    )
}

/// The failure of a decryption with a private key.
///
/// Who can tell one bad ciphertext from another finds out the plaintext of a
/// good one (RFC 8017, section 7.1.2, step 3). A token may give each its own
/// code, so whatever `C_Decrypt` says of the call is one answer, also what a
/// busy token says. What is of the device, the session or the key keeps its
/// name: no ciphertext causes it.
pub(crate) fn decrypting_rsa(failed: Error) -> BackendError {
    use ErrorKind::{Denied, Unavailable};
    let of_the_call = matches!(failed, Error::Pkcs11(_, Function::Decrypt));
    log::debug!("a private key did not decrypt: {failed:?}");
    let told = crypting(failed);
    match of_the_call && !matches!(told.kind, Denied | Unavailable) {
        true => undecrypted(),
        false => told,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(reason: RvError) -> Error {
        Error::Pkcs11(reason, Function::GenerateKey)
    }

    #[test]
    fn each_error_of_the_library_has_its_kind() {
        use ErrorKind as K;
        use RvError as R;
        for (reason, kind) in [
            (R::DeviceMemory, K::NoSpace),
            (R::ActionProhibited, K::Denied),
            (R::AttributeReadOnly, K::Denied),
            (R::KeyFunctionNotPermitted, K::Denied),
            (R::AttributeSensitive, K::NotExtractable),
            (R::MechanismInvalid, K::UnsupportedParameters),
            (R::TemplateInconsistent, K::UnsupportedParameters),
            (R::MechanismParamInvalid, K::BadParameters),
            (R::EncryptedDataInvalid, K::CryptoFailure),
            (R::ObjectHandleInvalid, K::Unavailable),
            (R::KeyHandleInvalid, K::Unavailable),
            (R::UserNotLoggedIn, K::Unavailable),
            (R::SessionCount, K::Unavailable),
        ] {
            assert_eq!(read(refused(reason)).kind, kind, "{reason:?}");
            assert_eq!(change(refused(reason)).kind, kind, "{reason:?}");
        }
    }

    #[test]
    fn a_failure_during_a_change_is_an_outcome_nobody_knows() {
        use RvError as R;
        for reason in [
            R::GeneralError,
            R::FunctionFailed,
            R::FunctionCanceled,
            R::VendorDefined(0x8000_0001),
        ] {
            let changing = change(refused(reason));
            assert_eq!(changing.kind, ErrorKind::OutcomeUnknown, "{reason:?}");
            let reading = read(refused(reason));
            assert_eq!(reading.kind, ErrorKind::Internal, "{reason:?}");
        }
        // The library, the token or the session is not there: a library may
        // not know whether it went before the function or during it.
        for reason in [
            R::DeviceError,
            R::DeviceRemoved,
            R::HostMemory,
            R::SessionClosed,
            R::SessionHandleInvalid,
            R::TokenNotPresent,
            R::TokenNotRecognized,
            R::SlotIdInvalid,
            R::CryptokiNotInitialized,
        ] {
            let changing = change(refused(reason));
            assert_eq!(changing.kind, ErrorKind::OutcomeUnknown, "{reason:?}");
            let reading = read(refused(reason));
            assert_eq!(reading.kind, ErrorKind::Unavailable, "{reason:?}");
        }
        assert_eq!(change(Error::InvalidValue).kind, ErrorKind::OutcomeUnknown);
        // A function that is not there did nothing.
        let none = change(Error::NullFunctionPointer);
        assert_eq!(none.kind, ErrorKind::UnsupportedParameters);
        let closed = read(refused(R::SessionClosed));
        assert_eq!(closed.kind, ErrorKind::Unavailable);
        assert_eq!(closed.detail, "C_GenerateKey answered CKR SessionClosed");
    }

    /// The one code that says that `C_Initialize` is missing, whatever the
    /// call was doing.
    #[test]
    fn only_a_library_that_is_not_initialized_is_started_again_at_once() {
        use RvError as R;
        for as_ in [read, change, crypting, decrypting_rsa] {
            as_(refused(R::CryptokiNotInitialized));
            assert!(START_AGAIN.take().is_some());
            for other in [R::GeneralError, R::DeviceRemoved, R::TokenNotPresent] {
                as_(refused(other));
                assert_eq!(START_AGAIN.take(), None, "{other:?}");
            }
        }
    }

    #[test]
    fn data_that_does_not_decrypt_is_one_failure_whatever_was_wrong() {
        let of = |reason, function| crypting(Error::Pkcs11(reason, function));
        let tag = of(RvError::GeneralError, Function::Decrypt);
        assert_eq!(tag.kind, ErrorKind::CryptoFailure);
        for other in [
            of(RvError::EncryptedDataInvalid, Function::DecryptFinal),
            of(RvError::EncryptedDataLenRange, Function::Decrypt),
            of(RvError::DataLenRange, Function::EncryptFinal),
            of(RvError::SignatureInvalid, Function::Decrypt),
            of(RvError::SignatureInvalid, Function::DecryptFinal),
            // CKR_AEAD_DECRYPT_FAILED, as `pkcs11.h` of PKCS#11 3.0 has it.
            of(RvError::UnknownErrorCode(0x42), Function::DecryptFinal),
        ] {
            assert_eq!(other, tag);
        }
        // What is not of the data keeps its name.
        let no_use = of(RvError::KeyFunctionNotPermitted, Function::DecryptInit);
        assert_eq!(no_use.kind, ErrorKind::Denied);
        let hash = of(RvError::ArgumentsBad, Function::DecryptInit);
        assert_eq!(hash.kind, ErrorKind::UnsupportedParameters);
        let gone = of(RvError::DeviceRemoved, Function::Decrypt);
        assert_eq!(gone.kind, ErrorKind::Unavailable);
        let begins = of(RvError::GeneralError, Function::DecryptInit);
        assert_eq!(begins.kind, ErrorKind::Internal);
        // A token that is busy, which is not damaged data.
        let busy = of(RvError::FunctionFailed, Function::Decrypt);
        assert_eq!(busy.kind, ErrorKind::Internal);
        // 0x35 is no error of PKCS#11.
        let unknown = of(RvError::UnknownErrorCode(0x35), Function::Decrypt);
        assert_eq!(unknown.kind, ErrorKind::Internal);
    }

    #[test]
    fn a_private_key_says_one_thing_of_every_bad_ciphertext() {
        use RvError as R;
        let of = |reason, function| decrypting_rsa(Error::Pkcs11(reason, function));
        let one = of(R::EncryptedDataInvalid, Function::Decrypt);
        assert_eq!(one.kind, ErrorKind::CryptoFailure);
        for reason in [
            R::EncryptedDataLenRange,
            R::GeneralError,
            R::FunctionFailed,
            R::ArgumentsBad,
            R::DataInvalid,
            R::UnknownErrorCode(0x35),
        ] {
            assert_eq!(of(reason, Function::Decrypt), one, "{reason:?}");
        }
        let gone = of(R::DeviceRemoved, Function::Decrypt);
        assert_eq!(gone.kind, ErrorKind::Unavailable);
        let hash = of(R::MechanismParamInvalid, Function::DecryptInit);
        assert_eq!(hash.kind, ErrorKind::UnsupportedParameters);
    }
}
