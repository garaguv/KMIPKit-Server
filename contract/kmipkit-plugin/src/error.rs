//! How a backend says no.

use std::fmt;

use kmipkit::spec::ResultReason;

/// The error of every call of a [`Backend`](crate::Backend).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError {
    /// What went wrong. It decides what the KMIP client receives.
    pub kind: ErrorKind,
    /// The detail, for the log of the server. The client never sees it, but
    /// people do: put no secret in it.
    pub detail: String,
}

impl BackendError {
    /// An error of this kind.
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
        BackendError {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for BackendError {}

/// What went wrong in a backend.
///
/// **Every kind but [`OutcomeUnknown`](ErrorKind::OutcomeUnknown) promises
/// that the backend changed nothing.** The server relies on it: after any
/// other error it does not look for a key to undo. A backend that cannot
/// promise it (the connection was cut half way, the deadline passed while
/// it waited) answers `OutcomeUnknown`.
///
/// [`result_reason`](ErrorKind::result_reason) gives what the KMIP client
/// receives for each kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The backend does not have this call. It is what every optional call
    /// answers until a plugin writes it.
    NotSupported,
    /// The call needs a [`Feature`](crate::Feature) the backend does not
    /// know.
    MustUnderstand,
    /// The backend has the call, but not for this algorithm, size, mode or
    /// other parameter.
    UnsupportedParameters,
    /// The parameters contradict each other or the key: an IV of the wrong
    /// length, material that is not what its class says.
    BadParameters,
    /// A rule of the backend itself forbids it. It is also the answer of a
    /// backend that has one error for a key that is not there and for one that
    /// may not be seen: it does not say that the key is gone.
    Denied,
    /// The state the key has in the backend does not allow it: it is not
    /// active, or somebody stopped it there.
    WrongState,
    /// The backend never gives the material of this key.
    NotExtractable,
    /// The backend has no key for this reference: **a promise that the key is
    /// gone**, and the server writes it down. A backend that cannot be reached, or
    /// that does not say, answers another kind.
    KeyNotFound,
    /// The backend already has a key with this label: the creation was a
    /// repeat, and created nothing.
    AlreadyExists,
    /// The backend has no room: for one more key, for a message this large, or
    /// for this call now, because it is busy or is asked more often than it
    /// takes. The client is told that a limit was reached, and may try again.
    NoSpace,
    /// The backend cannot be reached, **and did nothing**.
    Unavailable,
    /// Nobody knows whether the backend did it. The server keeps the
    /// operation open and looks for the key later.
    OutcomeUnknown,
    /// The cryptographic operation itself failed: a tag that does not
    /// verify, a padding that is wrong.
    CryptoFailure,
    /// The settings of the plugin are wrong, or the backend refuses what
    /// they say: a text that is not the settings, a file that is not there,
    /// a PIN the device does not take. Only
    /// [`open`](crate::Plugin::open) answers it. The administrator must
    /// change the configuration: the server does not start, and does not
    /// try again by itself, because a wrong PIN tried again locks a token.
    BadSettings,
    /// Anything else, a defect of the plugin included.
    Internal,
}

impl ErrorKind {
    /// The KMIP *Result Reason* a client receives for this kind.
    ///
    /// `creating` says whether the client asked to create or register an
    /// object: only then are [`Unavailable`](ErrorKind::Unavailable) and
    /// [`OutcomeUnknown`](ErrorKind::OutcomeUnknown) *Protection Storage
    /// Unavailable*; in any other operation they are *General Failure*.
    ///
    /// `None` for the two kinds that never reach a client:
    /// [`AlreadyExists`](ErrorKind::AlreadyExists), which the server treats
    /// as a repeat, and [`BadSettings`](ErrorKind::BadSettings), with which
    /// the server does not start.
    ///
    /// ```
    /// use kmipkit_plugin::ErrorKind;
    /// use kmipkit_plugin::kmipkit::spec::ResultReason;
    ///
    /// assert_eq!(ErrorKind::Denied.result_reason(false), Some(ResultReason::PermissionDenied));
    /// assert_eq!(ErrorKind::AlreadyExists.result_reason(true), None);
    /// ```
    pub fn result_reason(self, creating: bool) -> Option<ResultReason> {
        Some(match self {
            ErrorKind::NotSupported => ResultReason::OperationNotSupported,
            ErrorKind::MustUnderstand => ResultReason::FeatureNotSupported,
            ErrorKind::UnsupportedParameters => ResultReason::UnsupportedCryptographicParameters,
            ErrorKind::BadParameters => ResultReason::BadCryptographicParameters,
            ErrorKind::Denied => ResultReason::PermissionDenied,
            ErrorKind::WrongState => ResultReason::WrongKeyLifecycleState,
            ErrorKind::NotExtractable => ResultReason::NotExtractable,
            ErrorKind::KeyNotFound => ResultReason::KeyValueNotPresent,
            ErrorKind::AlreadyExists | ErrorKind::BadSettings => return None,
            ErrorKind::NoSpace => ResultReason::ServerLimitExceeded,
            ErrorKind::Unavailable | ErrorKind::OutcomeUnknown if creating => {
                ResultReason::ProtectionStorageUnavailable
            }
            ErrorKind::Unavailable | ErrorKind::OutcomeUnknown => ResultReason::GeneralFailure,
            ErrorKind::CryptoFailure => ResultReason::CryptographicFailure,
            ErrorKind::Internal => ResultReason::GeneralFailure,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of the design, row by row.
    #[test]
    fn each_kind_gives_the_result_reason_of_the_table() {
        use ErrorKind as K;
        use ResultReason as R;
        let table = [
            (
                K::NotSupported,
                R::OperationNotSupported,
                R::OperationNotSupported,
            ),
            (
                K::MustUnderstand,
                R::FeatureNotSupported,
                R::FeatureNotSupported,
            ),
            (
                K::UnsupportedParameters,
                R::UnsupportedCryptographicParameters,
                R::UnsupportedCryptographicParameters,
            ),
            (
                K::BadParameters,
                R::BadCryptographicParameters,
                R::BadCryptographicParameters,
            ),
            (K::Denied, R::PermissionDenied, R::PermissionDenied),
            (
                K::WrongState,
                R::WrongKeyLifecycleState,
                R::WrongKeyLifecycleState,
            ),
            (K::NotExtractable, R::NotExtractable, R::NotExtractable),
            (K::KeyNotFound, R::KeyValueNotPresent, R::KeyValueNotPresent),
            (K::NoSpace, R::ServerLimitExceeded, R::ServerLimitExceeded),
            (
                K::Unavailable,
                R::ProtectionStorageUnavailable,
                R::GeneralFailure,
            ),
            (
                K::OutcomeUnknown,
                R::ProtectionStorageUnavailable,
                R::GeneralFailure,
            ),
            (
                K::CryptoFailure,
                R::CryptographicFailure,
                R::CryptographicFailure,
            ),
            (K::Internal, R::GeneralFailure, R::GeneralFailure),
        ];
        for (kind, creating, otherwise) in table {
            assert_eq!(kind.result_reason(true), Some(creating), "{kind:?}");
            assert_eq!(kind.result_reason(false), Some(otherwise), "{kind:?}");
        }
        for kind in [K::AlreadyExists, K::BadSettings] {
            assert_eq!(kind.result_reason(true), None);
            assert_eq!(kind.result_reason(false), None);
        }
    }

    #[test]
    fn an_error_reads_as_its_kind_and_its_detail() {
        let error = BackendError::new(ErrorKind::Denied, "the partition is read-only");
        assert_eq!(error.to_string(), "Denied: the partition is read-only");
    }
}
