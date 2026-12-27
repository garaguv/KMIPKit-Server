//! `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate` of OpenSSL, which the
//! crate `openssl` has no call for (decision 0082). The one module of this
//! package with `unsafe`: it goes away the day that crate has them.
//!
//! What is lent to OpenSSL lives in this module until the call returns, and the
//! context is freed by its owner on every way out.

use std::ptr;

use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::pkey::{HasPublic, PKeyRef, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl_sys as ffi;
use zeroize::Zeroizing;

/// What a call of OpenSSL says of itself: 1 is the one success. The errors it
/// left are taken from its queue, so that no later call finds them.
fn done(code: i32) -> Result<(), ErrorStack> {
    match code {
        1 => Ok(()),
        _ => Err(ErrorStack::get()),
    }
}

/// A length OpenSSL says is the one the standard does.
fn same(said: usize, expected: usize) -> Result<(), ErrorStack> {
    match said == expected {
        true => Ok(()),
        false => Err(ErrorStack::get()),
    }
}

/// A new secret for the owner of this key, and the data that gives it, of these
/// bytes each.
pub(crate) fn encapsulate<T: HasPublic>(
    key: &PKeyRef<T>,
    secret_bytes: usize,
    data_bytes: usize,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), ErrorStack> {
    let ctx = PkeyCtx::new(key)?;
    let (mut data_len, mut secret_len) = (0, 0);
    // SAFETY: the context is alive, and no parameters are given.
    done(unsafe { ffi::EVP_PKEY_encapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    // SAFETY: with no buffers OpenSSL writes the two lengths and nothing else,
    // and both are variables of this function.
    done(unsafe {
        ffi::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &raw mut data_len,
            ptr::null_mut(),
            &raw mut secret_len,
        )
    })?;
    same(data_len, data_bytes)?;
    same(secret_len, secret_bytes)?;
    let mut data = vec![0; data_len];
    let mut secret = Zeroizing::new(vec![0; secret_len]);
    // SAFETY: each buffer has the bytes its length says, which are those
    // OpenSSL asked for, and nobody else has them during the call.
    done(unsafe {
        ffi::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            data.as_mut_ptr(),
            &raw mut data_len,
            secret.as_mut_ptr(),
            &raw mut secret_len,
        )
    })?;
    same(data_len, data_bytes)?;
    same(secret_len, secret_bytes)?;
    Ok((secret, data))
}

/// The secret, of these bytes, that this data gives.
pub(crate) fn decapsulate(
    key: &PKeyRef<Private>,
    secret_bytes: usize,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
    let ctx = PkeyCtx::new(key)?;
    let mut secret_len = 0;
    // SAFETY: the context is alive, and no parameters are given.
    done(unsafe { ffi::EVP_PKEY_decapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    // SAFETY: with no buffer OpenSSL writes the length and nothing else. It is a
    // variable of this function, and the data is lent with its own length.
    done(unsafe {
        ffi::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &raw mut secret_len,
            data.as_ptr(),
            data.len(),
        )
    })?;
    same(secret_len, secret_bytes)?;
    let mut secret = Zeroizing::new(vec![0; secret_len]);
    // SAFETY: the buffer has the bytes its length says, which are those OpenSSL
    // asked for, and nobody else has it during the call; the data is as above.
    done(unsafe {
        ffi::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            secret.as_mut_ptr(),
            &raw mut secret_len,
            data.as_ptr(),
            data.len(),
        )
    })?;
    same(secret_len, secret_bytes)?;
    Ok(secret)
}
