//! The core of the server: requests, attributes, states, the journal and the `Store` interface.
//!
//! The [`door`] listens, knows the clients and answers the requests that
//! need nothing else; the [`core`] performs the operations; the [`gate`]
//! is the way to the plugin; and the [`store`] is the catalogue as the
//! core sees it. What they count of themselves is in [`counts`].
//! What it has that the standard has not is in [`extensions`].

pub mod core;
pub mod counts;
pub mod door;
pub mod extensions;
pub mod gate;
pub mod store;
