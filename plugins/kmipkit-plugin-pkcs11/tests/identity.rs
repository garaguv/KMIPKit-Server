//! The name the plugin gives to its token. The server keeps it with its
//! catalogue, and does not start with another: **the texts here are not to
//! change**. No test here needs a token: it is the one in memory.

mod common;

use common::*;
use serde_json::Value;

#[test]
fn the_name_of_the_token_is_the_one_that_catalogues_have() {
    let (_orders, mut settings) = library("identity");
    let named = |settings: &Value| open(settings).capabilities().identity.unwrap();
    assert_eq!(
        named(&settings),
        "the token with the serial number 0000000000000042"
    );
    settings["known_by"] = "label".into();
    assert_eq!(named(&settings), "the token with the label kmipkit");
    settings["identity"] = "the north".into();
    assert_eq!(named(&settings), "the north");
}
