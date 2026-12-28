//! What comes from the address of a balancer before the TLS: any bytes as the
//! header of the PROXY protocol. It ends in what the header says or in why it
//! is refused, and what follows the header is left where it was.
#![no_main]

use kmipkit_server_core::door::balancer::{Said, read};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|sent: &[u8]| {
    let mut left = sent;
    match read(&mut left) {
        Ok(Said::Nothing) => assert!(sent.is_empty()),
        Ok(said) => {
            let length = usize::from(u16::from_be_bytes([sent[14], sent[15]]));
            assert_eq!(left, &sent[16 + length..]);
            // As the document has it: a client is of the command PROXY.
            assert_eq!(matches!(said, Said::Client(_)), sent[12] == 0x21);
        }
        Err(why) => assert!(!why.is_empty() && !sent.is_empty()),
    }
});
