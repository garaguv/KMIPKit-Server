//! KMIP over HTTP and over TLS, written by hand: what a client says is what the
//! test wants, right or wrong.

// A test or a fuzzer takes what it needs.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use kmipkit::codec::{json, xml};
use kmipkit::protocol::message::ResponseMessage;
use kmipkit::transport::Encoding;
use kmipkit::ttlv;
use kmipkit_server_core::door::testing::{Authority, Identity};
use openssl::ssl::{SslConnector, SslMethod, SslStream};
use openssl::x509::X509;

/// A TLS connection with nothing on it, or why there is none.
pub fn connect(
    address: (&str, u16),
    authority: &Authority,
    identity: &Identity,
) -> Result<SslStream<TcpStream>, String> {
    connect_after(&[], address, authority, identity)
}

/// The same, after these bytes, as a balancer sends some.
pub fn connect_after(
    before: &[u8],
    address: (&str, u16),
    authority: &Authority,
    identity: &Identity,
) -> Result<SslStream<TcpStream>, String> {
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    let authority = X509::from_pem(&authority.pem()).unwrap();
    tls.cert_store_mut().add_cert(authority).unwrap();
    let certificate = X509::from_pem(&identity.certificate_pem()).unwrap();
    tls.set_certificate(&certificate).unwrap();
    let key = openssl::pkey::PKey::private_key_from_pem(&identity.key_pem()).unwrap();
    tls.set_private_key(&key).unwrap();
    let mut tcp = TcpStream::connect(address).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    // Without it a write of two parts waits for the other end, 40 ms.
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(before).map_err(|e| e.to_string())?;
    let tls = tls.build().connect("localhost", tcp);
    tls.map_err(|error| error.to_string())
}

/// The type of the contents of a request in this encoding, and the request.
pub fn written(encoding: Encoding, request: &[u8]) -> (&'static str, Vec<u8>) {
    let item = || ttlv::decode(request).unwrap();
    match encoding {
        Encoding::Json => ("application/json", json::encode(&item()).unwrap().into()),
        Encoding::Xml => ("text/xml", xml::encode(&item()).unwrap().into()),
        _ => ("application/octet-stream", request.to_vec()),
    }
}

/// A request over HTTP, as a client that does all right writes it.
pub fn post(content_type: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST /kmip HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// The status, the headers and the body of a response, if there is one.
pub fn read_http(connection: &mut SslStream<TcpStream>) -> Option<(u16, String, Vec<u8>)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        connection.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let status = head["HTTP/1.1 ".len()..][..3].parse().unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "));
    let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    connection.read_exact(&mut body).ok()?;
    Some((status, head, body))
}

pub fn exchange_http(
    connection: &mut SslStream<TcpStream>,
    request: &[u8],
) -> Option<(u16, String, Vec<u8>)> {
    connection.write_all(request).ok()?;
    read_http(connection)
}

/// The response in this encoding.
pub fn reading(encoding: Encoding, body: &[u8]) -> ResponseMessage {
    let text = || std::str::from_utf8(body).unwrap();
    let item = match encoding {
        Encoding::Json => json::decode(text()).unwrap(),
        Encoding::Xml => xml::decode(text()).unwrap(),
        _ => ttlv::decode(body).unwrap(),
    };
    ResponseMessage::decode(&item).unwrap()
}
