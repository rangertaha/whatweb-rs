//! Reads the server certificate of an https target: one TLS handshake
//! with verification off, then the subject, issuer and DNS names from the
//! leaf certificate's DER, with a small reader written for just that.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::engine::CertInfo;
use crate::url::Url;

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Connects to `url`'s host and returns its certificate's fields.
pub fn fetch(url: &Url, open: Duration, read: Duration) -> Result<CertInfo, String> {
    let host = url.host.trim_start_matches('[').trim_end_matches(']');
    let addr = (host, url.port_or_default())
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    let mut sock = TcpStream::connect_timeout(&addr, open).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(read))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(read))
        .map_err(|e| e.to_string())?;
    let provider = crate::http::tls_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    let der = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("no certificate")?
        .to_vec();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    parse(&der).ok_or_else(|| "unreadable certificate".to_string())
}

/// One DER element: tag and contents.
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let body = b.get(hdr..hdr.checked_add(len)?)?;
    Some((tag, body, &b[hdr + len..]))
}

fn children(mut b: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let Some((t, body, rest)) = element(b) {
        out.push((t, body));
        b = rest;
    }
    out
}

fn attr_name(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        [0x55, 0x04, 0x0a] => "O",
        [0x55, 0x04, 0x0b] => "OU",
        _ => return None,
    })
}

/// A Name as `C=US, O=Example, CN=example.com`.
fn name(b: &[u8]) -> String {
    let mut parts = Vec::new();
    for (_, set) in children(b) {
        for (_, seq) in children(set) {
            let kids = children(seq);
            if let (Some((0x06, oid)), Some((_, val))) = (kids.first(), kids.get(1))
                && let Some(n) = attr_name(oid)
            {
                parts.push(format!("{n}={}", String::from_utf8_lossy(val)));
            }
        }
    }
    parts.join(", ")
}

/// Subject, issuer and SAN DNS names from a DER certificate.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (_, cert, _) = element(der)?;
    let (_, tbs, _) = element(cert)?;
    let mut fields = children(tbs);
    if fields.first()?.0 == 0xa0 {
        fields.remove(0);
    }
    // serial, signature algorithm, issuer, validity, subject, key, then
    // optional [1], [2] and [3] extensions.
    let issuer = name(fields.get(2)?.1);
    let subject = name(fields.get(4)?.1);
    let mut san = Vec::new();
    if let Some((_, ext)) = fields.iter().find(|(t, _)| *t == 0xa3) {
        let (_, list, _) = element(ext)?;
        for (_, e) in children(list) {
            let kids = children(e);
            if kids.first().map(|k| k.1) != Some(&[0x55, 0x1d, 0x11][..]) {
                continue;
            }
            let Some((_, value)) = kids.iter().rev().find(|k| k.0 == 0x04) else {
                continue;
            };
            if let Some((_, names, _)) = element(value) {
                for (t, n) in children(names) {
                    match t {
                        0x82 => san.push(String::from_utf8_lossy(n).into_owned()),
                        0x87 if n.len() == 4 => {
                            san.push(std::net::Ipv4Addr::new(n[0], n[1], n[2], n[3]).to_string())
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Some(CertInfo {
        subject: vec![subject],
        issuer: vec![issuer],
        san,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_test_certificate() {
        let der = include_bytes!("../tests/fixtures/tls/cert.der");
        let c = parse(der).unwrap();
        assert_eq!(c.subject, vec!["C=US, O=whatweb-rs test, CN=127.0.0.1"]);
        assert_eq!(c.issuer, c.subject);
        assert_eq!(c.san, vec!["localhost", "127.0.0.1"]);
    }

    #[test]
    fn short_and_long_lengths() {
        assert_eq!(element(&[0x30, 0x01, 0xff]).map(|e| e.1), Some(&[0xff][..]));
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(7u8, 0x80));
        assert_eq!(element(&long).map(|e| e.1.len()), Some(0x80));
        assert!(element(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_none());
        assert!(element(&[0x30, 0x80]).is_none());
        assert!(element(&[0x30, 0x05, 1]).is_none());
        assert!(element(&[0x30]).is_none());
        assert!(parse(&[0x30, 0x00]).is_none());
    }
}
