// Copied from the `bhttp::http_compat` module of the inclavare-containers fork of
// ohttp: https://github.com/inclavare-containers/ohttp/blob/89a6520b01b78d87bf4fa88dad07cac60b711fdb/bhttp/src/http_compat/mod.rs
//
// Copyright (c) 2019 Mozilla Foundation and the ohttp contributors.
// Licensed under MIT OR Apache-2.0; used here under the Apache License 2.0.
//
// Modified by Cohere:
// - The `Error` type and the varint writer are new; the original code used bhttp's own.
//
// Code that Cohere added or changed in behavior is marked with "Cohere:" comments.

//! Streaming conversion between `http` crate types and Binary HTTP (RFC 9292).

pub mod decode;
pub mod encode;

// Cohere: added. The original code lived inside bhttp and used bhttp's error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Bhttp(#[from] bhttp::Error),
    #[error("http error")]
    Http(#[from] http::Error),
    #[error("http header value contains invalid bytes")]
    HeaderValueNotString(#[from] http::header::ToStrError),
    #[error("a field contained invalid Unicode: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("the status code was not supported {0}")]
    UnsupportedStatusCode(u16),
    #[error(
        "got an unknown HTTP body frame type, only data frame and trailer frame are supported"
    )]
    UnknownHttpBodyFrameType,
    #[error("I/O error")]
    Io(#[from] std::io::Error),
    // Cohere: added, see `request_parts_from_header`.
    #[error("the request has more than one Host header")]
    MultipleHostHeaders,
}

pub type Res<T> = Result<T, Error>;

// Cohere: added. The original code lived inside bhttp and used its varint writer, which is
// private to bhttp.
/// Writes a QUIC variable-length integer (RFC 9000, Section 16), the integer
/// encoding RFC 9292 uses.
fn write_varint(v: u64, w: &mut Vec<u8>) {
    match v {
        0..0x40 => w.push(v as u8),
        0x40..0x4000 => w.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => w.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        0x4000_0000..0x4000_0000_0000_0000 => {
            w.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes())
        }
        _ => unreachable!("varint value too large"),
    }
}

/// Writes a length-prefixed byte string.
fn write_vec(v: &[u8], w: &mut Vec<u8>) {
    write_varint(v.len() as u64, w);
    w.extend_from_slice(v);
}

#[cfg(test)]
mod tests {
    use super::write_varint;

    #[test]
    fn varint_matches_rfc9000_examples() {
        // RFC 9000, Appendix A.1.
        for (v, enc) in [
            (37u64, &[0x25][..]),
            (15_293, &[0x7b, 0xbd]),
            (494_878_333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (
                151_288_809_941_952_652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
        ] {
            let mut buf = Vec::new();
            write_varint(v, &mut buf);
            assert_eq!(buf, enc);
        }
    }
}
