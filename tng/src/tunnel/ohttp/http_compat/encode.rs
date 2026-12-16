// Copied from the `bhttp::http_compat` module of the inclavare-containers fork of
// ohttp: https://github.com/inclavare-containers/ohttp/blob/89a6520b01b78d87bf4fa88dad07cac60b711fdb/bhttp/src/http_compat/encode.rs
//
// Copyright (c) 2019 Mozilla Foundation and the ohttp contributors.
// Licensed under MIT OR Apache-2.0; used here under the Apache License 2.0.
//
// Modified by Cohere:
// - Adapted to upstream bhttp's public API: the `TryFrom` impls on foreign types are
// -   free functions, and varints are written with `super::write_varint`.
// - Fixed the encoder stalling after a trailers frame.
// - Fixed an empty data frame ending the body early.
// - Header values are trimmed of leading and trailing whitespace.
// - Tests use `futures::executor::block_on` instead of the `sync-async` crate.
//
// Code that Cohere added or changed in behavior is marked with "Cohere:" comments.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use super::{write_varint, write_vec, Error, Res};
use bhttp::{ControlData, Field, FieldSection, Mode, StatusCode};
use bytes::Bytes;
use futures::Stream as FuturesStream;
use http::{HeaderMap, Request, Response};
use http_body::Body as HttpBody;

/// Build a [`FieldSection`] from HTTP headers.
pub(super) fn field_section_from_headers(headers: &HeaderMap) -> FieldSection {
    let mut fields = FieldSection::default();
    for (name, value) in headers {
        // Cohere: trim the value. Originally, it was copied as is, but `HeaderValue` allows
        // leading and trailing whitespace, which is not part of a field value (RFC 9110 §5.5)
        // and which upstream bhttp's decoder rejects.
        fields.put(name.as_str().as_bytes(), value.as_bytes().trim_ascii());
    }
    fields
}

/// Build HTTP headers from a [`FieldSection`].
pub(super) fn headers_from_field_section(field_section: &FieldSection) -> Res<HeaderMap> {
    field_section
        .iter()
        .map(|field: &Field| {
            Ok((
                http::header::HeaderName::from_bytes(field.name()).map_err(http::Error::from)?,
                http::header::HeaderValue::from_bytes(field.value()).map_err(http::Error::from)?,
            ))
        })
        .collect()
}

/// Enum to wrap either an HTTP Request or Response for unified BHTTP encoding
#[derive(Debug)]
enum HttpMessage<T> {
    Request(Request<T>),
    #[cfg_attr(not(feature = "__egress-common"), allow(dead_code))]
    // Only the egress encodes responses.
    Response(Response<T>),
}

impl<T> HttpMessage<T> {
    /// Generate BHTTP headers field section from the wrapped request or response
    fn bhttp_headers(&self) -> FieldSection {
        let http_headers = match self {
            Self::Request(req) => req.headers(),
            Self::Response(res) => res.headers(),
        };

        field_section_from_headers(http_headers)
    }

    /// Generate control data from the wrapped request or response for BHTTP encoding
    fn bhttp_control_data(&self) -> Res<ControlData> {
        match self {
            Self::Request(req) => {
                let method = req.method().as_str().as_bytes().to_vec();
                let uri = req.uri();

                let scheme = uri
                    .scheme_str()
                    .map(|scheme| scheme.as_bytes().to_vec())
                    .unwrap_or_default();
                let authority = uri
                    .authority()
                    .map(|a| a.as_str().as_bytes().to_vec())
                    .unwrap_or_default();
                let path = uri
                    .path_and_query()
                    .map(|p| p.as_str().as_bytes().to_vec())
                    .unwrap_or_default();

                Ok(ControlData::Request {
                    method,
                    scheme,
                    authority,
                    path,
                })
            }
            Self::Response(res) => {
                let status_code = StatusCode::try_from(res.status().as_u16())
                    .map_err(|_| bhttp::Error::InvalidStatus)?;
                Ok(ControlData::Response(status_code))
            }
        }
    }

    /// Get a mutable reference to the body of the wrapped request or response
    fn body_mut(&mut self) -> &mut T {
        match self {
            Self::Request(req) => req.body_mut(),
            Self::Response(res) => res.body_mut(),
        }
    }
}

/// This type provides functionality to encode `http::Request`/`http::Response`
/// structures into BHTTP format through asynchronous streaming.
///
/// The encoder works with any type that implements [`http_body::Body`], allowing
/// for efficient streaming encoding of HTTP data without needing to load the entire
/// message into memory. This struct implements the [`futures_core::stream::Stream`]
/// trait, producing chunks of BHTTP-encoded binary data. It supports streaming
/// bodies and trailers.
///
/// # Important Notes
///
/// - Currently, we always use **Indeterminate-Length Messages** since we have no
///   way to know the length of the HTTP body in advance.
/// - Due to limitations in the http crate, any Informational Response (1xx) status
///   codes in HTTP responses will be ignored during encoding.
/// - In our support for Indeterminate-Length Binary Encoding, the body is treated
///   as a continuous binary stream, which means HTTP frames might be reorganized
///   or split. Applications should implement their own framing methods and should
///   not assume that Frame encodings from the http crate will remain the same
///   after encoding and decoding.
pub struct BhttpEncoder<T> {
    state: EncodeState,
    message: HttpMessage<T>,
}

/// The internal state of the BHTTP encoder
enum EncodeState {
    /// Initial state, ready to encode control data and headers
    ControlAndHeaders,
    /// Streaming body chunks and collecting trailers
    BodyChunk {
        collected_trailers: Option<HeaderMap>,
    },
    /// All data has been encoded
    Done,
}

impl<T> BhttpEncoder<T> {
    /// Create a new converter for an HTTP request
    ///
    /// # Arguments
    ///
    /// * `request` - The HTTP request to convert to BHTTP format
    pub fn from_request(request: Request<T>) -> Self {
        Self {
            state: EncodeState::ControlAndHeaders,
            message: HttpMessage::Request(request),
        }
    }

    /// Create a new converter for an HTTP response
    ///
    /// # Arguments
    ///
    /// * `response` - The HTTP response to convert to BHTTP format
    #[cfg_attr(not(feature = "__egress-common"), allow(dead_code))] // Only the egress encodes responses.
    pub fn from_response(response: Response<T>) -> Self {
        Self {
            state: EncodeState::ControlAndHeaders,
            message: HttpMessage::Response(response),
        }
    }
}

impl<T> FuturesStream for BhttpEncoder<T>
where
    T: HttpBody<Data = Bytes> + Unpin,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    type Item = Res<Vec<u8>>;

    /// Poll for the next chunk of BHTTP-encoded data
    ///
    /// This method implements the streaming encoding process:
    /// 1. First, it encodes the control data and headers
    /// 2. Then, it streams the body data in chunks
    /// 3. Finally, it handles trailers if present
    ///
    /// For those who needs a [`futures::prelude::AsyncRead`] or
    /// [`futures::stream::IntoAsyncRead`], see
    /// [`into_async_read`](futures::stream::TryStreamExt::into_async_read).
    ///
    /// # Arguments
    ///
    /// * `cx` - The task context for polling
    ///
    /// # Returns
    ///
    /// * `Poll::Ready(Some(Ok(Vec<u8>)))` - Next chunk of BHTTP data
    /// * `Poll::Ready(Some(Err(Error)))` - An error occurred during encoding
    /// * `Poll::Ready(None)` - All data has been encoded
    /// * `Poll::Pending` - No data is ready yet, but may be in the future
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let result = this.poll_encode(cx);
        // Cohere: any error ends the stream. Originally, only an unknown frame type did, so a
        // stream polled again after another error went on encoding.
        if let Poll::Ready(Some(Err(_))) = result {
            this.state = EncodeState::Done;
        }
        result
    }
}

impl<T> BhttpEncoder<T>
where
    T: HttpBody<Data = Bytes> + Unpin,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    /// The encoding behind [`FuturesStream::poll_next`], which ends the stream on an error.
    fn poll_encode(&mut self, cx: &mut Context<'_>) -> Poll<Option<Res<Vec<u8>>>> {
        let this = self;

        // Cohere: loops only to re-poll the body after a frame that produces no output, where
        // it originally returned `Poll::Pending` (see below).
        loop {
            return match &mut this.state {
                EncodeState::ControlAndHeaders => {
                    let mut buf = Vec::new();

                    let control_data = this.message.bhttp_control_data()?;

                    // 1. Write the framing indicator (RFC 9292, Section 3.3): 2 for an
                    //    indeterminate-length request, 3 for a response.
                    write_varint(if control_data.is_request() { 2 } else { 3 }, &mut buf);

                    // 2. Response with with informational code (100 - 199) is not supported so we just skip encoding Informational Response.
                    if let Some(code) = control_data.status() {
                        if code.informational() {
                            return Poll::Ready(Some(Err(Error::UnsupportedStatusCode(
                                code.code(),
                            ))));
                        }
                    }

                    // 3. Write (request / the final response) control data
                    control_data.write_bhttp(&mut buf).map_err(Error::from)?;

                    // 4. Write headers field section
                    let field_section = this.message.bhttp_headers();
                    field_section
                        .write_bhttp(Mode::IndeterminateLength, &mut buf)
                        .map_err(Error::from)?;

                    // 5. Change to next state
                    this.state = EncodeState::BodyChunk {
                        collected_trailers: None,
                    };
                    Poll::Ready(Some(Ok(buf)))
                }
                EncodeState::BodyChunk { collected_trailers } => {
                    // Poll the body for more data
                    let body = this.message.body_mut();
                    match Pin::new(body).poll_frame(cx) {
                        Poll::Ready(Some(Ok(frame))) => {
                            match frame.into_data() {
                                Ok(data) => {
                                    // Is a data frame
                                    if data.is_empty() {
                                        // Cohere: skip it. Originally, the empty chunk was
                                        // written, which the decoder reads as the end of the
                                        // body.
                                        continue;
                                    }
                                    let mut chunk_data = Vec::new();
                                    write_vec(&data, &mut chunk_data);
                                    Poll::Ready(Some(Ok(chunk_data)))
                                }
                                Err(frame) => {
                                    if let Ok(trailers) = frame.into_trailers() {
                                        // Is a trailers frame
                                        if let Some(current) = collected_trailers {
                                            current.extend(trailers);
                                        } else {
                                            *collected_trailers = Some(trailers);
                                        }
                                        // Cohere: nothing to emit yet, so poll the body again.
                                        // Originally, this returned `Poll::Pending`, which stalled
                                        // the task, as nothing had arranged a wake-up.
                                        continue;
                                    } else {
                                        // For unknown frame types, report an invalid data error.
                                        Poll::Ready(Some(Err(Error::UnknownHttpBodyFrameType)))
                                    }
                                }
                            }
                        }
                        Poll::Ready(Some(Err(e))) => {
                            Poll::Ready(Some(Err(Error::Io(std::io::Error::other(e)))))
                        }
                        Poll::Ready(None) => {
                            // End of body, write zero-length chunk to indicate end, since we always using Mode::IndeterminateLength
                            let mut buf = Vec::new();
                            write_varint(0, &mut buf);

                            // Then, write the trailer field section with indeterminate length mode
                            let field_section =
                                if let Some(collected_trailers) = collected_trailers.as_ref() {
                                    field_section_from_headers(collected_trailers)
                                } else {
                                    FieldSection::default()
                                };
                            field_section
                                .write_bhttp(Mode::IndeterminateLength, &mut buf)
                                .map_err(Error::from)?;

                            // Switch to Done state since we have written the trailers
                            this.state = EncodeState::Done;

                            Poll::Ready(Some(Ok(buf)))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }
                EncodeState::Done => Poll::Ready(None),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::TryStreamExt as _;
    use futures::{executor::block_on, AsyncReadExt as _};
    use http::{Request, Response};
    use http_body::Frame;
    use http_body_util::Full;
    use http_body_util::StreamBody;

    #[test]
    fn request_to_bhttp_conversion() {
        let request = Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("User-Agent", "test-agent")
            .header("Accept", "application/json")
            .body(Full::new(Bytes::from("test body")))
            .unwrap();

        let mut reader = BhttpEncoder::from_request(request)
            .map_err(std::io::Error::other)
            .into_async_read();
        let mut bhttp_data = Vec::new();
        block_on(reader.read_to_end(&mut bhttp_data)).unwrap();

        // Verify that we got some data
        assert!(!bhttp_data.is_empty());

        // The data should be longer than just the body since it includes headers and metadata
        assert!(bhttp_data.len() > 9);
    }

    #[test]
    fn response_to_bhttp_conversion() {
        let response = Response::builder()
            .status(200)
            .header("Content-Type", "text/plain")
            .header("Server", "test-server")
            .body(Full::new(Bytes::from("test response body")))
            .unwrap();

        let mut reader = BhttpEncoder::from_response(response)
            .map_err(std::io::Error::other)
            .into_async_read();

        let mut bhttp_data = Vec::new();
        block_on(reader.read_to_end(&mut bhttp_data)).unwrap();

        // Verify that we got some data
        assert!(!bhttp_data.is_empty());

        // The data should be longer than just the body since it includes headers and metadata
        assert!(bhttp_data.len() > 18);
    }

    #[test]
    fn trailers_conversion() {
        // Create a body with trailers
        let data_frame = Frame::data(Bytes::from("test body"));

        // Create trailers
        let mut trailers = HeaderMap::new();
        trailers.insert("Trailer-Key", "Trailer-Value".parse().unwrap());

        let trailer_frame = Frame::trailers(trailers);

        let body = StreamBody::new(futures::stream::iter([
            Ok::<_, std::convert::Infallible>(data_frame),
            Ok::<_, std::convert::Infallible>(trailer_frame),
        ]));

        let response = Response::builder()
            .status(200)
            .header("Content-Type", "text/plain")
            .body(body)
            .unwrap();

        let mut reader = BhttpEncoder::from_response(response)
            .map_err(std::io::Error::other)
            .into_async_read();

        let mut bhttp_data = Vec::new();
        block_on(reader.read_to_end(&mut bhttp_data)).unwrap();

        // Verify that we got some data
        assert!(!bhttp_data.is_empty());
    }

    #[test]
    fn encode_rfc9292_request_example_indeterminate_length() {
        // This example is modified from Section 5.1 of RFC 9292 - Indeterminate-Length Binary Encoding of Request
        //
        // In the original bhttp example, the scheme is https, the authority is empty, and the path
        // is `/hello.txt``. However, this is not allowed by the http crate, which requires that if
        // a scheme is present, the authority must also be present.
        //
        // The bhttp example has been modified as follows:
        //  - set the authority to `"example.com"`, to ensure it conforms to the HTTP URI specification
        //  - removed 10 bytes of padding, as described in Section 5.1 of RFC 9292
        const REQUEST_EXAMPLE: &[u8] = &[
            0x02, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0f, 0x77, 0x77,
            0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0a,
            0x2f, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x2e, 0x74, 0x78, 0x74, 0x0a, 0x75, 0x73, 0x65,
            0x72, 0x2d, 0x61, 0x67, 0x65, 0x6e, 0x74, 0x34, 0x63, 0x75, 0x72, 0x6c, 0x2f, 0x37,
            0x2e, 0x31, 0x36, 0x2e, 0x33, 0x20, 0x6c, 0x69, 0x62, 0x63, 0x75, 0x72, 0x6c, 0x2f,
            0x37, 0x2e, 0x31, 0x36, 0x2e, 0x33, 0x20, 0x4f, 0x70, 0x65, 0x6e, 0x53, 0x53, 0x4c,
            0x2f, 0x30, 0x2e, 0x39, 0x2e, 0x37, 0x6c, 0x20, 0x7a, 0x6c, 0x69, 0x62, 0x2f, 0x31,
            0x2e, 0x32, 0x2e, 0x33, 0x04, 0x68, 0x6f, 0x73, 0x74, 0x0f, 0x77, 0x77, 0x77, 0x2e,
            0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x0f, 0x61, 0x63,
            0x63, 0x65, 0x70, 0x74, 0x2d, 0x6c, 0x61, 0x6e, 0x67, 0x75, 0x61, 0x67, 0x65, 0x06,
            0x65, 0x6e, 0x2c, 0x20, 0x6d, 0x69, 0x00, 0x00, 0x00,
        ];

        // Create the HTTP request as specified in the RFC
        let request = Request::builder()
            .method("GET")
            .uri("https://www.example.com/hello.txt")
            .header(
                "user-agent",
                "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3",
            )
            .header("host", "www.example.com")
            .header("accept-language", "en, mi")
            .body(Full::new(Bytes::new())) // No body for this request
            .unwrap();

        // Encode the request to BHTTP using our streaming encoder
        let mut reader = BhttpEncoder::from_request(request)
            .map_err(std::io::Error::other)
            .into_async_read();

        let mut bhttp_data = Vec::new();
        block_on(reader.read_to_end(&mut bhttp_data)).unwrap();

        assert_eq!(hex::encode(&bhttp_data), hex::encode(REQUEST_EXAMPLE));
    }

    /// Encodes `frames` as a response with `headers`, then decodes it again.
    fn round_trip(headers: &[(&str, &str)], frames: Vec<Frame<Bytes>>) -> (http::HeaderMap, Bytes) {
        use super::super::decode::{BhttpDecoder, HttpMessage};
        use http_body_util::BodyExt as _;

        let mut builder = Response::builder().status(200);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let body = StreamBody::new(futures::stream::iter(
            frames.into_iter().map(Ok::<_, std::convert::Infallible>),
        ));
        let mut reader = BhttpEncoder::from_response(builder.body(body).unwrap())
            .map_err(std::io::Error::other)
            .into_async_read();
        let mut bhttp_data = Vec::new();
        block_on(reader.read_to_end(&mut bhttp_data)).unwrap();

        let decoded =
            block_on(BhttpDecoder::new(futures::io::Cursor::new(bhttp_data)).decode_message())
                .unwrap()
                .into_full_message()
                .unwrap();
        let HttpMessage::Response(response) = decoded else {
            panic!("expected a response");
        };
        let (parts, body) = response.into_parts();
        let body = block_on(body.collect()).unwrap().to_bytes();
        (parts.headers, body)
    }

    #[test]
    fn empty_data_frames_do_not_end_the_body() {
        let (_, body) = round_trip(
            &[],
            vec![
                Frame::data(Bytes::from("a")),
                Frame::data(Bytes::new()),
                Frame::data(Bytes::from("b")),
            ],
        );
        assert_eq!(body, "ab");
    }

    #[test]
    fn repeated_headers_survive() {
        let (headers, _) = round_trip(&[("set-cookie", "a=1"), ("set-cookie", "b=2")], vec![]);
        let cookies: Vec<_> = headers.get_all("set-cookie").iter().collect();
        assert_eq!(cookies, ["a=1", "b=2"]);
    }

    #[test]
    fn request_with_two_host_headers_is_rejected() {
        use super::super::{
            decode::{BhttpDecoder, HttpMessage},
            Error,
        };

        let encode = |hosts: &[&str]| {
            let mut builder = Request::builder().method("GET").uri("https://example.com/");
            for host in hosts {
                builder = builder.header("host", *host);
            }
            let body = StreamBody::new(futures::stream::empty::<
                Result<Frame<Bytes>, std::convert::Infallible>,
            >());
            let mut reader = BhttpEncoder::from_request(builder.body(body).unwrap())
                .map_err(std::io::Error::other)
                .into_async_read();
            let mut bhttp_data = Vec::new();
            block_on(reader.read_to_end(&mut bhttp_data)).unwrap();
            block_on(BhttpDecoder::new(futures::io::Cursor::new(bhttp_data)).decode_message())
        };

        let one = encode(&["example.com"])
            .unwrap()
            .into_full_message()
            .unwrap();
        assert!(matches!(one, HttpMessage::Request(_)));
        assert!(matches!(
            encode(&["example.com", "evil.example"]),
            Err(Error::MultipleHostHeaders)
        ));
    }

    #[test]
    fn the_stream_ends_after_a_body_error() {
        use futures::StreamExt as _;

        let frames: Vec<Result<Frame<Bytes>, std::io::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"before"))),
            Err(std::io::Error::other("body failed")),
            Ok(Frame::data(Bytes::from_static(b"after"))),
        ];
        let response = Response::builder()
            .status(200)
            .body(StreamBody::new(futures::stream::iter(frames)))
            .unwrap();
        let items: Vec<_> = block_on(BhttpEncoder::from_response(response).collect());
        // Headers, the first chunk, then the error, and nothing after it.
        assert_eq!(items.len(), 3);
        assert!(items[..2].iter().all(Result::is_ok));
        assert!(matches!(items[2], Err(super::super::Error::Io(_))));
    }

    #[test]
    fn header_values_are_trimmed() {
        let (headers, _) = round_trip(&[("x-padded", " \tvalue \t")], vec![]);
        assert_eq!(headers["x-padded"], "value");
    }

    /// A trailers frame yields no output; the encoder must not return Pending without a wake-up.
    #[test]
    fn trailers_frame_does_not_stall() {
        use futures::task::{waker, ArcWake};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::task::{Context, Poll};

        struct Flag(AtomicBool);
        impl ArcWake for Flag {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.0.store(true, Ordering::SeqCst);
            }
        }

        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        let body = StreamBody::new(futures::stream::iter([
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from("body"))),
            Ok(Frame::trailers(trailers)),
        ]));
        let response = Response::builder().status(200).body(body).unwrap();
        let mut encoder = BhttpEncoder::from_response(response);

        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = waker(flag.clone());
        let mut cx = Context::from_waker(&waker);
        loop {
            match std::pin::Pin::new(&mut encoder).poll_next(&mut cx) {
                Poll::Ready(None) => break,
                Poll::Ready(Some(item)) => {
                    item.unwrap();
                }
                Poll::Pending => {
                    assert!(
                        flag.0.swap(false, Ordering::SeqCst),
                        "Pending without a wake-up"
                    );
                }
            }
        }
    }
}
