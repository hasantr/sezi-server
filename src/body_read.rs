//! Reading a fetched response's whole body WITHOUT a JavaScript stream reader.
//!
//! `worker::Response::{bytes, text, json}` read a fetched body through a `ReadableStream` reader
//! (`wasm_streams::IntoStream`), and that reader's `Drop` calls `releaseLock()` with no `catch`.
//! On ZH (2026-11-30) the relay logged ~700 times a day `Uncaught Error: Disallowed operation
//! called within global scope` from exactly that call (`shim.js` position of
//! `__wbg_releaseLock`): the reader was being dropped outside any request — in a quiet hour, in
//! the second a bot's long poll (`getUpdates`) ended, about one poll in seven. An exception
//! thrown out of a `Drop` leaves whatever was being torn down half-done.
//!
//! [`body_bytes`] hands the body to the runtime instead (`Response.arrayBuffer()`): the runtime
//! reads the stream itself, no reader exists on our side, and nothing has to be released when the
//! read ends — in a request or out of one.

use worker::wasm_bindgen_futures::JsFuture;
use worker::{js_sys, web_sys, Error, Response, Result};

/// The whole body of a response that came out of `fetch` (a Durable Object stub's or an outbound
/// one). Consumes the response: read its status and headers first.
pub(crate) async fn body_bytes(resp: Response) -> Result<Vec<u8>> {
    let raw: web_sys::Response = resp.into();
    let promise = raw.array_buffer().map_err(|e| Error::JsError(format!("{e:?}")))?;
    let buffer = JsFuture::from(promise).await.map_err(|e| Error::JsError(format!("{e:?}")))?;
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}
