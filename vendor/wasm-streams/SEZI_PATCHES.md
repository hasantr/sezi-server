# wasm-streams 0.7.0, vendored with one change

Upstream: https://crates.io/crates/wasm-streams/0.7.0 (MIT OR Apache-2.0, licences kept beside
this file). Wired in by `[patch.crates-io]` in `worker-rs/Cargo.toml`.

## The change

`Drop` of `ReadableStreamDefaultReader`, `ReadableStreamBYOBReader` and
`WritableStreamDefaultWriter` calls a `releaseLock()` that ANSWERS its error (`catch`) instead of
the upstream binding that throws.

## Why

`worker::Response::{bytes, text, json}`, `Request::stream`, an R2 body's `bytes()` and a pumped
blob all read through a reader made by `into_stream()`, and the reader releases its lock when it
is dropped. On workerd `releaseLock()` needs a request to be current. The relay sometimes drops a
reader when none is — on ZH, about 700 times a day, each logged as

    Uncaught Error: Disallowed operation called within global scope ...

from the bundle's `__wbg_releaseLock` import (2026-11-30; in quiet hours in the second a bot's
long poll ended, and when an app attached). The exception leaves a `Drop` through wasm frames:
nothing after it in that teardown runs.

Which drop it is was not found: moving the bot API's own two reads off a reader
(`worker-rs/src/body_read.rs`) did not change the rate. So the release itself is made safe here,
for every reader, whoever drops it and wherever.

## When to drop this copy

When upstream's `Drop` stops throwing, or the relay no longer builds a reader anywhere. Bumping
`worker` may bump `wasm-streams`: the patch then stops applying (cargo warns "patch was not used")
— move the change to the new version.
