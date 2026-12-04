# h3 0.0.8, patched

A copy of the published `h3` 0.0.8 (MIT, see LICENSE) with one change:
`h3::ext::Protocol` also knows `websocket`, the `:protocol` of an
extended CONNECT for a WebSocket over HTTP/3 (RFC 9220). The published
crate knows only `webtransport` and `connect-udp`, and refuses any other
`:protocol` as a malformed request, so HTTP/3 WebSockets never reach the
edge without it.

The change is in `src/ext.rs`, plus an `allow(warnings)` in `src/lib.rs`
so that the upstream code builds quietly here. Drop this copy (and the `[patch]`
in the top-level Cargo.toml) once a released h3 accepts `websocket`.
