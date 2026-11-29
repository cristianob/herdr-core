# Herdr Home proof protocol

The M0 listener uses HTTPS over an IPv4 socket. `POST /join` enrolls an invited key.
The relay serves the iroh WebSocket at `/relay`. An optional separate UDP
port serves iroh QUIC address discovery. Clients can work with TCP 443 alone.

## Enrollment

An invitation is `herdr-home/0:` followed by unpadded base64url JSON. It has
`home` (`server` as `host:port`, optional `qad` UDP port, `ca_sha256` as 32
bytes, and `key` as an iroh endpoint ID), and `token` as 64 hex characters.
Verify the last certificate in the presented chain against `ca_sha256` and
verify the leaf using that root and an IP or DNS SAN matching the invite.
If DNS or DNS64 changes the address used to connect, keep the invite host
as the TLS identity.

Post JSON with `token`, `member`, and `signature`. A member has `key`,
`name`, and `core`, which is a `{id,name}` object for a terminal core and
`null` for a client. Sign `herdr-home/0 join\0` followed by compact JSON
`[home.key,token,member]`, with member fields in the order above. The
signature is the 64 Ed25519 bytes as a JSON array. Save the key before
sending. The same key can retry during the ten-minute invite window.

## Control connection

Connect to `home.key` over iroh ALPN `herdr-home/0`, and open a bidirectional
stream. Control messages are JSON prefixed by the payload length as a
big-endian `u32`. Send a JSON array of local `IP:UDP port` strings first to
open the stream, and again when addresses change. Clients can send `[]`.
The Home sends snapshots with `book` and `hints`.

Verify the signature on `herdr-home/0 book\0` followed by the exact UTF-8
bytes of `book.payload`. The trusted verification key is `home.key`.
Decode `payload` as JSON with `revision` and `members`, an object keyed by
endpoint ID. Keep the latest verified revision. `hints` maps member keys to
UDP addresses. Check membership independently when using an address hint.

## Core connection

Connect to the target member's key over iroh ALPN `herdr-core/0` and open one
bidirectional stream. The first message is a newline-terminated JSON-RPC
`hello` with a request ID and `params.framed: true`. A joining client leaves
`params.core` absent. A terminal core sends its normal `core` object and its
`id` must match the signed member book. Check the target core's ID in the
hello reply. After a successful reply the stream uses the same frames as
`hc connect`. See [the wire format](../schema/README.md#framed-mode).
