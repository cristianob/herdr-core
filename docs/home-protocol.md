# Herdr Home protocol

The listener uses HTTPS over IPv4 and IPv6. `POST /join` enrolls an invited key.
Public Homes (initialized with an explicit IP or hostname) run the iroh
WebSocket relay at `/relay` and serve iroh QUIC address discovery over UDP on
the same port (omitted on Windows for `[::1]` loopback). Private Homes (the
default with no address flags) run without a relay: clients reach Home control
over UDP on its HTTPS port and connect directly to members over private (LAN
and tailnet) addresses.

Home requires TLS 1.3 with the `X25519MLKEM768` hybrid key exchange for
enrollment, relay WebSockets, QUIC address discovery, and peer connections.
New Homes use ML-DSA-65 for the CA and leaf certificates. The pinned CA stays
the same across restarts and leaf renewals. Iroh endpoint IDs and membership
signatures still use Ed25519.

To diagnose a key-exchange mismatch, look for `that device needs hc update`
in the receiving process's log. Check `home.log` for the Home service or
`core.log` for a member core. The core keeps its working peer lines and
continues its usual retries.

## Enrollment

An invitation is `herdr-home/0:` followed by unpadded base64url JSON. It has
`home` (`server` as `host:port`, optional `qad` UDP port omitted when absent,
`ca_sha256` as 64 lowercase hex characters — decoders also accept the legacy
32-byte JSON array — `key` as an iroh endpoint ID, optional `known` fallback
addresses in the same format as `server`, and optional `relay_off`), and `token`
as 64 hex characters. IPv6 literals in addresses are in brackets.
Verify the last certificate in the presented chain against `ca_sha256` and
verify the leaf using that root and an IP or DNS SAN matching the invite.
Public Homes put only their public `server` identity (plus loopback) in the
leaf SANs and use neutral certificate names; private fallback addresses in
`known` validate against the public `server` identity under the pinned CA.
If DNS or DNS64 changes the address used to connect, keep the invite host
as the TLS identity.
For an IPv6 literal, iroh 1.5 relay URLs use the synthetic hostname
`ip6-<32 lowercase hexadecimal digits>.herdr-home.invalid`. Resolve that
hostname to its encoded IPv6 address and verify the corresponding IP SAN.

Post JSON with `token`, `member`, optional `payload`, and `signature`. A member
has `key`, `name`, and `core`, which is a `{id,name}` object for a terminal core
and `null` for a client. Clients serialize compact JSON
`[home.key,token,member]` into `payload` and sign `herdr-home/0 join\0`
followed by the exact UTF-8 bytes of `payload`; servers verify over the raw
`payload` bytes when present (falling back to re-serialized `member` for older
clients). The signature is the 64 Ed25519 bytes as a JSON array. Save the key
before sending. The same key can retry during the ten-minute invite window.

Invitations with a future `herdr-home/<N>:` version prefix or books with an
unsupported `version > 0` return `"this needs a newer Herdr, run hc update"`.

## Control connection

Connect to `home.key` over iroh ALPN `herdr-home/0`, and open a bidirectional
stream. Control messages are JSON prefixed by the payload length as a
big-endian `u32`. Send a JSON array of local `IP:UDP port` strings first to
open the stream, and again when addresses change. Clients can send `[]`.
The Home sends snapshots with `book` and `hints`.

Verify the signature on `herdr-home/0 book\0` followed by the exact UTF-8
bytes of `book.payload`. The trusted verification key is `home.key`.
Decode `payload` as JSON with `revision` and `members`, an object keyed by
endpoint ID. Accept a repeated revision only if the payload is identical.
The Home enforces an encoded `SignedBook` ceiling (384 KiB) before committing
changes that grow the book so `Control` snapshots always fit inside the 512 KiB
reader limit (removals and size reductions are never blocked).
Members permanently record any key that disappears between verified books and
refuse to trust that key again even if a restored backup advances its revision;
recovery after key loss or rollback uses a fresh Home identity.
Apply withdrawals in memory before persisting to disk and retry failed cache
writes so permission cuts take effect immediately.
The signed `home` field contains the latest Home addresses and relay mode.
Require the same CA pin and Home key when updating those addresses.
The optional `host` field holds the member key of the designated core running on
the Home machine, when enrolled.
`hints` maps member keys to UDP addresses for peers the recipient is allowed to
dial (outbound-off members receive no hints). Both Home and members reject
unroutable hints (port 0, unspecified, link-local, multicast, broadcast, and
loopback on non-loopback Homes). Check membership independently when using an
address hint.

A member's optional `policy` sets `outbound_off` (default false),
`expires_at` (an optional Unix timestamp in seconds), and `inbound`.
Inbound is `"everyone"`, `"nobody"`, or `{"selected":[<member keys>]}`,
with everyone as the default; unknown future variants deserialize fail-closed
as `"nobody"`. Require both sides' permission when opening
a connection. End access at expiry even without a control connection.
When `outbound_off` is set (the default for temporary invites, overridable to
outbound on), reverse callbacks on a parent's line may only `terminal.send` to
the parent terminal that started work on that member (without force), plus
automatic child notes; any other terminal ID or method (`read`, `get`, `wait`,
`keys`, `exec`, etc.) is refused.

Removal delivers a message with a `revoked` field before control
closes with QUIC application code 2. After the control connection fails, a member can send
`POST /removed` with `key` and the 64 signature bytes over the ASCII
domain `herdr-home/0 removed\0` followed by the 32 raw bytes of the Home
endpoint ID. A valid request from a removed key returns a signed removal receipt in the same
format as the control message's `revoked` field, signed at the Home's current
revision. Other requests receive 404.
The receipt holds `key`, `revision`, and `signature`. Verify the signature against
`home.key` over the ASCII domain `herdr-home/0 revoked\0`, the 32 raw bytes of
the Home key, the 32 raw bytes of the removed key and the revision as a
big-endian `u64`. Require your key and a revision at least as recent as the
last verified book. Persist the receipt and close peer connections. `POST /join`
returns HTTP 410 for a removed key using a valid invitation. A removed key
cannot enroll again. A member can also remove itself with `POST /leave`, sending
`key` and the 64 signature bytes over the ASCII domain `herdr-home/0 leave\0`
followed by the 32 raw bytes of the Home endpoint ID. The Home revokes the key,
publishes the new revision, and disconnects its relay session.

## Core connection

Coreless clients connect to the target member's key over iroh ALPN `herdr-core/0`
and open one bidirectional stream. The first message is a newline-terminated JSON-RPC
`hello` with a request ID and `params.framed: true`. A joining client leaves
`params.core` absent. A terminal core sends its normal `core` object and its
`id` must match the signed member book. Check the target core's ID in the
hello reply. After a successful reply the stream uses the same frames as
`hc connect`. See [the wire format](../schema/README.md#framed-mode).

Two cores use `herdr-core/1`.
On the first bidirectional stream, both cores send a 32-byte random
instance ID and finish their side of the stream. Each core generates this
ID when it starts its endpoint. A new instance replaces a stale connection.
They share one QUIC connection and open one bidirectional stream per
authorized direction, with a separate hello on each stream. Either
authorized core may dial. If both dial, the connection initiated by the
lower endpoint ID wins. Narrowing permissions in either direction closes the
shared connection so in-flight work stops and any still-allowed direction
reconnects under the new policy. Removing the member or blocking it locally
closes the connection.

Anyone with a shell as the OS user that runs Home can use its local management
socket, even with the designated terminal core stopped. Run untrusted sandboxes
under a separate OS account.
