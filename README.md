<p align="center">
  <img src="docs/assets/logo.svg" width="96" height="96" alt="moonrtc logo">
</p>

<h1 align="center">moonrtc</h1>

<p align="center"><strong>A complete WebRTC protocol stack in pure MoonBit.</strong><br>
SDP, STUN, TURN, ICE, RTP/RTCP, SRTP, SCTP, DataChannels, WHIP/WHEP signaling and ASGI hosting — byte in, events out, no I/O.</p>

<p align="center">
  <a href="https://moonbitstack.github.io/moonrtc/">Home</a> ·
  <a href="https://moonbitstack.github.io/moonrtc/guide.html">Guide</a> ·
  <a href="https://moonbitstack.github.io/moonrtc/api.html">API reference</a> ·
  <a href="https://mooncakes.io/docs/#/moonbitstack/moonrtc">mooncakes</a>
</p>

## What it does

`moonrtc` turns one UDP port into a WebRTC peer. Every package is a deterministic state machine: pass it bytes (or plain values) and it hands back packets and events. Sockets, timers and the event loop stay in your runtime, so the same code runs unchanged on `wasm`, `wasm-gc`, `js` and `native`.

- **Signaling** — parse and serialize SDP offers and answers, and serve WHIP/WHEP HTTP signaling with trickle ICE.
- **NAT traversal** — STUN Binding with HMAC-SHA1 integrity and CRC-32 fingerprints, TURN ChannelData and control messages, ICE candidate pairing and nomination.
- **Media** — RTP and RTCP packets, Sender and Receiver Reports, PLI and NACK, with a 48-bit sequence tracker.
- **Protection** — SRTP and SRTCP with AES-CM and AES-GCM profiles, derived session keys, authentication tags and replay-safe indices.
- **Data** — user-space SCTP with the four-way handshake, SACK, heartbeat and CRC32c checksums, plus DCEP DataChannels for text and binary messages.
- **Hosting** — one ASGI 3.0 app covering HTTP, WebSocket and lifespan events, ready for `mooncat` or `moonapi`.

## Install

```sh
moon add moonbitstack/moonrtc
```

The packages follow the protocol layers, so a program imports only what it calls:

```moonbit
import {
  "moonbitstack/moonrtc",
  "moonbitstack/moonrtc/sdp",
  "moonbitstack/moonrtc/stun",
  "moonbitstack/moonrtc/ice",
  "moonbitstack/moonrtc/rtp",
  "moonbitstack/moonrtc/srtp",
  "moonbitstack/moonrtc/sctp",
  "moonbitstack/moonrtc/dc",
  "moonbitstack/moonrtc/demux",
  "moonbitstack/moonrtc/turn",
  "moonbitstack/moonrtc/whip",
  "moonbitstack/moonrtc/asgi",
  "moonbitstack/moontls/srtp" @moontls_srtp,
  "moonbitstack/moonip",
}
```

## Quick start

Create an offerer, generate its DataChannel offer, and parse it back:

```mbt
let alice_addr = @moonip.AddrPort::new(@moonip.Addr::v4(203, 0, 113, 10), 60001)
let alice = @moonrtc.Peer::new(
  @moonrtc.PeerRole::Offerer,
  { ufrag: "alice", pwd: "alice-password-22-bytes!" },
  alice_addr,
  { alg: "sha-256", hash: "AA:BB:CC:DD" },
)
let offer = @sdp.encode(alice.create_sdp())
let parsed = @sdp.parse(offer)
assert_eq(parsed.group_bundle, ["0"])
assert_eq(parsed.media[0].setup, Some(@sdp.Actpass))
assert_eq(parsed.media[0].candidates[0].port, 60001)
```

Protect an RTP packet with SRTP and open it again:

```mbt
let key = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
let salt = b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad"
let tx = @srtp.Context::new(@moontls_srtp.Aes128CmSha1Tag80, key, salt)
let rx = @srtp.Context::new(@moontls_srtp.Aes128CmSha1Tag80, key, salt)
let packet : @rtp.Packet = {
  header: {
    marker: true,
    payload_type: 111,
    seq: 1,
    timestamp: 96000U,
    ssrc: 0x0badcafeU,
    csrc: [],
  },
  payload: b"opus-frame",
}
let encrypted = tx.protect_rtp(packet.encode())
assert_eq(rx.unprotect_rtp(encrypted), packet.encode())
```

Finish the WebRTC loopback: exchange SDP, exchange a STUN check, complete the SCTP handshake, and send a DataChannel message:

```mbt
let bob_addr = @moonip.AddrPort::new(@moonip.Addr::v4(203, 0, 113, 20), 60002)
let bob = @moonrtc.Peer::new(
  @moonrtc.PeerRole::Answerer,
  { ufrag: "bob", pwd: "bob-password-22-bytes!!" },
  bob_addr,
  { alg: "sha-256", hash: "11:22:33:44" },
)
bob.set_remote_sdp(@sdp.parse(offer))
alice.set_remote_sdp(@sdp.parse(@sdp.encode(bob.create_sdp())))
let check = alice.build_ice_check(b"moonrtc-tx01", nominate=true).unwrap()
let (reply, _) = bob.receive(check, alice_addr)
let _ = alice.receive(reply[0], bob_addr)
let init = alice.initiate_sctp()
let (s1, _) = bob.receive_sctp(init)
let (s2, _) = alice.receive_sctp(s1[0])
let (s3, _) = bob.receive_sctp(s2[0])
let _ = alice.receive_sctp(s3[0])
let (channel, open_packet) = alice.open_channel("chat")
let (acks, _) = bob.receive_sctp(open_packet)
for ack in acks {
  let _ = alice.receive_sctp(ack)
}
let (_, events) = bob.receive_sctp(alice.send_text(channel.id, "hello"))
assert_eq(events[0].text, Some("hello"))
```

## Packages

| Package | Responsibility |
| :--- | :--- |
| `moonbitstack/moonrtc` | `Peer` facade: roles, SDP, ICE checks, SRTP keys, DataChannels and event routing |
| `moonbitstack/moonrtc/sdp` | SDP parsing, canonical serialization and DataChannel offer/answer builders |
| `moonbitstack/moonrtc/stun` | STUN codec: XOR addresses, MESSAGE-INTEGRITY, FINGERPRINT, TURN methods |
| `moonbitstack/moonrtc/turn` | TURN Allocate, Refresh, CreatePermission, Send and ChannelData framing |
| `moonbitstack/moonrtc/ice` | ICE agent: candidate priorities, pairs, connectivity checks and nomination |
| `moonbitstack/moonrtc/rtp` | RTP packets, RTCP reports and feedback, 48-bit sequence tracker |
| `moonbitstack/moonrtc/srtp` | SRTP and SRTCP key derivation, protection and verification |
| `moonbitstack/moonrtc/sctp` | User-space SCTP association, chunks and CRC32c packets |
| `moonbitstack/moonrtc/dc` | DCEP DataChannels over SCTP: open, ack, text and binary messages |
| `moonbitstack/moonrtc/demux` | RFC 7983 first-byte classification and RTP/RTCP separation |
| `moonbitstack/moonrtc/whip` | WHIP and WHEP HTTP signaling router with trickle ICE resources |
| `moonbitstack/moonrtc/asgi` | ASGI 3.0 HTTP, WebSocket and lifespan adapter for the signaling server |

## Documentation

- [Home and overview](https://moonbitstack.github.io/moonrtc/) — architecture, capabilities and protocol map.
- [Guide](https://moonbitstack.github.io/moonrtc/guide.html) — eleven chapters with compiled examples and real output.
- [API reference](https://moonbitstack.github.io/moonrtc/api.html) — every public type, method, function and value.
- [Live demo](https://moonbitstack.github.io/moonrtc/demo.html) — edit inputs and run the compiled stack in the browser.

## Conformance

CI verifies all targets on `ubuntu-26.04`, `macos-26`, and `windows-2025`, and runs a parallel `conformance` job covering four-target `moon test --target all`, RFC 5769 STUN / RFC 3711 SRTP / RFC 8656 TURN / RFC 4585 & REMB RTCP vectors, and end-to-end Offerer ↔ Answerer loopback conformance (`src/conformance_test.mbt`: SDP + simulcast RID, ICE nomination, SRTP/SRTCP REMB feedback, SCTP/DCEP DataChannel text & binary echo, and TURN `ChannelData` demux).

## License

Apache-2.0. See [LICENSE](LICENSE).
