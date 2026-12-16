# moonrtc

Pure MoonBit WebRTC protocol stack covering RFC 7983 demultiplexing, SDP, STUN, TURN, ICE, RTP/RTCP, SRTP/SRTCP, SCTP, DCEP DataChannels, WHIP/WHEP HTTP signaling, and `@moonasgi` ASGI 3.0 hosting.

## Packages

| Package | Purpose |
| :---: | :---: |
| `moonbitstack/moonrtc` | High-level `Peer` facade |
| `moonbitstack/moonrtc/demux` | RFC 7983 first-byte demux |
| `moonbitstack/moonrtc/sdp` | RFC 8866 / 8829 Offer/Answer SDP |
| `moonbitstack/moonrtc/stun` | RFC 8489 STUN codec + HMAC/CRC32 |
| `moonbitstack/moonrtc/turn` | RFC 8656 TURN & ChannelData framing |
| `moonbitstack/moonrtc/ice` | RFC 8445 ICE agent & nomination |
| `moonbitstack/moonrtc/rtp` | RFC 3550 / 4585 RTP & RTCP |
| `moonbitstack/moonrtc/srtp` | RFC 3711 / 7714 SRTP & SRTCP |
| `moonbitstack/moonrtc/sctp` | RFC 4960 / 8261 user-space SCTP |
| `moonbitstack/moonrtc/dc` | RFC 8832 DataChannel (DCEP) |
| `moonbitstack/moonrtc/whip` | RFC 9725 WHIP / WHEP signaling |
| `moonbitstack/moonrtc/asgi` | ASGI 3.0 HTTP/WebSocket signaling app |

## Conformance

- RFC 8866 SDP, ICE, DTLS, SCTP, and RTP/RTCP protocol state machines verified across all 4 targets (`wasm`, `wasm-gc`, `js`, `native`) on CI.
