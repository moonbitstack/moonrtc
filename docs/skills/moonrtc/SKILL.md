---
name: moonrtc
description: Pure MoonBit WebRTC protocol stack (SDP, STUN, TURN, ICE, RTP/RTCP, SRTP, SCTP, DataChannel, WHIP/WHEP, and ASGI 3.0 signaling).
---

# moonrtc

Use `moonbitstack/moonrtc` for peer-to-peer WebRTC signaling, media protection, and DataChannels across all 4 MoonBit targets (`wasm`, `wasm-gc`, `js`, `native`).

- **Core Peer**: `@moonrtc.Peer::new`, `create_sdp`, `set_remote_sdp`, `build_ice_check`, `send_rtp`, `open_channel`, `send_text`, `receive`, `receive_sctp`.
- **ASGI Signaling**: `@whip.SignalingServer::new` + `@asgi.whip_to_asgi` / `@asgi.signaling_to_asgi` / `@asgi.as_app` to serve WHIP/WHEP HTTP and WebSocket trickle-ICE on `mooncat` or `moonapi`.
