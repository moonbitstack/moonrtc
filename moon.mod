name = "moonbitstack/moonrtc"

version = "0.4.0"

readme = "README.md"

repository = "https://github.com/moonbitstack/moonrtc"

license = "Apache-2.0"

keywords = [
  "webrtc",
  "rtp",
  "rtcp",
  "srtp",
  "srtcp",
  "ice",
  "stun",
  "turn",
  "sdp",
  "dtls",
  "sctp",
  "data-channel",
  "datachannel",
  "dcep",
  "whip",
  "whep",
  "media",
  "real-time",
  "peer-to-peer",
  "p2p",
  "nat-traversal",
  "signaling",
  "asgi",
  "rfc7983",
  "rfc8445",
  "rfc8489",
  "rfc8656",
  "rfc8866",
  "rfc3711",
  "rfc8832",
  "pion",
  "webrtc-rs",
  "aiortc",
]

description = "The WebRTC protocol stack for MoonBit."

source = "src"

import {
  "moonbitstack/mooncrypt@0.9.0",
  "moonbitstack/moontls@0.13.0",
  "moonbitstack/moonasgi@0.15.5",
  "moonbitstack/moonip@0.4.0",
  "moonbitstack/moonvar@0.6.0",
  "moonbitstack/moonknob@0.5.0",
  "moonbitstack/moonward@0.5.0",
}
