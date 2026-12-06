name = "moonbitstack/moonrtc"

version = "0.0.1"

readme = "README.md"

repository = "https://github.com/moonbitstack/moonrtc"

license = "Apache-2.0"

keywords = [
  "webrtc",
  "rtp",
  "rtcp",
  "ice",
  "stun",
  "turn",
  "sdp",
  "srtp",
  "dtls",
  "sctp",
  "data-channel",
  "media",
  "real-time",
  "moonbit",
]

description = "The WebRTC protocol stack for MoonBit."

source = "src"

import {
  "moonbitstack/mooncrypt@0.5.3",
  "moonbitstack/moontls@0.10.5",
  "moonbitstack/moonasgi@0.12.0",
  "moonbitstack/moonbase@0.5.2",
  "moonbitstack/moonjson@0.5.2",
  "moonbitstack/moonrand@0.2.2",
  "moonbitstack/moonip@0.2.2",
  "moonbitstack/moonurl@0.3.2",
}
