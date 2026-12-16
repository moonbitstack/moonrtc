name = "moonbitstack/moonrtc"

version = "0.1.0"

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
  "moonbitstack/moontls@0.10.7",
  "moonbitstack/moonasgi@0.14.0",
  "moonbitstack/moonip@0.2.2",
  "moonbitstack/moonvar@0.3.4",
}
