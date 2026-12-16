name = "moonbitstack/moonrtc"

version = "0.1.1"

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
  "moonbitstack/mooncrypt@0.5.4",
  "moonbitstack/moontls@0.10.8",
  "moonbitstack/moonasgi@0.14.1",
  "moonbitstack/moonip@0.2.2",
  "moonbitstack/moonvar@0.3.4",
}
