///|
test "SDP offer/answer roundtrip" {
  let desc = @sdp.data_channel_sdp(
    { ufrag: "u123", pwd: "secretpassword1234567890", },
    { alg: "sha-256", hash: "AA:BB:CC:DD", },
    @sdp.Actpass,
    candidates=[
      {
        foundation: "1",
        component: 1,
        transport: "udp",
        priority: 2130706431U,
        address: "192.0.2.1",
        port: 50000,
        typ: "host",
      },
    ],
  )
  let raw = @sdp.encode(desc)
  let parsed = @sdp.parse(raw)
  assert_eq(parsed.group_bundle, ["0"])
  assert_eq(parsed.media.length(), 1)
  assert_eq(parsed.media[0].kind, "application")
  assert_eq(parsed.media[0].setup, Some(@sdp.Actpass))
  assert_eq(parsed.media[0].candidates.length(), 1)
  assert_eq(parsed.media[0].candidates[0].port, 50000)
}

///|
test "SDP parses LF endings, rtpmap, fmtp and multiple media" {
  let raw = "v=0\no=- 1 1 IN IP4 127.0.0.1\ns=-\nt=0 0\na=group:BUNDLE 0 1\nm=audio 9 UDP/TLS/RTP/SAVPF 111\nc=IN IP4 0.0.0.0\na=mid:0\na=rtpmap:111 opus/48000/2\na=fmtp:111 minptime=10\nm=video 9 UDP/TLS/RTP/SAVPF 96\na=mid:1\na=rtpmap:96 VP8/90000\n"
  let desc = @sdp.parse(raw)
  assert_eq(desc.group_bundle, ["0", "1"])
  assert_eq(desc.media.length(), 2)
  assert_eq(desc.media[0].kind, "audio")
  assert_eq(desc.media[0].rtpmaps, [(111, "opus/48000/2")])
  assert_eq(desc.media[0].fmtps, [(111, "minptime=10")])
  assert_eq(desc.media[1].mid, Some("1"))
  assert_eq(desc.media[1].fmtps.length(), 0)
}

///|
test "SDP parse rejects malformed lines and invalid values" {
  let mut malformed = false
  try {
    let _ = @sdp.parse("v=0\nbroken\n")
  } catch {
    e =>
      match e {
        @sdp.MalformedLine(_) => malformed = true
        _ => ()
      }
  }
  assert_true(malformed)
  let mut invalid = false
  try {
    let _ = @sdp.parse(
      "v=0\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\na=setup:nope\n",
    )
  } catch {
    e =>
      match e {
        @sdp.InvalidValue(_) => invalid = true
        _ => ()
      }
  }
  assert_true(invalid)
  let mut bad_port = false
  try {
    let _ = @sdp.parse(
      "v=0\nm=application nine UDP/DTLS/SCTP webrtc-datachannel\n",
    )
  } catch {
    e =>
      match e {
        @sdp.InvalidValue(_) => bad_port = true
        _ => ()
      }
  }
  assert_true(bad_port)
}

///|
test "SDP data_channel_sdp encodes canonical lines and custom mid" {
  let desc = @sdp.data_channel_sdp(
    { ufrag: "u", pwd: "p", },
    { alg: "sha-256", hash: "AA", },
    @sdp.Active,
    mid="data",
  )
  let text = @sdp.encode(desc)
  assert_true(
    text.has_prefix("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"),
  )
  assert_true(text.contains("a=group:BUNDLE data\r\n"))
  assert_true(text.contains("a=setup:active\r\n"))
  assert_true(text.contains("a=mid:data\r\n"))
  assert_true(text.contains("a=sctp-port:5000\r\n"))
  let back = @sdp.parse(text)
  assert_eq(back.media[0].setup, Some(@sdp.Active))
  assert_eq(back.media[0].mid, Some("data"))
  assert_eq(back.group_bundle, ["data"])
}
