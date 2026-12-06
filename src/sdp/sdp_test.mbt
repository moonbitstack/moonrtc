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
