///|
test "browser glue: SDP negotiation returns a matching offer and answer" {
  let raw = @browser.exported_sdp_negotiate(
    "moonr", "moonrtc-offer-password", "127.0.0.1:60001", "moona", "moonrtc-answer-password",
    "127.0.0.1:60002",
  )
  assert_true(raw.contains("\"ok\":true"))
  assert_true(raw.contains("a=setup:actpass"))
  assert_true(raw.contains("a=setup:passive"))
  assert_true(
    raw.contains("a=candidate:1 1 udp 2130706431 127.0.0.1 60001 typ host"),
  )
  assert_true(
    raw.contains("a=candidate:1 1 udp 2130706431 127.0.0.1 60002 typ host"),
  )
  assert_true(raw.contains("\"offerer\":\"Connecting\""))
  assert_true(raw.contains("\"answerer\":\"Connecting\""))
}

///|
test "browser glue: SDP negotiation rejects a bad address" {
  let raw = @browser.exported_sdp_negotiate(
    "a", "b", "not-an-address", "c", "d", "127.0.0.1:60002",
  )
  assert_true(raw.contains("\"ok\":false"))
  assert_true(raw.contains("Offerer candidate address"))
}

///|
test "browser glue: ICE punch completes nomination for both peers" {
  let raw = @browser.exported_ice_punch(
    "moonr", "moonrtc-offer-password", "moona", "moonrtc-answer-password", "127.0.0.1:60001",
    "127.0.0.1:60002", "true",
  )
  assert_true(raw.contains("\"ok\":true"))
  assert_true(raw.contains("USE-CANDIDATE"))
  assert_eq(raw.split("\"integrity_ok\":true").count(), 3)
  assert_eq(raw.split("\"fingerprint_ok\":true").count(), 3)
  assert_true(raw.contains("\"offerer_ice\":\"Completed\""))
  assert_true(raw.contains("\"answerer_ice\":\"Completed\""))
  assert_true(raw.contains("\"state\":\"Succeeded\""))
  let quiet = @browser.exported_ice_punch(
    "moonr", "moonrtc-offer-password", "moona", "moonrtc-answer-password", "127.0.0.1:60001",
    "127.0.0.1:60002", "false",
  )
  assert_true(quiet.contains("\"ok\":true"))
  assert_false(quiet.contains("USE-CANDIDATE"))
}

///|
test "browser glue: RTP lab encodes, decodes and walks sequence wrap" {
  let raw = @browser.exported_rtp_lab(
    "96", "42", "90000", "0x01020304", "true", "opus-frame",
  )
  assert_true(raw.contains("\"ok\":true"))
  assert_true(
    raw.contains("\"hex\":\"80e0002a00015f90010203046f7075732d6672616d65\""),
  )
  assert_true(raw.contains("\"matches_input\":true"))
  assert_true(raw.contains("\"seq\":65534,\"index\":\"65534\""))
  assert_true(raw.contains("\"seq\":0,\"index\":\"65536\""))
  let bad = @browser.exported_rtp_lab("96", "42", "90000", "zz", "true", "x")
  assert_true(bad.contains("\"ok\":false"))
}

///|
test "browser glue: SRTP lab protects, opens, rejects tampering and SRTCP roundtrips" {
  for
    profile in [
      "aes128-cm-sha1-80", "aes128-cm-sha1-32", "null-sha1-80", "aead-aes-128-gcm",
      "aead-aes-256-gcm",
    ] {
    let key = if profile == "aead-aes-256-gcm" {
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    } else {
      "000102030405060708090a0b0c0d0e0f"
    }
    let raw = @browser.exported_srtp_lab(
      profile, key, "a0a1a2a3a4a5a6a7a8a9aaabacadae", "111", "7", "0x0badcafe", "hello srtp",
    )
    assert_true(raw.contains("\"ok\":true"))
    assert_true(raw.contains("\"matches_plain\":true"))
    assert_true(raw.contains("\"rejected\":true"))
    assert_true(raw.contains("\"roundtrip\":true"))
  }
  let bad = @browser.exported_srtp_lab("nope", "00", "00", "1", "1", "1", "x")
  assert_true(bad.contains("\"ok\":false"))
}

///|
test "browser glue: SCTP and DataChannel lab completes the full flow" {
  let raw = @browser.exported_sctp_lab("chat", "hello moonrtc")
  assert_true(raw.contains("\"ok\":true"))
  assert_true(raw.contains("\"step\":\"INIT\""))
  assert_true(raw.contains("\"step\":\"INIT ACK\""))
  assert_true(raw.contains("\"step\":\"COOKIE ECHO\""))
  assert_true(raw.contains("\"step\":\"COOKIE ACK\""))
  assert_true(raw.contains("\"offerer\":\"Established\""))
  assert_true(raw.contains("\"open\":true"))
  assert_true(raw.contains("\"channel_type\":\"Reliable\""))
  assert_true(raw.contains("\"ack_hex\":\"02\""))
  assert_true(raw.contains("\"matches\":true"))
}

///|
fn kind_at(values : Array[Json], index : Int32) -> String {
  match values[index] {
    @json.String(s) => s
    _ => ""
  }
}

///|
test "browser glue: demux map classifies the RFC 7983 ranges and probes bytes" {
  let map = @browser.exported_demux_map()
  assert_true(map.contains("\"ok\":true"))
  let parsed = try @json.parse(map) catch {
    _ => fail("demux map is not valid JSON")
  } noraise {
    j => j
  }
  let values = match parsed {
    @json.Object(fields) =>
      match fields.get("kinds") {
        Some(@json.Array(items)) => items
        _ => fail("expected kinds array")
      }
    _ => fail("expected a JSON object")
  }
  assert_eq(values.length(), 256)
  assert_eq(kind_at(values, 0), "Stun")
  assert_eq(kind_at(values, 3), "Stun")
  assert_eq(kind_at(values, 4), "Unknown")
  assert_eq(kind_at(values, 19), "Unknown")
  assert_eq(kind_at(values, 20), "Dtls")
  assert_eq(kind_at(values, 63), "Dtls")
  assert_eq(kind_at(values, 64), "TurnChannel")
  assert_eq(kind_at(values, 79), "TurnChannel")
  assert_eq(kind_at(values, 80), "Unknown")
  assert_eq(kind_at(values, 127), "Unknown")
  assert_eq(kind_at(values, 128), "RtpRtcp")
  assert_eq(kind_at(values, 191), "RtpRtcp")
  assert_eq(kind_at(values, 192), "Unknown")
  let probe = @browser.exported_demux_probe("80 c8 00 06")
  assert_true(probe.contains("\"kind\":\"RtpRtcp\""))
  assert_true(probe.contains("\"rtcp\":true"))
  assert_true(probe.contains("\"bits\":\"10000000\""))
  let empty = @browser.exported_demux_probe("")
  assert_true(empty.contains("\"ok\":false"))
  let odd = @browser.exported_demux_probe("abc")
  assert_true(odd.contains("\"ok\":false"))
}

///|
test "browser glue: TURN ChannelData lab pads to a four-byte boundary" {
  let raw = @browser.exported_turn_lab("16385", "hello")
  assert_true(raw.contains("\"ok\":true"))
  assert_true(raw.contains("\"hex\":\"4001000568656c6c6f000000\""))
  assert_true(raw.contains("\"decode_ok\":true"))
}
