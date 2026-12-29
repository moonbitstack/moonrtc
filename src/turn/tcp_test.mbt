///|
test "TURN RFC 4571 TCP framing handles split and coalesced chunks" {
  let f1 = @turn.frame_encode(b"alpha")
  let f2 = @turn.frame_encode(b"beta-1234")
  let combined = Bytes::from_array(f1.to_array() + f2.to_array())
  let dec = @turn.FrameDecoder::new()
  assert_eq(dec.feed(combined[:3]), [])
  let got = dec.feed(combined[3:])
  assert_eq(got, [b"alpha", b"beta-1234"])
  let req = @turn.allocate_tcp_request(b"0123456789ab")
  assert_eq(req.attrs[0], @stun.RequestedTransport(b'\x06'))
}
