///|
test "TURN ChannelData roundtrip" {
  let frame : @turn.ChannelData = { channel: 0x4001, payload: b"hello", }
  let wire = @turn.encode_channel_data(frame)
  assert_eq(wire.length(), 12) // 4 header + 5 payload + 3 padding
  assert_eq(@turn.decode_channel_data(wire), Some(frame))
}

///|
test "TURN Allocate and CreatePermission STUN encode/decode" {
  let tx = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let req = @turn.allocate_request(tx)
  let wire = @stun.encode(req, with_fingerprint=true)
  let dec = @stun.decode(wire)
  assert_eq(dec.method_, @stun.Allocate)
  assert_eq(dec.attrs[0], @stun.RequestedTransport(b'\x11'))
  let peer = @moonip.AddrPort::new(@moonip.Addr::v4(198, 51, 100, 2), 9000)
  let perm = @turn.create_permission_request(tx, peer)
  let dec2 = @stun.decode(@stun.encode(perm))
  assert_eq(dec2.method_, @stun.CreatePermission)
  assert_eq(dec2.attrs[0], @stun.XorPeerAddress(peer))
}

///|
test "TURN ChannelData decoder rejects invalid channels and short frames" {
  assert_true(@turn.decode_channel_data(b"\x40") is None)
  assert_true(@turn.decode_channel_data(b"\x3f\xff\x00\x01\x00") is None)
  assert_true(@turn.decode_channel_data(b"\x80\x00\x00\x01\x00") is None)
  assert_true(@turn.decode_channel_data(b"\x40\x01\x00\x05ab") is None)
  let ok = @turn.encode_channel_data({ channel: 0x7fff, payload: b"abcd", })
  assert_eq(
    @turn.decode_channel_data(ok),
    Some({ channel: 0x7fff, payload: b"abcd", }),
  )
}

///|
test "TURN send indication and refresh requests encode" {
  let tx = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let peer = @moonip.AddrPort::new(@moonip.Addr::v4(198, 51, 100, 2), 9000)
  let send = @turn.send_indication(tx, peer, b"ping")
  let dec = @stun.decode(@stun.encode(send))
  assert_eq(dec.class, @stun.Indication)
  assert_eq(dec.method_, @stun.Send)
  assert_eq(dec.attrs[0], @stun.XorPeerAddress(peer))
  assert_eq(dec.attrs[1], @stun.Other(0x0013, b"ping"))
  let refresh = @turn.refresh_request(tx, 120U)
  let back = @stun.decode(@stun.encode(refresh))
  assert_eq(back.method_, @stun.Refresh)
  assert_eq(back.attrs[0], @stun.Lifetime(120U))
}
