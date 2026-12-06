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
