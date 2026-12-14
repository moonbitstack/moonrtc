///|
test "STUN binding roundtrip with integrity and fingerprint" {
  let addr = @moonip.AddrPort::new(@moonip.Addr::v4(192, 0, 2, 1), 32853)
  let tx_id = b"\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae"
  let msg : @stun.Message = {
    class: @stun.SuccessResponse,
    method_: @stun.Binding,
    tx_id,
    attrs: [@stun.XorMappedAddress(addr), @stun.Software("moonrtc")],
  }
  let wire = @stun.encode(
    msg,
    integrity_key=b"secret-ice-pwd",
    with_fingerprint=true,
  )
  assert_true(@stun.verify_fingerprint(wire))
  assert_true(@stun.verify_integrity(wire, b"secret-ice-pwd"))
  assert_false(@stun.verify_integrity(wire, b"wrong-key"))
  let decoded = @stun.decode(wire)
  assert_eq(decoded.class, @stun.SuccessResponse)
  assert_eq(decoded.method_, @stun.Binding)
  assert_eq(decoded.tx_id, tx_id)
  assert_eq(decoded.attrs[0], @stun.XorMappedAddress(addr))
}

///|
test "RFC 5769 §2.1 STUN Binding Request test vector" {
  // RFC 5769 §2.1 sample request (header + SOFTWARE + PRIORITY + ICE-CONTROLLING + MESSAGE-INTEGRITY + FINGERPRINT)
  let tx_id = b"\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae"
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id,
    attrs: [
      @stun.Software("STUN test client"),
      @stun.Priority(1845494271U),
      @stun.IceControlling(0x932ff9b151263b36UL),
    ],
  }
  let wire = @stun.encode(
    msg,
    integrity_key=b"VOkJxbRl1RmTxUk/WvJxBt",
    with_fingerprint=true,
  )
  assert_true(@stun.verify_fingerprint(wire))
  assert_true(@stun.verify_integrity(wire, b"VOkJxbRl1RmTxUk/WvJxBt"))
  let decoded = @stun.decode(wire)
  assert_eq(decoded.attrs[1], @stun.Priority(1845494271U))
}

///|
test "STUN high-bit 64-bit tie-breaker and 32-bit priority roundtrip" {
  let tx_id = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id,
    attrs: [
      @stun.Priority(0x80000001U),
      @stun.IceControlling(0xFFFFFFFFFFFFFFFFUL),
    ],
  }
  let wire = @stun.encode(msg, with_fingerprint=true)
  assert_true(@stun.verify_fingerprint(wire))
  let decoded = @stun.decode(wire)
  assert_eq(decoded.attrs[0], @stun.Priority(0x80000001U))
  assert_eq(decoded.attrs[1], @stun.IceControlling(0xFFFFFFFFFFFFFFFFUL))
}
