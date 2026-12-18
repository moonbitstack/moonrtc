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

///|
test "STUN error responses carry codes, realms, nonces and unknown attributes" {
  let addr = @moonip.AddrPort::new(@moonip.Addr::v4(198, 51, 100, 7), 3478)
  let tx = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let msg : @stun.Message = {
    class: @stun.ErrorResponse,
    method_: @stun.Allocate,
    tx_id: tx,
    attrs: [
      @stun.ErrorCode(401, "Unauthorized"),
      @stun.Realm("moonrtc"),
      @stun.Nonce("abcdef"),
      @stun.MappedAddress(addr),
      @stun.Lifetime(600U),
      @stun.Other(0x8123, b"xyz"),
    ],
  }
  let dec = @stun.decode(@stun.encode(msg))
  assert_eq(dec.class, @stun.ErrorResponse)
  assert_eq(dec.method_, @stun.Allocate)
  assert_eq(dec.attrs.length(), 6)
  assert_eq(dec.attrs[0], @stun.ErrorCode(401, "Unauthorized"))
  assert_eq(dec.attrs[1], @stun.Realm("moonrtc"))
  assert_eq(dec.attrs[2], @stun.Nonce("abcdef"))
  assert_eq(dec.attrs[3], @stun.MappedAddress(addr))
  assert_eq(dec.attrs[4], @stun.Lifetime(600U))
  assert_eq(dec.attrs[5], @stun.Other(0x8123, b"xyz"))
}

///|
test "STUN IPv6 XOR addresses roundtrip" {
  let v6 = try @moonip.Addr::parse("2001:db8::1") catch {
    _ => fail("ipv6 parse")
  } noraise {
    a => a
  }
  let addr = @moonip.AddrPort::new(v6, 61000)
  let tx = b"\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c"
  let msg : @stun.Message = {
    class: @stun.SuccessResponse,
    method_: @stun.Binding,
    tx_id: tx,
    attrs: [@stun.XorMappedAddress(addr)],
  }
  let dec = @stun.decode(@stun.encode(msg, with_fingerprint=true))
  assert_eq(dec.attrs[0], @stun.XorMappedAddress(addr))
  assert_true(
    @stun.verify_fingerprint(@stun.encode(msg, with_fingerprint=true)),
  )
}

///|
test "STUN decode rejects short headers, bad cookies and truncated attributes" {
  let valid : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id: b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    attrs: [@stun.Software("moonrtc")],
  }
  let wire = @stun.encode(valid)
  let bad_cookie = wire.to_array()
  bad_cookie[4] = b'\x00'
  let mut bad_header = false
  try {
    let _ = @stun.decode(Bytes::from_array(bad_cookie))
  } catch {
    e =>
      match e {
        @stun.BadHeader => bad_header = true
        _ => ()
      }
  }
  assert_true(bad_header)
  let mut truncated = false
  try {
    let _ = @stun.decode(wire[:24])
  } catch {
    e =>
      match e {
        @stun.Truncated => truncated = true
        _ => ()
      }
  }
  assert_true(truncated)
  assert_false(@stun.verify_fingerprint(wire[:12]))
}

///|
test "STUN tampered integrity and fingerprint fail verification" {
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id: b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55",
    attrs: [@stun.Software("moonrtc")],
  }
  let wire = @stun.encode(msg, integrity_key=b"key", with_fingerprint=true)
  assert_true(@stun.verify_fingerprint(wire))
  assert_true(@stun.verify_integrity(wire, b"key"))
  assert_false(@stun.verify_integrity(wire, b"other"))
  let tampered = wire.to_array()
  tampered[tampered.length() - 1] = (tampered[tampered.length() - 1].to_int() ^
  1).to_byte()
  assert_false(@stun.verify_fingerprint(Bytes::from_array(tampered)))
}
