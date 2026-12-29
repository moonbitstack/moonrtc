///|
test "STUN RFC 8489 SHA-256 integrity, USERHASH, and ALTERNATE-SERVER" {
  let uh = @stun.compute_userhash("alice", "example.org")
  assert_eq(uh.length(), 32)
  let alt = @moonip.AddrPort::new(@moonip.Addr::v4(192, 0, 2, 9), 3478)
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id: b"0123456789ab",
    attrs: [@stun.Userhash(uh), @stun.AlternateServer(alt)],
  }
  let wire = @stun.encode(
    msg,
    integrity_sha256_key=b"secret-key",
    with_fingerprint=true,
  )
  assert_true(@stun.verify_integrity_sha256(wire, b"secret-key"))
  assert_false(@stun.verify_integrity_sha256(wire, b"wrong-key!"))
  assert_true(@stun.verify_fingerprint(wire))
  let decoded = @stun.decode(wire)
  assert_eq(decoded.attrs[0], @stun.Userhash(uh))
  assert_eq(decoded.attrs[1], @stun.AlternateServer(alt))
}
