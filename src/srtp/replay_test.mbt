///|
test "SRTP 128-bit replay window rejects duplicate packets and RFC 6904 ext crypt" {
  let w = @srtp.ReplayWindow::new()
  assert_true(w.check(100UL))
  w.accept(100UL)
  assert_false(w.check(100UL))
  assert_true(w.check(99UL))
  w.accept(250UL)
  assert_false(w.check(100UL))
  assert_true(w.check(150UL))

  let key = Bytes::make(16, b'\x11')
  let salt = Bytes::make(14, b'\x22')
  let tx = @srtp.Context::new(@moontls_srtp.Aes128CmSha1Tag80, key, salt)
  let rx = @srtp.Context::new(@moontls_srtp.Aes128CmSha1Tag80, key, salt)
  tx.set_header_ext_encryption(true)
  rx.set_header_ext_encryption(true)
  let raw = b"\x90\x60\x00\x01\x00\x00\x00\x01\x00\x00\x00\x02\xbe\xde\x00\x01\x10\xaa\x00\x00hello"
  let enc = tx.protect_rtp(raw)
  let dec = rx.unprotect_rtp(enc)
  assert_eq(dec, raw)
  let mut replayed = false
  try rx.unprotect_rtp(enc) catch {
    @srtp.Replay => replayed = true
    _ => ()
  } noraise {
    _ => ()
  }
  assert_true(replayed)
}
