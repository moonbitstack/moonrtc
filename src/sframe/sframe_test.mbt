///|
test "SFrame header compact encoding and all RFC 9605 cipher suites" {
  let h1 : @sframe.Header = { kid: 3UL, ctr: 7UL, }
  let (d1, l1) = @sframe.Header::decode(h1.encode())
  assert_eq(d1, h1)
  assert_eq(l1, 2)

  let h2 : @sframe.Header = { kid: 0x1234UL, ctr: 0x10203UL, }
  let (d2, _) = @sframe.Header::decode(h2.encode())
  assert_eq(d2, h2)

  let ratchet = @sframe.HkdfKeyRatchet::new(b"secret-base-material-for-sframe!")
  let suites : Array[@sframe.CipherSuite] = [
    @sframe.Aes128GcmSha256,
    @sframe.Aes128CtrHmacSha256,
  ]
  for suite in suites {
    let tx = @sframe.Context::new(suite, ratchet)
    let rx = @sframe.Context::new(suite, ratchet)
    let sealed_frame = tx.protect_frame(42UL, b"hello-e2ee-frame", meta=b"hdr")
    let opened = rx.unprotect_frame(sealed_frame, meta=b"hdr")
    assert_eq(opened, b"hello-e2ee-frame")
    let mut bad = false
    try rx.unprotect_frame(sealed_frame, meta=b"tampered") catch {
      @sframe.AuthFailed => bad = true
      _ => ()
    } noraise {
      _ => ()
    }
    assert_true(bad)
  }

  let r256 = @sframe.HkdfKeyRatchet::new(
    b"secret-base-material-for-sframe!",
    key_len=32,
  )
  let tx256 = @sframe.Context::new(@sframe.Aes256GcmSha512, r256)
  let rx256 = @sframe.Context::new(@sframe.Aes256GcmSha512, r256)
  let s256 = tx256.protect_frame(5UL, b"aes256-sframe")
  assert_eq(rx256.unprotect_frame(s256), b"aes256-sframe")
}
