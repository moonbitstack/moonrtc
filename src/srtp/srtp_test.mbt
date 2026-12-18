///|
test "RFC 3711 §B.3 SRTP key derivation test vector" {
  let master_key = b"\xe1\xf9\x7a\x0d\x3e\x01\x8b\xe0\xd6\x4f\xa3\x2c\x06\xde\x41\x39"
  let master_salt = b"\x0e\xc6\x75\xad\x49\x8a\xfe\xeb\xb6\x96\x0b\x3a\xab\xe6"
  let keys = @srtp.derive_session_keys(
    @moontls_srtp.Aes128CmSha1Tag80,
    master_key,
    master_salt,
  )
  assert_eq(
    keys.cipher_key,
    b"\xc6\x1e\x7a\x93\x74\x4f\x39\xee\x10\x73\x4a\xfe\x3f\xf7\xa0\x87",
  )
  assert_eq(
    keys.auth_key,
    b"\xce\xbe\x32\x1f\x6f\xf7\x71\x6b\x6f\xd4\xab\x49\xaf\x25\x6a\x15\x6d\x38\xba\xa4",
  )
  assert_eq(
    keys.cipher_salt,
    b"\x30\xcb\xbc\x08\x86\x3d\x8c\x85\xd4\x9d\xb3\x4a\x9a\xe1",
  )
}

///|
test "SRTP and SRTCP protect/unprotect roundtrip and tamper rejection" {
  let key = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
  let salt = b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad"
  for profile in [@moontls_srtp.Aes128CmSha1Tag80, @moontls_srtp.Aead128Gcm] {
    let tx = @srtp.Context::new(profile, key, salt)
    let rx = @srtp.Context::new(profile, key, salt)
    let rtp_pkt : @rtp.Packet = {
      header: {
        marker: false,
        payload_type: 96,
        seq: 100,
        timestamp: 48000U,
        ssrc: 0xdeadbeefU,
        csrc: [],
      },
      payload: b"hello media frame",
    }
    let plain = rtp_pkt.encode()
    let prot = tx.protect_rtp(plain)
    assert_not_eq(prot, plain)
    assert_eq(rx.unprotect_rtp(prot), plain)

    // Tamper check
    let bad = prot.to_array()
    bad[bad.length() - 1] = (bad[bad.length() - 1].to_int() ^ 0xff).to_byte()
    let mut failed = false
    try {
      let _ = rx.unprotect_rtp(Bytes::from_array(bad))
    } catch {
      _ => failed = true
    }
    assert_true(failed)

    // SRTCP roundtrip
    let rtcp = @rtp.SenderReport(
      ssrc=0xdeadbeefU,
      ntp_hi=1U,
      ntp_lo=2U,
      rtp_ts=3U,
      packets=4U,
      octets=5U,
    ).encode()
    let prot_rtcp = tx.protect_rtcp(rtcp)
    assert_eq(rx.unprotect_rtcp(prot_rtcp), rtcp)
  }
}

///|
test "SRTP derive_key rejects a short master salt" {
  let mut invalid = false
  try {
    let _ = @srtp.derive_key(b"\x00", b"\x01", b'\x00', 16)
  } catch {
    e =>
      match e {
        @srtp.InvalidKey => invalid = true
        _ => ()
      }
  }
  assert_true(invalid)
}

///|
test "SRTP Context::from_dtls_keys selects client or server material" {
  let keys : @moontls_srtp.Keys = {
    client_key: b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
    server_key: b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
    client_salt: b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad",
    server_salt: b"\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd",
  }
  let client = @srtp.Context::from_dtls_keys(
    @moontls_srtp.Aes128CmSha1Tag80,
    keys,
    true,
  )
  let server = @srtp.Context::from_dtls_keys(
    @moontls_srtp.Aes128CmSha1Tag80,
    keys,
    false,
  )
  let pkt : @rtp.Packet = {
    header: {
      marker: false,
      payload_type: 111,
      seq: 1,
      timestamp: 100U,
      ssrc: 5U,
      csrc: [],
    },
    payload: b"media",
  }
  let plain = pkt.encode()
  let encrypted = client.protect_rtp(plain)
  let peer = @srtp.Context::new(
    @moontls_srtp.Aes128CmSha1Tag80,
    keys.client_key,
    keys.client_salt,
  )
  assert_eq(peer.unprotect_rtp(encrypted), plain)
  let server_protected = server.protect_rtp(plain)
  assert_not_eq(server_protected, encrypted)
}

///|
test "SRTP null and GCM profiles roundtrip and reject short packets" {
  let key16 = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
  let key32 = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
  let salt = b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad"
  let pkt : @rtp.Packet = {
    header: {
      marker: false,
      payload_type: 111,
      seq: 9,
      timestamp: 960U,
      ssrc: 0x01020304U,
      csrc: [],
    },
    payload: b"hello srtp",
  }
  let plain = pkt.encode()
  let cases : Array[(@moontls_srtp.Profile, Bytes)] = [
    (@moontls_srtp.NullSha1Tag80, key16),
    (@moontls_srtp.NullSha1Tag32, key16),
    (@moontls_srtp.Aes128CmSha1Tag32, key16),
    (@moontls_srtp.Aead256Gcm, key32),
  ]
  for item in cases {
    let profile = item.0
    let key = item.1
    let tx = @srtp.Context::new(profile, key, salt)
    let rx = @srtp.Context::new(profile, key, salt)
    let encrypted = tx.protect_rtp(plain)
    assert_eq(rx.unprotect_rtp(encrypted), plain)
    let rtcp = @rtp.ReceiverReport(ssrc=7U).encode()
    let protected_rtcp = tx.protect_rtcp(rtcp)
    assert_eq(rx.unprotect_rtcp(protected_rtcp), rtcp)
  }
  let ctx = @srtp.Context::new(@moontls_srtp.Aes128CmSha1Tag80, key16, salt)
  let mut invalid_rtp = false
  try {
    let _ = ctx.protect_rtp(b"\x80")
  } catch {
    e =>
      match e {
        @srtp.InvalidPacket => invalid_rtp = true
        _ => ()
      }
  }
  assert_true(invalid_rtp)
  let mut invalid_rtcp = false
  try {
    let _ = ctx.unprotect_rtcp(b"\x80")
  } catch {
    e =>
      match e {
        @srtp.InvalidPacket => invalid_rtcp = true
        _ => ()
      }
  }
  assert_true(invalid_rtcp)
}
