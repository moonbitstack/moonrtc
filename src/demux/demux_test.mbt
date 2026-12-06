///|
test "classify RFC 7983 ranges" {
  assert_eq(@demux.classify(b"\x00\x01\x00\x00"), @demux.Stun)
  assert_eq(@demux.classify(b"\x03\x01"), @demux.Stun)
  assert_eq(@demux.classify(b"\x16\xfe\xfd"), @demux.Dtls)
  assert_eq(@demux.classify(b"\x17\xfe\xfd"), @demux.Dtls)
  assert_eq(@demux.classify(b"\x40\x00\x00\x04"), @demux.TurnChannel)
  assert_eq(@demux.classify(b"\x80\x60\x00\x01"), @demux.RtpRtcp)
  assert_eq(@demux.classify(b"\x80\xc8\x00\x06"), @demux.RtpRtcp)
  assert_eq(@demux.classify(b""), @demux.Unknown)
  assert_eq(@demux.classify(b"\x10\x00"), @demux.Unknown)
}

///|
test "is_rtcp distinguishes RTCP from RTP" {
  // PT=96 (0x60) -> RTP
  assert_false(@demux.is_rtcp(b"\x80\x60\x00\x01"))
  // PT=200 (0xc8, masked 72 in 64..=95) -> RTCP SR
  assert_true(@demux.is_rtcp(b"\x80\xc8\x00\x06"))
  // PT=201 (0xc9, masked 73) -> RTCP RR
  assert_true(@demux.is_rtcp(b"\x80\xc9\x00\x01"))
  // Non-RTP byte
  assert_false(@demux.is_rtcp(b"\x16\xc8\x00\x01"))
}
