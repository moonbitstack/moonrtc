///|
test "RtcConfig merge precedence and DtlsDriver retransmit backoff" {
  let base = @peer.RtcConfig::default()
  let merged = base.merge(mtu=1400, ice_lite=true)
  assert_eq(merged.mtu, 1400)
  assert_true(merged.ice_lite)
  let kept = base.merge(mtu=1400, wins=@moonknob.Base)
  assert_eq(kept.mtu, 1200)

  let dtls = @peer.DtlsDriver::new(rto_ns=100L, max_attempts=2)
  dtls.record_flight(b"client-hello", 0L)
  assert_eq(dtls.poll_timeout(), Some(100L))
  assert_eq(dtls.handle_timeout(50L), None)
  assert_eq(dtls.handle_timeout(100L), Some(b"client-hello"))
  assert_eq(dtls.poll_timeout(), Some(300L))
  dtls.complete()
  assert_eq(dtls.poll_timeout(), None)
}
