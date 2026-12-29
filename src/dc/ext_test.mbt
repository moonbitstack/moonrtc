///|
test "DataChannel negotiated channel, backpressure, and RE-CONFIG close" {
  let a = @sctp.Association::new(local_vtag=1U)
  let m = @dc.Manager::new(a, true)
  let ch = m.open_negotiated(42, "ctrl")
  assert_true(ch.negotiated)
  assert_true(ch.open)
  let _ = m.send_binary(42, Bytes::make(100, b'\x01'))
  assert_eq(ch.buffered_amount, 100)
  assert_true(m.on_drained(42, 100))
  let reset_pkt = m.close_channel(42)
  assert_false(ch.open)
  assert_true(reset_pkt.length() > 12)
}
