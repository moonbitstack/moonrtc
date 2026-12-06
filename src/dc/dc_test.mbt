///|
test "DCEP DataChannel open, ack, and text exchange" {
  let a = @sctp.Association::new(local_vtag=0x11111111U, initial_tsn=1U)
  let b = @sctp.Association::new(local_vtag=0x22222222U, initial_tsn=1U)
  let p1 = a.initiate()
  let p2 = b.handle_packet(p1)[0]
  let p3 = a.handle_packet(p2)[0]
  let p4 = b.handle_packet(p3)[0]
  let _ = a.handle_packet(p4)

  let m_a = @dc.Manager::new(a, true)
  let m_b = @dc.Manager::new(b, false)

  let (dc_a, open_pkt) = m_a.open_channel("chat")
  let _ = b.handle_packet(open_pkt)
  let (acks, _) = m_b.poll_events()
  assert_eq(acks.length(), 1)
  let _ = a.handle_packet(acks[0])
  let _ = m_a.poll_events()
  assert_true(dc_a.open)

  let msg_pkt = m_a.send_text(dc_a.id, "hello dc")
  let _ = b.handle_packet(msg_pkt)
  let (_, evs) = m_b.poll_events()
  assert_eq(evs.length(), 1)
  assert_eq(evs[0].text, Some("hello dc"))
}
