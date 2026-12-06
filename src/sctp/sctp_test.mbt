///|
test "SCTP 4-way handshake and data transfer" {
  let a = @sctp.Association::new(local_vtag=0x11111111U, initial_tsn=10U)
  let b = @sctp.Association::new(local_vtag=0x22222222U, initial_tsn=20U)

  let init_pkt = a.initiate()
  let init_acks = b.handle_packet(init_pkt)
  assert_eq(init_acks.length(), 1)
  let cookie_echos = a.handle_packet(init_acks[0])
  assert_eq(cookie_echos.length(), 1)
  let cookie_acks = b.handle_packet(cookie_echos[0])
  assert_eq(cookie_acks.length(), 1)
  let _ = a.handle_packet(cookie_acks[0])

  assert_eq(a.state, @sctp.Established)
  assert_eq(b.state, @sctp.Established)

  let data_pkt = a.send(0, 51U, b"hello sctp")
  let sacks = b.handle_packet(data_pkt)
  assert_eq(sacks.length(), 1)
  let _ = a.handle_packet(sacks[0])
  let recv = b.drain_received()
  assert_eq(recv.length(), 1)
  assert_eq(recv[0].payload, b"hello sctp")
}
