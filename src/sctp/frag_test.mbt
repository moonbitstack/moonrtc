///|
test "SCTP MTU fragmentation reassembly, RE-CONFIG, and T3-rtx timer" {
  let a = @sctp.Association::new(local_vtag=1U, initial_tsn=10U)
  let b = @sctp.Association::new(local_vtag=2U, initial_tsn=20U)
  let s1 = b.handle_packet(a.initiate())
  let s2 = a.handle_packet(s1[0])
  let s3 = b.handle_packet(s2[0])
  ignore(a.handle_packet(s3[0]))

  let big = Bytes::make(3000, b'\x5a')
  let frags = a.send_fragmented(0, 53U, big, max_chunk=1000)
  assert_eq(frags.length(), 3)
  assert_eq(a.poll_rtx(500L).length(), 0)
  assert_eq(a.poll_rtx(1500L).length(), 3)
  for f in frags {
    let replies = b.handle_packet(f)
    for r in replies {
      ignore(a.handle_packet(r))
    }
  }
  let rx = b.drain_received()
  assert_eq(rx.length(), 1)
  assert_eq(rx[0].payload, big)
  assert_eq(a.rtx.pending(), 0)
  assert_true(@sctp.tsn_after(1U, 0xffff_ffffU))
  assert_false(@sctp.tsn_after(0xffff_ffffU, 1U))

  let rc = a.send_reconfig([0])
  ignore(b.handle_packet(rc))
}
