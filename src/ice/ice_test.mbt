///|
test "ICE two-agent connectivity check and nomination" {
  let a1 = @ice.Agent::new(
    @ice.Controlling,
    { ufrag: "u1", pwd: "pwd1-secret-22-bytes", },
    tie_breaker=100UL,
  )
  let a2 = @ice.Agent::new(
    @ice.Controlled,
    { ufrag: "u2", pwd: "pwd2-secret-22-bytes", },
    tie_breaker=50UL,
  )
  let addr1 = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 50001)
  let addr2 = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 50002)
  let c1 : @ice.Candidate = {
    foundation: "1",
    component: 1,
    addr: addr1,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  }
  let c2 : @ice.Candidate = {
    foundation: "1",
    component: 1,
    addr: addr2,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  }
  a1.add_local_candidate(c1)
  a1.set_remote_creds({ ufrag: "u2", pwd: "pwd2-secret-22-bytes", })
  a1.add_remote_candidate(c2)

  a2.add_local_candidate(c2)
  a2.set_remote_creds({ ufrag: "u1", pwd: "pwd1-secret-22-bytes", })
  a2.add_remote_candidate(c1)

  let tx = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let req = a1.build_check(0, tx, nominate=true).unwrap()
  let resp = a2.handle_stun(req, addr1).unwrap()
  assert_true(a1.handle_stun(resp, addr2) is None)
  assert_eq(a1.state, @ice.Completed)
  assert_eq(a2.state, @ice.Completed)
  assert_true(a1.selected_pair() is Some(_))
  assert_true(a2.selected_pair() is Some(_))
}
