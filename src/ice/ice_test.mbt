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

///|
test "ICE candidate and pair priorities follow RFC 8445" {
  assert_eq(@ice.candidate_priority(@ice.Host), 2130706431U)
  assert_eq(@ice.candidate_priority(@ice.Srflx), 1694498815U)
  assert_eq(@ice.candidate_priority(@ice.Prflx), 1862270975U)
  assert_eq(
    @ice.candidate_priority(@ice.Relay, local_pref=1U, component=2),
    510U,
  )
  assert_eq(@ice.pair_priority(10U, 20U), (1UL << 32) * 10UL + 2UL * 20UL)
  assert_eq(@ice.pair_priority(20U, 10U), (1UL << 32) * 10UL + 2UL * 20UL + 1UL)
}

///|
test "ICE candidate SDP conversion and invalid addresses" {
  let addr = @moonip.AddrPort::new(@moonip.Addr::v4(192, 0, 2, 5), 5000)
  let cand : @ice.Candidate = {
    foundation: "2",
    component: 1,
    addr,
    typ: @ice.Prflx,
    priority: 123U,
  }
  let line = cand.to_sdp()
  assert_eq(line.transport, "udp")
  assert_eq(line.typ, "prflx")
  assert_eq(line.port, 5000)
  assert_eq(@ice.Candidate::from_sdp(line), Some(cand))
  let bad : @sdp.CandidateLine = {
    foundation: "2",
    component: 1,
    transport: "udp",
    priority: 1U,
    address: "not-an-ip",
    port: 5000,
    typ: "host",
  }
  assert_true(@ice.Candidate::from_sdp(bad) is None)
}

///|
test "ICE agent handles non-nominated checks and rejects tampered requests" {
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
  let addr1 = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 51001)
  let addr2 = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 51002)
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
  let tx = b"\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c"
  let req = a1.build_check(0, tx, nominate=false).unwrap()
  let tampered = req.to_array()
  tampered[8] = (tampered[8].to_int() ^ 1).to_byte()
  assert_true(a2.handle_stun(Bytes::from_array(tampered), addr1) is None)
  let resp = a2.handle_stun(req, addr1).unwrap()
  let _ = a1.handle_stun(resp, addr2)
  assert_eq(a1.state, @ice.Completed)
  assert_eq(a2.state, @ice.Connected)
  let pair_a = a1.selected_pair().unwrap()
  let pair_b = a2.selected_pair().unwrap()
  assert_true(pair_a.nominated)
  assert_false(pair_b.nominated)
}
