///|
test "ICE-Lite zero proactive checks, Trickle Ta pacing, restart, and mDNS" {
  let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 8001)
  let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 8002)
  let lite = @ice.Agent::new(@ice.Lite, {
    ufrag: "ub",
    pwd: "pwd-b-22-bytes-minimum!",
  })
  lite.add_local_candidate({
    foundation: "1",
    component: 1,
    addr: addr_b,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  })
  lite.set_remote_creds({ ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", })
  assert_false(lite.has_pending_checks())
  assert_eq(lite.build_check(0, b"0123456789ab"), None)

  let ctrl = @ice.Agent::new(
    @ice.Controlling,
    { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
    ta_ns=50_000_000L,
  )
  ctrl.add_local_candidate({
    foundation: "1",
    component: 1,
    addr: addr_a,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  })
  ctrl.set_remote_creds({ ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", })
  let mdns = @ice.mdns_candidate_line("m1", "abc-uuid", 9000)
  assert_true(@ice.is_mdns_hostname(mdns.address))
  assert_false(ctrl.add_remote_trickle(mdns))
  ctrl.add_remote_candidate({
    foundation: "1",
    component: 1,
    addr: addr_b,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  })
  let (_, req) = ctrl.poll_check(0L, b"0123456789ab").unwrap()
  let reply = lite.handle_stun(req, addr_a).unwrap()
  assert_eq(lite.state, @ice.Completed)
  let _ = ctrl.handle_stun(reply, addr_b)
  assert_eq(ctrl.state, @ice.Completed)
  ctrl.restart({ ufrag: "ua2", pwd: "pwd-a2-22-bytes-minimum", })
  assert_eq(ctrl.state, @ice.Checking)
  assert_true(ctrl.has_pending_checks())
}
