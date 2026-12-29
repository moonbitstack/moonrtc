///|
test "RtcLoop routes ICE STUN over MemoryTransport and closes cleanly" {
  let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 7001)
  let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 7002)
  let peer_a = @peer.Peer::new(
    @peer.Offerer,
    { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
    addr_a,
    { alg: "sha-256", hash: "AA", },
  )
  let peer_b = @peer.Peer::new(
    @peer.Answerer,
    { ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", },
    addr_b,
    { alg: "sha-256", hash: "BB", },
    config=@peer.RtcConfig::default().merge(ice_lite=true),
  )
  peer_b.set_remote_sdp(peer_a.create_sdp())
  peer_a.set_remote_sdp(peer_b.create_sdp())
  let check = peer_a.build_ice_check(b"0123456789ab").unwrap()
  let tx_b = @net.MemoryTransport::new(addr_b)
  tx_b.inject(addr_a, check)
  let loop_b = @net.RtcLoop::new(peer_b, tx_b)
  let evs = loop_b.step(0L)
  assert_eq(evs, [@peer.StunPacket])
  assert_eq(tx_b.drain_outbox().length(), 1)
  assert_eq(peer_b.state, @peer.Connected)
  loop_b.close()
  loop_b.close()
  assert_eq(peer_b.state, @peer.Closed)
}
