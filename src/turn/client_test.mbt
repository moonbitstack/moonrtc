// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "TURN Client handles 401 challenge, Allocate success, ChannelBind and ChannelData wrap/unwrap" {
  let relay_srv = @moonip.AddrPort::new(@moonip.Addr::v4(203, 0, 113, 10), 3478)
  let peer = @moonip.AddrPort::new(@moonip.Addr::v4(198, 51, 100, 42), 50000)
  let relayed = @moonip.AddrPort::new(@moonip.Addr::v4(203, 0, 113, 10), 49152)
  let tx1 = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  let tx2 = b"\x0c\x0b\x0a\x09\x08\x07\x06\x05\x04\x03\x02\x01"
  let cli = @turn.Client::new(relay_srv, username="alice", password="secret")
  assert_eq(cli.state(), @turn.Idle)
  let req1 = cli.allocate(tx1)
  assert_eq(cli.state(), @turn.Allocating)
  assert_true(@stun.verify_fingerprint(req1))

  // Server responds with 401 Unauthorized + Realm + Nonce
  let challenge = @stun.encode({
    class: @stun.ErrorResponse,
    method_: @stun.Allocate,
    tx_id: tx1,
    attrs: [
      @stun.ErrorCode(401, "Unauthorized"),
      @stun.Realm("example.org"),
      @stun.Nonce("nonce-42"),
    ],
  })
  let retry_wire = match cli.handle_response(challenge, retry_tx_id=tx2) {
    Some(w) => w
    None => fail("expected authenticated retry")
  }
  let key = @turn.long_term_key("alice", "example.org", "secret")
  assert_true(@stun.verify_integrity(retry_wire, key))
  assert_true(@stun.verify_fingerprint(retry_wire))

  // Server accepts Allocate with XorRelayedAddress + Lifetime
  let ok_resp = @stun.encode({
    class: @stun.SuccessResponse,
    method_: @stun.Allocate,
    tx_id: tx2,
    attrs: [@stun.XorRelayedAddress(relayed), @stun.Lifetime(600U)],
  })
  assert_true(cli.handle_response(ok_resp) is None)
  assert_eq(cli.state(), @turn.Allocated)
  assert_eq(cli.relayed_addr(), Some(relayed))

  // Unbound peer uses Send indication; bound peer uses ChannelData
  let send_wire = cli.wrap_data(peer, b"first")
  assert_eq(@stun.decode(send_wire).method_, @stun.Send)
  let (ch, bind_wire) = cli.bind_channel(tx2, peer)
  assert_eq(ch, 0x4000)
  assert_true(@stun.verify_integrity(bind_wire, key))
  let ch_wire = cli.wrap_data(peer, b"relayed-rtp")
  assert_eq(cli.unwrap_channel(ch_wire), Some((peer, b"relayed-rtp")))

  // Refresh lifetime=0 transitions to Closed
  let close_resp = @stun.encode({
    class: @stun.SuccessResponse,
    method_: @stun.Refresh,
    tx_id: tx2,
    attrs: [@stun.Lifetime(0U)],
  })
  ignore(cli.refresh(tx2, 0U))
  ignore(cli.handle_response(close_resp))
  assert_eq(cli.state(), @turn.Closed)
}
