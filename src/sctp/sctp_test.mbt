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

///|
test "SCTP packet checksum tampering and short headers are rejected" {
  let assoc = @sctp.Association::new()
  let wire = assoc.initiate()
  let bad = wire.to_array()
  bad[bad.length() - 1] = (bad[bad.length() - 1].to_int() ^ 0x01).to_byte()
  let mut checksum = false
  try {
    let _ = @sctp.Packet::decode(Bytes::from_array(bad))
  } catch {
    e =>
      match e {
        @sctp.BadChecksum => checksum = true
        _ => ()
      }
  }
  assert_true(checksum)
  let mut truncated = false
  try {
    let _ = @sctp.Packet::decode(b"\x13\x88\x13\x88")
  } catch {
    e =>
      match e {
        @sctp.Truncated => truncated = true
        _ => ()
      }
  }
  assert_true(truncated)
  let empty : @sctp.Packet = {
    src_port: 5000,
    dst_port: 5000,
    vtag: 0U,
    chunks: [],
  }
  assert_eq(@sctp.Packet::decode(empty.encode()), empty)
}

///|
test "SCTP heartbeat, shutdown and drain_received behave as specified" {
  let a = @sctp.Association::new()
  let b = @sctp.Association::new()
  let hb : @sctp.Packet = {
    src_port: 5000,
    dst_port: 5000,
    vtag: 0U,
    chunks: [@sctp.Heartbeat(info=b"keepalive")],
  }
  let replies = b.handle_packet(hb.encode())
  assert_eq(replies.length(), 1)
  match @sctp.Packet::decode(replies[0]).chunks[0] {
    @sctp.HeartbeatAck(info~) => assert_eq(info, b"keepalive")
    _ => fail("expected HeartbeatAck")
  }
  let data = a.send(3, 51U, b"once")
  let _ = b.handle_packet(data)
  assert_eq(b.drain_received().length(), 1)
  assert_eq(b.drain_received().length(), 0)
  let down : @sctp.Packet = {
    src_port: 5000,
    dst_port: 5000,
    vtag: 0U,
    chunks: [@sctp.Shutdown(cum_tsn_ack=1U)],
  }
  let down_replies = b.handle_packet(down.encode())
  match @sctp.Packet::decode(down_replies[0]).chunks[0] {
    @sctp.ShutdownAck => ()
    _ => fail("expected ShutdownAck")
  }
  let echo : @sctp.Packet = {
    src_port: 5000,
    dst_port: 5000,
    vtag: 0U,
    chunks: [@sctp.CookieEcho(cookie=b"c")],
  }
  let echo_replies = b.handle_packet(echo.encode())
  match @sctp.Packet::decode(echo_replies[0]).chunks[0] {
    @sctp.CookieAck => ()
    _ => fail("expected CookieAck")
  }
}

///|
test "SCTP unordered sends keep stream sequence intact and flags 0x07" {
  let a = @sctp.Association::new()
  match @sctp.Packet::decode(a.send(1, 53U, b"bin", unordered=true)).chunks[0] {
    @sctp.Data(flags~, seq~, ppid~, ..) => {
      assert_eq(flags, b'\x07')
      assert_eq(seq, 0)
      assert_eq(ppid, 53U)
    }
    _ => fail("expected DATA")
  }
  match @sctp.Packet::decode(a.send(1, 51U, b"txt")).chunks[0] {
    @sctp.Data(flags~, seq~, ..) => {
      assert_eq(flags, b'\x03')
      assert_eq(seq, 0)
    }
    _ => fail("expected DATA")
  }
  match @sctp.Packet::decode(a.send(1, 51U, b"txt2")).chunks[0] {
    @sctp.Data(seq~, ..) => assert_eq(seq, 1)
    _ => fail("expected DATA")
  }
}
