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

///|
test "DCEP OpenMessage roundtrips every channel type and rejects bad input" {
  let types : Array[@dc.ChannelType] = [
    @dc.Reliable,
    @dc.ReliableUnordered,
    @dc.PartialReliableRexmit,
    @dc.PartialReliableRexmitUnordered,
    @dc.PartialReliableTimed,
    @dc.PartialReliableTimedUnordered,
  ]
  for t in types {
    let msg : @dc.OpenMessage = {
      channel_type: t,
      priority: 3,
      reliability_param: 500U,
      label: "data",
      protocol: "proto",
    }
    assert_eq(@dc.OpenMessage::decode(msg.encode()), Some(msg))
  }
  assert_true(@dc.OpenMessage::decode(b"\x02\x00") is None)
  assert_true(
    @dc.OpenMessage::decode(b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x0a\x00abc")
    is None,
  )
}

///|
test "DataChannel manager streams binary frames and allocates even stream ids" {
  let a = @sctp.Association::new(local_vtag=0x11111111U)
  let b = @sctp.Association::new(local_vtag=0x22222222U)
  let p1 = a.initiate()
  let p2 = b.handle_packet(p1)[0]
  let p3 = a.handle_packet(p2)[0]
  let p4 = b.handle_packet(p3)[0]
  let _ = a.handle_packet(p4)
  let ma = @dc.Manager::new(a, true)
  let mb = @dc.Manager::new(b, false)
  let (cha, open_pkt) = ma.open_channel(
    "bin",
    protocol="raw",
    channel_type=@dc.ReliableUnordered,
  )
  assert_eq(cha.id, 0)
  let _ = b.handle_packet(open_pkt)
  let (acks, _) = mb.poll_events()
  for pkt in acks {
    let _ = a.handle_packet(pkt)
  }
  let _ = ma.poll_events()
  assert_true(cha.open)
  let binary_pkt = ma.send_binary(cha.id, b"\x00\xff\x10")
  let _ = b.handle_packet(binary_pkt)
  let (_, evs) = mb.poll_events()
  assert_eq(evs.length(), 1)
  assert_eq(evs[0].text, None)
  assert_eq(evs[0].binary, Some(b"\x00\xff\x10"))
  let (ch2, _) = ma.open_channel("second")
  assert_eq(ch2.id, 2)
  assert_eq(@dc.encode_ack(), b"\x02")
  assert_true(@dc.is_ack(b"\x02"))
  assert_false(@dc.is_ack(b"\x03"))
}
