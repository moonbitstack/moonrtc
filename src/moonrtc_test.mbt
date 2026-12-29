///|
test "End-to-end two-peer SDP + ICE + SRTP + SCTP + DataChannel flow" {
  let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 60001)
  let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 60002)
  let p_a = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Offerer,
    { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
    addr_a,
    { alg: "sha-256", hash: "AA:11", },
  )
  let p_b = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Answerer,
    { ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", },
    addr_b,
    { alg: "sha-256", hash: "BB:22", },
  )

  // 1. SDP Offer / Answer exchange
  let offer_sdp = @sdp.encode(p_a.create_sdp())
  p_b.set_remote_sdp(@sdp.parse(offer_sdp))
  let answer_sdp = @sdp.encode(p_b.create_sdp())
  p_a.set_remote_sdp(@sdp.parse(answer_sdp))

  // 2. ICE connectivity check & nomination
  let stun_req = p_a.build_ice_check(b"txid-12bytes", nominate=true).unwrap()
  let (b_replies, _) = p_b.receive(stun_req, addr_a)
  assert_eq(b_replies.length(), 1)
  let (_, _) = p_a.receive(b_replies[0], addr_b)
  assert_eq(p_a.state, @moonrtc.PeerState::Connected)
  assert_eq(p_b.state, @moonrtc.PeerState::Connected)

  // 3. SRTP encrypted RTP media frame
  let key_ab = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
  let salt_ab = b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad"
  p_a.set_srtp_keys(
    @moontls_srtp.Aes128CmSha1Tag80,
    key_ab,
    salt_ab,
    key_ab,
    salt_ab,
  )
  p_b.set_srtp_keys(
    @moontls_srtp.Aes128CmSha1Tag80,
    key_ab,
    salt_ab,
    key_ab,
    salt_ab,
  )
  let srtp_wire = p_a.send_rtp({
    header: {
      marker: true,
      payload_type: 96,
      seq: 1,
      timestamp: 3000U,
      ssrc: 0x01020304U,
      csrc: [],
    },
    payload: b"opus-frame",
  })
  let (_, media_evs) = p_b.receive(srtp_wire, addr_a)
  assert_eq(media_evs.length(), 1)
  match media_evs[0] {
    @moonrtc.IncomingEvent::RtpPacket(pkt) =>
      assert_eq(pkt.payload, b"opus-frame")
    _ => fail("expected RtpPacket")
  }

  // 4. SCTP 4-way handshake + DCEP DataChannel open & message
  let init = p_a.initiate_sctp()
  let (s1, _) = p_b.receive_sctp(init)
  let (s2, _) = p_a.receive_sctp(s1[0])
  let (s3, _) = p_b.receive_sctp(s2[0])
  let _ = p_a.receive_sctp(s3[0])

  let (dc_a, open_pkt) = p_a.open_channel("echo")
  let (acks, _) = p_b.receive_sctp(open_pkt)
  for pkt in acks {
    let _ = p_a.receive_sctp(pkt)
  }
  assert_true(dc_a.open)

  let msg_pkt = p_a.send_text(dc_a.id, "hello moonrtc")
  let (_, dc_evs) = p_b.receive_sctp(msg_pkt)
  assert_eq(dc_evs.length(), 1)
  assert_eq(dc_evs[0].text, Some("hello moonrtc"))
}

///|
test "Peer routes DTLS and unknown datagrams and keeps plain RTP readable" {
  let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 61001)
  let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 61002)
  let a = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Offerer,
    { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
    addr_a,
    { alg: "sha-256", hash: "AA:11", },
  )
  let b = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Answerer,
    { ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", },
    addr_b,
    { alg: "sha-256", hash: "BB:22", },
  )
  let (out1, evs1) = a.receive(b"\x16\xfe\xfd\x00\x01\x00\x00\x00", addr_b)
  assert_eq(out1.length(), 0)
  assert_eq(evs1.length(), 1)
  match evs1[0] {
    @moonrtc.IncomingEvent::DtlsPacket(data) => assert_eq(data.length(), 8)
    _ => fail("expected DtlsPacket")
  }
  let (_, evs2) = a.receive(b"\x50\x00\x01", addr_b)
  match evs2[0] {
    @moonrtc.IncomingEvent::UnknownPacket => ()
    _ => fail("expected UnknownPacket")
  }
  let pkt : @rtp.Packet = {
    header: {
      marker: true,
      payload_type: 96,
      seq: 1,
      timestamp: 100U,
      ssrc: 7U,
      csrc: [],
    },
    payload: b"raw",
  }
  let (_, evs3) = b.receive(pkt.encode(), addr_a)
  match evs3[0] {
    @moonrtc.IncomingEvent::RtpPacket(p) => assert_eq(p.payload, b"raw")
    _ => fail("expected RtpPacket")
  }
  let (out4, evs4) = a.receive(b"\x00\x01\x00\x00", addr_b)
  assert_eq(out4.length(), 0)
  assert_eq(evs4.length(), 1)
}
