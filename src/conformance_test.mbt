// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "WebRTC end-to-end loopback: SDP + simulcast RID + ICE + SRTP/SRTCP REMB + SCTP DataChannel + TURN" {
  let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(192, 0, 2, 1), 12000)
  let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(192, 0, 2, 2), 12001)
  let fp_a : @sdp.Fingerprint = { alg: "sha-256", hash: "AA:BB:CC:DD", }
  let fp_b : @sdp.Fingerprint = { alg: "sha-256", hash: "11:22:33:44", }
  let peer_a = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Offerer,
    { ufrag: "ufrgA", pwd: "password-alpha-0123456789", },
    addr_a,
    fp_a,
  )
  let peer_b = @moonrtc.Peer::new(
    @moonrtc.PeerRole::Answerer,
    { ufrag: "ufrgB", pwd: "password-bravo-0123456789", },
    addr_b,
    fp_b,
  )

  // 1. SDP Offer/Answer roundtrip + simulcast RID attribute parsing
  let offer_str = @sdp.encode(peer_a.create_sdp()) +
    "a=rid:hi send\r\na=rid:lo send\r\na=simulcast:send hi;lo\r\n"
  let parsed_offer = @sdp.parse(offer_str)
  assert_eq(parsed_offer.media[0].simulcast_rids(), [
    ("hi", "send"),
    ("lo", "send"),
  ])
  peer_b.set_remote_sdp(parsed_offer)
  peer_a.set_remote_sdp(@sdp.parse(@sdp.encode(peer_b.create_sdp())))

  // 2. ICE connectivity check & nomination (controlling Offerer -> Answerer)
  let tx_id = b"\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0"
  let stun_req = match peer_a.build_ice_check(tx_id, nominate=true) {
    Some(p) => p
    None => fail("missing ICE check")
  }
  let (b_out, b_evs) = peer_b.receive(stun_req, addr_a)
  assert_eq(b_evs, [@moonrtc.IncomingEvent::StunPacket])
  assert_eq(b_out.length(), 1)
  let (_, a_evs) = peer_a.receive(b_out[0], addr_b)
  assert_eq(a_evs, [@moonrtc.IncomingEvent::StunPacket])
  assert_eq(peer_a.state, @moonrtc.PeerState::Connected)
  assert_eq(peer_b.state, @moonrtc.PeerState::Connected)

  // 3. SRTP / SRTCP media + REMB feedback exchange
  let key_ab = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
  let salt_ab = b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d"
  let key_ba = b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff"
  let salt_ba = b"\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d"
  peer_a.set_srtp_keys(Aes128CmSha1Tag80, key_ab, salt_ab, key_ba, salt_ba)
  peer_b.set_srtp_keys(Aes128CmSha1Tag80, key_ba, salt_ba, key_ab, salt_ab)

  let media_pkt : @rtp.Packet = {
    header: {
      marker: true,
      payload_type: 96,
      seq: 1001,
      timestamp: 90000U,
      ssrc: 0xdeadbeefU,
      csrc: [],
    },
    payload: b"opus-frame-01",
  }
  let protected_rtp = peer_a.send_rtp(media_pkt)
  let (_, b_rtp_evs) = peer_b.receive(protected_rtp, addr_a)
  assert_eq(b_rtp_evs, [@moonrtc.IncomingEvent::RtpPacket(media_pkt)])

  let bwe = @rtp.BandwidthEstimator::new(initial_bps=600_000UL)
  bwe.on_packet(90000U, 1000L)
  ignore(bwe.on_loss(0L, 50L))
  let remb = bwe.build_remb(0xcafebabeU, [0xdeadbeefU])
  let protected_rtcp = peer_b.send_rtcp(remb)
  let (_, a_rtcp_evs) = peer_a.receive(protected_rtcp, addr_b)
  assert_eq(a_rtcp_evs.length(), 1)
  match a_rtcp_evs[0] {
    @moonrtc.IncomingEvent::RtcpPacket(
      @rtp.Remb(sender_ssrc~, media_ssrcs~, bitrate_bps~),
    ) => {
      assert_eq(sender_ssrc, 0xcafebabeU)
      assert_eq(media_ssrcs, [0xdeadbeefU])
      assert_true(bitrate_bps >= 600_000UL)
    }
    _ => fail("expected SRTCP REMB")
  }

  // 4. SCTP 4-way handshake + DCEP DataChannel text & binary echo
  let init = peer_a.initiate_sctp()
  let (init_acks, _) = peer_b.receive_sctp(init)
  let (cookie_echos, _) = peer_a.receive_sctp(init_acks[0])
  let (cookie_acks, _) = peer_b.receive_sctp(cookie_echos[0])
  ignore(peer_a.receive_sctp(cookie_acks[0]))

  let (ch, open_pkt) = peer_a.open_channel("chat")
  let (open_acks, _) = peer_b.receive_sctp(open_pkt)
  for pkt in open_acks {
    ignore(peer_a.receive_sctp(pkt))
  }
  let text_pkt = peer_a.send_text(ch.id, "hello webrtc")
  let (_, rx_text) = peer_b.receive_sctp(text_pkt)
  assert_eq(rx_text.length(), 1)
  assert_eq(rx_text[0].text, Some("hello webrtc"))

  let bin_pkt = peer_b.send_binary(ch.id, b"\xde\xad\xbe\xef")
  let (_, rx_bin) = peer_a.receive_sctp(bin_pkt)
  assert_eq(rx_bin.length(), 1)
  assert_eq(rx_bin[0].binary, Some(b"\xde\xad\xbe\xef"))

  // 5. TURN ChannelData demux path on Peer::receive
  let turn_wire = @turn.encode_channel_data({
    channel: 0x4005,
    payload: b"relay-payload",
  })
  let (_, turn_evs) = peer_a.receive(turn_wire, addr_b)
  assert_eq(turn_evs, [
    @moonrtc.IncomingEvent::TurnChannelPacket({
      channel: 0x4005,
      payload: b"relay-payload",
    }),
  ])
}
