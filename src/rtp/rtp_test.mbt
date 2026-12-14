///|
test "RTP and RTCP roundtrip" {
  let pkt : @rtp.Packet = {
    header: {
      marker: true,
      payload_type: 96,
      seq: 42,
      timestamp: 90000U,
      ssrc: 0x12345678U,
      csrc: [],
    },
    payload: b"\xaa\xbb\xcc\xdd",
  }
  let wire = pkt.encode()
  let dec = @rtp.Packet::decode(wire)
  assert_eq(dec, pkt)

  let sr = @rtp.SenderReport(
    ssrc=0x12345678U,
    ntp_hi=1U,
    ntp_lo=2U,
    rtp_ts=90000U,
    packets=10U,
    octets=1000U,
  )
  assert_eq(@rtp.RtcpPacket::decode(sr.encode()), sr)

  let nack = @rtp.Nack(sender_ssrc=1U, media_ssrc=2U, pid=100, blp=0x0003)
  assert_eq(@rtp.RtcpPacket::decode(nack.encode()), nack)
}

///|
test "SeqTracker handles wrap-around" {
  let tr = @rtp.SeqTracker::new()
  assert_eq(tr.update(65534), 65534UL)
  assert_eq(tr.update(65535), 65535UL)
  assert_eq(tr.update(0), 65536UL)
  assert_eq(tr.update(1), 65537UL)
}

///|
test "RTP high-bit seq, timestamp, and SSRC endian roundtrip" {
  let pkt : @rtp.Packet = {
    header: {
      marker: false,
      payload_type: 111,
      seq: 0x80FF,
      timestamp: 0x80000001U,
      ssrc: 0xDEADBEEFU,
      csrc: [0x80000000U, 0xFFFFFFFFU],
    },
    payload: b"\x01\x02",
  }
  let wire = pkt.encode()
  assert_eq(@rtp.Packet::decode(wire), pkt)
}
