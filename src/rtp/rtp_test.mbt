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

///|
test "RTP errors report truncation and bad version" {
  let mut truncated = false
  try {
    let _ = @rtp.Packet::decode(b"\x80\x60")
  } catch {
    e =>
      match e {
        @rtp.Truncated => truncated = true
        _ => ()
      }
  }
  assert_true(truncated)
  let mut bad = -1
  try {
    let _ = @rtp.Packet::decode(
      b"\x40\x60\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00",
    )
  } catch {
    e =>
      match e {
        @rtp.BadVersion(v) => bad = v
        _ => ()
      }
  }
  assert_eq(bad, 1)
}

///|
test "RTP header_len accounts for CSRC and extension headers" {
  let packet = b"\x91\x60\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x02\xbe\xde\x00\x01\x00\x00\x00\x00"
  assert_eq(@rtp.header_len(packet), 24)
  let mut truncated = false
  try {
    let _ = @rtp.header_len(b"\x90\x60\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00")
  } catch {
    e =>
      match e {
        @rtp.Truncated => truncated = true
        _ => ()
      }
  }
  assert_true(truncated)
}

///|
test "RTCP ReceiverReport, Bye and Pli roundtrip and reject truncated input" {
  let rr : @rtp.RtcpPacket = @rtp.ReceiverReport(ssrc=0x11223344U)
  assert_eq(@rtp.RtcpPacket::decode(rr.encode()), rr)
  let bye : @rtp.RtcpPacket = @rtp.Bye(ssrcs=[1U, 2U, 3U])
  assert_eq(@rtp.RtcpPacket::decode(bye.encode()), bye)
  let pli : @rtp.RtcpPacket = @rtp.Pli(sender_ssrc=7U, media_ssrc=8U)
  assert_eq(@rtp.RtcpPacket::decode(pli.encode()), pli)
  let mut truncated = false
  try {
    let _ = @rtp.RtcpPacket::decode(b"\x80\xc8\x00\x06\x00\x00\x00\x01")
  } catch {
    e =>
      match e {
        @rtp.Truncated => truncated = true
        _ => ()
      }
  }
  assert_true(truncated)
  let mut unknown = false
  try {
    let _ = @rtp.RtcpPacket::decode(b"\x80\x7f\x00\x01\x00\x00\x00\x00")
  } catch {
    e =>
      match e {
        @rtp.Truncated => unknown = true
        _ => ()
      }
  }
  assert_true(unknown)
}
