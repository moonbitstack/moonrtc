///|
/// RFC 3550 §6.4.1 Reception Report Block carried inside SR/RR packets.
#derive(Eq, Debug)
pub(all) struct ReportBlock {
  /// SSRC of the source being reported.
  ssrc : UInt32
  /// Fraction of packets lost since the previous report (0..255).
  fraction_lost : Byte
  /// Cumulative number of packets lost (24-bit signed).
  total_lost : Int32
  /// Extended highest sequence number received.
  last_seq : UInt32
  /// Interarrival jitter estimate.
  jitter : UInt32
  /// Middle 32 bits of NTP timestamp of last SR.
  lsr : UInt32
  /// Delay since last SR in units of 1/65536 seconds.
  dlsr : UInt32
}

///|
/// An RTCP packet: reports and feedback messages from RFC 3550, 3611, 4585, 5104.
#derive(Eq, Debug)
pub(all) enum RtcpPacket {
  /// Sender Report (PT 200) with NTP timestamp, RTP timestamp and counters.
  SenderReport(
    ssrc~ : UInt32,
    ntp_hi~ : UInt32,
    ntp_lo~ : UInt32,
    rtp_ts~ : UInt32,
    packets~ : UInt32,
    octets~ : UInt32,
  )
  /// Receiver Report (PT 201) carrying the reporter SSRC.
  ReceiverReport(ssrc~ : UInt32)
  /// Receiver Report (PT 201) carrying full reception report blocks.
  ReceiverReportFull(ssrc~ : UInt32, reports~ : Array[ReportBlock])
  /// Source Description CNAME chunk (PT 202).
  Sdes(ssrc~ : UInt32, cname~ : String)
  /// BYE (PT 203) listing the SSRCs leaving the session.
  Bye(ssrcs~ : Array[UInt32])
  /// Payload-Specific Feedback Picture Loss Indication (PT 206, FMT 1).
  Pli(sender_ssrc~ : UInt32, media_ssrc~ : UInt32)
  /// Full Intra Request (PT 206, FMT 4, RFC 5104).
  Fir(sender_ssrc~ : UInt32, media_ssrc~ : UInt32, seq_nr~ : Byte)
  /// Extended Report (PT 207, RFC 3611) raw block payload.
  Xr(ssrc~ : UInt32, body~ : Bytes)
  /// Transport-Layer Feedback Generic NACK (PT 205, FMT 1).
  Nack(sender_ssrc~ : UInt32, media_ssrc~ : UInt32, pid~ : Int32, blp~ : Int32)
  /// Receiver Estimated Maximum Bitrate (PT 206, FMT 15).
  Remb(
    sender_ssrc~ : UInt32,
    media_ssrcs~ : Array[UInt32],
    bitrate_bps~ : UInt64,
  )
}

///|
fn encode_report_block(out : Array[Byte], rb : ReportBlock) -> Unit {
  put_u32(out, rb.ssrc)
  out.push(rb.fraction_lost)
  out.push(((rb.total_lost >> 16) & 0xff).to_byte())
  out.push(((rb.total_lost >> 8) & 0xff).to_byte())
  out.push((rb.total_lost & 0xff).to_byte())
  put_u32(out, rb.last_seq)
  put_u32(out, rb.jitter)
  put_u32(out, rb.lsr)
  put_u32(out, rb.dlsr)
}

///|
fn decode_report_block(b : BytesView, off : Int32) -> ReportBlock {
  let raw_lost = (b[off + 5].to_int() << 16) |
    (b[off + 6].to_int() << 8) |
    b[off + 7].to_int()
  let total_lost = if (raw_lost & 0x800000) != 0 {
    raw_lost | 0xff000000
  } else {
    raw_lost
  }
  {
    ssrc: get_u32(b, off),
    fraction_lost: b[off + 4],
    total_lost,
    last_seq: get_u32(b, off + 8),
    jitter: get_u32(b, off + 12),
    lsr: get_u32(b, off + 16),
    dlsr: get_u32(b, off + 20),
  }
}

///|
/// Encode an RTCP packet in its big-endian wire format.
pub fn RtcpPacket::encode(self : RtcpPacket) -> Bytes {
  let out : Array[Byte] = []
  match self {
    SenderReport(ssrc~, ntp_hi~, ntp_lo~, rtp_ts~, packets~, octets~) => {
      out.push(b'\x80')
      out.push(b'\xc8')
      put_u16(out, 6)
      put_u32(out, ssrc)
      put_u32(out, ntp_hi)
      put_u32(out, ntp_lo)
      put_u32(out, rtp_ts)
      put_u32(out, packets)
      put_u32(out, octets)
    }
    ReceiverReport(ssrc~) => {
      out.push(b'\x80')
      out.push(b'\xc9')
      put_u16(out, 1)
      put_u32(out, ssrc)
    }
    ReceiverReportFull(ssrc~, reports~) => {
      let rc = reports.length() & 0x1f
      out.push((0x80 | rc).to_byte())
      out.push(b'\xc9')
      put_u16(out, 1 + rc * 6)
      put_u32(out, ssrc)
      for i = 0; i < rc; i = i + 1 {
        encode_report_block(out, reports[i])
      }
    }
    Sdes(ssrc~, cname~) => {
      let cbytes : Array[Byte] = []
      for ch in cname {
        cbytes.push((ch.to_int() & 0xff).to_byte())
      }
      let body : Array[Byte] = [b'\x01', cbytes.length().to_byte()]
      for b in cbytes {
        body.push(b)
      }
      body.push(b'\x00')
      while body.length() % 4 != 0 {
        body.push(b'\x00')
      }
      out.push(b'\x81')
      out.push(b'\xca')
      put_u16(out, 1 + body.length() / 4)
      put_u32(out, ssrc)
      for b in body {
        out.push(b)
      }
    }
    Bye(ssrcs~) => {
      let sc = ssrcs.length() & 0x1f
      out.push((0x80 | sc).to_byte())
      out.push(b'\xcb')
      put_u16(out, sc)
      for s in ssrcs {
        put_u32(out, s)
      }
    }
    Pli(sender_ssrc~, media_ssrc~) => {
      out.push(b'\x81')
      out.push(b'\xce')
      put_u16(out, 2)
      put_u32(out, sender_ssrc)
      put_u32(out, media_ssrc)
    }
    Fir(sender_ssrc~, media_ssrc~, seq_nr~) => {
      out.push(b'\x84')
      out.push(b'\xce')
      put_u16(out, 4)
      put_u32(out, sender_ssrc)
      put_u32(out, 0U)
      put_u32(out, media_ssrc)
      out.push(seq_nr)
      out.push(b'\x00')
      out.push(b'\x00')
      out.push(b'\x00')
    }
    Xr(ssrc~, body~) => {
      let pad = (4 - body.length() % 4) % 4
      out.push(b'\x80')
      out.push(b'\xcf')
      put_u16(out, 1 + (body.length() + pad) / 4)
      put_u32(out, ssrc)
      for b in body {
        out.push(b)
      }
      for _i = 0; _i < pad; _i = _i + 1 {
        out.push(b'\x00')
      }
    }
    Nack(sender_ssrc~, media_ssrc~, pid~, blp~) => {
      out.push(b'\x81')
      out.push(b'\xcd')
      put_u16(out, 3)
      put_u32(out, sender_ssrc)
      put_u32(out, media_ssrc)
      put_u16(out, pid)
      put_u16(out, blp)
    }
    Remb(sender_ssrc~, media_ssrcs~, bitrate_bps~) => {
      let n = media_ssrcs.length() & 0xff
      out.push(b'\x8f')
      out.push(b'\xce')
      put_u16(out, 4 + n)
      put_u32(out, sender_ssrc)
      put_u32(out, 0U)
      out.push(b'R')
      out.push(b'E')
      out.push(b'M')
      out.push(b'B')
      let mut mantissa = bitrate_bps
      let mut exp = 0
      while mantissa > 0x3ffffUL && exp < 63 {
        mantissa = mantissa >> 1
        exp += 1
      }
      let m = mantissa.to_int() & 0x3ffff
      out.push(n.to_byte())
      out.push((((exp & 0x3f) << 2) | ((m >> 16) & 0x03)).to_byte())
      out.push(((m >> 8) & 0xff).to_byte())
      out.push((m & 0xff).to_byte())
      for i = 0; i < n; i = i + 1 {
        put_u32(out, media_ssrcs[i])
      }
    }
  }
  Bytes::from_array(out)
}

///|
/// Decode an RTCP packet by payload type (200..203, 205..207).
pub fn RtcpPacket::decode(packet : BytesView) -> RtcpPacket raise RtpError {
  if packet.length() < 8 {
    raise Truncated
  }
  let v = (packet[0].to_int() >> 6) & 3
  if v != 2 {
    raise BadVersion(v)
  }
  let pt = packet[1].to_int()
  let rc = packet[0].to_int() & 0x1f
  match pt {
    200 => {
      if packet.length() < 28 {
        raise Truncated
      }
      SenderReport(
        ssrc=get_u32(packet, 4),
        ntp_hi=get_u32(packet, 8),
        ntp_lo=get_u32(packet, 12),
        rtp_ts=get_u32(packet, 16),
        packets=get_u32(packet, 20),
        octets=get_u32(packet, 24),
      )
    }
    201 => {
      let ssrc = get_u32(packet, 4)
      if rc == 0 {
        ReceiverReport(ssrc~)
      } else {
        let reports : Array[ReportBlock] = []
        for i = 0; i < rc && 8 + (i + 1) * 24 <= packet.length(); i = i + 1 {
          reports.push(decode_report_block(packet, 8 + i * 24))
        }
        ReceiverReportFull(ssrc~, reports~)
      }
    }
    202 => {
      let ssrc = get_u32(packet, 4)
      let mut cname = ""
      let mut off = 8
      while off + 2 <= packet.length() {
        let t = packet[off].to_int()
        if t == 0 {
          break
        }
        let len = packet[off + 1].to_int()
        off += 2
        if off + len > packet.length() {
          break
        }
        if t == 1 {
          let sb = StringBuilder()
          for i = 0; i < len; i = i + 1 {
            sb.write_char(packet[off + i].to_int().unsafe_to_char())
          }
          cname = sb.to_string()
        }
        off += len
      }
      Sdes(ssrc~, cname~)
    }
    203 => {
      let ssrcs : Array[UInt32] = []
      for i = 0; i < rc && 4 + (i + 1) * 4 <= packet.length(); i = i + 1 {
        ssrcs.push(get_u32(packet, 4 + i * 4))
      }
      Bye(ssrcs~)
    }
    205 => {
      if packet.length() < 16 {
        raise Truncated
      }
      Nack(
        sender_ssrc=get_u32(packet, 4),
        media_ssrc=get_u32(packet, 8),
        pid=get_u16(packet, 12),
        blp=get_u16(packet, 14),
      )
    }
    206 => {
      if packet.length() < 12 {
        raise Truncated
      }
      if rc == 4 && packet.length() >= 20 {
        return Fir(
          sender_ssrc=get_u32(packet, 4),
          media_ssrc=get_u32(packet, 12),
          seq_nr=packet[16],
        )
      }
      if rc == 15 &&
        packet.length() >= 20 &&
        packet[12] == b'R' &&
        packet[13] == b'E' &&
        packet[14] == b'M' &&
        packet[15] == b'B' {
        let num_ssrcs = packet[16].to_int()
        if packet.length() < 20 + num_ssrcs * 4 {
          raise Truncated
        }
        let exp = (packet[17].to_int() >> 2) & 0x3f
        let mantissa = (((packet[17].to_int() & 0x03) << 16) |
        (packet[18].to_int() << 8) |
        packet[19].to_int()).to_uint64()
        let media_ssrcs : Array[UInt32] = []
        for i = 0; i < num_ssrcs; i = i + 1 {
          media_ssrcs.push(get_u32(packet, 20 + i * 4))
        }
        return Remb(
          sender_ssrc=get_u32(packet, 4),
          media_ssrcs~,
          bitrate_bps=mantissa << exp,
        )
      }
      Pli(sender_ssrc=get_u32(packet, 4), media_ssrc=get_u32(packet, 8))
    }
    207 => Xr(ssrc=get_u32(packet, 4), body=packet[8:].to_owned())
    _ => raise Truncated
  }
}
