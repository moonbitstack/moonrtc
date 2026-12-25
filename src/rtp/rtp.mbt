///|
/// Error raised while parsing an RTP or RTCP packet.
#derive(Eq, Debug)
pub(all) suberror RtpError {
  /// The buffer ends before a required header or field completes.
  Truncated
  /// The two-bit version field is not `2`.
  BadVersion(Int32)
}

///|
pub impl Show for RtpError with fn output(self, logger) {
  match self {
    Truncated => logger.write_string("Truncated")
    BadVersion(v) => logger.write_string("BadVersion(" + v.to_string() + ")")
  }
}

///|
/// Fixed and CSRC fields of an RTP header (RFC 3550 §5.1).
#derive(Eq, Debug)
pub(all) struct Header {
  /// Marker bit, set on the last packet of a video frame or audio talkspurt.
  marker : Bool
  /// 7-bit payload type, for example `96` for dynamic Opus.
  payload_type : Int32
  /// 16-bit sequence number; wraps at 65536.
  seq : Int32
  /// 32-bit sampling instant in the payload's clock rate.
  timestamp : UInt32
  /// Synchronization source identifier of the stream.
  ssrc : UInt32
  /// Contributing source identifiers that shaped the payload.
  csrc : Array[UInt32]
}

///|
/// An RTP media packet: header plus payload bytes.
#derive(Eq, Debug)
pub(all) struct Packet {
  /// RTP header fields.
  header : Header
  /// Payload bytes after the header and any CSRC list.
  payload : Bytes
}

///|
/// An RTCP packet: reports and feedback messages from RFC 3550 and RFC 4585.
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
  /// BYE (PT 203) listing the SSRCs leaving the session.
  Bye(ssrcs~ : Array[UInt32])
  /// Payload-Specific Feedback Picture Loss Indication (PT 206, FMT 1).
  Pli(sender_ssrc~ : UInt32, media_ssrc~ : UInt32)
  /// Transport-Layer Feedback Generic NACK (PT 205, FMT 1).
  Nack(sender_ssrc~ : UInt32, media_ssrc~ : UInt32, pid~ : Int32, blp~ : Int32)
  /// Receiver Estimated Maximum Bitrate (PT 206, FMT 15, draft-alvestrand-rmcat-remb).
  Remb(
    sender_ssrc~ : UInt32,
    media_ssrcs~ : Array[UInt32],
    bitrate_bps~ : UInt64,
  )
}

///|
fn push_bytes(out : Array[Byte], bytes : Bytes) -> Unit {
  for b in bytes {
    out.push(b)
  }
}

///|
fn put_u16(out : Array[Byte], v : Int32) -> Unit {
  let buf = Buffer()
  @fixed.write_u16(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn put_u32(out : Array[Byte], v : UInt32) -> Unit {
  let buf = Buffer()
  @fixed.write_u32(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn get_u16(b : BytesView, off : Int32) -> Int32 {
  @fixed.read_u16(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn get_u32(b : BytesView, off : Int32) -> UInt32 {
  @fixed.read_u32(b, at=off, order=@fixed.Big).unwrap()
}

///|
/// Compute the byte length of the fixed + CSRC + optional extension RTP header.
pub fn header_len(packet : BytesView) -> Int32 raise RtpError {
  if packet.length() < 12 {
    raise Truncated
  }
  let v = (packet[0].to_int() >> 6) & 3
  if v != 2 {
    raise BadVersion(v)
  }
  let cc = packet[0].to_int() & 0x0f
  let has_ext = (packet[0].to_int() & 0x10) != 0
  let mut off = 12 + cc * 4
  if off > packet.length() {
    raise Truncated
  }
  if has_ext {
    if off + 4 > packet.length() {
      raise Truncated
    }
    let ext_words = get_u16(packet, off + 2)
    off += 4 + ext_words * 4
    if off > packet.length() {
      raise Truncated
    }
  }
  off
}

///|
/// Encode the packet in network byte order: fixed header, CSRC list, payload.
pub fn Packet::encode(self : Packet) -> Bytes {
  let out : Array[Byte] = []
  let cc = self.header.csrc.length() & 0x0f
  out.push((0x80 | cc).to_byte())
  let m = if self.header.marker { 0x80 } else { 0 }
  out.push((m | (self.header.payload_type & 0x7f)).to_byte())
  put_u16(out, self.header.seq)
  put_u32(out, self.header.timestamp)
  put_u32(out, self.header.ssrc)
  for i = 0; i < cc; i = i + 1 {
    put_u32(out, self.header.csrc[i])
  }
  for b in self.payload {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Decode an RTP packet, validating version and header length.
pub fn Packet::decode(packet : BytesView) -> Packet raise RtpError {
  let hlen = header_len(packet)
  let cc = packet[0].to_int() & 0x0f
  let csrc : Array[UInt32] = []
  for i = 0; i < cc; i = i + 1 {
    csrc.push(get_u32(packet, 12 + i * 4))
  }
  let header : Header = {
    marker: (packet[1].to_int() & 0x80) != 0,
    payload_type: packet[1].to_int() & 0x7f,
    seq: get_u16(packet, 2),
    timestamp: get_u32(packet, 4),
    ssrc: get_u32(packet, 8),
    csrc,
  }
  { header, payload: packet[hlen:].to_owned(), }
}

///|
/// Encode an RTCP packet in its big-endian wire format.
pub fn RtcpPacket::encode(self : RtcpPacket) -> Bytes {
  let out : Array[Byte] = []
  match self {
    SenderReport(ssrc~, ntp_hi~, ntp_lo~, rtp_ts~, packets~, octets~) => {
      out.push(b'\x80')
      out.push(b'\xc8') // PT=200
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
      out.push(b'\xc9') // PT=201
      put_u16(out, 1)
      put_u32(out, ssrc)
    }
    Bye(ssrcs~) => {
      let sc = ssrcs.length() & 0x1f
      out.push((0x80 | sc).to_byte())
      out.push(b'\xcb') // PT=203
      put_u16(out, sc)
      for s in ssrcs {
        put_u32(out, s)
      }
    }
    Pli(sender_ssrc~, media_ssrc~) => {
      out.push(b'\x81') // FMT=1
      out.push(b'\xce') // PT=206 PSFB
      put_u16(out, 2)
      put_u32(out, sender_ssrc)
      put_u32(out, media_ssrc)
    }
    Nack(sender_ssrc~, media_ssrc~, pid~, blp~) => {
      out.push(b'\x81') // FMT=1
      out.push(b'\xcd') // PT=205 RTPFB
      put_u16(out, 3)
      put_u32(out, sender_ssrc)
      put_u32(out, media_ssrc)
      put_u16(out, pid)
      put_u16(out, blp)
    }
    Remb(sender_ssrc~, media_ssrcs~, bitrate_bps~) => {
      // RFC 4585 PSFB PT=206, FMT=15 (AFB), unique id "REMB"
      let n = media_ssrcs.length() & 0xff
      out.push(b'\x8f') // V=2, FMT=15
      out.push(b'\xce') // PT=206 PSFB
      put_u16(out, 4 + n) // 32-bit words minus 1
      put_u32(out, sender_ssrc)
      put_u32(out, 0U) // media SSRC = 0 per REMB draft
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
/// Decode an RTCP packet by payload type (200, 201, 203, 205, 206).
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
    201 => ReceiverReport(ssrc=get_u32(packet, 4))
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
      if rc == 15 {
        // Application Layer Feedback: check "REMB" identifier
        if packet.length() < 20 {
          raise Truncated
        }
        if packet[12] == b'R' &&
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
          let bitrate_bps = mantissa << exp
          let media_ssrcs : Array[UInt32] = []
          for i = 0; i < num_ssrcs; i = i + 1 {
            media_ssrcs.push(get_u32(packet, 20 + i * 4))
          }
          return Remb(
            sender_ssrc=get_u32(packet, 4),
            media_ssrcs~,
            bitrate_bps~,
          )
        }
      }
      Pli(sender_ssrc=get_u32(packet, 4), media_ssrc=get_u32(packet, 8))
    }
    _ => raise Truncated
  }
}

///|
/// Track RTP sequence wrap-around (RFC 3711 §3.3.1 ROC estimation).
pub struct SeqTracker {
  mut initialized : Bool
  mut max_seq : Int32
  mut roc : UInt32
}

///|
/// Create an uninitialized tracker; the first observed sequence number sets
/// the starting rollover counter.
pub fn SeqTracker::new() -> SeqTracker {
  { initialized: false, max_seq: 0, roc: 0U, }
}

///|
/// Estimate the 48-bit packet index `(roc << 16) | seq` for `seq`.
pub fn SeqTracker::estimate_index(self : SeqTracker, seq : Int32) -> UInt64 {
  if !self.initialized {
    self.initialized = true
    self.max_seq = seq
    return seq.to_uint64()
  }
  let mut guess_roc = self.roc
  if self.max_seq < 32768 {
    if seq - self.max_seq > 32768 {
      if guess_roc > 0U {
        guess_roc -= 1U
      }
    }
  } else if self.max_seq - 32768 > seq {
    guess_roc += 1U
  }
  (guess_roc.to_uint64() << 16) | seq.to_uint64()
}

///|
/// Estimate the index for `seq` and advance the tracker when the packet is
/// newer than the highest one seen so far.
pub fn SeqTracker::update(self : SeqTracker, seq : Int32) -> UInt64 {
  let idx = self.estimate_index(seq)
  let new_roc = (idx >> 16).to_uint()
  if new_roc > self.roc || (new_roc == self.roc && seq > self.max_seq) {
    self.roc = new_roc
    self.max_seq = seq
  }
  idx
}
