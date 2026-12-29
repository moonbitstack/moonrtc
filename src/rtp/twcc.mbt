///|
/// Per-packet receive status in a TWCC feedback message (PT=205, FMT=15).
#derive(Eq, Debug)
pub(all) enum TwccStatus {
  /// Packet not received (`0`).
  NotReceived
  /// Packet received with small delta (`1`, 1 byte, 250 us units).
  SmallDelta(Int32)
  /// Packet received with large or negative delta (`2`, 2 bytes, 250 us units).
  LargeDelta(Int32)
}

///|
/// Decoded transport-wide congestion control feedback message
/// (`draft-holmer-rmcat-transport-wide-cc-extensions`, PT=205, FMT=15).
#derive(Eq, Debug)
pub(all) struct TwccFeedback {
  /// SSRC of the feedback sender.
  sender_ssrc : UInt32
  /// SSRC of the media stream.
  media_ssrc : UInt32
  /// First transport-wide sequence number reported.
  base_seq : Int32
  /// Reference time in 64 ms units (24-bit).
  reference_time : Int32
  /// Feedback packet counter (8-bit).
  fb_pkt_count : Byte
  /// Per-packet receive statuses starting at `base_seq`.
  statuses : Array[TwccStatus]
}

///|
/// Encode a TWCC feedback RTCP packet using status vector chunks and delta bytes.
pub fn TwccFeedback::encode(self : TwccFeedback) -> Bytes {
  let out : Array[Byte] = []
  let body : Array[Byte] = []
  let count = self.statuses.length()
  put_u32(body, self.sender_ssrc)
  put_u32(body, self.media_ssrc)
  put_u16(body, self.base_seq)
  put_u16(body, count)
  body.push(((self.reference_time >> 16) & 0xff).to_byte())
  body.push(((self.reference_time >> 8) & 0xff).to_byte())
  body.push((self.reference_time & 0xff).to_byte())
  body.push(self.fb_pkt_count)
  // Emit 2-bit status vector chunks (7 packets per 16-bit chunk).
  let mut idx = 0
  while idx < count {
    let mut chunk = 0xc000 // T=1 (status vector), S=1 (2-bit symbols)
    for j = 0; j < 7 && idx + j < count; j = j + 1 {
      let sym = match self.statuses[idx + j] {
        NotReceived => 0
        SmallDelta(_) => 1
        LargeDelta(_) => 2
      }
      chunk = chunk | (sym << (12 - j * 2))
    }
    put_u16(body, chunk)
    idx += 7
  }
  for st in self.statuses {
    match st {
      NotReceived => ()
      SmallDelta(d) => body.push((d & 0xff).to_byte())
      LargeDelta(d) => put_u16(body, d & 0xffff)
    }
  }
  while body.length() % 4 != 0 {
    body.push(b'\x00')
  }
  out.push(b'\x8f') // V=2, FMT=15
  out.push(b'\xcd') // PT=205 RTPFB
  put_u16(out, body.length() / 4)
  for b in body {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Decode a TWCC feedback RTCP packet (`PT=205, FMT=15`).
pub fn TwccFeedback::decode(packet : BytesView) -> TwccFeedback raise RtpError {
  if packet.length() < 20 {
    raise Truncated
  }
  let v = (packet[0].to_int() >> 6) & 3
  if v != 2 {
    raise BadVersion(v)
  }
  if packet[1].to_int() != 205 || (packet[0].to_int() & 0x1f) != 15 {
    raise Truncated
  }
  let sender_ssrc = get_u32(packet, 4)
  let media_ssrc = get_u32(packet, 8)
  let base_seq = get_u16(packet, 12)
  let count = get_u16(packet, 14)
  let reference_time = (packet[16].to_int() << 16) |
    (packet[17].to_int() << 8) |
    packet[18].to_int()
  let fb_pkt_count = packet[19]
  let syms : Array[Int32] = []
  let mut off = 20
  while syms.length() < count {
    if off + 2 > packet.length() {
      raise Truncated
    }
    let chunk = get_u16(packet, off)
    off += 2
    if (chunk & 0x8000) == 0 {
      // Run-length chunk
      let sym = (chunk >> 13) & 0x03
      let run = chunk & 0x1fff
      for _i = 0; _i < run && syms.length() < count; _i = _i + 1 {
        syms.push(sym)
      }
    } else if (chunk & 0x4000) == 0 {
      // 1-bit symbol vector (14 packets)
      for j = 0; j < 14 && syms.length() < count; j = j + 1 {
        syms.push((chunk >> (13 - j)) & 0x01)
      }
    } else {
      // 2-bit symbol vector (7 packets)
      for j = 0; j < 7 && syms.length() < count; j = j + 1 {
        syms.push((chunk >> (12 - j * 2)) & 0x03)
      }
    }
  }
  let statuses : Array[TwccStatus] = []
  for sym in syms {
    match sym {
      1 => {
        if off + 1 > packet.length() {
          raise Truncated
        }
        statuses.push(SmallDelta(packet[off].to_int()))
        off += 1
      }
      2 => {
        if off + 2 > packet.length() {
          raise Truncated
        }
        let raw = get_u16(packet, off)
        let signed = if (raw & 0x8000) != 0 { raw - 65536 } else { raw }
        statuses.push(LargeDelta(signed))
        off += 2
      }
      _ => statuses.push(NotReceived)
    }
  }
  { sender_ssrc, media_ssrc, base_seq, reference_time, fb_pkt_count, statuses, }
}
