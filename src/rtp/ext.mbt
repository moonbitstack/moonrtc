///|
/// RFC 8285 RTP header extension profile (one-byte `0xBEDE` or two-byte `0x1000`).
#derive(Eq, Debug)
pub(all) enum ExtProfile {
  /// One-byte header form (`0xBEDE`, IDs `1..=14`, lengths `1..=16`).
  OneByte
  /// Two-byte header form (`0x1000`, IDs `1..=255`, lengths `0..=255`).
  TwoByte
}

///|
/// Single RFC 8285 RTP header extension element.
#derive(Eq, Debug)
pub(all) struct ExtEntry {
  /// Extension element identifier.
  id : Int32
  /// Raw extension element bytes.
  data : Bytes
}

///|
/// Encode RFC 8285 header extensions into a 32-bit-aligned extension block
/// including the 4-byte profile + length preamble.
pub fn encode_extensions(
  entries : Array[ExtEntry],
  profile~ : ExtProfile = OneByte,
) -> Bytes {
  let body : Array[Byte] = []
  match profile {
    OneByte =>
      for e in entries {
        if e.id < 1 || e.id > 14 || e.data.length() < 1 || e.data.length() > 16 {
          continue
        }
        let b0 = ((e.id & 0x0f) << 4) | ((e.data.length() - 1) & 0x0f)
        body.push(b0.to_byte())
        for b in e.data {
          body.push(b)
        }
      }
    TwoByte =>
      for e in entries {
        if e.id < 1 || e.id > 255 || e.data.length() > 255 {
          continue
        }
        body.push((e.id & 0xff).to_byte())
        body.push((e.data.length() & 0xff).to_byte())
        for b in e.data {
          body.push(b)
        }
      }
  }
  let pad = (4 - body.length() % 4) % 4
  for _i = 0; _i < pad; _i = _i + 1 {
    body.push(b'\x00')
  }
  let out : Array[Byte] = []
  let magic = match profile {
    OneByte => 0xbede
    TwoByte => 0x1000
  }
  put_u16(out, magic)
  put_u16(out, body.length() / 4)
  for b in body {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Decode RFC 8285 header extensions from an RTP packet's extension block.
/// Returns `(profile, entries)`.
pub fn decode_extensions(
  packet : BytesView,
) -> (ExtProfile, Array[ExtEntry]) raise RtpError {
  if packet.length() < 12 {
    raise Truncated
  }
  if (packet[0].to_int() & 0x10) == 0 {
    return (OneByte, [])
  }
  let cc = packet[0].to_int() & 0x0f
  let ext_off = 12 + cc * 4
  if ext_off + 4 > packet.length() {
    raise Truncated
  }
  let magic = get_u16(packet, ext_off)
  let words = get_u16(packet, ext_off + 2)
  let stop = ext_off + 4 + words * 4
  if stop > packet.length() {
    raise Truncated
  }
  let entries : Array[ExtEntry] = []
  let mut off = ext_off + 4
  if magic == 0xbede {
    while off < stop {
      let b = packet[off].to_int()
      if b == 0 {
        off += 1
        continue
      }
      let id = (b >> 4) & 0x0f
      if id == 15 {
        break
      }
      let len = (b & 0x0f) + 1
      off += 1
      if off + len > stop {
        raise Truncated
      }
      entries.push({ id, data: packet[off:off + len].to_owned(), })
      off += len
    }
    (OneByte, entries)
  } else if (magic & 0xfff0) == 0x1000 {
    while off < stop {
      let id = packet[off].to_int()
      if id == 0 {
        off += 1
        continue
      }
      if off + 1 >= stop {
        raise Truncated
      }
      let len = packet[off + 1].to_int()
      off += 2
      if off + len > stop {
        raise Truncated
      }
      entries.push({ id, data: packet[off:off + len].to_owned(), })
      off += len
    }
    (TwoByte, entries)
  } else {
    (OneByte, [])
  }
}

///|
/// Encode an RTP packet with an RFC 8285 header extension block attached.
pub fn Packet::encode_with_ext(
  self : Packet,
  entries : Array[ExtEntry],
  profile~ : ExtProfile = OneByte,
) -> Bytes {
  let out : Array[Byte] = []
  let cc = self.header.csrc.length() & 0x0f
  let ext_bit = if entries.length() > 0 { 0x10 } else { 0 }
  out.push((0x80 | ext_bit | cc).to_byte())
  let m = if self.header.marker { 0x80 } else { 0 }
  out.push((m | (self.header.payload_type & 0x7f)).to_byte())
  put_u16(out, self.header.seq)
  put_u32(out, self.header.timestamp)
  put_u32(out, self.header.ssrc)
  for i = 0; i < cc; i = i + 1 {
    put_u32(out, self.header.csrc[i])
  }
  if entries.length() > 0 {
    for b in encode_extensions(entries, profile~) {
      out.push(b)
    }
  }
  for b in self.payload {
    out.push(b)
  }
  Bytes::from_array(out)
}
