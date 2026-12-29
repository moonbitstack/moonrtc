///|
/// RFC 6184 H.264 AVC payloader supporting Single NAL, STAP-A, and FU-A.
pub struct H264Payloader(Unit)

///|
/// Create a new H.264 payloader.
pub fn H264Payloader::new() -> H264Payloader {
  H264Payloader(())
}

///|
/// Packetize a single H.264 NAL unit (without Annex-B start code) into
/// Single-NAL or FU-A fragmented RTP payloads capped at `mtu`.
pub fn H264Payloader::payload(
  _self : H264Payloader,
  nal : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if nal.length() == 0 {
    return []
  }
  if nal.length() <= mtu || mtu < 3 {
    return [nal.to_owned()]
  }
  let nri = nal[0].to_int() & 0x60
  let nal_type = nal[0].to_int() & 0x1f
  let fu_indicator = (nri | 28).to_byte()
  let max_frag = mtu - 2
  let out : Array[Bytes] = []
  let mut off = 1
  while off < nal.length() {
    let stop = if off + max_frag < nal.length() {
      off + max_frag
    } else {
      nal.length()
    }
    let start_bit = if off == 1 { 0x80 } else { 0 }
    let end_bit = if stop == nal.length() { 0x40 } else { 0 }
    let fu_header = (start_bit | end_bit | nal_type).to_byte()
    let pkt : Array[Byte] = [fu_indicator, fu_header]
    for i = off; i < stop; i = i + 1 {
      pkt.push(nal[i])
    }
    out.push(Bytes::from_array(pkt))
    off = stop
  }
  out
}

///|
pub impl Payloader for H264Payloader with fn payload(self, nal, mtu) {
  self.payload(nal, mtu)
}

///|
/// RFC 6184 H.264 AVC depayloader supporting Single NAL, STAP-A, and FU-A.
pub struct H264Depayloader {
  buf : Array[Byte]
}

///|
/// Create a new H.264 depayloader.
pub fn H264Depayloader::new() -> H264Depayloader {
  { buf: [], }
}

///|
/// Depayload one H.264 RTP payload. Returns `Some(nal_bytes)` when a complete
/// NAL unit is ready.
pub fn H264Depayloader::depayload(
  self : H264Depayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() == 0 {
    raise Truncated
  }
  let nal_type = pkt[0].to_int() & 0x1f
  if nal_type >= 1 && nal_type <= 23 {
    return Some(pkt.to_owned())
  }
  if nal_type == 24 {
    // STAP-A: return concatenated first NAL unit if present
    if pkt.length() < 3 {
      raise Truncated
    }
    let sz = (pkt[1].to_int() << 8) | pkt[2].to_int()
    if 3 + sz > pkt.length() {
      raise Truncated
    }
    return Some(pkt[3:3 + sz].to_owned())
  }
  if nal_type == 28 {
    // FU-A
    if pkt.length() < 2 {
      raise Truncated
    }
    let fu_header = pkt[1].to_int()
    let is_start = (fu_header & 0x80) != 0
    let is_end = (fu_header & 0x40) != 0
    let orig_type = fu_header & 0x1f
    let nri = pkt[0].to_int() & 0x60
    if is_start {
      self.buf.clear()
      self.buf.push((nri | orig_type).to_byte())
    }
    for i = 2; i < pkt.length(); i = i + 1 {
      self.buf.push(pkt[i])
    }
    if is_end {
      let out = Bytes::from_array(self.buf)
      self.buf.clear()
      return Some(out)
    }
    return None
  }
  raise InvalidPayload
}

///|
pub impl Depayloader for H264Depayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}
