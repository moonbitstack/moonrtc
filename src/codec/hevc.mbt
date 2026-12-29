///|
/// RFC 7798 H.265 HEVC payloader supporting Single NAL and FU fragmentation.
pub struct HevcPayloader(Unit)

///|
/// Create a new HEVC payloader.
pub fn HevcPayloader::new() -> HevcPayloader {
  HevcPayloader(())
}

///|
/// Packetize an HEVC NAL unit (2-byte header) into Single-NAL or FU payloads.
pub fn HevcPayloader::payload(
  _self : HevcPayloader,
  nal : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if nal.length() < 2 {
    return if nal.length() == 0 { [] } else { [nal.to_owned()] }
  }
  if nal.length() <= mtu || mtu < 4 {
    return [nal.to_owned()]
  }
  let nal_type = (nal[0].to_int() >> 1) & 0x3f
  let hdr0 = ((49 << 1) | (nal[0].to_int() & 0x01)).to_byte()
  let hdr1 = nal[1]
  let max_frag = mtu - 3
  let out : Array[Bytes] = []
  let mut off = 2
  while off < nal.length() {
    let stop = if off + max_frag < nal.length() {
      off + max_frag
    } else {
      nal.length()
    }
    let s = if off == 2 { 0x80 } else { 0 }
    let e = if stop == nal.length() { 0x40 } else { 0 }
    let fu_hdr = (s | e | nal_type).to_byte()
    let pkt : Array[Byte] = [hdr0, hdr1, fu_hdr]
    for i = off; i < stop; i = i + 1 {
      pkt.push(nal[i])
    }
    out.push(Bytes::from_array(pkt))
    off = stop
  }
  out
}

///|
pub impl Payloader for HevcPayloader with fn payload(self, nal, mtu) {
  self.payload(nal, mtu)
}

///|
/// RFC 7798 H.265 HEVC depayloader supporting Single NAL, AP, and FU.
pub struct HevcDepayloader {
  buf : Array[Byte]
}

///|
/// Create a new HEVC depayloader.
pub fn HevcDepayloader::new() -> HevcDepayloader {
  { buf: [], }
}

///|
/// Depayload one HEVC RTP payload.
pub fn HevcDepayloader::depayload(
  self : HevcDepayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() < 2 {
    raise Truncated
  }
  let nal_type = (pkt[0].to_int() >> 1) & 0x3f
  if nal_type < 48 {
    return Some(pkt.to_owned())
  }
  if nal_type == 48 {
    // Aggregation Packet (AP): return first aggregated NAL
    if pkt.length() < 4 {
      raise Truncated
    }
    let sz = (pkt[2].to_int() << 8) | pkt[3].to_int()
    if 4 + sz > pkt.length() {
      raise Truncated
    }
    return Some(pkt[4:4 + sz].to_owned())
  }
  if nal_type == 49 {
    // Fragmentation Unit (FU)
    if pkt.length() < 3 {
      raise Truncated
    }
    let fu = pkt[2].to_int()
    let is_start = (fu & 0x80) != 0
    let is_end = (fu & 0x40) != 0
    let orig_type = fu & 0x3f
    if is_start {
      self.buf.clear()
      self.buf.push(((orig_type << 1) | (pkt[0].to_int() & 0x01)).to_byte())
      self.buf.push(pkt[1])
    }
    for i = 3; i < pkt.length(); i = i + 1 {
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
pub impl Depayloader for HevcDepayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}
