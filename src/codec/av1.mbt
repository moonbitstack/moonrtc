///|
/// AOMedia AV1 RTP payloader using the 1-byte aggregation header (`Z|Y|W|N`).
pub struct Av1Payloader(Unit)

///|
/// Create a new AV1 payloader.
pub fn Av1Payloader::new() -> Av1Payloader {
  Av1Payloader(())
}

///|
/// Split an AV1 OBU byte stream into MTU-bounded RTP payloads with `Z`/`Y`
/// continuation flags and `W=1` single-element count.
pub fn Av1Payloader::payload(
  _self : Av1Payloader,
  obu : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if obu.length() == 0 || mtu < 2 {
    return []
  }
  let max_data = mtu - 1
  let out : Array[Bytes] = []
  let mut off = 0
  while off < obu.length() {
    let stop = if off + max_data < obu.length() {
      off + max_data
    } else {
      obu.length()
    }
    let z = if off > 0 { 0x80 } else { 0 }
    let y = if stop < obu.length() { 0x40 } else { 0 }
    let w = 0x10 // W=1 (one OBU element, no length prefix needed)
    let hdr = (z | y | w).to_byte()
    let pkt : Array[Byte] = [hdr]
    for i = off; i < stop; i = i + 1 {
      pkt.push(obu[i])
    }
    out.push(Bytes::from_array(pkt))
    off = stop
  }
  out
}

///|
pub impl Payloader for Av1Payloader with fn payload(self, obu, mtu) {
  self.payload(obu, mtu)
}

///|
/// AOMedia AV1 RTP depayloader reassembling fragmented OBU payloads.
pub struct Av1Depayloader {
  buf : Array[Byte]
}

///|
/// Create a new AV1 depayloader.
pub fn Av1Depayloader::new() -> Av1Depayloader {
  { buf: [], }
}

///|
/// Feed one AV1 RTP payload; returns `Some(obu)` when `Y == 0`.
pub fn Av1Depayloader::depayload(
  self : Av1Depayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() < 1 {
    raise Truncated
  }
  let hdr = pkt[0].to_int()
  let z_cont = (hdr & 0x80) != 0
  let y_more = (hdr & 0x40) != 0
  if !z_cont {
    self.buf.clear()
  }
  for i = 1; i < pkt.length(); i = i + 1 {
    self.buf.push(pkt[i])
  }
  if !y_more {
    let out = Bytes::from_array(self.buf)
    self.buf.clear()
    return Some(out)
  }
  None
}

///|
pub impl Depayloader for Av1Depayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}
