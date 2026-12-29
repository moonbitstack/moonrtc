///|
/// RFC 7741 VP8 RTP payloader (1-byte payload descriptor).
pub struct Vp8Payloader(Unit)

///|
/// Create a new VP8 payloader.
pub fn Vp8Payloader::new() -> Vp8Payloader {
  Vp8Payloader(())
}

///|
/// Split a VP8 frame into MTU-bounded RTP payloads with `S` start-of-partition bit.
pub fn Vp8Payloader::payload(
  _self : Vp8Payloader,
  frame : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if frame.length() == 0 || mtu < 2 {
    return []
  }
  let max_data = mtu - 1
  let out : Array[Bytes] = []
  let mut off = 0
  while off < frame.length() {
    let stop = if off + max_data < frame.length() {
      off + max_data
    } else {
      frame.length()
    }
    let desc : Byte = if off == 0 { b'\x10' } else { b'\x00' }
    let pkt : Array[Byte] = [desc]
    for i = off; i < stop; i = i + 1 {
      pkt.push(frame[i])
    }
    out.push(Bytes::from_array(pkt))
    off = stop
  }
  out
}

///|
pub impl Payloader for Vp8Payloader with fn payload(self, frame, mtu) {
  self.payload(frame, mtu)
}

///|
/// RFC 7741 VP8 RTP depayloader stripping the payload descriptor.
pub struct Vp8Depayloader(Unit)

///|
/// Create a new VP8 depayloader.
pub fn Vp8Depayloader::new() -> Vp8Depayloader {
  Vp8Depayloader(())
}

///|
/// Strip the VP8 payload descriptor (including optional X/I/L/T/K extensions).
pub fn Vp8Depayloader::depayload(
  _self : Vp8Depayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() < 1 {
    raise Truncated
  }
  let mut off = 1
  let b0 = pkt[0].to_int()
  if (b0 & 0x80) != 0 {
    // X=1
    if off >= pkt.length() {
      raise Truncated
    }
    let ext = pkt[off].to_int()
    off += 1
    if (ext & 0x80) != 0 {
      // I=1 (PictureID)
      if off >= pkt.length() {
        raise Truncated
      }
      if (pkt[off].to_int() & 0x80) != 0 {
        off += 2
      } else {
        off += 1
      }
    }
    if (ext & 0x40) != 0 {
      off += 1 // L=1
    }
    if (ext & 0x20) != 0 || (ext & 0x10) != 0 {
      off += 1 // T or K
    }
  }
  if off > pkt.length() {
    raise Truncated
  }
  Some(pkt[off:].to_owned())
}

///|
pub impl Depayloader for Vp8Depayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}

///|
/// RFC 9628 VP9 RTP payloader with optional flexible SVC descriptor.
pub struct Vp9Payloader(Unit)

///|
/// Create a new VP9 payloader.
pub fn Vp9Payloader::new() -> Vp9Payloader {
  Vp9Payloader(())
}

///|
/// Split a VP9 frame into MTU-bounded RTP payloads setting `B`/`E` layer bits.
pub fn Vp9Payloader::payload(
  _self : Vp9Payloader,
  frame : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if frame.length() == 0 || mtu < 2 {
    return []
  }
  let max_data = mtu - 1
  let out : Array[Bytes] = []
  let mut off = 0
  while off < frame.length() {
    let stop = if off + max_data < frame.length() {
      off + max_data
    } else {
      frame.length()
    }
    let b_bit = if off == 0 { 0x08 } else { 0 }
    let e_bit = if stop == frame.length() { 0x04 } else { 0 }
    let pkt : Array[Byte] = [(b_bit | e_bit).to_byte()]
    for i = off; i < stop; i = i + 1 {
      pkt.push(frame[i])
    }
    out.push(Bytes::from_array(pkt))
    off = stop
  }
  out
}

///|
pub impl Payloader for Vp9Payloader with fn payload(self, frame, mtu) {
  self.payload(frame, mtu)
}

///|
/// RFC 9628 VP9 RTP depayloader reassembling payloads across `B`/`E` markers.
pub struct Vp9Depayloader {
  buf : Array[Byte]
}

///|
/// Create a new VP9 depayloader.
pub fn Vp9Depayloader::new() -> Vp9Depayloader {
  { buf: [], }
}

///|
/// Feed one VP9 RTP payload; returns `Some(frame)` when the `E` bit is set.
pub fn Vp9Depayloader::depayload(
  self : Vp9Depayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() < 1 {
    raise Truncated
  }
  let h = pkt[0].to_int()
  let is_begin = (h & 0x08) != 0
  let is_end = (h & 0x04) != 0
  let mut off = 1
  if (h & 0x80) != 0 {
    // I=1 (PictureID)
    if off >= pkt.length() {
      raise Truncated
    }
    off += if (pkt[off].to_int() & 0x80) != 0 { 2 } else { 1 }
  }
  if (h & 0x20) != 0 {
    off += 1 // L=1
  }
  if off > pkt.length() {
    raise Truncated
  }
  if is_begin {
    self.buf.clear()
  }
  for i = off; i < pkt.length(); i = i + 1 {
    self.buf.push(pkt[i])
  }
  if is_end {
    let out = Bytes::from_array(self.buf)
    self.buf.clear()
    return Some(out)
  }
  None
}

///|
pub impl Depayloader for Vp9Depayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}
