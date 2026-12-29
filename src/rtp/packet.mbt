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
pub impl @moonward.ErrorClassified for RtpError with fn error_class(self) {
  match self {
    Truncated | BadVersion(_) => @moonward.Refused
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
