///|
/// Error raised while decoding an SCTP packet.
#derive(Eq, Debug)
pub(all) suberror SctpError {
  /// The buffer ends before the header or a chunk completes.
  Truncated
  /// The CRC32c checksum does not match the packet contents.
  BadChecksum
  /// A chunk has an unknown type, a bad length or a short body.
  InvalidChunk
}

///|
pub impl Show for SctpError with fn output(self, logger) {
  match self {
    Truncated => logger.write_string("Truncated")
    BadChecksum => logger.write_string("BadChecksum")
    InvalidChunk => logger.write_string("InvalidChunk")
  }
}

///|
pub impl @moonward.ErrorClassified for SctpError with fn error_class(self) {
  match self {
    Truncated | BadChecksum | InvalidChunk => @moonward.Refused
  }
}

///|
/// An SCTP packet: ports, verification tag and its chunks.
#derive(Eq, Debug)
pub(all) struct Packet {
  /// Source port (5000 for WebRTC data channels).
  src_port : Int32
  /// Destination port.
  dst_port : Int32
  /// Verification tag checked against the peer's initiate tag.
  vtag : UInt32
  /// Chunks in wire order.
  chunks : Array[Chunk]
}

///|
fn push_bytes(out : Array[Byte], bytes : Bytes) -> Unit {
  for b in bytes {
    out.push(b)
  }
}

///|
fn put_u16_be(out : Array[Byte], v : Int32) -> Unit {
  let buf = Buffer()
  @fixed.write_u16(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn put_u32_be(out : Array[Byte], v : UInt32) -> Unit {
  let buf = Buffer()
  @fixed.write_u32(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn put_u32_le(out : Array[Byte], off : Int32, v : UInt32) -> Unit {
  let buf = Buffer()
  @fixed.write_u32(buf, v, order=@fixed.Little)
  let bytes = buf.contents()
  for i in 0..<4 {
    out[off + i] = bytes[i]
  }
}

///|
fn get_u16_be(b : BytesView, off : Int32) -> Int32 {
  @fixed.read_u16(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn get_u32_be(b : BytesView, off : Int32) -> UInt32 {
  @fixed.read_u32(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn get_u32_le(b : BytesView, off : Int32) -> UInt32 {
  @fixed.read_u32(b, at=off, order=@fixed.Little).unwrap()
}

///|
/// RFC 1982 serial-number comparison for 32-bit TSNs: returns true when `a > b`.
pub fn tsn_after(a : UInt32, b : UInt32) -> Bool {
  let diff = a - b
  diff != 0U && diff < 0x80000000U
}

///|
/// Encode an SCTP packet with CRC32c Castagnoli checksum (RFC 9260 §6.8).
pub fn Packet::encode(self : Packet) -> Bytes {
  let out : Array[Byte] = []
  put_u16_be(out, self.src_port)
  put_u16_be(out, self.dst_port)
  put_u32_be(out, self.vtag)
  put_u32_be(out, 0U)
  for c in self.chunks {
    encode_chunk(out, c)
  }
  let sum = @crc32.crc32(Bytes::from_array(out), kind=@crc32.Castagnoli)
  put_u32_le(out, 8, sum)
  Bytes::from_array(out)
}

///|
/// Decode and verify an SCTP packet.
pub fn Packet::decode(packet : BytesView) -> Packet raise SctpError {
  if packet.length() < 12 {
    raise Truncated
  }
  let expected_crc = get_u32_le(packet, 8)
  let zeroed = packet.to_array()
  zeroed[8] = b'\x00'
  zeroed[9] = b'\x00'
  zeroed[10] = b'\x00'
  zeroed[11] = b'\x00'
  let actual_crc = @crc32.crc32(
    Bytes::from_array(zeroed),
    kind=@crc32.Castagnoli,
  )
  if actual_crc != expected_crc {
    raise BadChecksum
  }
  let src_port = get_u16_be(packet, 0)
  let dst_port = get_u16_be(packet, 2)
  let vtag = get_u32_be(packet, 4)
  let chunks : Array[Chunk] = []
  let mut off = 12
  while off < packet.length() {
    if off + 4 > packet.length() {
      raise Truncated
    }
    let ctype = packet[off].to_int()
    let flags = packet[off + 1]
    let clen = get_u16_be(packet, off + 2)
    if clen < 4 || off + clen > packet.length() {
      raise InvalidChunk
    }
    let body = packet[off + 4:off + clen]
    chunks.push(decode_chunk(ctype, flags, body))
    let pad = (4 - clen % 4) % 4
    off += clen + pad
  }
  { src_port, dst_port, vtag, chunks, }
}
