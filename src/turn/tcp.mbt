///|
/// Transport mode for TURN relay allocations and ICE-TCP (RFC 6062 / RFC 6544).
#derive(Eq, Debug)
pub(all) enum TurnTransport {
  /// Standard UDP transport (`REQUESTED-TRANSPORT = 17`).
  Udp
  /// TCP relay transport (`REQUESTED-TRANSPORT = 6`, RFC 6062).
  Tcp
  /// TLS-over-TCP relay transport (`REQUESTED-TRANSPORT = 6`, RFC 8656).
  Tls
}

///|
/// Build a TURN `Allocate` Request for TCP relay allocations (RFC 6062, transport = 6).
pub fn allocate_tcp_request(
  tx_id : Bytes,
  lifetime~ : UInt32 = 600U,
) -> @stun.Message {
  {
    class: @stun.Request,
    method_: @stun.Allocate,
    tx_id,
    attrs: [@stun.RequestedTransport(b'\x06'), @stun.Lifetime(lifetime)],
  }
}

///|
/// Frame a STUN/TURN/RTP datagram with the RFC 4571 2-byte big-endian length prefix
/// used by ICE-TCP (RFC 6544) and TURN-over-TCP/TLS (RFC 8656).
pub fn frame_encode(packet : BytesView) -> Bytes {
  let len = packet.length()
  let out : Array[Byte] = [
    ((len >> 8) & 0xff).to_byte(),
    (len & 0xff).to_byte(),
  ]
  for b in packet {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Streaming RFC 4571 2-byte length-prefixed frame decoder handling arbitrary
/// TCP chunk splitting and coalescing.
pub struct FrameDecoder {
  buf : Array[Byte]
}

///|
/// Create an empty RFC 4571 streaming frame decoder.
pub fn FrameDecoder::new() -> FrameDecoder {
  { buf: [], }
}

///|
/// Feed raw bytes from a TCP/TLS stream and return all complete decoded frames.
pub fn FrameDecoder::feed(
  self : FrameDecoder,
  chunk : BytesView,
) -> Array[Bytes] {
  for b in chunk {
    self.buf.push(b)
  }
  let frames : Array[Bytes] = []
  let mut off = 0
  while self.buf.length() - off >= 2 {
    let flen = (self.buf[off].to_int() << 8) | self.buf[off + 1].to_int()
    if self.buf.length() - off - 2 < flen {
      break
    }
    let frame : Array[Byte] = []
    for i = 0; i < flen; i = i + 1 {
      frame.push(self.buf[off + 2 + i])
    }
    frames.push(Bytes::from_array(frame))
    off += 2 + flen
  }
  if off > 0 {
    let rem : Array[Byte] = []
    for i = off; i < self.buf.length(); i = i + 1 {
      rem.push(self.buf[i])
    }
    self.buf.clear()
    for b in rem {
      self.buf.push(b)
    }
  }
  frames
}
