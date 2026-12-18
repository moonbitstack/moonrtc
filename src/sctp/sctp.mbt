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
/// An SCTP chunk (RFC 9260 §3.2) as carried inside a packet.
#derive(Eq, Debug)
pub(all) enum Chunk {
  /// DATA chunk (type 0): user data on one stream with TSN and PPID.
  Data(
    flags~ : Byte,
    tsn~ : UInt32,
    stream_id~ : Int32,
    seq~ : Int32,
    ppid~ : UInt32,
    payload~ : Bytes,
  )
  /// INIT chunk (type 1): association initiation parameters.
  Init(
    init_tag~ : UInt32,
    a_rwnd~ : UInt32,
    out_streams~ : Int32,
    in_streams~ : Int32,
    init_tsn~ : UInt32,
  )
  /// INIT ACK chunk (type 2): initiation parameters plus the state cookie.
  InitAck(
    init_tag~ : UInt32,
    a_rwnd~ : UInt32,
    out_streams~ : Int32,
    in_streams~ : Int32,
    init_tsn~ : UInt32,
    cookie~ : Bytes,
  )
  /// SACK chunk (type 3): cumulative TSN acknowledgement and receive window.
  Sack(cum_tsn_ack~ : UInt32, a_rwnd~ : UInt32)
  /// HEARTBEAT chunk (type 4) carrying opaque info.
  Heartbeat(info~ : Bytes)
  /// HEARTBEAT ACK chunk (type 5) echoing the heartbeat info.
  HeartbeatAck(info~ : Bytes)
  /// ABORT chunk (type 6).
  Abort
  /// SHUTDOWN chunk (type 7) with the final cumulative TSN.
  Shutdown(cum_tsn_ack~ : UInt32)
  /// SHUTDOWN ACK chunk (type 8).
  ShutdownAck
  /// COOKIE ECHO chunk (type 10) returning the state cookie.
  CookieEcho(cookie~ : Bytes)
  /// COOKIE ACK chunk (type 11) completing the handshake.
  CookieAck
  /// FORWARD TSN chunk (type 192) moving the cumulative TSN forward.
  ForwardTsn(new_cum_tsn~ : UInt32)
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
fn append_chunk(
  out : Array[Byte],
  typ : Byte,
  flags : Byte,
  body : BytesView,
) -> Unit {
  out.push(typ)
  out.push(flags)
  put_u16_be(out, 4 + body.length())
  for b in body {
    out.push(b)
  }
  let pad = (4 - body.length() % 4) % 4
  for _i = 0; _i < pad; _i = _i + 1 {
    out.push(b'\x00')
  }
}

///|
fn encode_chunk(out : Array[Byte], chunk : Chunk) -> Unit {
  match chunk {
    Data(flags~, tsn~, stream_id~, seq~, ppid~, payload~) => {
      let body : Array[Byte] = []
      put_u32_be(body, tsn)
      put_u16_be(body, stream_id)
      put_u16_be(body, seq)
      put_u32_be(body, ppid)
      for b in payload {
        body.push(b)
      }
      append_chunk(out, b'\x00', flags, Bytes::from_array(body))
    }
    Init(init_tag~, a_rwnd~, out_streams~, in_streams~, init_tsn~) => {
      let body : Array[Byte] = []
      put_u32_be(body, init_tag)
      put_u32_be(body, a_rwnd)
      put_u16_be(body, out_streams)
      put_u16_be(body, in_streams)
      put_u32_be(body, init_tsn)
      append_chunk(out, b'\x01', b'\x00', Bytes::from_array(body))
    }
    InitAck(init_tag~, a_rwnd~, out_streams~, in_streams~, init_tsn~, cookie~) => {
      let body : Array[Byte] = []
      put_u32_be(body, init_tag)
      put_u32_be(body, a_rwnd)
      put_u16_be(body, out_streams)
      put_u16_be(body, in_streams)
      put_u32_be(body, init_tsn)
      // State Cookie parameter (type=7)
      put_u16_be(body, 7)
      put_u16_be(body, 4 + cookie.length())
      for b in cookie {
        body.push(b)
      }
      let pad = (4 - cookie.length() % 4) % 4
      for _i = 0; _i < pad; _i = _i + 1 {
        body.push(b'\x00')
      }
      append_chunk(out, b'\x02', b'\x00', Bytes::from_array(body))
    }
    Sack(cum_tsn_ack~, a_rwnd~) => {
      let body : Array[Byte] = []
      put_u32_be(body, cum_tsn_ack)
      put_u32_be(body, a_rwnd)
      put_u16_be(body, 0)
      put_u16_be(body, 0)
      append_chunk(out, b'\x03', b'\x00', Bytes::from_array(body))
    }
    Heartbeat(info~) => append_chunk(out, b'\x04', b'\x00', info)
    HeartbeatAck(info~) => append_chunk(out, b'\x05', b'\x00', info)
    Abort => append_chunk(out, b'\x06', b'\x00', b"")
    Shutdown(cum_tsn_ack~) => {
      let body : Array[Byte] = []
      put_u32_be(body, cum_tsn_ack)
      append_chunk(out, b'\x07', b'\x00', Bytes::from_array(body))
    }
    ShutdownAck => append_chunk(out, b'\x08', b'\x00', b"")
    CookieEcho(cookie~) => append_chunk(out, b'\x0a', b'\x00', cookie)
    CookieAck => append_chunk(out, b'\x0b', b'\x00', b"")
    ForwardTsn(new_cum_tsn~) => {
      let body : Array[Byte] = []
      put_u32_be(body, new_cum_tsn)
      append_chunk(out, b'\xc0', b'\x00', Bytes::from_array(body))
    }
  }
}

///|
/// Encode an SCTP packet with CRC32c Castagnoli checksum (RFC 4960 §6.8).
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
    let chunk = match ctype {
      0 => {
        if body.length() < 12 {
          raise InvalidChunk
        }
        Data(
          flags~,
          tsn=get_u32_be(body, 0),
          stream_id=get_u16_be(body, 4),
          seq=get_u16_be(body, 6),
          ppid=get_u32_be(body, 8),
          payload=body[12:].to_owned(),
        )
      }
      1 => {
        if body.length() < 16 {
          raise InvalidChunk
        }
        Init(
          init_tag=get_u32_be(body, 0),
          a_rwnd=get_u32_be(body, 4),
          out_streams=get_u16_be(body, 8),
          in_streams=get_u16_be(body, 10),
          init_tsn=get_u32_be(body, 12),
        )
      }
      2 => {
        if body.length() < 16 {
          raise InvalidChunk
        }
        let mut cookie = b""
        let mut poff = 16
        while poff + 4 <= body.length() {
          let pt = get_u16_be(body, poff)
          let pl = get_u16_be(body, poff + 2)
          if pl < 4 || poff + pl > body.length() {
            break
          }
          if pt == 7 {
            cookie = body[poff + 4:poff + pl].to_owned()
          }
          let ppad = (4 - pl % 4) % 4
          poff += pl + ppad
        }
        InitAck(
          init_tag=get_u32_be(body, 0),
          a_rwnd=get_u32_be(body, 4),
          out_streams=get_u16_be(body, 8),
          in_streams=get_u16_be(body, 10),
          init_tsn=get_u32_be(body, 12),
          cookie~,
        )
      }
      3 => {
        if body.length() < 8 {
          raise InvalidChunk
        }
        Sack(cum_tsn_ack=get_u32_be(body, 0), a_rwnd=get_u32_be(body, 4))
      }
      4 => Heartbeat(info=body.to_owned())
      5 => HeartbeatAck(info=body.to_owned())
      6 => Abort
      7 => {
        if body.length() < 4 {
          raise InvalidChunk
        }
        Shutdown(cum_tsn_ack=get_u32_be(body, 0))
      }
      8 => ShutdownAck
      10 => CookieEcho(cookie=body.to_owned())
      11 => CookieAck
      192 => {
        if body.length() < 4 {
          raise InvalidChunk
        }
        ForwardTsn(new_cum_tsn=get_u32_be(body, 0))
      }
      _ => raise InvalidChunk
    }
    chunks.push(chunk)
    let pad = (4 - clen % 4) % 4
    off += clen + pad
  }
  { src_port, dst_port, vtag, chunks, }
}

///|
/// Handshake state of an SCTP association.
#derive(Eq, Debug)
pub(all) enum AssocState {
  /// No handshake is in progress.
  Closed
  /// INIT was sent and the peer's INIT ACK is awaited.
  CookieWait
  /// INIT ACK was processed and COOKIE ECHO was sent.
  CookieEchoed
  /// COOKIE ACK arrived; data transfer is allowed.
  Established
}

///|
/// A DATA chunk delivered to the application, with its stream and PPID.
#derive(Eq, Debug)
pub(all) struct ReceivedData {
  /// SCTP stream identifier.
  stream_id : Int32
  /// Payload Protocol Identifier, for example `51` for UTF-8 text.
  ppid : UInt32
  /// Delivered payload bytes.
  payload : Bytes
}

///|
/// User-space SCTP association driving the 4-way handshake and data framing.
pub struct Association {
  local_port : Int32
  remote_port : Int32
  local_vtag : UInt32
  mut remote_vtag : UInt32
  mut next_tsn : UInt32
  mut peer_cum_tsn : UInt32
  stream_seqs : Map[Int32, Int32]
  mut state : AssocState
  received : Array[ReceivedData]
}

///|
/// Create a closed association. WebRTC uses ports `5000`, a local
/// verification tag and an initial TSN of `1`.
pub fn Association::new(
  local_port~ : Int32 = 5000,
  remote_port~ : Int32 = 5000,
  local_vtag~ : UInt32 = 0x10203040U,
  initial_tsn~ : UInt32 = 1U,
) -> Association {
  {
    local_port,
    remote_port,
    local_vtag,
    remote_vtag: 0U,
    next_tsn: initial_tsn,
    peer_cum_tsn: 0U,
    stream_seqs: Map([]),
    state: Closed,
    received: [],
  }
}

///|
/// Start the handshake: move to `CookieWait` and return the INIT packet.
pub fn Association::initiate(self : Association) -> Bytes {
  self.state = CookieWait
  Packet::encode({
    src_port: self.local_port,
    dst_port: self.remote_port,
    vtag: 0U,
    chunks: [
      Init(
        init_tag=self.local_vtag,
        a_rwnd=65536U,
        out_streams=256,
        in_streams=256,
        init_tsn=self.next_tsn,
      ),
    ],
  })
}

///|
/// Wrap `payload` in a DATA chunk on `stream_id` with `ppid`, allocating the
/// next TSN and, for ordered delivery, the next stream sequence number.
pub fn Association::send(
  self : Association,
  stream_id : Int32,
  ppid : UInt32,
  payload : Bytes,
  unordered~ : Bool = false,
) -> Bytes {
  let tsn = self.next_tsn
  self.next_tsn += 1U
  let seq = if unordered {
    0
  } else {
    let cur = self.stream_seqs.get(stream_id).unwrap_or(0)
    self.stream_seqs[stream_id] = cur + 1
    cur
  }
  let flags : Byte = if unordered { b'\x07' } else { b'\x03' }
  Packet::encode({
    src_port: self.local_port,
    dst_port: self.remote_port,
    vtag: self.remote_vtag,
    chunks: [Data(flags~, tsn~, stream_id~, seq~, ppid~, payload~)],
  })
}

///|
/// Process an incoming SCTP packet: answer INIT, INIT ACK, COOKIE ECHO,
/// HEARTBEAT and SHUTDOWN, queue DATA chunks and SACK received data.
/// Returns the packets to send back.
pub fn Association::handle_packet(
  self : Association,
  raw : BytesView,
) -> Array[Bytes] raise SctpError {
  let pkt = Packet::decode(raw)
  let replies : Array[Bytes] = []
  let mut ack_needed = false
  for chunk in pkt.chunks {
    match chunk {
      Init(init_tag~, init_tsn~, ..) => {
        self.remote_vtag = init_tag
        self.peer_cum_tsn = init_tsn - 1U
        replies.push(
          Packet::encode({
            src_port: self.local_port,
            dst_port: self.remote_port,
            vtag: self.remote_vtag,
            chunks: [
              InitAck(
                init_tag=self.local_vtag,
                a_rwnd=65536U,
                out_streams=256,
                in_streams=256,
                init_tsn=self.next_tsn,
                cookie=b"moonrtc-cookie",
              ),
            ],
          }),
        )
      }
      InitAck(init_tag~, init_tsn~, cookie~, ..) => {
        self.remote_vtag = init_tag
        self.peer_cum_tsn = init_tsn - 1U
        self.state = CookieEchoed
        replies.push(
          Packet::encode({
            src_port: self.local_port,
            dst_port: self.remote_port,
            vtag: self.remote_vtag,
            chunks: [CookieEcho(cookie~)],
          }),
        )
      }
      CookieEcho(..) => {
        self.state = Established
        replies.push(
          Packet::encode({
            src_port: self.local_port,
            dst_port: self.remote_port,
            vtag: self.remote_vtag,
            chunks: [CookieAck],
          }),
        )
      }
      CookieAck => self.state = Established
      Data(tsn~, stream_id~, ppid~, payload~, ..) => {
        self.peer_cum_tsn = tsn
        self.received.push({ stream_id, ppid, payload, })
        ack_needed = true
      }
      Heartbeat(info~) =>
        replies.push(
          Packet::encode({
            src_port: self.local_port,
            dst_port: self.remote_port,
            vtag: self.remote_vtag,
            chunks: [HeartbeatAck(info~)],
          }),
        )
      Shutdown(..) => {
        self.state = Closed
        replies.push(
          Packet::encode({
            src_port: self.local_port,
            dst_port: self.remote_port,
            vtag: self.remote_vtag,
            chunks: [ShutdownAck],
          }),
        )
      }
      _ => ()
    }
  }
  if ack_needed {
    replies.push(
      Packet::encode({
        src_port: self.local_port,
        dst_port: self.remote_port,
        vtag: self.remote_vtag,
        chunks: [Sack(cum_tsn_ack=self.peer_cum_tsn, a_rwnd=65536U)],
      }),
    )
  }
  replies
}

///|
/// Take the DATA chunks received so far and clear the receive queue.
pub fn Association::drain_received(self : Association) -> Array[ReceivedData] {
  let out = self.received.copy()
  self.received.clear()
  out
}
