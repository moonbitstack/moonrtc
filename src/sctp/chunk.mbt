///|
/// An SCTP chunk (RFC 9260 §3.2 / RFC 6525) as carried inside a packet.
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
  /// RE-CONFIG chunk (type 130, RFC 6525) requesting stream resets.
  Reconfig(stream_ids~ : Array[Int32])
  /// FORWARD TSN chunk (type 192) moving the cumulative TSN forward.
  ForwardTsn(new_cum_tsn~ : UInt32)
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
    Reconfig(stream_ids~) => {
      let body : Array[Byte] = []
      // Outgoing SSN Reset Request parameter (type 13)
      put_u16_be(body, 13)
      put_u16_be(body, 16 + stream_ids.length() * 2)
      put_u32_be(body, 0U)
      put_u32_be(body, 0U)
      put_u32_be(body, 0U)
      for sid in stream_ids {
        put_u16_be(body, sid)
      }
      let pad = (4 - stream_ids.length() * 2 % 4) % 4
      for _i = 0; _i < pad; _i = _i + 1 {
        body.push(b'\x00')
      }
      append_chunk(out, b'\x82', b'\x00', Bytes::from_array(body))
    }
    ForwardTsn(new_cum_tsn~) => {
      let body : Array[Byte] = []
      put_u32_be(body, new_cum_tsn)
      append_chunk(out, b'\xc0', b'\x00', Bytes::from_array(body))
    }
  }
}

///|
fn decode_chunk(
  ctype : Int32,
  flags : Byte,
  body : BytesView,
) -> Chunk raise SctpError {
  match ctype {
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
        poff += pl + (4 - pl % 4) % 4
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
    130 => {
      let stream_ids : Array[Int32] = []
      if body.length() >= 16 {
        let mut poff = 16
        while poff + 2 <= body.length() {
          stream_ids.push(get_u16_be(body, poff))
          poff += 2
        }
      }
      Reconfig(stream_ids~)
    }
    192 => {
      if body.length() < 4 {
        raise InvalidChunk
      }
      ForwardTsn(new_cum_tsn=get_u32_be(body, 0))
    }
    _ => raise InvalidChunk
  }
}
