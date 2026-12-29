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
/// User-space SCTP association driving the 4-way handshake, MTU fragmentation,
/// stream reassembly, RE-CONFIG resets, and `T3-rtx` retransmission queue.
pub struct Association {
  local_port : Int32
  remote_port : Int32
  local_vtag : UInt32
  mut remote_vtag : UInt32
  mut next_tsn : UInt32
  mut peer_cum_tsn : UInt32
  stream_seqs : Map[Int32, Int32]
  reassembly : Map[Int32, Array[Byte]]
  reassembly_ppid : Map[Int32, UInt32]
  mut state : AssocState
  received : Array[ReceivedData]
  rtx : RtxQueue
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
    reassembly: Map([]),
    reassembly_ppid: Map([]),
    state: Closed,
    received: [],
    rtx: RtxQueue::new(),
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
  let raw = Packet::encode({
    src_port: self.local_port,
    dst_port: self.remote_port,
    vtag: self.remote_vtag,
    chunks: [Data(flags~, tsn~, stream_id~, seq~, ppid~, payload~)],
  })
  self.rtx.track(tsn, raw, 0L)
  raw
}

///|
/// Split a large payload into MTU-bounded SCTP DATA packets using `B` (0x02)
/// and `E` (0x01) fragmentation flags per RFC 9260 §6.9.
pub fn Association::send_fragmented(
  self : Association,
  stream_id : Int32,
  ppid : UInt32,
  payload : Bytes,
  max_chunk~ : Int32 = 1152,
  unordered~ : Bool = false,
) -> Array[Bytes] {
  if payload.length() <= max_chunk {
    return [self.send(stream_id, ppid, payload, unordered~)]
  }
  let seq = if unordered {
    0
  } else {
    let cur = self.stream_seqs.get(stream_id).unwrap_or(0)
    self.stream_seqs[stream_id] = cur + 1
    cur
  }
  let out : Array[Bytes] = []
  let total = payload.length()
  let mut off = 0
  while off < total {
    let stop = if off + max_chunk < total { off + max_chunk } else { total }
    let is_first = off == 0
    let is_last = stop == total
    let mut f = if unordered { 0x04 } else { 0 }
    if is_first {
      f = f | 0x02
    }
    if is_last {
      f = f | 0x01
    }
    let tsn = self.next_tsn
    self.next_tsn += 1U
    let frag = payload[off:stop].to_owned()
    let raw = Packet::encode({
      src_port: self.local_port,
      dst_port: self.remote_port,
      vtag: self.remote_vtag,
      chunks: [
        Data(flags=f.to_byte(), tsn~, stream_id~, seq~, ppid~, payload=frag),
      ],
    })
    self.rtx.track(tsn, raw, 0L)
    out.push(raw)
    off = stop
  }
  out
}

///|
/// Build an RFC 6525 `RE-CONFIG` packet resetting `stream_ids`.
pub fn Association::send_reconfig(
  self : Association,
  stream_ids : Array[Int32],
) -> Bytes {
  Packet::encode({
    src_port: self.local_port,
    dst_port: self.remote_port,
    vtag: self.remote_vtag,
    chunks: [Reconfig(stream_ids~)],
  })
}

///|
/// Poll any unacknowledged packets whose `T3-rtx` timer has expired at `now_ms`.
pub fn Association::poll_rtx(
  self : Association,
  now_ms : Int64,
) -> Array[Bytes] {
  self.rtx.poll_expired(now_ms)
}

///|
/// Process an incoming SCTP packet: answer INIT, INIT ACK, COOKIE ECHO,
/// HEARTBEAT and SHUTDOWN, reassemble fragmented DATA chunks, handle SACK/RE-CONFIG.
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
      Sack(cum_tsn_ack~, ..) => self.rtx.ack_up_to(cum_tsn_ack)
      Data(flags~, tsn~, stream_id~, ppid~, payload~, ..) => {
        self.peer_cum_tsn = tsn
        let is_begin = (flags.to_int() & 0x02) != 0
        let is_end = (flags.to_int() & 0x01) != 0
        if is_begin && is_end {
          self.received.push({ stream_id, ppid, payload, })
        } else {
          if is_begin {
            let buf : Array[Byte] = []
            for b in payload {
              buf.push(b)
            }
            self.reassembly[stream_id] = buf
            self.reassembly_ppid[stream_id] = ppid
          } else {
            match self.reassembly.get(stream_id) {
              Some(buf) =>
                for b in payload {
                  buf.push(b)
                }
              None => ()
            }
          }
          if is_end {
            match self.reassembly.get(stream_id) {
              Some(buf) => {
                let p = self.reassembly_ppid.get(stream_id).unwrap_or(ppid)
                self.received.push({
                  stream_id,
                  ppid: p,
                  payload: Bytes::from_array(buf),
                })
                self.reassembly.remove(stream_id)
                self.reassembly_ppid.remove(stream_id)
              }
              None => ()
            }
          }
        }
        ack_needed = true
      }
      Reconfig(stream_ids~) =>
        for sid in stream_ids {
          self.stream_seqs.remove(sid)
          self.reassembly.remove(sid)
          self.reassembly_ppid.remove(sid)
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
