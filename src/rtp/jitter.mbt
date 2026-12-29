///|
/// Assembled RTP frame emitted by `JitterBuffer`.
#derive(Eq, Debug)
pub(all) struct JitterFrame {
  /// RTP timestamp shared by all packets in the frame.
  timestamp : UInt32
  /// Ordered RTP packets belonging to this frame.
  packets : Array[Packet]
}

///|
/// Adaptive jitter buffer reordering out-of-order RTP packets and assembling
/// complete frames bounded by `max_packets`.
pub struct JitterBuffer {
  max_packets : Int32
  packets : Map[Int32, Packet]
  mut target_delay_ms : Int32
  mut next_seq : Int32?
  mut last_emit_ms : Int64
}

///|
/// Create a jitter buffer with bounded capacity and initial playout delay.
pub fn JitterBuffer::new(
  max_packets~ : Int32 = 256,
  target_delay_ms~ : Int32 = 40,
) -> JitterBuffer {
  {
    max_packets,
    packets: Map([]),
    target_delay_ms,
    next_seq: None,
    last_emit_ms: -1L,
  }
}

///|
/// Insert an incoming RTP packet into the jitter buffer. Drops excess oldest
/// entries when full to preserve the memory bound.
pub fn JitterBuffer::push(self : JitterBuffer, pkt : Packet) -> Unit {
  let seq = pkt.header.seq & 0xffff
  match self.next_seq {
    None => self.next_seq = Some(seq)
    Some(ns) =>
      if self.last_emit_ms < 0L {
        let diff = (ns - seq) & 0xffff
        if diff > 0 && diff < 32768 {
          self.next_seq = Some(seq)
        }
      }
  }
  self.packets[seq] = pkt
  while self.packets.length() > self.max_packets {
    match self.next_seq {
      Some(ns) => {
        self.packets.remove(ns)
        self.next_seq = Some((ns + 1) & 0xffff)
      }
      None => break
    }
  }
}

///|
/// Current number of buffered packets.
pub fn JitterBuffer::len(self : JitterBuffer) -> Int32 {
  self.packets.length()
}

///|
/// Drain the next contiguous sequence-ordered packet when available.
pub fn JitterBuffer::pop(self : JitterBuffer) -> Packet? {
  match self.next_seq {
    None => None
    Some(ns) =>
      match self.packets.get(ns) {
        None => None
        Some(pkt) => {
          self.packets.remove(ns)
          self.next_seq = Some((ns + 1) & 0xffff)
          Some(pkt)
        }
      }
  }
}

///|
/// Pop a complete frame (up to and including a packet with `marker == true`)
/// once all its sequence numbers are present in order.
pub fn JitterBuffer::pop_frame(
  self : JitterBuffer,
  now_ms : Int64,
) -> JitterFrame? {
  if self.last_emit_ms >= 0L &&
    now_ms - self.last_emit_ms < self.target_delay_ms.to_int64() {
    return None
  }
  let start = match self.next_seq {
    Some(s) => s
    None => return None
  }
  let mut cur = start
  let collected : Array[Packet] = []
  let mut found_end = false
  for _i = 0; _i < self.max_packets; _i = _i + 1 {
    match self.packets.get(cur) {
      None => break
      Some(pkt) => {
        collected.push(pkt)
        cur = (cur + 1) & 0xffff
        if pkt.header.marker {
          found_end = true
          break
        }
      }
    }
  }
  if !found_end || collected.length() == 0 {
    return None
  }
  for p in collected {
    self.packets.remove(p.header.seq & 0xffff)
  }
  self.next_seq = Some(cur)
  self.last_emit_ms = now_ms
  Some({ timestamp: collected[0].header.timestamp, packets: collected, })
}

///|
/// Adjust playout delay based on observed jitter (clamped to `10..=500 ms`).
pub fn JitterBuffer::adapt_delay(
  self : JitterBuffer,
  jitter_ms : Int32,
) -> Unit {
  let target = jitter_ms * 2
  self.target_delay_ms = if target < 10 {
    10
  } else if target > 500 {
    500
  } else {
    target
  }
}
