///|
/// Send-side ring buffer cache supporting RFC 4588 RTX retransmission wrapping.
pub struct RtxCache {
  cap : Int32
  entries : Map[Int32, Packet]
  order : Array[Int32]
  mut next_rtx_seq : Int32
}

///|
/// Create an RTX packet cache holding at most `cap` recent RTP packets.
pub fn RtxCache::new(cap~ : Int32 = 512) -> RtxCache {
  { cap, entries: Map([]), order: [], next_rtx_seq: 1, }
}

///|
/// Store an outgoing RTP packet in the cache by its 16-bit sequence number.
pub fn RtxCache::put(self : RtxCache, pkt : Packet) -> Unit {
  let seq = pkt.header.seq & 0xffff
  self.entries[seq] = pkt
  self.order.push(seq)
  while self.order.length() > self.cap {
    let old = self.order.remove(0)
    self.entries.remove(old)
  }
}

///|
/// Wrap a cached packet into an RFC 4588 RTX packet carrying the original
/// 16-bit sequence number prepended to the payload.
pub fn RtxCache::build_rtx(
  self : RtxCache,
  orig_seq : Int32,
  rtx_pt : Int32,
  rtx_ssrc : UInt32,
) -> Packet? {
  match self.entries.get(orig_seq & 0xffff) {
    None => None
    Some(orig) => {
      let body : Array[Byte] = [
        ((orig.header.seq >> 8) & 0xff).to_byte(),
        (orig.header.seq & 0xff).to_byte(),
      ]
      for b in orig.payload {
        body.push(b)
      }
      let seq = self.next_rtx_seq
      self.next_rtx_seq = (self.next_rtx_seq + 1) & 0xffff
      Some({
        header: {
          marker: orig.header.marker,
          payload_type: rtx_pt,
          seq,
          timestamp: orig.header.timestamp,
          ssrc: rtx_ssrc,
          csrc: [],
        },
        payload: Bytes::from_array(body),
      })
    }
  }
}

///|
/// Unwrap an RFC 4588 RTX packet back to its original RTP packet given the
/// original payload type and media SSRC.
pub fn unwrap_rtx(
  rtx_pkt : Packet,
  orig_pt : Int32,
  orig_ssrc : UInt32,
) -> Packet raise RtpError {
  if rtx_pkt.payload.length() < 2 {
    raise Truncated
  }
  let orig_seq = (rtx_pkt.payload[0].to_int() << 8) |
    rtx_pkt.payload[1].to_int()
  {
    header: {
      marker: rtx_pkt.header.marker,
      payload_type: orig_pt,
      seq: orig_seq,
      timestamp: rtx_pkt.header.timestamp,
      ssrc: orig_ssrc,
      csrc: [],
    },
    payload: rtx_pkt.payload[2:].to_owned(),
  }
}

///|
/// Receive-side NACK generator with RTT cooldown suppression.
pub struct NackGenerator {
  mut initialized : Bool
  mut highest_seq : Int32
  missing : Map[Int32, Int64]
  cooldown_us : Int64
}

///|
/// Create a NACK generator with re-request cooldown `cooldown_us` (default 50 ms).
pub fn NackGenerator::new(cooldown_us~ : Int64 = 50_000L) -> NackGenerator {
  { initialized: false, highest_seq: 0, missing: Map([]), cooldown_us, }
}

///|
/// Record an arriving RTP sequence number and return any missing sequence
/// numbers ready to be requested via RTCP NACK.
pub fn NackGenerator::on_seq(
  self : NackGenerator,
  seq : Int32,
  now_us : Int64,
) -> Array[Int32] {
  let s = seq & 0xffff
  if !self.initialized {
    self.initialized = true
    self.highest_seq = s
    return []
  }
  self.missing.remove(s)
  let diff = (s - self.highest_seq) & 0xffff
  if diff > 0 && diff < 32768 {
    let mut cur = (self.highest_seq + 1) & 0xffff
    while cur != s {
      self.missing[cur] = -self.cooldown_us
      cur = (cur + 1) & 0xffff
    }
    self.highest_seq = s
  }
  let req : Array[Int32] = []
  for k, last in self.missing {
    if now_us - last >= self.cooldown_us {
      req.push(k)
      self.missing[k] = now_us
    }
  }
  req
}

///|
/// Encode a single-packet XOR parity block (RFC 8627 FlexFEC-style recovery).
pub fn flexfec_encode(packets : Array[Bytes]) -> Bytes {
  let mut max_len = 0
  for p in packets {
    if p.length() > max_len {
      max_len = p.length()
    }
  }
  let parity = Array::make(max_len, b'\x00')
  for p in packets {
    for i = 0; i < p.length(); i = i + 1 {
      parity[i] = (parity[i].to_int() ^ p[i].to_int()).to_byte()
    }
  }
  Bytes::from_array(parity)
}

///|
/// Recover one missing packet from the remaining packets and their FlexFEC parity.
pub fn flexfec_recover(
  present : Array[Bytes],
  parity : Bytes,
  missing_len : Int32,
) -> Bytes {
  let out = Array::make(missing_len, b'\x00')
  let p_len = if parity.length() < missing_len {
    parity.length()
  } else {
    missing_len
  }
  for i = 0; i < p_len; i = i + 1 {
    out[i] = parity[i]
  }
  for p in present {
    let len = if p.length() < missing_len { p.length() } else { missing_len }
    for i = 0; i < len; i = i + 1 {
      out[i] = (out[i].to_int() ^ p[i].to_int()).to_byte()
    }
  }
  Bytes::from_array(out)
}
