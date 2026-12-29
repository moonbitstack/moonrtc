///|
/// Rewrites RTP SSRC, sequence numbers, and timestamps across simulcast/SVC
/// layer switches so downstream decoders see strictly monotonic `+1` sequences
/// and continuous non-regressing timestamps.
pub struct SsrcRewriter {
  out_ssrc : UInt32
  mut initialized : Bool
  mut last_in_ssrc : UInt32
  mut last_in_seq : Int32
  mut last_in_ts : UInt32
  mut last_out_seq : Int32
  mut last_out_ts : UInt32
  mut seq_offset : Int32
  mut ts_offset : UInt32
}

///|
/// Create a rewriter mapping incoming streams onto a single stable `out_ssrc`.
pub fn SsrcRewriter::new(out_ssrc : UInt32) -> SsrcRewriter {
  {
    out_ssrc,
    initialized: false,
    last_in_ssrc: 0U,
    last_in_seq: 0,
    last_in_ts: 0U,
    last_out_seq: 0,
    last_out_ts: 0U,
    seq_offset: 0,
    ts_offset: 0U,
  }
}

///|
/// Rewrite `pkt` for continuous downstream delivery. Automatically adjusts
/// offsets when `pkt.header.ssrc` changes (simulcast/layer hot switch).
pub fn SsrcRewriter::rewrite(
  self : SsrcRewriter,
  pkt : @rtp.Packet,
) -> @rtp.Packet {
  let h = pkt.header
  if !self.initialized {
    self.initialized = true
    self.last_in_ssrc = h.ssrc
    self.last_in_seq = h.seq
    self.last_in_ts = h.timestamp
    self.last_out_seq = h.seq
    self.last_out_ts = h.timestamp
    return { header: { ..h, ssrc: self.out_ssrc, }, payload: pkt.payload, }
  }
  if h.ssrc != self.last_in_ssrc {
    // Switch streams cleanly: next sequence is strictly last_out_seq + 1.
    let target_seq = (self.last_out_seq + 1) & 0xffff
    self.seq_offset = (target_seq - h.seq) & 0xffff
    let target_ts = self.last_out_ts + 3000U
    self.ts_offset = target_ts - h.timestamp
    self.last_in_ssrc = h.ssrc
  }
  let out_seq = (h.seq + self.seq_offset) & 0xffff
  let out_ts = h.timestamp + self.ts_offset
  self.last_in_seq = h.seq
  self.last_in_ts = h.timestamp
  self.last_out_seq = out_seq
  self.last_out_ts = out_ts
  {
    header: { ..h, ssrc: self.out_ssrc, seq: out_seq, timestamp: out_ts, },
    payload: pkt.payload,
  }
}
