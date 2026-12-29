///|
/// In-flight SCTP DATA packet entry tracked by the `T3-rtx` retransmission timer.
struct InFlight {
  tsn : UInt32
  packet : Bytes
  mut sent_ms : Int64
  mut retries : Int32
}

///|
/// `T3-rtx` retransmission queue and congestion window controller (RFC 9260 §7).
pub struct RtxQueue {
  inflight : Array[InFlight]
  rto_ms : Int64
  mut cwnd : Int32
  mut ssthresh : Int32
}

///|
/// Create an empty `T3-rtx` queue with default `rto_ms = 1000` and `cwnd = 4380`.
pub fn RtxQueue::new(
  rto_ms~ : Int64 = 1000L,
  cwnd~ : Int32 = 4380,
  ssthresh~ : Int32 = 65536,
) -> RtxQueue {
  { inflight: [], rto_ms, cwnd, ssthresh, }
}

///|
/// Record a newly sent packet keyed by its TSN.
pub fn RtxQueue::track(
  self : RtxQueue,
  tsn : UInt32,
  packet : Bytes,
  now_ms : Int64,
) -> Unit {
  self.inflight.push({ tsn, packet, sent_ms: now_ms, retries: 0, })
}

///|
/// Retire all in-flight packets cumulatively acknowledged up to `cum_tsn_ack`
/// and advance `cwnd` (slow start / congestion avoidance).
pub fn RtxQueue::ack_up_to(self : RtxQueue, cum_tsn_ack : UInt32) -> Unit {
  let keep : Array[InFlight] = []
  let mut acked = 0
  for item in self.inflight {
    if item.tsn == cum_tsn_ack || tsn_after(cum_tsn_ack, item.tsn) {
      acked += 1
    } else {
      keep.push(item)
    }
  }
  self.inflight.clear()
  for item in keep {
    self.inflight.push(item)
  }
  if acked > 0 {
    if self.cwnd < self.ssthresh {
      self.cwnd += acked * 1200
    } else {
      self.cwnd += 1200
    }
  }
}

///|
/// Return encoded packets whose `T3-rtx` timer expired at `now_ms`, halving
/// `cwnd` on timeout per RFC 9260 §7.2.3.
pub fn RtxQueue::poll_expired(self : RtxQueue, now_ms : Int64) -> Array[Bytes] {
  let out : Array[Bytes] = []
  let mut timed_out = false
  for item in self.inflight {
    if now_ms - item.sent_ms >= self.rto_ms {
      item.sent_ms = now_ms
      item.retries += 1
      out.push(item.packet)
      timed_out = true
    }
  }
  if timed_out {
    self.ssthresh = if self.cwnd / 2 > 4800 { self.cwnd / 2 } else { 4800 }
    self.cwnd = 1200
  }
  out
}

///|
/// Number of currently unacknowledged in-flight packets.
pub fn RtxQueue::pending(self : RtxQueue) -> Int32 {
  self.inflight.length()
}

///|
/// Total number of retransmissions recorded across currently in-flight packets.
pub fn RtxQueue::total_retries(self : RtxQueue) -> Int32 {
  let mut sum = 0
  for item in self.inflight {
    sum += item.retries
  }
  sum
}
