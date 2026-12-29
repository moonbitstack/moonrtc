///|
/// Leaky-bucket packet pacer with explicit nanosecond timestamps for
/// deterministic Sans-I/O media smoothing.
pub struct Pacer {
  mut bitrate_bps : UInt64
  mut budget_bytes : Double
  mut max_burst_bytes : Double
  mut last_ns : Int64
  queue : Array[Bytes]
}

///|
/// Create a packet pacer targeting `bitrate_bps` with a burst allowance in ms.
pub fn Pacer::new(bitrate_bps : UInt64, burst_ms~ : Int32 = 40) -> Pacer {
  let max_burst = bitrate_bps.to_double() * burst_ms.to_double() / 8000.0
  {
    bitrate_bps,
    budget_bytes: max_burst,
    max_burst_bytes: if max_burst < 1500.0 {
      1500.0
    } else {
      max_burst
    },
    last_ns: -1L,
    queue: [],
  }
}

///|
/// Update the pacing bitrate (e.g. from `GccController::target_bps`).
pub fn Pacer::set_bitrate(self : Pacer, bitrate_bps : UInt64) -> Unit {
  self.bitrate_bps = bitrate_bps
  let max_burst = bitrate_bps.to_double() * 40.0 / 8000.0
  self.max_burst_bytes = if max_burst < 1500.0 { 1500.0 } else { max_burst }
  if self.budget_bytes > self.max_burst_bytes {
    self.budget_bytes = self.max_burst_bytes
  }
}

///|
/// Enqueue a packet for paced transmission.
pub fn Pacer::enqueue(self : Pacer, packet : Bytes) -> Unit {
  self.queue.push(packet)
}

///|
/// Number of packets currently waiting in the pacer queue.
pub fn Pacer::pending(self : Pacer) -> Int32 {
  self.queue.length()
}

///|
/// Refill token budget up to `now_ns` and drain all packets permitted by the
/// current pacing budget.
pub fn Pacer::poll(self : Pacer, now_ns : Int64) -> Array[Bytes] {
  if self.last_ns >= 0L && now_ns > self.last_ns {
    let dt_sec = (now_ns - self.last_ns).to_double() / 1.0e9
    let added = self.bitrate_bps.to_double() * dt_sec / 8.0
    self.budget_bytes += added
    if self.budget_bytes > self.max_burst_bytes {
      self.budget_bytes = self.max_burst_bytes
    }
  }
  self.last_ns = now_ns
  let out : Array[Bytes] = []
  while self.queue.length() > 0 {
    let needed = self.queue[0].length().to_double()
    if self.budget_bytes < needed {
      break
    }
    self.budget_bytes -= needed
    out.push(self.queue.remove(0))
  }
  out
}
