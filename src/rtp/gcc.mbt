///|
/// Open congestion-control interface so callers can plug custom algorithms
/// (e.g. SCReAM, NADA, RL) in place of the built-in RMCAT GCC controller.
pub(open) trait CongestionController {
  /// Record a packet departure/arrival timing sample and loss count.
  fn on_feedback(Self, Int64, Int64, Int64, Int64, Int64) -> Unit
  /// Current target sending bitrate in bits per second.
  fn target_bps(Self) -> UInt64
}

///|
/// Delay-based overuse signal produced by the GCC trendline detector.
#derive(Eq, Debug)
pub(all) enum BandwidthUsage {
  /// Queueing delay is stable.
  Normal
  /// Queueing delay is shrinking.
  Underusing
  /// Queueing delay is growing; sender should back off.
  Overusing
}

///|
/// Dual-stage IETF RMCAT GCC congestion controller combining:
/// 1. Delay-based trendline / overuse detector (Carlucci et al., MMSys 2016)
/// 2. Loss-based AIMD controller (clamped to `[min_bps, max_bps]`).
pub struct GccController {
  min_bps : UInt64
  max_bps : UInt64
  mut target_bps : UInt64
  mut delay_bps : UInt64
  mut loss_bps : UInt64
  mut accumulated_delay_ms : Double
  mut smoothed_delay_ms : Double
  mut prev_trend : Double
  mut overuse_counter : Int32
  mut usage : BandwidthUsage
  samples : Array[(Double, Double)]
  window_size : Int32
  threshold : Double
}

///|
/// Create a new GCC controller bounded to `[min_bps, max_bps]`.
pub fn GccController::new(
  initial_bps~ : UInt64 = 300_000UL,
  min_bps~ : UInt64 = 50_000UL,
  max_bps~ : UInt64 = 10_000_000UL,
  window_size~ : Int32 = 20,
  threshold~ : Double = 12.5,
) -> GccController {
  let clamped = if initial_bps < min_bps {
    min_bps
  } else if initial_bps > max_bps {
    max_bps
  } else {
    initial_bps
  }
  {
    min_bps,
    max_bps,
    target_bps: clamped,
    delay_bps: clamped,
    loss_bps: clamped,
    accumulated_delay_ms: 0.0,
    smoothed_delay_ms: 0.0,
    prev_trend: 0.0,
    overuse_counter: 0,
    usage: Normal,
    samples: [],
    window_size,
    threshold,
  }
}

///|
fn GccController::clamp(self : GccController, bps : UInt64) -> UInt64 {
  if bps < self.min_bps {
    self.min_bps
  } else if bps > self.max_bps {
    self.max_bps
  } else {
    bps
  }
}

///|
fn GccController::trendline_slope(self : GccController) -> Double {
  let n = self.samples.length()
  if n < 2 {
    return 0.0
  }
  let mut sum_x = 0.0
  let mut sum_y = 0.0
  for s in self.samples {
    sum_x += s.0
    sum_y += s.1
  }
  let mean_x = sum_x / n.to_double()
  let mean_y = sum_y / n.to_double()
  let mut num = 0.0
  let mut den = 0.0
  for s in self.samples {
    let dx = s.0 - mean_x
    num += dx * (s.1 - mean_y)
    den += dx * dx
  }
  if den <= 1.0e-9 {
    0.0
  } else {
    num / den
  }
}

///|
/// Feed an arrival-time delay gradient observation `(send_delta_us, recv_delta_us, now_us)`
/// and update the overuse detector and delay-based target bitrate.
pub fn GccController::on_delay_sample(
  self : GccController,
  send_delta_us : Int64,
  recv_delta_us : Int64,
  now_us : Int64,
) -> BandwidthUsage {
  let delta_ms = (recv_delta_us - send_delta_us).to_double() / 1000.0
  self.accumulated_delay_ms += delta_ms
  self.smoothed_delay_ms = self.smoothed_delay_ms * 0.9 +
    self.accumulated_delay_ms * 0.1
  let t_ms = now_us.to_double() / 1000.0
  self.samples.push((t_ms, self.smoothed_delay_ms))
  if self.samples.length() > self.window_size {
    let _ = self.samples.remove(0)
  }
  let slope = self.trendline_slope()
  let modified_trend = slope * self.samples.length().to_double() * 4.0
  if modified_trend > self.threshold {
    if self.prev_trend <= modified_trend {
      self.overuse_counter += 1
      if self.overuse_counter >= 2 {
        self.usage = Overusing
      }
    }
  } else if modified_trend < -self.threshold {
    self.overuse_counter = 0
    self.usage = Underusing
  } else {
    self.overuse_counter = 0
    self.usage = Normal
  }
  self.prev_trend = modified_trend
  let next_delay = match self.usage {
    Overusing => (self.delay_bps.to_double() * 0.85).to_uint64()
    Normal => (self.delay_bps.to_double() * 1.05).to_uint64()
    Underusing => self.delay_bps
  }
  self.delay_bps = self.clamp(next_delay)
  self.target_bps = if self.delay_bps < self.loss_bps {
    self.delay_bps
  } else {
    self.loss_bps
  }
  self.usage
}

///|
/// Update the loss-based stage and combine `min(delay_bps, loss_bps)`.
pub fn GccController::on_loss(
  self : GccController,
  lost : Int64,
  expected : Int64,
) -> UInt64 {
  if expected <= 0L {
    return self.target_bps
  }
  let frac = lost.to_double() / expected.to_double()
  let next = if frac < 0.02 {
    (self.loss_bps.to_double() * 1.08).to_uint64()
  } else if frac <= 0.10 {
    self.loss_bps
  } else {
    let cf = if frac > 1.0 { 1.0 } else { frac }
    (self.loss_bps.to_double() * (1.0 - 0.5 * cf)).to_uint64()
  }
  self.loss_bps = self.clamp(next)
  self.target_bps = if self.delay_bps < self.loss_bps {
    self.delay_bps
  } else {
    self.loss_bps
  }
  self.target_bps
}

///|
/// Feed one combined delay and loss feedback observation into GCC.
pub fn GccController::on_feedback(
  self : GccController,
  send_delta_us : Int64,
  recv_delta_us : Int64,
  now_us : Int64,
  lost : Int64,
  expected : Int64,
) -> Unit {
  let _ = self.on_delay_sample(send_delta_us, recv_delta_us, now_us)
  let _ = self.on_loss(lost, expected)
}

///|
/// Current target sending bitrate in bits per second (`min(delay_bps, loss_bps)`).
pub fn GccController::target_bps(self : GccController) -> UInt64 {
  self.target_bps
}

///|
pub impl CongestionController for GccController with fn on_feedback(
  self,
  send_delta_us,
  recv_delta_us,
  now_us,
  lost,
  expected,
) {
  self.on_feedback(send_delta_us, recv_delta_us, now_us, lost, expected)
}

///|
pub impl CongestionController for GccController with fn target_bps(self) {
  self.target_bps()
}
