// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// RFC 3550 §6.4.1 interarrival jitter and AIMD receiver bandwidth estimator
/// for generating RTCP REMB feedback without external timers or sockets.
pub struct BandwidthEstimator {
  clock_rate : UInt32
  min_bps : UInt64
  max_bps : UInt64
  mut target_bps : UInt64
  mut jitter : Double
  mut last_transit : Int64?
  mut received_packets : Int64
  mut lost_packets : Int64
}

///|
/// Create a new receiver-side jitter and bitrate estimator.
pub fn BandwidthEstimator::new(
  clock_rate~ : UInt32 = 90000U,
  initial_bps~ : UInt64 = 300_000UL,
  min_bps~ : UInt64 = 50_000UL,
  max_bps~ : UInt64 = 5_000_000UL,
) -> BandwidthEstimator {
  let clamped = if initial_bps < min_bps {
    min_bps
  } else if initial_bps > max_bps {
    max_bps
  } else {
    initial_bps
  }
  {
    clock_rate,
    min_bps,
    max_bps,
    target_bps: clamped,
    jitter: 0.0,
    last_transit: None,
    received_packets: 0L,
    lost_packets: 0L,
  }
}

///|
/// Record an RTP packet arrival (`rtp_ts` in RTP clock ticks, `arrival_ms` in ms)
/// and update the RFC 3550 §6.4.1 smoothed interarrival jitter estimate.
pub fn BandwidthEstimator::on_packet(
  self : BandwidthEstimator,
  rtp_ts : UInt32,
  arrival_ms : Int64,
) -> Unit {
  let arrival_ticks = arrival_ms * self.clock_rate.to_int64() / 1000L
  let transit = arrival_ticks - rtp_ts.to_int64()
  match self.last_transit {
    Some(prev) => {
      let mut d = transit - prev
      if d < 0L {
        d = -d
      }
      self.jitter = self.jitter + (d.to_double() - self.jitter) / 16.0
    }
    None => ()
  }
  self.last_transit = Some(transit)
  self.received_packets += 1L
}

///|
/// Update target bitrate from an observed loss fraction (`0.0..=1.0`):
/// - loss < 2%: multiplicative increase (+8%)
/// - 2% <= loss <= 10%: hold steady
/// - loss > 10%: multiplicative decrease by `1 - 0.5 * loss` (GCC RFC 8888 / draft-ietf-rmcat-gcc).
pub fn BandwidthEstimator::on_loss(
  self : BandwidthEstimator,
  lost : Int64,
  expected : Int64,
) -> UInt64 {
  if lost > 0L {
    self.lost_packets += lost
  }
  if expected <= 0L {
    return self.target_bps
  }
  let frac = lost.to_double() / expected.to_double()
  let next_double = if frac < 0.02 {
    self.target_bps.to_double() * 1.08
  } else if frac <= 0.10 {
    self.target_bps.to_double()
  } else {
    let clamped_frac = if frac > 1.0 { 1.0 } else { frac }
    self.target_bps.to_double() * (1.0 - 0.5 * clamped_frac)
  }
  let next = next_double.to_uint64()
  self.target_bps = if next < self.min_bps {
    self.min_bps
  } else if next > self.max_bps {
    self.max_bps
  } else {
    next
  }
  self.target_bps
}

///|
/// Current RFC 3550 interarrival jitter in RTP clock ticks.
pub fn BandwidthEstimator::jitter(self : BandwidthEstimator) -> Double {
  self.jitter
}

///|
/// Current estimated maximum bitrate in bits per second.
pub fn BandwidthEstimator::target_bps(self : BandwidthEstimator) -> UInt64 {
  self.target_bps
}

///|
/// Build an RTCP REMB feedback packet carrying the current bitrate estimate.
pub fn BandwidthEstimator::build_remb(
  self : BandwidthEstimator,
  sender_ssrc : UInt32,
  media_ssrcs : Array[UInt32],
) -> RtcpPacket {
  Remb(sender_ssrc~, media_ssrcs~, bitrate_bps=self.target_bps)
}
