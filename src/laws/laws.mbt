///|
/// Clamp an RTP 7-bit payload type to `[0, 127]`.
pub fn clamp_rtp_pt(
  pt : Int32,
) -> Int32 where {
  proof_ensure: r => valid_rtp_pt(r),
} {
  if pt < 0 {
    0
  } else if pt > 127 {
    127
  } else {
    pt
  }
}

///|
/// Compute the remaining SRTP packet budget from `used` to `limit`.
pub fn remaining_srtp_budget(
  used : Int32,
  limit : Int32,
) -> Int32 where {
  proof_require: used >= 0 && limit >= 0 && used <= limit,
  proof_ensure: r => r >= 0 && used + r == limit,
} {
  limit - used
}

///|
/// Verify that an ICE candidate priority is a non-negative 31-bit integer.
pub fn valid_ice_priority(
  pri : Int32,
) -> Bool where {
  proof_require: pri >= 0 && pri <= 2147483647,
  proof_ensure: r => r,
} {
  pri >= 0 && pri <= 2147483647
}

///|
/// Prove that advancing an SRTP rollover counter index stays strictly monotonic
/// and within the non-negative budget before wrap-around.
pub fn srtp_roc_step_monotonic(
  cur : Int32,
  limit : Int32,
) -> Int32 where {
  proof_require: cur >= 0 && cur < limit,
  proof_ensure: r => r > cur && r <= limit,
} {
  cur + 1
}

///|
/// Prove antisymmetry of strict sequence/TSN ordering in the non-wrapping half window.
pub fn sctp_tsn_antisymmetric(
  a : Int32,
  b : Int32,
) -> Bool where {
  proof_require: a >= 0 && b >= 0,
  proof_ensure: r => r,
} {
  !(a < b && b < a)
}

///|
/// Clamp a GCC target bitrate to `[lo, hi]` preserving both bounds.
pub fn gcc_clamp_bitrate(
  bps : Int32,
  lo : Int32,
  hi : Int32,
) -> Int32 where {
  proof_require: lo >= 0 && lo <= hi,
  proof_ensure: r => bounded_bitrate(r, lo, hi),
} {
  if bps < lo {
    lo
  } else if bps > hi {
    hi
  } else {
    bps
  }
}

///|
/// Prove that a bounded jitter buffer count never exceeds `cap`.
pub fn jitter_window_bounded(
  count : Int32,
  cap : Int32,
) -> Int32 where {
  proof_require: count >= 0 && cap >= 0,
  proof_ensure: r => r >= 0 && r <= cap,
} {
  if count > cap {
    cap
  } else {
    count
  }
}
