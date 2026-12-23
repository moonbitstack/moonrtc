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
