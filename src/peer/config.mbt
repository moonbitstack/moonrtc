///|
/// Session configuration merged through `@moonknob.Merge` precedence rules.
#derive(Eq, Debug)
pub(all) struct RtcConfig {
  /// Maximum RTP / SCTP payload MTU in bytes.
  mtu : Int32
  /// Trickle ICE connectivity check pacing interval `Ta` in nanoseconds.
  ice_ta_ns : Int64
  /// Minimum GCC target bitrate in bits per second.
  gcc_min_bps : UInt64
  /// Maximum GCC target bitrate in bits per second.
  gcc_max_bps : UInt64
  /// Advertised SCTP receive window in bytes.
  sctp_rwnd : UInt32
  /// Send-side RTX ring buffer capacity in packets.
  rtx_cache_size : Int32
  /// Run the peer's ICE agent in server-side ICE-Lite mode.
  ice_lite : Bool
}

///|
/// Default WebRTC session configuration.
pub fn RtcConfig::default() -> RtcConfig {
  {
    mtu: 1200,
    ice_ta_ns: 50_000_000L,
    gcc_min_bps: 50_000UL,
    gcc_max_bps: 10_000_000UL,
    sctp_rwnd: 65536U,
    rtx_cache_size: 512,
    ice_lite: false,
  }
}

///|
/// Merge a base `RtcConfig` with optional overrides using `@moonknob.Merge`.
pub fn RtcConfig::merge(
  base : RtcConfig,
  mtu? : Int32,
  ice_ta_ns? : Int64,
  gcc_min_bps? : UInt64,
  gcc_max_bps? : UInt64,
  sctp_rwnd? : UInt32,
  rtx_cache_size? : Int32,
  ice_lite? : Bool,
  wins~ : @moonknob.Wins = @moonknob.Extra,
) -> RtcConfig {
  let m = @moonknob.Merge::new(wins)
  {
    mtu: m.pick("mtu", base.mtu, mtu),
    ice_ta_ns: m.pick("ice_ta_ns", base.ice_ta_ns, ice_ta_ns),
    gcc_min_bps: m.pick("gcc_min_bps", base.gcc_min_bps, gcc_min_bps),
    gcc_max_bps: m.pick("gcc_max_bps", base.gcc_max_bps, gcc_max_bps),
    sctp_rwnd: m.pick("sctp_rwnd", base.sctp_rwnd, sctp_rwnd),
    rtx_cache_size: m.pick(
      "rtx_cache_size",
      base.rtx_cache_size,
      rtx_cache_size,
    ),
    ice_lite: m.pick("ice_lite", base.ice_lite, ice_lite),
  }
}
