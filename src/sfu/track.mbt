///|
/// Subscription configuration selecting target simulcast SSRC or SVC layer.
pub struct Subscriber {
  /// Unique subscriber identifier.
  id : String
  /// Stable downstream SSRC emitted to this subscriber.
  rewriter : SsrcRewriter
  /// Selected spatial layer (`0..3`).
  mut target_spatial : Int32
  /// Selected temporal layer (`0..3`).
  mut target_temporal : Int32
  /// Active upstream SSRC (for simulcast switching).
  mut active_ssrc : UInt32?
  /// Last time (in ms) a PLI was forwarded for this subscriber (cooldown).
  mut last_pli_ms : Int64
}

///|
/// Create a new subscriber forwarding onto `out_ssrc`.
pub fn Subscriber::new(
  id : String,
  out_ssrc : UInt32,
  target_spatial~ : Int32 = 2,
  target_temporal~ : Int32 = 2,
) -> Subscriber {
  {
    id,
    rewriter: SsrcRewriter::new(out_ssrc),
    target_spatial,
    target_temporal,
    active_ssrc: None,
    last_pli_ms: -10_000L,
  }
}

///|
/// Switch the subscriber's target SVC spatial and temporal layers.
pub fn Subscriber::select_layer(
  self : Subscriber,
  spatial : Int32,
  temporal : Int32,
) -> Unit {
  self.target_spatial = spatial
  self.target_temporal = temporal
}

///|
/// Switch the subscriber's active simulcast upstream SSRC.
pub fn Subscriber::switch_ssrc(self : Subscriber, ssrc : UInt32) -> Unit {
  self.active_ssrc = Some(ssrc)
}

///|
/// Parse an RFC 6464 audio level extension byte (`0..=127` dBov, lower is louder).
pub fn parse_audio_level(ext_byte : Byte) -> (Bool, Int32) {
  let v = ext_byte.to_int()
  let voice = (v & 0x80) != 0
  let level = v & 0x7f
  (voice, level)
}
