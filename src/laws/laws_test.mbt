///|
test "moonrtc formal laws" {
  assert_eq(@laws.clamp_rtp_pt(-1), 0)
  assert_eq(@laws.clamp_rtp_pt(200), 127)
  assert_eq(@laws.clamp_rtp_pt(96), 96)
  assert_eq(@laws.remaining_srtp_budget(12, 1200), 1188)
  assert_true(@laws.valid_ice_priority(100))
  assert_eq(@laws.srtp_roc_step_monotonic(0, 100), 1)
  assert_true(@laws.sctp_tsn_antisymmetric(10, 20))
  assert_eq(@laws.gcc_clamp_bitrate(10, 50, 500), 50)
  assert_eq(@laws.gcc_clamp_bitrate(900, 50, 500), 500)
  assert_eq(@laws.gcc_clamp_bitrate(200, 50, 500), 200)
  assert_eq(@laws.jitter_window_bounded(300, 256), 256)
  assert_eq(@laws.jitter_window_bounded(12, 256), 12)
}
