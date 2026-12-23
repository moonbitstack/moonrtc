///|
test "moonrtc formal laws" {
  assert_eq(@laws.clamp_rtp_pt(-1), 0)
  assert_eq(@laws.clamp_rtp_pt(200), 127)
  assert_eq(@laws.clamp_rtp_pt(96), 96)
  assert_eq(@laws.remaining_srtp_budget(12, 1200), 1188)
  assert_true(@laws.valid_ice_priority(100))
}
