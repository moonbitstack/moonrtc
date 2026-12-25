// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "RTCP REMB encodes and decodes mantissa/exponent bitrate and SSRCs" {
  let remb : @rtp.RtcpPacket = @rtp.Remb(
    sender_ssrc=0x11223344U,
    media_ssrcs=[0xaaaa0001U, 0xbbbb0002U],
    bitrate_bps=1_250_000UL,
  )
  let wire = remb.encode()
  let decoded = @rtp.RtcpPacket::decode(wire)
  match decoded {
    @rtp.Remb(sender_ssrc~, media_ssrcs~, bitrate_bps~) => {
      assert_eq(sender_ssrc, 0x11223344U)
      assert_eq(media_ssrcs, [0xaaaa0001U, 0xbbbb0002U])
      // 18-bit mantissa encoding preserves bitrate within 0.01%
      let diff = if bitrate_bps >= 1_250_000UL {
        bitrate_bps - 1_250_000UL
      } else {
        1_250_000UL - bitrate_bps
      }
      assert_true(diff <= 32UL)
    }
    _ => fail("expected Remb packet")
  }
}

///|
test "BandwidthEstimator tracks RFC 3550 jitter and adjusts REMB bitrate on loss" {
  let bwe = @rtp.BandwidthEstimator::new(initial_bps=400_000UL)
  bwe.on_packet(9000U, 100L)
  bwe.on_packet(18000U, 200L)
  assert_eq(bwe.jitter(), 0.0)
  // 20ms delay spike at 90kHz = 1800 ticks -> jitter increases by 1800/16 = 112.5
  bwe.on_packet(27000U, 320L)
  assert_true(bwe.jitter() > 100.0)
  // Low loss (<2%) grows target bitrate
  let grown = bwe.on_loss(0L, 100L)
  assert_true(grown > 400_000UL)
  // Moderate loss (5%) holds steady
  let held = bwe.on_loss(5L, 100L)
  assert_eq(held, grown)
  // Heavy loss (20%) cuts bitrate
  let cut = bwe.on_loss(20L, 100L)
  assert_true(cut < held)
  let pkt = bwe.build_remb(0x10203040U, [0x99887766U])
  match @rtp.RtcpPacket::decode(pkt.encode()) {
    @rtp.Remb(bitrate_bps~, ..) => assert_true(bitrate_bps > 0UL)
    _ => fail("expected Remb")
  }
}
