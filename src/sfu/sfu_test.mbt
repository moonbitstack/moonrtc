///|
test "SFU SsrcRewriter keeps seq monotonic across simulcast switches" {
  let rw = @sfu.SsrcRewriter::new(9000U)
  let p1 = rw.rewrite({
    header: {
      marker: false,
      payload_type: 96,
      seq: 100,
      timestamp: 3000U,
      ssrc: 1001U,
      csrc: [],
    },
    payload: b"hi-1",
  })
  assert_eq(p1.header.ssrc, 9000U)
  assert_eq(p1.header.seq, 100)
  // Switch upstream SSRC mid-stream
  let p2 = rw.rewrite({
    header: {
      marker: true,
      payload_type: 96,
      seq: 5000,
      timestamp: 12000U,
      ssrc: 2002U,
      csrc: [],
    },
    payload: b"lo-1",
  })
  assert_eq(p2.header.ssrc, 9000U)
  assert_eq(p2.header.seq, 101)
  assert_eq(p2.header.timestamp, 6000U)
}

///|
test "SFU Router SVC filtering, active speaker, and PLI throttling" {
  let router = @sfu.Router::new(pli_cooldown_ms=500L)
  let sub = @sfu.Subscriber::new(
    "sub-1",
    777U,
    target_spatial=1,
    target_temporal=1,
  )
  router.add_subscriber(sub)
  let pkt : @rtp.Packet = {
    header: {
      marker: true,
      payload_type: 96,
      seq: 1,
      timestamp: 9000U,
      ssrc: 111U,
      csrc: [],
    },
    payload: b"layer",
  }
  let dd_high : @rtp.DependencyDescriptor = {
    start_of_frame: true,
    end_of_frame: true,
    template_id: 0,
    frame_number: 2,
    spatial_id: 2,
    temporal_id: 0,
    ref_deltas: [1],
  }
  assert_eq(router.forward(pkt, dd=dd_high).length(), 0)
  let dd_ok : @rtp.DependencyDescriptor = {
    ..dd_high,
    spatial_id: 0,
    temporal_id: 1,
  }
  assert_eq(router.forward(pkt, dd=dd_ok).length(), 1)

  router.update_audio_level("alice", 40)
  router.update_audio_level("bob", 12)
  assert_eq(router.active_speaker(), Some("bob"))
  assert_eq(@sfu.parse_audio_level(b'\x8c'), (true, 12))

  assert_true(router.allow_pli("sub-1", 1000L))
  assert_false(router.allow_pli("sub-1", 1200L))
  assert_true(router.allow_pli("sub-1", 1500L))
}
