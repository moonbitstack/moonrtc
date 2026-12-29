///|
test "RFC 8285 extensions, TWCC, GCC, Pacer, RTX, FlexFEC, JitterBuffer, and SVC" {
  let pkt : @rtp.Packet = {
    header: {
      marker: true,
      payload_type: 96,
      seq: 10,
      timestamp: 3000U,
      ssrc: 42U,
      csrc: [],
    },
    payload: b"video",
  }
  let wire1 = pkt.encode_with_ext(
    [{ id: 1, data: b"mid0", }],
    profile=@rtp.OneByte,
  )
  let (prof1, entries1) = @rtp.decode_extensions(wire1)
  assert_eq(prof1, @rtp.OneByte)
  assert_eq(entries1.length(), 1)
  assert_eq(entries1[0].data, b"mid0")

  let wire2 = pkt.encode_with_ext(
    [{ id: 20, data: b"tw", }],
    profile=@rtp.TwoByte,
  )
  let (prof2, entries2) = @rtp.decode_extensions(wire2)
  assert_eq(prof2, @rtp.TwoByte)
  assert_eq(entries2[0].id, 20)

  let twcc : @rtp.TwccFeedback = {
    sender_ssrc: 1U,
    media_ssrc: 2U,
    base_seq: 100,
    reference_time: 55,
    fb_pkt_count: b'\x03',
    statuses: [
      @rtp.SmallDelta(4),
      @rtp.NotReceived,
      @rtp.LargeDelta(-200),
      @rtp.SmallDelta(12),
    ],
  }
  assert_eq(@rtp.TwccFeedback::decode(twcc.encode()), twcc)

  let gcc = @rtp.GccController::new(initial_bps=1_000_000UL)
  let mut usage = @rtp.Normal
  for i = 0; i < 15; i = i + 1 {
    usage = gcc.on_delay_sample(
      10_000L,
      10_000L + i.to_int64() * 8_000L,
      i.to_int64() * 20_000L,
    )
  }
  assert_eq(usage, @rtp.Overusing)
  assert_true(gcc.target_bps() < 1_000_000UL)

  let pacer = @rtp.Pacer::new(800_000UL, burst_ms=20)
  pacer.enqueue(Bytes::make(1200, b'\x01'))
  assert_eq(pacer.poll(0L).length(), 1)
  assert_eq(pacer.pending(), 0)

  let cache = @rtp.RtxCache::new(cap=16)
  cache.put(pkt)
  let rtx = cache.build_rtx(10, 97, 99U).unwrap()
  assert_eq(@rtp.unwrap_rtx(rtx, 96, 42U), pkt)

  let nack = @rtp.NackGenerator::new(cooldown_us=50_000L)
  assert_eq(nack.on_seq(1, 0L), [])
  assert_eq(nack.on_seq(3, 10_000L), [2])
  assert_eq(nack.on_seq(4, 20_000L), [])

  let a = b"\x01\x02\x03\x04"
  let b = b"\x0a\x0b\x0c\x0d"
  let parity = @rtp.flexfec_encode([a, b])
  assert_eq(@rtp.flexfec_recover([b], parity, 4), a)

  let jb = @rtp.JitterBuffer::new(max_packets=8, target_delay_ms=10)
  jb.push({ ..pkt, header: { ..pkt.header, seq: 2, marker: true, }, })
  jb.push({ ..pkt, header: { ..pkt.header, seq: 1, marker: false, }, })
  let frame = jb.pop_frame(100L).unwrap()
  assert_eq(frame.packets.length(), 2)
  assert_eq(frame.packets[0].header.seq, 1)

  let dd : @rtp.DependencyDescriptor = {
    start_of_frame: true,
    end_of_frame: true,
    template_id: 2,
    frame_number: 5,
    spatial_id: 1,
    temporal_id: 0,
    ref_deltas: [1, 2],
  }
  assert_eq(@rtp.DependencyDescriptor::decode(dd.encode()), dd)
  assert_true(dd.refs_satisfied([3, 4]))
  assert_false(dd.refs_satisfied([4]))
}
