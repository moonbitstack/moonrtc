///|
test "H264 Single-NAL and FU-A fragmentation roundtrip" {
  let p = @codec.H264Payloader::new()
  let d = @codec.H264Depayloader::new()
  let small = b"\x65\x01\x02\x03\x04"
  let pkts1 = p.payload(small, 1200)
  assert_eq(pkts1.length(), 1)
  assert_eq(d.depayload(pkts1[0]), Some(small))
  let big_arr : Array[Byte] = [b'\x65']
  for i = 0; i < 300; i = i + 1 {
    big_arr.push((i & 0xff).to_byte())
  }
  let big = Bytes::from_array(big_arr)
  let frags = p.payload(big, 100)
  assert_true(frags.length() >= 3)
  let mut out : Bytes? = None
  for f in frags {
    out = d.depayload(f)
  }
  assert_eq(out, Some(big))
}

///|
test "HEVC, VP8, VP9, AV1, and Opus payload/depayload roundtrips" {
  let hevc_arr : Array[Byte] = [b'\x26', b'\x01']
  for i = 0; i < 250; i = i + 1 {
    hevc_arr.push((i & 0xff).to_byte())
  }
  let hevc = Bytes::from_array(hevc_arr)
  let hp = @codec.HevcPayloader::new()
  let hd = @codec.HevcDepayloader::new()
  let mut h_out : Bytes? = None
  for f in hp.payload(hevc, 80) {
    h_out = hd.depayload(f)
  }
  assert_eq(h_out, Some(hevc))

  let vp8_frame = b"vp8-encoded-payload-data"
  let vp8_p = @codec.Vp8Payloader::new()
  let vp8_d = @codec.Vp8Depayloader::new()
  let vp8_pkts = vp8_p.payload(vp8_frame, 100)
  assert_eq(vp8_d.depayload(vp8_pkts[0]), Some(vp8_frame))

  let vp9_arr : Array[Byte] = []
  for i = 0; i < 200; i = i + 1 {
    vp9_arr.push((i & 0xff).to_byte())
  }
  let vp9 = Bytes::from_array(vp9_arr)
  let vp9_p = @codec.Vp9Payloader::new()
  let vp9_d = @codec.Vp9Depayloader::new()
  let mut v9_out : Bytes? = None
  for f in vp9_p.payload(vp9, 64) {
    v9_out = vp9_d.depayload(f)
  }
  assert_eq(v9_out, Some(vp9))

  let av1_p = @codec.Av1Payloader::new()
  let av1_d = @codec.Av1Depayloader::new()
  let mut a1_out : Bytes? = None
  for f in av1_p.payload(vp9, 64) {
    a1_out = av1_d.depayload(f)
  }
  assert_eq(a1_out, Some(vp9))

  let opus = b"\xfc\x01\x02\x03"
  let toc = @codec.parse_opus_toc(opus)
  assert_eq(toc.config, 31)
  assert_true(toc.stereo)
  assert_eq(toc.frame_code, 0)
  assert_true(@codec.is_opus_dtx(b"\xf8"))
  let op = @codec.OpusPayloader::new()
  let od = @codec.OpusDepayloader::new()
  assert_eq(od.depayload(op.payload(opus, 1200)[0]), Some(opus))
}
