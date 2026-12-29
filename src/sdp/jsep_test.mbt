///|
test "JSEP offer/answer state machine, extmap, msid, RTX FID, and codec negotiation" {
  let jsep = @sdp.JsepSession::new()
  let offer = @sdp.parse(
    "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96 97\r\na=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\na=msid:stream1 track1\r\na=ssrc-group:FID 100 101\r\na=rtpmap:96 VP8/90000\r\na=rtpmap:97 H264/90000\r\n",
  )
  let answer = @sdp.parse(
    "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 97\r\na=rtpmap:97 H264/90000\r\n",
  )
  assert_eq(offer.media[0].extmaps().length(), 1)
  assert_eq(offer.media[0].msids(), ["stream1 track1"])
  assert_eq(offer.media[0].rtx_groups(), [(100U, 101U)])
  assert_eq(@sdp.negotiate_codecs(offer.media[0], answer.media[0]), [
    (97, "H264/90000"),
  ])
  jsep.set_local_offer(offer)
  assert_eq(jsep.state, @sdp.HaveLocalOffer)
  jsep.set_remote_answer(answer)
  assert_eq(jsep.state, @sdp.Stable)
  jsep.close()
  assert_eq(jsep.state, @sdp.Closed)
}
