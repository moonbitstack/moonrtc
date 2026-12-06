///|
test "WHIP POST, PATCH trickle ICE, and DELETE lifecycle" {
  let srv = @whip.SignalingServer::new((_id, _offer, _kind) => {
    @sdp.data_channel_sdp(
      { ufrag: "ans", pwd: "answer-pwd-22-bytes-ok", },
      { alg: "sha-256", hash: "11:22:33", },
      @sdp.Passive,
    )
  })
  let offer = @sdp.encode(
    @sdp.data_channel_sdp(
      { ufrag: "off", pwd: "offer-pwd-22-bytes-ok!", },
      { alg: "sha-256", hash: "AA:BB:CC", },
      @sdp.Actpass,
    ),
  )
  let post_req : @asgi_http.Request = {
    http_method: "POST",
    path: "/whip",
    query_string: b"",
    headers: [("content-type", "application/sdp")],
    body: @utf8.encode(offer),
  }
  let r1 = srv.handle(post_req)
  assert_eq(r1.status, 201)
  assert_eq(r1.header("location"), Some("/whip/s1"))

  let patch_req : @asgi_http.Request = {
    http_method: "PATCH",
    path: "/whip/s1",
    query_string: b"",
    headers: [("content-type", "application/trickle-ice-sdpfrag")],
    body: b"a=candidate:1 1 udp 2130706431 127.0.0.1 50000 typ host\r\n",
  }
  let r2 = srv.handle(patch_req)
  assert_eq(r2.status, 204)

  let del_req : @asgi_http.Request = {
    http_method: "DELETE",
    path: "/whip/s1",
    query_string: b"",
    headers: [],
    body: b"",
  }
  let r3 = srv.handle(del_req)
  assert_eq(r3.status, 200)
  assert_eq(srv.handle(del_req).status, 404)
}
