///|
test "moonrtc/asgi handles WHIP HTTP scope via whip_to_asgi" {
  let srv = @whip.SignalingServer::new((_id, offer, _kind) => offer)
  let handler = srv.to_handler()
  let scope = @asgi_spec.Scope::Http(
    @asgi_spec.HttpScope::new(http_method="OPTIONS", path="/whip"),
  )
  let evs = @asgi_http.run_http(handler, scope, [
    @asgi_spec.HttpRequest(body=b"", more_body=false),
  ])
  assert_true(evs.length() >= 1)
  match evs[0] {
    @asgi_spec.HttpResponseStart(status~, ..) => assert_eq(status, 204)
    _ => fail("expected HttpResponseStart")
  }
}

///|
test "moonrtc/asgi constructs AsgiApplication::Single" {
  let srv = @whip.SignalingServer::new((_id, offer, _kind) => offer)
  let app = @asgi.as_app(srv)
  match app {
    @asgi_spec.Single(_) => ()
    @asgi_spec.Legacy(_) => fail("expected Single")
  }
}
