///|
/// Expose a `@whip.SignalingServer` as a single-callable HTTP ASGI 3.0 app
/// runnable on `mooncat` (including `--workers N`) or mountable in `moonapi`.
pub fn whip_to_asgi(
  server : @whip.SignalingServer,
) -> async (
  @asgi_spec.Scope,
  async () -> @asgi_spec.Event,
  async (@asgi_spec.Event) -> Unit,
) -> Unit {
  @moonasgi.to_asgi(server.to_handler())
}

///|
/// Unified ASGI 3.0 WebRTC signaling application supporting:
/// - `Scope::Http`: RFC 9725 WHIP / WHEP signaling (`POST /whip`, `PATCH /whip/:id`, `DELETE /whip/:id`)
/// - `Scope::WebSocket`: trickle-ICE / SDP signaling messages over WebSocket
/// - `Scope::Lifespan`: clean startup/shutdown hooks
pub fn signaling_to_asgi(
  server : @whip.SignalingServer,
  on_ws_message~ : (String) -> String = msg => msg,
) -> async (
  @asgi_spec.Scope,
  async () -> @asgi_spec.Event,
  async (@asgi_spec.Event) -> Unit,
) -> Unit {
  let http_app = whip_to_asgi(server)
  async fn(scope, receive, send) {
    match scope {
      @asgi_spec.Http(_) => http_app(scope, receive, send)
      @asgi_spec.WebSocket(_) => {
        let mut connected = true
        while connected {
          let ev = receive()
          match ev {
            @asgi_spec.WebSocketConnect =>
              send(@asgi_spec.WebSocketAccept(subprotocol=None, headers=[]))
            @asgi_spec.WebSocketReceive(text~, bytes~) =>
              match text {
                Some(t) => send(@asgi_spec.WebSocketSendText(on_ws_message(t)))
                None =>
                  match bytes {
                    Some(b) => send(@asgi_spec.WebSocketSendBytes(b))
                    None => ()
                  }
              }
            @asgi_spec.WebSocketDisconnect(..) => connected = false
            _ => ()
          }
        }
      }
      @asgi_spec.Lifespan(_) => {
        let mut active = true
        while active {
          let ev = receive()
          match ev {
            @asgi_spec.LifespanStartup =>
              send(@asgi_spec.LifespanStartupComplete)
            @asgi_spec.LifespanShutdown => {
              send(@asgi_spec.LifespanShutdownComplete)
              active = false
            }
            _ => ()
          }
        }
      }
      @asgi_spec.WebTransport(_) =>
        send(@asgi_spec.WebTransportReject(status=404, headers=[]))
    }
  }
}

///|
/// Box `signaling_to_asgi` into `@asgi_spec.AsgiApplication::Single`.
pub fn as_app(
  server : @whip.SignalingServer,
  on_ws_message~ : (String) -> String = msg => msg,
) -> @asgi_spec.AsgiApplication {
  @asgi_spec.AsgiApplication::Single(signaling_to_asgi(server, on_ws_message~))
}
