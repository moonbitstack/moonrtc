///|
/// Which RFC 9725 endpoint created a session.
#derive(Eq, Debug)
pub(all) enum EndpointKind {
  /// Ingest endpoint at `POST /whip`.
  Whip
  /// Egress endpoint at `POST /whep`.
  Whep
}

///|
/// A live WHIP or WHEP session created from one offer.
#derive(Eq, Debug)
pub(all) struct Resource {
  /// Server-assigned session identifier, also used in the `Location` header.
  id : String
  /// Endpoint that created the session.
  kind : EndpointKind
  /// Original offer SDP exactly as received.
  offer_sdp : String
  /// Answer SDP returned with status `201`.
  answer_sdp : String
  /// Current entity tag, advanced on every trickle PATCH.
  mut etag : String
  /// Trickle ICE SDP fragments received through PATCH.
  ice_fragments : Array[String]
}

///|
/// Stateful RFC 9725 WHIP & WHEP HTTP signaling router.
pub struct SignalingServer {
  resources : Map[String, Resource]
  mut next_id : Int32
  on_offer : (String, @sdp.SessionDesc, EndpointKind) -> @sdp.SessionDesc
}

///|
/// Create a signaling server. `on_offer` receives the session id, the parsed
/// offer and the endpoint kind, and returns the answer description to serve.
pub fn SignalingServer::new(
  on_offer : (String, @sdp.SessionDesc, EndpointKind) -> @sdp.SessionDesc,
) -> SignalingServer {
  { resources: Map([]), next_id: 1, on_offer, }
}

///|
fn cors_headers() -> Array[(String, String)] {
  [
    ("access-control-allow-origin", "*"),
    ("access-control-allow-methods", "POST, PATCH, DELETE, OPTIONS"),
    ("access-control-allow-headers", "Content-Type, Authorization, If-Match"),
    ("access-control-expose-headers", "Location, ETag"),
  ]
}

///|
fn extract_id(path : String, prefix : String) -> String? {
  if !path.has_prefix(prefix) {
    return None
  }
  let rest = path[prefix.length():].to_owned()
  if rest.length() == 0 {
    None
  } else {
    Some(rest)
  }
}

///|
/// Handle a WHIP/WHEP HTTP request (`POST /whip`, `PATCH /whip/:id`, `DELETE /whip/:id`,
/// `POST /whep`, `DELETE /whep/:id`, `OPTIONS`).
pub fn SignalingServer::handle(
  self : SignalingServer,
  req : @asgi_http.Request,
) -> @asgi_http.Response {
  let headers = cors_headers()
  if req.http_method == "OPTIONS" {
    return @asgi_http.Response::new(204, headers, b"")
  }
  if req.http_method == "POST" && (req.path == "/whip" || req.path == "/whep") {
    let kind = if req.path == "/whip" { Whip } else { Whep }
    let offer_str : String = @utf8.decode_lossy(req.body)
    let offer_desc = try @sdp.parse(offer_str[:]) catch {
      _ => {
        headers.push(("content-type", "text/plain"))
        return @asgi_http.Response::new(400, headers, b"invalid sdp offer")
      }
    } noraise {
      d => d
    }
    let id = "s" + self.next_id.to_string()
    self.next_id += 1
    let ans_desc = (self.on_offer)(id, offer_desc, kind)
    let answer_sdp = @sdp.encode(ans_desc)
    let etag = "\"v1-" + id + "\""
    self.resources[id] = {
      id,
      kind,
      offer_sdp: offer_str,
      answer_sdp,
      etag,
      ice_fragments: [],
    }
    let base = if kind == Whip { "/whip/" } else { "/whep/" }
    headers.push(("location", base + id))
    headers.push(("etag", etag))
    headers.push(("content-type", "application/sdp"))
    return @asgi_http.Response::new(201, headers, @utf8.encode(answer_sdp))
  }
  let maybe_id = match extract_id(req.path, "/whip/") {
    Some(id) => Some(id)
    None => extract_id(req.path, "/whep/")
  }
  match maybe_id {
    Some(id) =>
      match self.resources.get(id) {
        None => @asgi_http.Response::new(404, headers, b"session not found")
        Some(res) =>
          if req.http_method == "PATCH" {
            let frag = @utf8.decode_lossy(req.body)
            res.ice_fragments.push(frag)
            res.etag = "\"v" +
              (res.ice_fragments.length() + 1).to_string() +
              "-" +
              id +
              "\""
            headers.push(("etag", res.etag))
            @asgi_http.Response::new(204, headers, b"")
          } else if req.http_method == "DELETE" {
            self.resources.remove(id)
            @asgi_http.Response::new(200, headers, b"")
          } else {
            @asgi_http.Response::new(405, headers, b"method not allowed")
          }
      }
    None => @asgi_http.Response::new(404, headers, b"not found")
  }
}

///|
/// Return the request handler backed by this server, for use with
/// `@moonasgi` adapters or direct calls.
pub fn SignalingServer::to_handler(
  self : SignalingServer,
) -> (@asgi_http.Request) -> @asgi_http.Response {
  req => self.handle(req)
}
