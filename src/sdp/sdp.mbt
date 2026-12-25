///|
/// Error raised while parsing an SDP description.
#derive(Eq, Debug)
pub(all) suberror SdpError {
  /// A line is shorter than two characters or lacks the `x=` prefix.
  MalformedLine(String)
  /// A field value has the wrong syntax, range or enum spelling.
  InvalidValue(String)
}

///|
pub impl Show for SdpError with fn output(self, logger) {
  match self {
    MalformedLine(s) => logger.write_string("MalformedLine(" + s + ")")
    InvalidValue(s) => logger.write_string("InvalidValue(" + s + ")")
  }
}

///|
/// DTLS role advertised in `a=setup:...` (RFC 4145, RFC 8842).
#derive(Eq, Debug)
pub(all) enum SetupRole {
  /// The endpoint can be either the DTLS client or the server.
  Actpass
  /// The endpoint takes the DTLS client role.
  Active
  /// The endpoint takes the DTLS server role.
  Passive
}

///|
pub impl Show for SetupRole with fn output(self, logger) {
  match self {
    Actpass => logger.write_string("actpass")
    Active => logger.write_string("active")
    Passive => logger.write_string("passive")
  }
}

///|
/// Certificate fingerprint from `a=fingerprint:<alg> <hash>`.
#derive(Eq, Debug)
pub(all) struct Fingerprint {
  /// Hash algorithm name, for example `sha-256`.
  alg : String
  /// Colon-separated hexadecimal digest.
  hash : String
}

///|
/// ICE user fragment and password from `a=ice-ufrag` and `a=ice-pwd`.
#derive(Eq, Debug)
pub(all) struct IceCreds {
  /// Short-term username fragment.
  ufrag : String
  /// Long-term credential password.
  pwd : String
}

///|
/// One ICE candidate from an `a=candidate:` attribute.
#derive(Eq, Debug)
pub(all) struct CandidateLine {
  /// Foundation grouping equivalent candidates.
  foundation : String
  /// Component identifier, `1` for RTP.
  component : Int32
  /// Transport protocol, usually `udp`.
  transport : String
  /// 32-bit candidate priority.
  priority : UInt32
  /// IP address or host name.
  address : String
  /// Transport port.
  port : Int32
  /// Candidate type: `host`, `srflx`, `prflx` or `relay`.
  typ : String
}

///|
/// One `m=` media section with its ICE, DTLS and codec attributes.
#derive(Eq, Debug)
pub(all) struct MediaDesc {
  /// Media kind, for example `application` or `audio`.
  kind : String
  /// Transport port from the `m=` line.
  port : Int32
  /// Transport profile, for example `UDP/DTLS/SCTP`.
  proto : String
  /// Media formats or payload types listed on the `m=` line.
  formats : Array[String]
  /// Bundle group tag from `a=mid`.
  mid : String?
  /// DTLS role from `a=setup`.
  setup : SetupRole?
  /// Media-level ICE credentials when present.
  ice : IceCreds?
  /// Media-level certificate fingerprint when present.
  fingerprint : Fingerprint?
  /// Candidates advertised for this media section.
  candidates : Array[CandidateLine]
  /// `a=rtpmap` entries as `(payload type, encoding)`.
  rtpmaps : Array[(Int32, String)]
  /// `a=fmtp` entries as `(payload type, parameters)`.
  fmtps : Array[(Int32, String)]
  /// Other media-level attributes as `(name, value)` pairs.
  attrs : Array[(String, String)]
}

///|
/// An SDP session description with session-level fields and media sections.
#derive(Eq, Debug)
pub(all) struct SessionDesc {
  /// Protocol version from `v=`.
  version : Int32
  /// Origin line value from `o=`.
  origin : String
  /// Session name from `s=`.
  session_name : String
  /// Session-level ICE credentials when present.
  ice : IceCreds?
  /// Session-level certificate fingerprint when present.
  fingerprint : Fingerprint?
  /// Bundle mids from `a=group:BUNDLE`.
  group_bundle : Array[String]
  /// Media sections in document order.
  media : Array[MediaDesc]
  /// Other session-level attributes as `(name, value)` pairs.
  attrs : Array[(String, String)]
}

///|
fn parse_uint32(s : StringView) -> UInt32 raise SdpError {
  if s.length() == 0 {
    raise InvalidValue(s.to_owned())
  }
  let mut acc : UInt64 = 0UL
  for ch in s {
    if ch < '0' || ch > '9' {
      raise InvalidValue(s.to_owned())
    }
    acc = acc * 10UL + (ch.to_int() - '0'.to_int()).to_uint64()
    if acc > 0xFFFF_FFFFUL {
      raise InvalidValue(s.to_owned())
    }
  }
  acc.to_uint()
}

///|
fn parse_int32(s : StringView) -> Int32 raise SdpError {
  if s.length() == 0 {
    raise InvalidValue(s.to_owned())
  }
  let (neg, digits) = if s[0] == '-' { (true, s[1:]) } else { (false, s) }
  let u = parse_uint32(digits)
  let v = u.reinterpret_as_int()
  if neg {
    -v
  } else {
    v
  }
}

///|
fn split_spaces(s : String) -> Array[String] {
  let out : Array[String] = []
  for part in s.split(" ") {
    let owned = part.to_owned()
    if owned.length() > 0 {
      out.push(owned)
    }
  }
  out
}

///|
fn parse_setup(v : String) -> SetupRole raise SdpError {
  match v {
    "actpass" => Actpass
    "active" => Active
    "passive" => Passive
    _ => raise InvalidValue("setup: " + v)
  }
}

///|
fn parse_fingerprint(v : String) -> Fingerprint raise SdpError {
  let parts = split_spaces(v)
  if parts.length() < 2 {
    raise InvalidValue("fingerprint: " + v)
  }
  { alg: parts[0], hash: parts[1], }
}

///|
fn parse_candidate(v : String) -> CandidateLine raise SdpError {
  let parts = split_spaces(v)
  if parts.length() < 8 {
    raise InvalidValue("candidate: " + v)
  }
  let mut typ = "host"
  let mut i = 6
  while i + 1 < parts.length() {
    if parts[i] == "typ" {
      typ = parts[i + 1]
      break
    }
    i += 2
  }
  {
    foundation: parts[0],
    component: parse_int32(parts[1]),
    transport: parts[2].to_lower(),
    priority: parse_uint32(parts[3]),
    address: parts[4],
    port: parse_int32(parts[5]),
    typ,
  }
}

///|
fn split_attr(v : String) -> (String, String) {
  match v.find(":") {
    None => (v, "")
    Some(idx) => {
      let k = v[:idx].to_owned()
      let val = v[idx + 1:].to_owned()
      (k, val)
    }
  }
}

///|
/// Parse an SDP string (CRLF or LF line endings).
pub fn parse(input : StringView) -> SessionDesc raise SdpError {
  let mut version : Int32 = 0
  let mut origin = "- 0 0 IN IP4 127.0.0.1"
  let mut session_name = "-"
  let mut sess_ufrag : String? = None
  let mut sess_pwd : String? = None
  let mut sess_fp : Fingerprint? = None
  let group_bundle : Array[String] = []
  let sess_attrs : Array[(String, String)] = []
  let media : Array[MediaDesc] = []

  let mut cur_kind : String? = None
  let mut cur_port : Int32 = 9
  let mut cur_proto = "UDP/TLS/RTP/SAVPF"
  let mut cur_formats : Array[String] = []
  let mut cur_mid : String? = None
  let mut cur_setup : SetupRole? = None
  let mut cur_ufrag : String? = None
  let mut cur_pwd : String? = None
  let mut cur_fp : Fingerprint? = None
  let mut cur_cands : Array[CandidateLine] = []
  let mut cur_rtpmaps : Array[(Int32, String)] = []
  let mut cur_fmtps : Array[(Int32, String)] = []
  let mut cur_attrs : Array[(String, String)] = []

  let flush_media = () => {
    match cur_kind {
      None => ()
      Some(kind) => {
        let ice = match (cur_ufrag, cur_pwd) {
          (Some(u), Some(p)) => Some({ ufrag: u, pwd: p, })
          _ => None
        }
        media.push({
          kind,
          port: cur_port,
          proto: cur_proto,
          formats: cur_formats,
          mid: cur_mid,
          setup: cur_setup,
          ice,
          fingerprint: cur_fp,
          candidates: cur_cands,
          rtpmaps: cur_rtpmaps,
          fmtps: cur_fmtps,
          attrs: cur_attrs,
        })
        cur_kind = None
        cur_mid = None
        cur_setup = None
        cur_ufrag = None
        cur_pwd = None
        cur_fp = None
        cur_cands = []
        cur_rtpmaps = []
        cur_fmtps = []
        cur_attrs = []
      }
    }
  }

  for raw_line in input.to_owned().split("\n") {
    let line = raw_line.trim().to_owned()
    if line.length() == 0 {
      continue
    }
    if line.length() < 2 || line[1] != '=' {
      raise MalformedLine(line)
    }
    let prefix = line[0]
    let val = line[2:].to_owned()
    match prefix {
      'v' => version = parse_int32(val)
      'o' => origin = val
      's' => session_name = val
      'm' => {
        flush_media()
        let parts = split_spaces(val)
        if parts.length() < 4 {
          raise MalformedLine(line)
        }
        cur_kind = Some(parts[0])
        cur_port = parse_int32(parts[1])
        cur_proto = parts[2]
        let fmts : Array[String] = []
        for i = 3; i < parts.length(); i = i + 1 {
          fmts.push(parts[i])
        }
        cur_formats = fmts
      }
      'a' => {
        let (k, av) = split_attr(val)
        match cur_kind {
          None =>
            match k {
              "ice-ufrag" => sess_ufrag = Some(av)
              "ice-pwd" => sess_pwd = Some(av)
              "fingerprint" => sess_fp = Some(parse_fingerprint(av))
              "group" => {
                let parts = split_spaces(av)
                if parts.length() >= 2 && parts[0] == "BUNDLE" {
                  for i = 1; i < parts.length(); i = i + 1 {
                    group_bundle.push(parts[i])
                  }
                } else {
                  sess_attrs.push((k, av))
                }
              }
              _ => sess_attrs.push((k, av))
            }
          Some(_) =>
            match k {
              "mid" => cur_mid = Some(av)
              "setup" => cur_setup = Some(parse_setup(av))
              "ice-ufrag" => cur_ufrag = Some(av)
              "ice-pwd" => cur_pwd = Some(av)
              "fingerprint" => cur_fp = Some(parse_fingerprint(av))
              "candidate" => cur_cands.push(parse_candidate(av))
              "rtpmap" => {
                let parts = split_spaces(av)
                if parts.length() >= 2 {
                  cur_rtpmaps.push((parse_int32(parts[0]), parts[1]))
                }
              }
              "fmtp" => {
                let parts = split_spaces(av)
                if parts.length() >= 2 {
                  let pt = parse_int32(parts[0])
                  let rest = av[parts[0].length() + 1:].to_owned()
                  cur_fmtps.push((pt, rest))
                }
              }
              _ => cur_attrs.push((k, av))
            }
        }
      }
      _ => ()
    }
  }
  flush_media()
  let sess_ice = match (sess_ufrag, sess_pwd) {
    (Some(u), Some(p)) => Some({ ufrag: u, pwd: p, })
    _ => None
  }
  {
    version,
    origin,
    session_name,
    ice: sess_ice,
    fingerprint: sess_fp,
    group_bundle,
    media,
    attrs: sess_attrs,
  }
}

///|
/// Serialize a `SessionDesc` to canonical CRLF-delimited SDP text.
pub fn encode(desc : SessionDesc) -> String {
  let buf = StringBuilder()
  buf.write_string("v=" + desc.version.to_string() + "\r\n")
  buf.write_string("o=" + desc.origin + "\r\n")
  buf.write_string("s=" + desc.session_name + "\r\n")
  buf.write_string("t=0 0\r\n")
  match desc.ice {
    Some(ice) => {
      buf.write_string("a=ice-ufrag:" + ice.ufrag + "\r\n")
      buf.write_string("a=ice-pwd:" + ice.pwd + "\r\n")
    }
    None => ()
  }
  match desc.fingerprint {
    Some(fp) =>
      buf.write_string("a=fingerprint:" + fp.alg + " " + fp.hash + "\r\n")
    None => ()
  }
  if desc.group_bundle.length() > 0 {
    buf.write_string("a=group:BUNDLE")
    for m in desc.group_bundle {
      buf.write_string(" " + m)
    }
    buf.write_string("\r\n")
  }
  for attr in desc.attrs {
    if attr.1.length() == 0 {
      buf.write_string("a=" + attr.0 + "\r\n")
    } else {
      buf.write_string("a=" + attr.0 + ":" + attr.1 + "\r\n")
    }
  }
  for m in desc.media {
    buf.write_string("m=" + m.kind + " " + m.port.to_string() + " " + m.proto)
    for fmt in m.formats {
      buf.write_string(" " + fmt)
    }
    buf.write_string("\r\n")
    buf.write_string("c=IN IP4 0.0.0.0\r\n")
    match m.ice {
      Some(ice) => {
        buf.write_string("a=ice-ufrag:" + ice.ufrag + "\r\n")
        buf.write_string("a=ice-pwd:" + ice.pwd + "\r\n")
      }
      None => ()
    }
    match m.fingerprint {
      Some(fp) =>
        buf.write_string("a=fingerprint:" + fp.alg + " " + fp.hash + "\r\n")
      None => ()
    }
    match m.setup {
      Some(s) => buf.write_string("a=setup:\{s}\r\n")
      None => ()
    }
    match m.mid {
      Some(mid) => buf.write_string("a=mid:" + mid + "\r\n")
      None => ()
    }
    for rm in m.rtpmaps {
      buf.write_string("a=rtpmap:" + rm.0.to_string() + " " + rm.1 + "\r\n")
    }
    for fm in m.fmtps {
      buf.write_string("a=fmtp:" + fm.0.to_string() + " " + fm.1 + "\r\n")
    }
    for c in m.candidates {
      buf.write_string(
        "a=candidate:" +
        c.foundation +
        " " +
        c.component.to_string() +
        " " +
        c.transport +
        " " +
        c.priority.to_string() +
        " " +
        c.address +
        " " +
        c.port.to_string() +
        " typ " +
        c.typ +
        "\r\n",
      )
    }
    for attr in m.attrs {
      if attr.1.length() == 0 {
        buf.write_string("a=" + attr.0 + "\r\n")
      } else {
        buf.write_string("a=" + attr.0 + ":" + attr.1 + "\r\n")
      }
    }
  }
  buf.to_string()
}

///|
/// Extract WebRTC simulcast RID identifiers declared via `a=rid:<id> send|recv`
/// (RFC 8851 / RFC 8853) on this media section, preserving declaration order.
pub fn MediaDesc::simulcast_rids(self : MediaDesc) -> Array[(String, String)] {
  let out : Array[(String, String)] = []
  for attr in self.attrs {
    if attr.0 == "rid" {
      let parts = split_spaces(attr.1)
      if parts.length() >= 2 {
        out.push((parts[0], parts[1]))
      }
    }
  }
  out
}

///|
/// Build a minimal WebRTC DataChannel SDP offer or answer.
pub fn data_channel_sdp(
  ice : IceCreds,
  fingerprint : Fingerprint,
  setup : SetupRole,
  candidates~ : Array[CandidateLine] = [],
  mid~ : String = "0",
) -> SessionDesc {
  {
    version: 0,
    origin: "- 1 1 IN IP4 127.0.0.1",
    session_name: "-",
    ice: Some(ice),
    fingerprint: Some(fingerprint),
    group_bundle: [mid],
    media: [
      {
        kind: "application",
        port: 9,
        proto: "UDP/DTLS/SCTP",
        formats: ["webrtc-datachannel"],
        mid: Some(mid),
        setup: Some(setup),
        ice: Some(ice),
        fingerprint: Some(fingerprint),
        candidates,
        rtpmaps: [],
        fmtps: [],
        attrs: [("sctp-port", "5000")],
      },
    ],
    attrs: [],
  }
}
