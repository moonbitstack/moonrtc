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
      let item = v[idx + 1:].to_owned()
      (k, item)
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
    let item = line[2:].to_owned()
    match prefix {
      'v' => version = parse_int32(item)
      'o' => origin = item
      's' => session_name = item
      'm' => {
        flush_media()
        let parts = split_spaces(item)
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
        let (k, av) = split_attr(item)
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
