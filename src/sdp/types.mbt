///|
/// Error raised while parsing or negotiating an SDP description.
#derive(Eq, Debug)
pub(all) suberror SdpError {
  /// A line is shorter than two characters or lacks the `x=` prefix.
  MalformedLine(String)
  /// A field value has the wrong syntax, range or enum spelling.
  InvalidValue(String)
  /// An offer/answer transition violated the JSEP signaling state machine.
  InvalidState(String)
}

///|
pub impl Show for SdpError with fn output(self, logger) {
  match self {
    MalformedLine(s) => logger.write_string("MalformedLine(" + s + ")")
    InvalidValue(s) => logger.write_string("InvalidValue(" + s + ")")
    InvalidState(s) => logger.write_string("InvalidState(" + s + ")")
  }
}

///|
pub impl @moonward.ErrorClassified for SdpError with fn error_class(self) {
  match self {
    MalformedLine(_) | InvalidValue(_) => @moonward.Refused
    InvalidState(_) => @moonward.Broken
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
/// One RTP header extension mapping from `a=extmap:<id> <uri>` (RFC 8285).
#derive(Eq, Debug)
pub(all) struct ExtMap {
  /// Extension identifier (`1..=14` for one-byte, `1..=255` for two-byte).
  id : Int32
  /// Extension URI.
  uri : String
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
