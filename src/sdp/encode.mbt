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
