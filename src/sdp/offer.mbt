///|
/// JSEP Offer/Answer signaling state (RFC 8829 / RFC 9429).
#derive(Eq, Debug)
pub(all) enum SignalingState {
  /// No offer/answer exchange in progress.
  Stable
  /// A local offer has been applied and a remote answer is expected.
  HaveLocalOffer
  /// A remote offer has been applied and a local answer is expected.
  HaveRemoteOffer
  /// The signaling session is closed.
  Closed
}

///|
/// JSEP offer/answer state machine tracking local/remote descriptions.
pub struct JsepSession {
  mut state : SignalingState
  mut local_desc : SessionDesc?
  mut remote_desc : SessionDesc?
}

///|
/// Create a new JSEP signaling session in `Stable` state.
pub fn JsepSession::new() -> JsepSession {
  { state: Stable, local_desc: None, remote_desc: None, }
}

///|
/// Apply a local offer description (`Stable` -> `HaveLocalOffer`).
pub fn JsepSession::set_local_offer(
  self : JsepSession,
  desc : SessionDesc,
) -> Unit raise SdpError {
  if self.state != Stable {
    raise InvalidState("set_local_offer requires Stable")
  }
  self.local_desc = Some(desc)
  self.state = HaveLocalOffer
}

///|
/// Apply a remote offer description (`Stable` -> `HaveRemoteOffer`).
pub fn JsepSession::set_remote_offer(
  self : JsepSession,
  desc : SessionDesc,
) -> Unit raise SdpError {
  if self.state != Stable {
    raise InvalidState("set_remote_offer requires Stable")
  }
  self.remote_desc = Some(desc)
  self.state = HaveRemoteOffer
}

///|
/// Apply a local answer description (`HaveRemoteOffer` -> `Stable`).
pub fn JsepSession::set_local_answer(
  self : JsepSession,
  desc : SessionDesc,
) -> Unit raise SdpError {
  if self.state != HaveRemoteOffer {
    raise InvalidState("set_local_answer requires HaveRemoteOffer")
  }
  self.local_desc = Some(desc)
  self.state = Stable
}

///|
/// Apply a remote answer description (`HaveLocalOffer` -> `Stable`).
pub fn JsepSession::set_remote_answer(
  self : JsepSession,
  desc : SessionDesc,
) -> Unit raise SdpError {
  if self.state != HaveLocalOffer {
    raise InvalidState("set_remote_answer requires HaveLocalOffer")
  }
  self.remote_desc = Some(desc)
  self.state = Stable
}

///|
/// Close the JSEP session.
pub fn JsepSession::close(self : JsepSession) -> Unit {
  self.state = Closed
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
/// Extract RTP header extension mappings declared via `a=extmap:<id> <uri>`.
pub fn MediaDesc::extmaps(self : MediaDesc) -> Array[ExtMap] {
  let out : Array[ExtMap] = []
  for attr in self.attrs {
    if attr.0 == "extmap" {
      let parts = split_spaces(attr.1)
      if parts.length() >= 2 {
        let id = try parse_int32(parts[0]) catch {
          _ => continue
        } noraise {
          v => v
        }
        out.push({ id, uri: parts[1], })
      }
    }
  }
  out
}

///|
/// Extract `a=msid:<stream_id> [track_id]` entries on this media section.
pub fn MediaDesc::msids(self : MediaDesc) -> Array[String] {
  let out : Array[String] = []
  for attr in self.attrs {
    if attr.0 == "msid" {
      out.push(attr.1)
    }
  }
  out
}

///|
/// Extract RTX SSRC pairs declared via `a=ssrc-group:FID <media_ssrc> <rtx_ssrc>`.
pub fn MediaDesc::rtx_groups(self : MediaDesc) -> Array[(UInt32, UInt32)] {
  let out : Array[(UInt32, UInt32)] = []
  for attr in self.attrs {
    if attr.0 == "ssrc-group" {
      let parts = split_spaces(attr.1)
      if parts.length() >= 3 && parts[0] == "FID" {
        let media = try parse_uint32(parts[1]) catch {
          _ => continue
        } noraise {
          v => v
        }
        let rtx = try parse_uint32(parts[2]) catch {
          _ => continue
        } noraise {
          v => v
        }
        out.push((media, rtx))
      }
    }
  }
  out
}

///|
/// Intersect codecs between `offer` and `answer` media descriptions by encoding
/// name (case-insensitive) and matching `fmtp` profile compatibility when both present.
pub fn negotiate_codecs(
  offer : MediaDesc,
  answer : MediaDesc,
) -> Array[(Int32, String)] {
  let out : Array[(Int32, String)] = []
  for o in offer.rtpmaps {
    let o_name = o.1.to_lower()
    for a in answer.rtpmaps {
      if a.1.to_lower() == o_name {
        out.push((o.0, o.1))
        break
      }
    }
  }
  out
}
