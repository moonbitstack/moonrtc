///|
/// Kind of ICE candidate, ordered by the RFC 8445 type preference.
#derive(Eq, Debug)
pub(all) enum CandidateType {
  /// Address on an interface of the host itself (type preference 126).
  Host
  /// Server-reflexive address learned from a STUN server (type preference 100).
  Srflx
  /// Peer-reflexive address discovered while checking (type preference 110).
  Prflx
  /// Address allocated on a TURN relay (type preference 0).
  Relay
}

///|
pub impl Show for CandidateType with fn output(self, logger) {
  match self {
    Host => logger.write_string("host")
    Srflx => logger.write_string("srflx")
    Prflx => logger.write_string("prflx")
    Relay => logger.write_string("relay")
  }
}

///|
/// ICE controlling, controlled, or ICE-Lite role of the agent (RFC 8445 §2.7).
#derive(Eq, Debug)
pub(all) enum Role {
  /// The offerer: runs checks, nominates the selected pair and drives state.
  Controlling
  /// The answerer: responds to checks and accepts the nomination.
  Controlled
  /// Server-side ICE-Lite: zero proactive connectivity checks, answers valid requests.
  Lite
}

///|
/// State of one candidate pair.
#derive(Eq, Debug)
pub(all) enum PairState {
  /// No check has been sent yet.
  Waiting
  /// A check has been sent and the response is pending.
  InProgress
  /// A Binding response confirmed the pair works.
  Succeeded
  /// The check exhausted its retransmissions.
  Failed
}

///|
/// State of the ICE agent.
#derive(Eq, Debug)
pub(all) enum IceState {
  /// No remote candidate has been paired yet.
  New
  /// At least one pair exists and checks are running.
  Checking
  /// A pair succeeded; the controlling side has not nominated yet.
  Connected
  /// A pair succeeded and was nominated.
  Completed
  /// Every pair failed.
  Failed
}

///|
/// One ICE candidate: transport address, type and priority.
#derive(Eq, Debug)
pub(all) struct Candidate {
  /// Foundation grouping candidates of the same type and base.
  foundation : String
  /// Component identifier; `1` for RTP.
  component : Int32
  /// Transport address the candidate refers to.
  addr : @moonip.AddrPort
  /// Candidate type.
  typ : CandidateType
  /// 32-bit priority computed by `candidate_priority`.
  priority : UInt32
}

///|
/// A local and a remote candidate waiting to be checked together.
#derive(Eq, Debug)
pub(all) struct CandidatePair {
  /// Candidate belonging to this agent.
  local_cand : Candidate
  /// Candidate belonging to the remote peer.
  remote_cand : Candidate
  /// 64-bit pair priority computed by `pair_priority`.
  priority : UInt64
  /// Current check state of the pair.
  mut state : PairState
  /// True once the pair was nominated by the controlling agent.
  mut nominated : Bool
}

///|
/// RFC 8445 §5.1.2.1 candidate priority calculation.
pub fn candidate_priority(
  typ : CandidateType,
  local_pref~ : UInt32 = 65535U,
  component~ : Int32 = 1,
) -> UInt32 {
  let type_pref : UInt32 = match typ {
    Host => 126U
    Prflx => 110U
    Srflx => 100U
    Relay => 0U
  }
  (type_pref << 24) +
  (local_pref << 8) +
  (256U - component.reinterpret_as_uint())
}

///|
/// RFC 8445 §6.1.2.3 candidate pair priority calculation.
pub fn pair_priority(
  controlling_prio : UInt32,
  controlled_prio : UInt32,
) -> UInt64 {
  let g = if controlling_prio > controlled_prio {
    controlling_prio.to_uint64()
  } else {
    controlled_prio.to_uint64()
  }
  let d = if controlling_prio < controlled_prio {
    controlling_prio.to_uint64()
  } else {
    controlled_prio.to_uint64()
  }
  let bonus : UInt64 = if controlling_prio > controlled_prio {
    1UL
  } else {
    0UL
  }
  (1UL << 32) * d + 2UL * g + bonus
}

///|
/// Return true when an SDP candidate address is an RFC 8828 `.local` mDNS hostname.
pub fn is_mdns_hostname(addr : String) -> Bool {
  addr.to_lower().has_suffix(".local")
}

///|
/// Build an RFC 8828 obfuscated host candidate SDP line using an mDNS `.local` name.
pub fn mdns_candidate_line(
  foundation : String,
  uuid : String,
  port : Int32,
  component~ : Int32 = 1,
) -> @sdp.CandidateLine {
  {
    foundation,
    component,
    transport: "udp",
    priority: candidate_priority(Host, component~),
    address: uuid + ".local",
    port,
    typ: "host",
  }
}

///|
/// Render the candidate as an SDP `a=candidate` line.
pub fn Candidate::to_sdp(self : Candidate) -> @sdp.CandidateLine {
  {
    foundation: self.foundation,
    component: self.component,
    transport: "udp",
    priority: self.priority,
    address: self.addr.addr().to_string(),
    port: self.addr.port(),
    typ: "\{self.typ}",
  }
}

///|
/// Parse a candidate from its SDP line. Returns `None` when the address or
/// port is invalid.
pub fn Candidate::from_sdp(line : @sdp.CandidateLine) -> Candidate? {
  let addr = try @moonip.Addr::parse(line.address) catch {
    _ => return None
  } noraise {
    a => a
  }
  let ap = try @moonip.AddrPort::new(addr, line.port) catch {
    _ => return None
  } noraise {
    p => p
  }
  let typ = match line.typ {
    "host" => Host
    "srflx" => Srflx
    "prflx" => Prflx
    "relay" => Relay
    _ => Host
  }
  Some({
    foundation: line.foundation,
    component: line.component,
    addr: ap,
    typ,
    priority: line.priority,
  })
}
