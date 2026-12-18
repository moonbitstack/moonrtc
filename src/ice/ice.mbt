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
/// ICE controlling or controlled role of the agent.
#derive(Eq, Debug)
pub(all) enum Role {
  /// The offerer: runs checks, nominates the selected pair and drives state.
  Controlling
  /// The answerer: responds to checks and accepts the nomination.
  Controlled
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

///|
/// The ICE agent of one peer: candidates, pairs and connectivity checks.
pub struct Agent {
  role : Role
  local_creds : @sdp.IceCreds
  mut remote_creds : @sdp.IceCreds?
  tie_breaker : UInt64
  local_candidates : Array[Candidate]
  remote_candidates : Array[Candidate]
  pairs : Array[CandidatePair]
  mut state : IceState
}

///|
/// Create an agent for `role` with local ICE credentials and the given
/// tie-breaker used in `ICE-CONTROLLING` and `ICE-CONTROLLED` attributes.
pub fn Agent::new(
  role : Role,
  local_creds : @sdp.IceCreds,
  tie_breaker~ : UInt64 = 1UL,
) -> Agent {
  {
    role,
    local_creds,
    remote_creds: None,
    tie_breaker,
    local_candidates: [],
    remote_candidates: [],
    pairs: [],
    state: New,
  }
}

///|
/// Register a local candidate. Pairs are formed later when remote candidates
/// arrive.
pub fn Agent::add_local_candidate(self : Agent, cand : Candidate) -> Unit {
  self.local_candidates.push(cand)
}

///|
/// Store the remote peer's ICE credentials used for integrity keys.
pub fn Agent::set_remote_creds(self : Agent, creds : @sdp.IceCreds) -> Unit {
  self.remote_creds = Some(creds)
}

///|
/// Register a remote candidate and pair it with every local candidate on the
/// same component, ordered by `pair_priority`.
pub fn Agent::add_remote_candidate(self : Agent, cand : Candidate) -> Unit {
  self.remote_candidates.push(cand)
  for lc in self.local_candidates {
    if lc.component == cand.component {
      let (ctrl, ctrld) = match self.role {
        Controlling => (lc.priority, cand.priority)
        Controlled => (cand.priority, lc.priority)
      }
      self.pairs.push({
        local_cand: lc,
        remote_cand: cand,
        priority: pair_priority(ctrl, ctrld),
        state: Waiting,
        nominated: false,
      })
    }
  }
  if self.pairs.length() > 0 && self.state == New {
    self.state = Checking
  }
}

///|
/// Build a STUN Binding Request for connectivity checking on pair `idx`.
pub fn Agent::build_check(
  self : Agent,
  idx : Int32,
  tx_id : Bytes,
  nominate~ : Bool = false,
) -> Bytes? {
  if idx < 0 || idx >= self.pairs.length() {
    return None
  }
  let rc = match self.remote_creds {
    Some(c) => c
    None => return None
  }
  let pair = self.pairs[idx]
  pair.state = InProgress
  let attrs : Array[@stun.Attr] = [
    @stun.Username(rc.ufrag + ":" + self.local_creds.ufrag),
    @stun.Priority(pair.local_cand.priority),
  ]
  match self.role {
    Controlling => {
      attrs.push(@stun.IceControlling(self.tie_breaker))
      if nominate {
        attrs.push(@stun.UseCandidate)
      }
    }
    Controlled => attrs.push(@stun.IceControlled(self.tie_breaker))
  }
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.Binding,
    tx_id,
    attrs,
  }
  Some(
    @stun.encode(msg, integrity_key=@utf8.encode(rc.pwd), with_fingerprint=true),
  )
}

///|
/// Handle an incoming STUN connectivity check packet from `from`.
/// Returns an encoded STUN Binding SuccessResponse if the packet was a valid Request.
pub fn Agent::handle_stun(
  self : Agent,
  packet : BytesView,
  from : @moonip.AddrPort,
) -> Bytes? {
  let msg = try @stun.decode(packet) catch {
    _ => return None
  } noraise {
    m => m
  }
  match msg.class {
    @stun.Request => {
      if !@stun.verify_integrity(packet, @utf8.encode(self.local_creds.pwd)) {
        return None
      }
      let mut use_cand = false
      for attr in msg.attrs {
        if attr == @stun.UseCandidate {
          use_cand = true
        }
      }
      for pair in self.pairs {
        if pair.remote_cand.addr == from {
          pair.state = Succeeded
          if use_cand || self.role == Controlled {
            pair.nominated = use_cand
          }
          self.state = if use_cand { Completed } else { Connected }
        }
      }
      let resp : @stun.Message = {
        class: @stun.SuccessResponse,
        method_: @stun.Binding,
        tx_id: msg.tx_id,
        attrs: [@stun.XorMappedAddress(from)],
      }
      Some(
        @stun.encode(
          resp,
          integrity_key=@utf8.encode(self.local_creds.pwd),
          with_fingerprint=true,
        ),
      )
    }
    @stun.SuccessResponse => {
      for pair in self.pairs {
        if pair.remote_cand.addr == from {
          pair.state = Succeeded
          if self.role == Controlling {
            pair.nominated = true
            self.state = Completed
          } else {
            self.state = Connected
          }
        }
      }
      None
    }
    _ => None
  }
}

///|
/// Return the nominated succeeded pair when one exists, otherwise the first
/// succeeded pair, otherwise `None`.
pub fn Agent::selected_pair(self : Agent) -> CandidatePair? {
  for pair in self.pairs {
    if pair.nominated && pair.state == Succeeded {
      return Some(pair)
    }
  }
  for pair in self.pairs {
    if pair.state == Succeeded {
      return Some(pair)
    }
  }
  None
}
