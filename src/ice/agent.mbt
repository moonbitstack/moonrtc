///|
/// The ICE agent of one peer: candidates, pairs and connectivity checks.
pub struct Agent {
  role : Role
  mut local_creds : @sdp.IceCreds
  mut remote_creds : @sdp.IceCreds?
  tie_breaker : UInt64
  local_candidates : Array[Candidate]
  remote_candidates : Array[Candidate]
  pairs : Array[CandidatePair]
  mut state : IceState
  /// Pending check queue indices for Trickle ICE `Ta` pacing.
  check_queue : Array[Int32]
  mut last_check_ns : Int64
  ta_ns : Int64
}

///|
/// Create an agent for `role` with local ICE credentials and the given
/// tie-breaker used in `ICE-CONTROLLING` and `ICE-CONTROLLED` attributes.
pub fn Agent::new(
  role : Role,
  local_creds : @sdp.IceCreds,
  tie_breaker~ : UInt64 = 1UL,
  ta_ns~ : Int64 = 50_000_000L,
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
    check_queue: [],
    last_check_ns: -1L,
    ta_ns,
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
/// Perform an ICE restart (RFC 8445 §9.1.1): rotate local credentials and
/// reset pair states so fresh connectivity checks run.
pub fn Agent::restart(self : Agent, new_creds : @sdp.IceCreds) -> Unit {
  self.local_creds = new_creds
  self.check_queue.clear()
  for i = 0; i < self.pairs.length(); i = i + 1 {
    self.pairs[i].state = Waiting
    self.pairs[i].nominated = false
    if self.role != Lite {
      self.check_queue.push(i)
    }
  }
  self.state = if self.pairs.length() > 0 { Checking } else { New }
  self.last_check_ns = -1L
}

///|
/// Register a remote candidate and pair it with every local candidate on the
/// same component, ordering by `pair_priority` and queueing checks (except for `Role::Lite`).
pub fn Agent::add_remote_candidate(self : Agent, cand : Candidate) -> Unit {
  self.remote_candidates.push(cand)
  for lc in self.local_candidates {
    if lc.component == cand.component {
      let (ctrl, ctrld) = match self.role {
        Controlling => (lc.priority, cand.priority)
        Controlled | Lite => (cand.priority, lc.priority)
      }
      let idx = self.pairs.length()
      self.pairs.push({
        local_cand: lc,
        remote_cand: cand,
        priority: pair_priority(ctrl, ctrld),
        state: Waiting,
        nominated: false,
      })
      if self.role != Lite {
        self.check_queue.push(idx)
      }
    }
  }
  if self.pairs.length() > 0 && self.state == New {
    self.state = Checking
  }
}

///|
/// Build a STUN Binding Request for connectivity checking on pair `idx`.
/// Returns `None` in `Role::Lite` (ICE-Lite sends zero proactive checks).
pub fn Agent::build_check(
  self : Agent,
  idx : Int32,
  tx_id : Bytes,
  nominate~ : Bool = false,
) -> Bytes? {
  if self.role == Lite || idx < 0 || idx >= self.pairs.length() {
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
    Lite => return None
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
/// Discovers `prflx` remote candidates when a valid Request arrives from an
/// unknown address. Returns an encoded STUN Binding SuccessResponse if valid.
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
      let mut remote_prio = candidate_priority(Prflx)
      for attr in msg.attrs {
        match attr {
          @stun.UseCandidate => use_cand = true
          @stun.Priority(p) => remote_prio = p
          _ => ()
        }
      }
      let mut matched = false
      for pair in self.pairs {
        if pair.remote_cand.addr == from {
          matched = true
          pair.state = Succeeded
          if use_cand || self.role == Controlled || self.role == Lite {
            pair.nominated = use_cand
          }
          self.state = if use_cand { Completed } else { Connected }
        }
      }
      if !matched && self.local_candidates.length() > 0 {
        let prflx : Candidate = {
          foundation: "prflx",
          component: 1,
          addr: from,
          typ: Prflx,
          priority: remote_prio,
        }
        self.remote_candidates.push(prflx)
        let lc = self.local_candidates[0]
        let (ctrl, ctrld) = match self.role {
          Controlling => (lc.priority, prflx.priority)
          Controlled | Lite => (prflx.priority, lc.priority)
        }
        self.pairs.push({
          local_cand: lc,
          remote_cand: prflx,
          priority: pair_priority(ctrl, ctrld),
          state: Succeeded,
          nominated: use_cand,
        })
        self.state = if use_cand { Completed } else { Connected }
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
