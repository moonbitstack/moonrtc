///|
/// Trickle ICE (RFC 8838) paced connectivity check scheduler.
/// Returns `true` when at least one pair is queued for a check.
pub fn Agent::has_pending_checks(self : Agent) -> Bool {
  self.role != Lite && self.check_queue.length() > 0
}

///|
/// Ingest a trickled remote candidate line (ignoring unresolvable `.local`
/// mDNS hostnames while still letting callers resolve them externally).
pub fn Agent::add_remote_trickle(
  self : Agent,
  line : @sdp.CandidateLine,
) -> Bool {
  if is_mdns_hostname(line.address) {
    return false
  }
  match Candidate::from_sdp(line) {
    Some(cand) => {
      self.add_remote_candidate(cand)
      true
    }
    None => false
  }
}

///|
/// Return the next timestamp (in ns) when `poll_check` may emit a STUN check,
/// honoring the RFC 8445 / RFC 8838 `Ta` pacing interval.
pub fn Agent::next_check_ns(self : Agent) -> Int64? {
  if self.role == Lite || self.check_queue.length() == 0 {
    return None
  }
  if self.last_check_ns < 0L {
    Some(0L)
  } else {
    Some(self.last_check_ns + self.ta_ns)
  }
}

///|
/// Pop the next queued check pair and build a STUN Binding Request when
/// `now_ns` has passed the `Ta` pacing interval.
pub fn Agent::poll_check(
  self : Agent,
  now_ns : Int64,
  tx_id : Bytes,
  nominate~ : Bool = true,
) -> (CandidatePair, Bytes)? {
  if self.role == Lite || self.check_queue.length() == 0 {
    return None
  }
  if self.last_check_ns >= 0L && now_ns - self.last_check_ns < self.ta_ns {
    return None
  }
  let idx = self.check_queue.remove(0)
  match self.build_check(idx, tx_id, nominate~) {
    Some(pkt) => {
      self.last_check_ns = now_ns
      Some((self.pairs[idx], pkt))
    }
    None => None
  }
}
