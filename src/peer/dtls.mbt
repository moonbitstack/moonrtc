///|
/// DTLS handshake state tracked inside `Peer` for timeout-driven retransmits.
#derive(Eq, Debug)
pub(all) enum DtlsState {
  /// No DTLS flight started yet.
  Idle
  /// Handshake flights are being exchanged.
  Handshaking
  /// Handshake completed and SRTP keys exported.
  Established
  /// DTLS session failed or closed.
  Closed
}

///|
/// Sans-I/O DTLS flight retransmission timer driver embedded in `Peer`.
pub struct DtlsDriver {
  mut state : DtlsState
  mut last_flight : Bytes?
  mut next_retransmit_ns : Int64?
  rto_ns : Int64
  mut attempts : Int32
  max_attempts : Int32
}

///|
/// Create an idle DTLS driver with initial retransmission timeout `rto_ns`.
pub fn DtlsDriver::new(
  rto_ns~ : Int64 = 1_000_000_000L,
  max_attempts~ : Int32 = 6,
) -> DtlsDriver {
  {
    state: Idle,
    last_flight: None,
    next_retransmit_ns: None,
    rto_ns,
    attempts: 0,
    max_attempts,
  }
}

///|
/// Record an outbound DTLS handshake flight and arm the retransmission timer.
pub fn DtlsDriver::record_flight(
  self : DtlsDriver,
  flight : Bytes,
  now_ns : Int64,
) -> Unit {
  self.state = Handshaking
  self.last_flight = Some(flight)
  self.attempts = 0
  self.next_retransmit_ns = Some(now_ns + self.rto_ns)
}

///|
/// Mark the DTLS handshake established and disarm timers.
pub fn DtlsDriver::complete(self : DtlsDriver) -> Unit {
  self.state = Established
  self.last_flight = None
  self.next_retransmit_ns = None
}

///|
/// Return the next timestamp (ns) when a DTLS retransmission is due.
pub fn DtlsDriver::poll_timeout(self : DtlsDriver) -> Int64? {
  if self.state == Handshaking {
    self.next_retransmit_ns
  } else {
    None
  }
}

///|
/// Advance the DTLS retransmission timer to `now_ns`; returns the flight to
/// retransmit when due, using exponential backoff.
pub fn DtlsDriver::handle_timeout(self : DtlsDriver, now_ns : Int64) -> Bytes? {
  if self.state != Handshaking {
    return None
  }
  match self.next_retransmit_ns {
    None => None
    Some(due) => {
      if now_ns < due {
        return None
      }
      if self.attempts >= self.max_attempts {
        self.state = Closed
        self.next_retransmit_ns = None
        return None
      }
      self.attempts += 1
      let backoff = self.rto_ns << self.attempts
      self.next_retransmit_ns = Some(now_ns + backoff)
      self.last_flight
    }
  }
}
