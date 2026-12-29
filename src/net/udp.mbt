///|
/// Open transport contract allowing `RtcLoop` to drive UDP sockets, TURN TCP/TLS
/// relays, or deterministic in-memory fault-injection fabrics without changing `Peer`.
pub(open) trait RtcTransport {
  /// Transmit a raw datagram to `to`.
  fn send_to(Self, @moonip.AddrPort, Bytes) -> Unit
  /// Poll the next received `(from, datagram)`, or `None` when drained.
  fn recv_from(Self) -> (@moonip.AddrPort, Bytes)?
  /// Close the underlying transport handle idempotently.
  fn close(Self) -> Unit
}

///|
/// Deterministic in-memory packet transport for loopback and weak-network tests.
pub struct MemoryTransport {
  local_addr : @moonip.AddrPort
  inbox : Array[(@moonip.AddrPort, Bytes)]
  outbox : Array[(@moonip.AddrPort, Bytes)]
  mut closed : Bool
}

///|
/// Create a new in-memory transport bound to `local_addr`.
pub fn MemoryTransport::new(local_addr : @moonip.AddrPort) -> MemoryTransport {
  { local_addr, inbox: [], outbox: [], closed: false, }
}

///|
/// Inject an inbound datagram arriving from `from`.
pub fn MemoryTransport::inject(
  self : MemoryTransport,
  from : @moonip.AddrPort,
  data : Bytes,
) -> Unit {
  if !self.closed {
    self.inbox.push((from, data))
  }
}

///|
/// Drain all outbound datagrams queued by `send_to`.
pub fn MemoryTransport::drain_outbox(
  self : MemoryTransport,
) -> Array[(@moonip.AddrPort, Bytes)] {
  let out = self.outbox.copy()
  self.outbox.clear()
  out
}

///|
pub fn MemoryTransport::send_to(
  self : MemoryTransport,
  to : @moonip.AddrPort,
  data : Bytes,
) -> Unit {
  if !self.closed {
    self.outbox.push((to, data))
  }
}

///|
pub fn MemoryTransport::recv_from(
  self : MemoryTransport,
) -> (@moonip.AddrPort, Bytes)? {
  if self.closed || self.inbox.length() == 0 {
    None
  } else {
    Some(self.inbox.remove(0))
  }
}

///|
pub fn MemoryTransport::close(self : MemoryTransport) -> Unit {
  self.closed = true
  self.inbox.clear()
  self.outbox.clear()
}

///|
pub impl RtcTransport for MemoryTransport with fn send_to(self, to, data) {
  self.send_to(to, data)
}

///|
pub impl RtcTransport for MemoryTransport with fn recv_from(self) {
  self.recv_from()
}

///|
pub impl RtcTransport for MemoryTransport with fn close(self) {
  self.close()
}
