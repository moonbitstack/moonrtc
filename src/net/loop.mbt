///|
/// Event loop runner binding a `Peer` to any `RtcTransport` implementation.
pub struct RtcLoop {
  peer : @peer.Peer
  transport : &RtcTransport
  mut closed : Bool
}

///|
/// Create a new `RtcLoop` over `peer` and `transport`.
pub fn RtcLoop::new(peer : @peer.Peer, transport : &RtcTransport) -> RtcLoop {
  { peer, transport, closed: false, }
}

///|
/// Drive one step of the loop at `now_ns`: drain inbound datagrams, route
/// outbound replies back to their senders, and fire due timers.
pub fn RtcLoop::step(
  self : RtcLoop,
  now_ns : Int64,
) -> Array[@peer.IncomingEvent] {
  let events : Array[@peer.IncomingEvent] = []
  if self.closed {
    return events
  }
  while true {
    match self.transport.recv_from() {
      None => break
      Some((from, pkt)) => {
        let (replies, evs) = self.peer.receive(pkt, from)
        for r in replies {
          self.transport.send_to(from, r)
        }
        for e in evs {
          events.push(e)
        }
      }
    }
  }
  let due = self.peer.handle_timeout(now_ns)
  if due.length() > 0 {
    match self.peer.ice.selected_pair() {
      Some(pair) =>
        for d in due {
          self.transport.send_to(pair.remote_cand.addr, d)
        }
      None => ()
    }
  }
  events
}

///|
/// Idempotently close both the `Peer` and the underlying transport.
pub fn RtcLoop::close(self : RtcLoop) -> Unit {
  if !self.closed {
    self.closed = true
    self.peer.close()
    self.transport.close()
  }
}
