///|
/// Sans-I/O SFU media router: fans out publisher RTP packets to subscribers
/// with simulcast/SVC layer rewriting, active-speaker election, and PLI throttling.
pub struct Router {
  subscribers : Array[Subscriber]
  speaker_levels : Map[String, Int32]
  pli_cooldown_ms : Int64
}

///|
/// Create a new SFU router with `pli_cooldown_ms` PLI fan-in suppression.
pub fn Router::new(pli_cooldown_ms~ : Int64 = 500L) -> Router {
  { subscribers: [], speaker_levels: Map([]), pli_cooldown_ms, }
}

///|
/// Register a subscriber on this router.
pub fn Router::add_subscriber(self : Router, sub : Subscriber) -> Unit {
  self.subscribers.push(sub)
}

///|
/// Forward an incoming publisher RTP packet (with optional SVC descriptor) to
/// every eligible subscriber, returning `(subscriber_id, rewritten_packet)`.
pub fn Router::forward(
  self : Router,
  pkt : @rtp.Packet,
  dd? : @rtp.DependencyDescriptor,
) -> Array[(String, @rtp.Packet)] {
  let out : Array[(String, @rtp.Packet)] = []
  for sub in self.subscribers {
    match sub.active_ssrc {
      Some(wanted) if wanted != pkt.header.ssrc => continue
      _ => ()
    }
    match dd {
      Some(d) =>
        if !d.should_forward(sub.target_spatial, sub.target_temporal) {
          continue
        }
      None => ()
    }
    out.push((sub.id, sub.rewriter.rewrite(pkt)))
  }
  out
}

///|
/// Record an RFC 6464 audio level sample (`0` loudest .. `127` silent) for a publisher.
pub fn Router::update_audio_level(
  self : Router,
  publisher_id : String,
  dbov : Int32,
) -> Unit {
  self.speaker_levels[publisher_id] = dbov
}

///|
/// Elect the loudest active speaker (lowest dBov value below `127`).
pub fn Router::active_speaker(self : Router) -> String? {
  let mut best_id : String? = None
  let mut best_level = 127
  for id, level in self.speaker_levels {
    if level < best_level {
      best_level = level
      best_id = Some(id)
    }
  }
  best_id
}

///|
/// Throttle a downstream PLI request; returns `true` when it should be sent upstream.
pub fn Router::allow_pli(
  self : Router,
  sub_id : String,
  now_ms : Int64,
) -> Bool {
  for sub in self.subscribers {
    if sub.id == sub_id {
      if now_ms - sub.last_pli_ms >= self.pli_cooldown_ms {
        sub.last_pli_ms = now_ms
        return true
      }
      return false
    }
  }
  false
}
