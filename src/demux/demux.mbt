///|
/// First-byte packet classification on a multiplexed WebRTC UDP transport
/// per RFC 7983 §7.
#derive(Eq, Debug)
pub(all) enum PacketKind {
  /// STUN message: leading byte `0..=3`.
  Stun
  /// TURN ChannelData frame: leading byte `64..=79`.
  TurnChannel
  /// DTLS record: leading byte `20..=63`.
  Dtls
  /// RTP or RTCP packet: leading byte `128..=191`.
  RtpRtcp
  /// Zero-length datagram, ZRTP (`16..=19`) or any unassigned leading byte.
  Unknown
}

///|
pub impl Show for PacketKind with fn output(self, logger) {
  match self {
    Stun => logger.write_string("Stun")
    TurnChannel => logger.write_string("TurnChannel")
    Dtls => logger.write_string("Dtls")
    RtpRtcp => logger.write_string("RtpRtcp")
    Unknown => logger.write_string("Unknown")
  }
}

///|
/// Classify an incoming datagram by its leading byte (RFC 7983 §7):
/// - `0..=3`: STUN
/// - `16..=19`: ZRTP (classified as `Unknown` here)
/// - `20..=63`: DTLS
/// - `64..=79`: TURN ChannelData
/// - `128..=191`: RTP / RTCP
pub fn classify(packet : BytesView) -> PacketKind {
  if packet.length() == 0 {
    return Unknown
  }
  let b = packet[0].to_int()
  if b <= 3 {
    Stun
  } else if b >= 20 && b <= 63 {
    Dtls
  } else if b >= 64 && b <= 79 {
    TurnChannel
  } else if b >= 128 && b <= 191 {
    RtpRtcp
  } else {
    Unknown
  }
}

///|
/// Return true when an RTP/RTCP datagram is an RTCP packet rather than RTP
/// (RFC 5761 §4: payload type 64..=95 in byte 1 with marker bit masked).
pub fn is_rtcp(packet : BytesView) -> Bool {
  if packet.length() < 4 || classify(packet) != RtpRtcp {
    return false
  }
  let pt = packet[1].to_int() & 0x7f
  pt >= 64 && pt <= 95
}
