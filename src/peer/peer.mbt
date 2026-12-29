///|
/// Which side of the SDP exchange a `Peer` plays.
#derive(Eq, Debug)
pub(all) enum PeerRole {
  /// Creates the offer and nominates the selected ICE pair.
  Offerer
  /// Answers the offer and waits for nomination.
  Answerer
}

///|
/// Connection state of a `Peer`.
#derive(Eq, Debug)
pub(all) enum PeerState {
  /// No remote description has been applied yet.
  New
  /// A remote description or candidate exists; ICE checks may run.
  Connecting
  /// ICE connectivity checks succeeded on at least one pair.
  Connected
  /// The peer has been shut down.
  Closed
}

///|
/// An event produced by `Peer::receive`.
#derive(Eq, Debug)
pub(all) enum IncomingEvent {
  /// A STUN packet handled by the ICE agent.
  StunPacket
  /// A decoded RTP media packet.
  RtpPacket(@rtp.Packet)
  /// A decoded RTCP sender or receiver report or feedback packet.
  RtcpPacket(@rtp.RtcpPacket)
  /// A DataChannel message or state change.
  DataChannelEvent(@dc.ChannelEvent)
  /// A DTLS record handed upward for decryption.
  DtlsPacket(Bytes)
  /// A decoded TURN ChannelData frame (RFC 8656 §12.4).
  TurnChannelPacket(@turn.ChannelData)
  /// A datagram that did not match any RFC 7983 range.
  UnknownPacket
}

///|
/// High-level WebRTC Peer orchestrating SDP, ICE, DTLS, SRTP, SCTP, and DataChannels.
pub struct Peer {
  role : PeerRole
  ice : @ice.Agent
  dtls : DtlsDriver
  config : RtcConfig
  local_fingerprint : @sdp.Fingerprint
  sctp : @sctp.Association
  dc : @dc.Manager
  mut srtp_tx : @srtp.Context?
  mut srtp_rx : @srtp.Context?
  mut state : PeerState
}

///|
/// Create a peer and register its host ICE candidate for `local_addr`.
/// The offerer starts as the ICE controlling agent, the answerer as controlled
/// (or ICE-Lite when `config.ice_lite` is true).
pub fn Peer::new(
  role : PeerRole,
  ice_creds : @sdp.IceCreds,
  local_addr : @moonip.AddrPort,
  fingerprint : @sdp.Fingerprint,
  config~ : RtcConfig = RtcConfig::default(),
) -> Peer {
  let ice_role = if config.ice_lite {
    @ice.Lite
  } else {
    match role {
      Offerer => @ice.Controlling
      Answerer => @ice.Controlled
    }
  }
  let ice = @ice.Agent::new(ice_role, ice_creds, ta_ns=config.ice_ta_ns)
  ice.add_local_candidate({
    foundation: "1",
    component: 1,
    addr: local_addr,
    typ: @ice.Host,
    priority: @ice.candidate_priority(@ice.Host),
  })
  let sctp = @sctp.Association::new()
  let dc = @dc.Manager::new(sctp, role == Offerer)
  {
    role,
    ice,
    dtls: DtlsDriver::new(),
    config,
    local_fingerprint: fingerprint,
    sctp,
    dc,
    srtp_tx: None,
    srtp_rx: None,
    state: New,
  }
}

///|
/// Build the local SDP offer or answer: a bundled DataChannel description
/// with the peer's ICE credentials, fingerprint and host candidates.
pub fn Peer::create_sdp(self : Peer) -> @sdp.SessionDesc {
  let setup = match self.role {
    Offerer => @sdp.Actpass
    Answerer => @sdp.Passive
  }
  let cands : Array[@sdp.CandidateLine] = []
  for c in self.ice.local_candidates {
    cands.push(c.to_sdp())
  }
  @sdp.data_channel_sdp(
    self.ice.local_creds,
    self.local_fingerprint,
    setup,
    candidates=cands,
  )
}

///|
/// Apply a remote SDP description: store its ICE credentials and add every
/// advertised candidate. Moves a `New` peer to `Connecting`.
pub fn Peer::set_remote_sdp(self : Peer, desc : @sdp.SessionDesc) -> Unit {
  match desc.ice {
    Some(creds) => self.ice.set_remote_creds(creds)
    None =>
      if desc.media.length() > 0 {
        match desc.media[0].ice {
          Some(creds) => self.ice.set_remote_creds(creds)
          None => ()
        }
      }
  }
  for m in desc.media {
    for c in m.candidates {
      match @ice.Candidate::from_sdp(c) {
        Some(cand) => self.ice.add_remote_candidate(cand)
        None => ()
      }
    }
  }
  if self.state == New {
    self.state = Connecting
  }
}

///|
/// Install SRTP/SRTCP keys for both directions and mark DTLS established.
pub fn Peer::set_srtp_keys(
  self : Peer,
  profile : @moontls_srtp.Profile,
  tx_key : BytesView,
  tx_salt : BytesView,
  rx_key : BytesView,
  rx_salt : BytesView,
) -> Unit raise @srtp.SrtpError {
  self.srtp_tx = Some(@srtp.Context::new(profile, tx_key, tx_salt))
  self.srtp_rx = Some(@srtp.Context::new(profile, rx_key, rx_salt))
  self.dtls.complete()
}

///|
/// Build a STUN Binding Request for the first candidate pair.
pub fn Peer::build_ice_check(
  self : Peer,
  tx_id : Bytes,
  nominate~ : Bool = true,
) -> Bytes? {
  self.ice.build_check(0, tx_id, nominate~)
}

///|
/// Return the earliest scheduled timeout (ns) across ICE pacing and DTLS timers.
pub fn Peer::poll_timeout(self : Peer) -> Int64? {
  match (self.ice.next_check_ns(), self.dtls.poll_timeout()) {
    (Some(a), Some(b)) => Some(if a < b { a } else { b })
    (Some(a), None) => Some(a)
    (None, Some(b)) => Some(b)
    (None, None) => None
  }
}

///|
/// Advance ICE pacing, DTLS flight retransmission, and SCTP `T3-rtx` timers to
/// `now_ns`, returning all outbound datagrams due.
pub fn Peer::handle_timeout(self : Peer, now_ns : Int64) -> Array[Bytes] {
  let out : Array[Bytes] = []
  match self.dtls.handle_timeout(now_ns) {
    Some(flight) => out.push(flight)
    None => ()
  }
  for pkt in self.sctp.poll_rtx(now_ns / 1_000_000L) {
    out.push(pkt)
  }
  out
}

///|
/// Start the SCTP association handshake and return the initial packet.
pub fn Peer::initiate_sctp(self : Peer) -> Bytes {
  self.sctp.initiate()
}

///|
/// Open a DataChannel with `label` and return it with the SCTP packet
/// carrying the DCEP OPEN message.
pub fn Peer::open_channel(
  self : Peer,
  label : String,
) -> (@dc.DataChannel, Bytes) {
  self.dc.open_channel(label)
}

///|
/// Send a UTF-8 text message on an open DataChannel.
pub fn Peer::send_text(self : Peer, channel_id : Int32, text : String) -> Bytes {
  self.dc.send_text(channel_id, text)
}

///|
/// Send a binary payload on an open DataChannel.
pub fn Peer::send_binary(
  self : Peer,
  channel_id : Int32,
  data : Bytes,
) -> Bytes {
  self.dc.send_binary(channel_id, data)
}

///|
/// Encode an RTP packet and protect it with SRTP when keys are installed.
pub fn Peer::send_rtp(
  self : Peer,
  pkt : @rtp.Packet,
) -> Bytes raise @srtp.SrtpError {
  let raw = pkt.encode()
  match self.srtp_tx {
    Some(ctx) => ctx.protect_rtp(raw)
    None => raw
  }
}

///|
/// Encode an RTCP packet and protect it with SRTCP when keys are installed.
pub fn Peer::send_rtcp(
  self : Peer,
  pkt : @rtp.RtcpPacket,
) -> Bytes raise @srtp.SrtpError {
  let raw = pkt.encode()
  match self.srtp_tx {
    Some(ctx) => ctx.protect_rtcp(raw)
    None => raw
  }
}

///|
/// Handle an incoming transport datagram (demultiplexed by RFC 7983) and
/// return `(outbound_packets, events)`.
pub fn Peer::receive(
  self : Peer,
  packet : BytesView,
  from : @moonip.AddrPort,
) -> (Array[Bytes], Array[IncomingEvent]) {
  let out : Array[Bytes] = []
  let events : Array[IncomingEvent] = []
  match @demux.classify(packet) {
    @demux.Stun => {
      match self.ice.handle_stun(packet, from) {
        Some(reply) => out.push(reply)
        None => ()
      }
      if self.ice.state == @ice.Completed || self.ice.state == @ice.Connected {
        self.state = Connected
      }
      events.push(StunPacket)
    }
    @demux.RtpRtcp =>
      if @demux.is_rtcp(packet) {
        let plain = match self.srtp_rx {
          Some(ctx) =>
            try ctx.unprotect_rtcp(packet) catch {
              _ => return (out, events)
            } noraise {
              p => p
            }
          None => packet.to_owned()
        }
        try @rtp.RtcpPacket::decode(plain) catch {
          _ => ()
        } noraise {
          r => events.push(RtcpPacket(r))
        }
      } else {
        let plain = match self.srtp_rx {
          Some(ctx) =>
            try ctx.unprotect_rtp(packet) catch {
              _ => return (out, events)
            } noraise {
              p => p
            }
          None => packet.to_owned()
        }
        try @rtp.Packet::decode(plain) catch {
          _ => ()
        } noraise {
          r => events.push(RtpPacket(r))
        }
      }
    @demux.Dtls => events.push(DtlsPacket(packet.to_owned()))
    @demux.TurnChannel =>
      match @turn.decode_channel_data(packet) {
        Some(ch) => events.push(TurnChannelPacket(ch))
        None => events.push(UnknownPacket)
      }
    _ => events.push(UnknownPacket)
  }
  (out, events)
}

///|
/// Handle an incoming decrypted SCTP packet and return `(outbound, dc_events)`.
pub fn Peer::receive_sctp(
  self : Peer,
  packet : BytesView,
) -> (Array[Bytes], Array[@dc.ChannelEvent]) raise @sctp.SctpError {
  let out = self.sctp.handle_packet(packet)
  let (dc_out, evs) = self.dc.poll_events()
  for p in dc_out {
    out.push(p)
  }
  (out, evs)
}

///|
/// Close the peer cleanly.
pub fn Peer::close(self : Peer) -> Unit {
  self.state = Closed
  self.dtls.state = Closed
}
