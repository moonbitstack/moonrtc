///|
fn setup_name(role : @sdp.SetupRole) -> String {
  match role {
    @sdp.Actpass => "actpass"
    @sdp.Active => "active"
    @sdp.Passive => "passive"
  }
}

///|
fn sdp_error_text(error : @sdp.SdpError) -> String {
  match error {
    @sdp.MalformedLine(line) => "malformed line: " + line
    @sdp.InvalidValue(value) => "invalid value: " + value
    @sdp.InvalidState(state) => "invalid state: " + state
  }
}

///|
fn stun_error_text(error : @stun.StunError) -> String {
  match error {
    @stun.Truncated => "truncated message"
    @stun.BadHeader => "bad header"
    @stun.BadAttribute(kind) => "bad attribute shape " + kind.to_string()
    @stun.InvalidAddress => "invalid address"
  }
}

///|
fn rtp_error_text(error : @rtp.RtpError) -> String {
  match error {
    @rtp.Truncated => "truncated packet"
    @rtp.BadVersion(v) => "bad version " + v.to_string()
  }
}

///|
fn srtp_error_text(error : @srtp.SrtpError) -> String {
  match error {
    @srtp.InvalidKey => "invalid key"
    @srtp.InvalidPacket => "invalid packet"
    @srtp.AuthFailed => "authentication failed"
    @srtp.Replay => "replay detected"
  }
}

///|
fn sctp_error_text(error : @sctp.SctpError) -> String {
  match error {
    @sctp.Truncated => "truncated packet"
    @sctp.BadChecksum => "bad CRC32c checksum"
    @sctp.InvalidChunk => "invalid chunk"
  }
}

///|
fn peer_state_name(state : @rtc.PeerState) -> String {
  match state {
    @rtc.PeerState::New => "New"
    @rtc.PeerState::Connecting => "Connecting"
    @rtc.PeerState::Connected => "Connected"
    @rtc.PeerState::Closed => "Closed"
  }
}

///|
fn ice_state_name(state : @ice.IceState) -> String {
  match state {
    @ice.New => "New"
    @ice.Checking => "Checking"
    @ice.Connected => "Connected"
    @ice.Completed => "Completed"
    @ice.Failed => "Failed"
  }
}

///|
fn pair_state_name(state : @ice.PairState) -> String {
  match state {
    @ice.Waiting => "Waiting"
    @ice.InProgress => "InProgress"
    @ice.Succeeded => "Succeeded"
    @ice.Failed => "Failed"
  }
}

///|
fn sctp_state_name(state : @sctp.AssocState) -> String {
  match state {
    @sctp.Closed => "Closed"
    @sctp.CookieWait => "CookieWait"
    @sctp.CookieEchoed => "CookieEchoed"
    @sctp.Established => "Established"
  }
}

///|
fn addr_text(ap : @moonip.AddrPort) -> String {
  ap.addr().to_string() + ":" + ap.port().to_string()
}

///|
fn event_name(event : @rtc.IncomingEvent) -> String {
  match event {
    @rtc.IncomingEvent::StunPacket => "StunPacket"
    @rtc.IncomingEvent::RtpPacket(_) => "RtpPacket"
    @rtc.IncomingEvent::RtcpPacket(_) => "RtcpPacket"
    @rtc.IncomingEvent::DataChannelEvent(_) => "DataChannelEvent"
    @rtc.IncomingEvent::DtlsPacket(_) => "DtlsPacket"
    @rtc.IncomingEvent::TurnChannelPacket(_) => "TurnChannelPacket"
    @rtc.IncomingEvent::UnknownPacket => "UnknownPacket"
  }
}

///|
fn sdp_media_json(m : @sdp.MediaDesc) -> String {
  let setup = match m.setup {
    Some(s) => json_quote(setup_name(s))
    None => "null"
  }
  let mid = match m.mid {
    Some(v) => json_quote(v)
    None => "null"
  }
  let mut sctp_port = ""
  for attr in m.attrs {
    if attr.0 == "sctp-port" {
      sctp_port = attr.1
    }
  }
  let cands = m.candidates.map(fn(c) {
    "{\"foundation\":" +
    json_quote(c.foundation) +
    ",\"component\":" +
    c.component.to_string() +
    ",\"transport\":" +
    json_quote(c.transport) +
    ",\"priority\":" +
    c.priority.to_string() +
    ",\"address\":" +
    json_quote(c.address) +
    ",\"port\":" +
    c.port.to_string() +
    ",\"type\":" +
    json_quote(c.typ) +
    "}"
  })
  "{\"kind\":" +
  json_quote(m.kind) +
  ",\"port\":" +
  m.port.to_string() +
  ",\"proto\":" +
  json_quote(m.proto) +
  ",\"formats\":" +
  json_array(m.formats.map(fn(f) { json_quote(f) })) +
  ",\"mid\":" +
  mid +
  ",\"setup\":" +
  setup +
  ",\"sctp_port\":" +
  json_quote(sctp_port) +
  ",\"candidates\":" +
  json_array(cands) +
  "}"
}

///|
fn sdp_summary_json(desc : @sdp.SessionDesc) -> String {
  let ice = match desc.ice {
    Some(v) =>
      "{\"ufrag\":" +
      json_quote(v.ufrag) +
      ",\"pwd\":" +
      json_quote(v.pwd) +
      "}"
    None => "null"
  }
  let fp = match desc.fingerprint {
    Some(v) =>
      "{\"alg\":" + json_quote(v.alg) + ",\"hash\":" + json_quote(v.hash) + "}"
    None => "null"
  }
  let media = desc.media.map(fn(m) { sdp_media_json(m) })
  "{\"version\":" +
  desc.version.to_string() +
  ",\"origin\":" +
  json_quote(desc.origin) +
  ",\"session_name\":" +
  json_quote(desc.session_name) +
  ",\"ice\":" +
  ice +
  ",\"fingerprint\":" +
  fp +
  ",\"bundle\":" +
  json_array(desc.group_bundle.map(fn(g) { json_quote(g) })) +
  ",\"media\":" +
  json_array(media) +
  "}"
}

///|
fn sdp_negotiate_impl(
  offer_ufrag : String,
  offer_pwd : String,
  offer_addr : String,
  answer_ufrag : String,
  answer_pwd : String,
  answer_addr : String,
) -> String {
  let a_ufrag = if offer_ufrag.trim().length() == 0 {
    "moonr"
  } else {
    offer_ufrag.trim().to_owned()
  }
  let a_pwd = if offer_pwd.trim().length() == 0 {
    "moonrtc-offer-password"
  } else {
    offer_pwd.trim().to_owned()
  }
  let b_ufrag = if answer_ufrag.trim().length() == 0 {
    "moona"
  } else {
    answer_ufrag.trim().to_owned()
  }
  let b_pwd = if answer_pwd.trim().length() == 0 {
    "moonrtc-answer-password"
  } else {
    answer_pwd.trim().to_owned()
  }
  let addr_a = match parse_addr(offer_addr, 60001) {
    Some(ap) => ap
    None =>
      return err_json(
        "Offerer candidate address is not host:port with a valid IPv4 address.",
      )
  }
  let addr_b = match parse_addr(answer_addr, 60002) {
    Some(ap) => ap
    None =>
      return err_json(
        "Answerer candidate address is not host:port with a valid IPv4 address.",
      )
  }
  let creds_a : @sdp.IceCreds = { ufrag: a_ufrag, pwd: a_pwd, }
  let creds_b : @sdp.IceCreds = { ufrag: b_ufrag, pwd: b_pwd, }
  let fp_a : @sdp.Fingerprint = { alg: "sha-256", hash: "AA:11", }
  let fp_b : @sdp.Fingerprint = { alg: "sha-256", hash: "BB:22", }
  let p_a = @rtc.Peer::new(@rtc.PeerRole::Offerer, creds_a, addr_a, fp_a)
  let p_b = @rtc.Peer::new(@rtc.PeerRole::Answerer, creds_b, addr_b, fp_b)
  let offer_desc = p_a.create_sdp()
  let offer_text = @sdp.encode(offer_desc)
  let parsed_offer = try @sdp.parse(offer_text) catch {
    e => return err_json("Offer SDP does not parse: " + sdp_error_text(e))
  } noraise {
    d => d
  }
  p_b.set_remote_sdp(parsed_offer)
  let answer_desc = p_b.create_sdp()
  let answer_text = @sdp.encode(answer_desc)
  let parsed_answer = try @sdp.parse(answer_text) catch {
    e => return err_json("Answer SDP does not parse: " + sdp_error_text(e))
  } noraise {
    d => d
  }
  p_a.set_remote_sdp(parsed_answer)
  "{\"ok\":true,\"offer\":{\"text\":" +
  json_quote(offer_text) +
  ",\"summary\":" +
  sdp_summary_json(parsed_offer) +
  "},\"answer\":{\"text\":" +
  json_quote(answer_text) +
  ",\"summary\":" +
  sdp_summary_json(parsed_answer) +
  "},\"states\":{\"offerer\":" +
  json_quote(peer_state_name(p_a.state)) +
  ",\"answerer\":" +
  json_quote(peer_state_name(p_b.state)) +
  "}}"
}

///|
fn attr_parts(attr : @stun.Attr) -> (String, String, String) {
  match attr {
    @stun.MappedAddress(ap) => ("MAPPED-ADDRESS", addr_text(ap), "IPv4/IPv6")
    @stun.XorMappedAddress(ap) =>
      ("XOR-MAPPED-ADDRESS", addr_text(ap), "IPv4/IPv6")
    @stun.Username(s) => ("USERNAME", s, s.length().to_string() + " bytes")
    @stun.MessageIntegrity(b) =>
      ("MESSAGE-INTEGRITY", hex_of(b), "HMAC-SHA1, 20 bytes")
    @stun.MessageIntegritySha256(b) =>
      ("MESSAGE-INTEGRITY-SHA256", hex_of(b), "HMAC-SHA256, 32 bytes")
    @stun.Userhash(b) => ("USERHASH", hex_of(b), "SHA-256, 32 bytes")
    @stun.PasswordAlgorithms(b) =>
      ("PASSWORD-ALGORITHMS", hex_of(b), b.length().to_string() + " bytes")
    @stun.ErrorCode(code, reason) =>
      ("ERROR-CODE", code.to_string() + " " + reason, "")
    @stun.Realm(s) => ("REALM", s, s.length().to_string() + " bytes")
    @stun.Nonce(s) => ("NONCE", s, s.length().to_string() + " bytes")
    @stun.XorPeerAddress(ap) => ("XOR-PEER-ADDRESS", addr_text(ap), "IPv4/IPv6")
    @stun.XorRelayedAddress(ap) =>
      ("XOR-RELAYED-ADDRESS", addr_text(ap), "IPv4/IPv6")
    @stun.Lifetime(v) => ("LIFETIME", v.to_string(), "seconds")
    @stun.RequestedTransport(v) =>
      ("REQUESTED-TRANSPORT", v.to_int().to_string(), "17 = UDP")
    @stun.Priority(v) => ("PRIORITY", v.to_string(), "0x" + hex_of_u32(v))
    @stun.UseCandidate => ("USE-CANDIDATE", "", "flag")
    @stun.IceControlling(v) =>
      ("ICE-CONTROLLING", v.to_string(), "0x" + hex_of_u64(v))
    @stun.IceControlled(v) =>
      ("ICE-CONTROLLED", v.to_string(), "0x" + hex_of_u64(v))
    @stun.Fingerprint(v) =>
      ("FINGERPRINT", "0x" + hex_of_u32(v), "CRC-32 XOR 0x5354554e")
    @stun.Software(s) => ("SOFTWARE", s, s.length().to_string() + " bytes")
    @stun.AlternateServer(ap) =>
      ("ALTERNATE-SERVER", addr_text(ap), "IPv4/IPv6")
    @stun.Other(t, v) =>
      ("ATTR 0x" + hex4(t), hex_of(v), v.length().to_string() + " bytes")
  }
}

///|
fn hex_of_u32(value : UInt32) -> String {
  let out : Array[Byte] = []
  for i in 0..<4 {
    let shift = (3 - i) * 8
    out.push(((value >> shift) & 0xffU).to_byte())
  }
  hex_of(Bytes::from_array(out))
}

///|
fn hex_of_u64(value : UInt64) -> String {
  let out : Array[Byte] = []
  for i in 0..<8 {
    let shift = (7 - i) * 8
    out.push(((value >> shift) & 0xffUL).to_byte())
  }
  hex_of(Bytes::from_array(out))
}

///|
fn hex4(value : Int32) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i in 0..<4 {
    let shift = (3 - i) * 4
    buf.write_char(digits[(value >> shift) & 15].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn stun_attrs_json(msg : @stun.Message) -> String {
  json_array(
    msg.attrs.map(fn(attr) {
      let (name, value, detail) = attr_parts(attr)
      "{\"name\":" +
      json_quote(name) +
      ",\"value\":" +
      json_quote(value) +
      ",\"detail\":" +
      json_quote(detail) +
      "}"
    }),
  )
}

///|
fn stun_message_json(
  msg : @stun.Message,
  wire : Bytes,
  key : BytesView,
) -> String {
  let cls = match msg.class {
    @stun.Request => "Request"
    @stun.Indication => "Indication"
    @stun.SuccessResponse => "SuccessResponse"
    @stun.ErrorResponse => "ErrorResponse"
  }
  let method_ = match msg.method_ {
    @stun.Binding => "Binding"
    @stun.Allocate => "Allocate"
    @stun.Refresh => "Refresh"
    @stun.Send => "Send"
    @stun.Data => "Data"
    @stun.CreatePermission => "CreatePermission"
    @stun.ChannelBind => "ChannelBind"
  }
  let integrity = @stun.verify_integrity(wire, key)
  let fingerprint = @stun.verify_fingerprint(wire)
  "{\"hex\":" +
  json_quote(hex_of(wire)) +
  ",\"class\":" +
  json_quote(cls) +
  ",\"method\":" +
  json_quote(method_) +
  ",\"tx_id\":" +
  json_quote(hex_of(msg.tx_id)) +
  ",\"attrs\":" +
  stun_attrs_json(msg) +
  ",\"integrity_ok\":" +
  json_bool(integrity) +
  ",\"fingerprint_ok\":" +
  json_bool(fingerprint) +
  "}"
}

///|
fn pair_json(side : String, pair : @ice.CandidatePair) -> String {
  "{\"side\":" +
  json_quote(side) +
  ",\"local\":" +
  json_quote(addr_text(pair.local_cand.addr)) +
  ",\"remote\":" +
  json_quote(addr_text(pair.remote_cand.addr)) +
  ",\"priority\":" +
  json_quote(pair.priority.to_string()) +
  ",\"state\":" +
  json_quote(pair_state_name(pair.state)) +
  ",\"nominated\":" +
  json_bool(pair.nominated) +
  "}"
}

///|
fn selected_json(pair : @ice.CandidatePair?) -> String {
  match pair {
    Some(p) => pair_json("selected", p)
    None => "null"
  }
}

///|
fn ice_punch_impl(
  ufrag_a : String,
  pwd_a : String,
  ufrag_b : String,
  pwd_b : String,
  addr_a_text : String,
  addr_b_text : String,
  nominate_text : String,
) -> String {
  let a_ufrag = if ufrag_a.trim().length() == 0 {
    "moonr"
  } else {
    ufrag_a.trim().to_owned()
  }
  let a_pwd = if pwd_a.trim().length() == 0 {
    "moonrtc-offer-password"
  } else {
    pwd_a.trim().to_owned()
  }
  let b_ufrag = if ufrag_b.trim().length() == 0 {
    "moona"
  } else {
    ufrag_b.trim().to_owned()
  }
  let b_pwd = if pwd_b.trim().length() == 0 {
    "moonrtc-answer-password"
  } else {
    pwd_b.trim().to_owned()
  }
  let nominate = parse_bool(nominate_text)
  let addr_a = match parse_addr(addr_a_text, 60001) {
    Some(ap) => ap
    None =>
      return err_json(
        "Offerer candidate address is not host:port with a valid IPv4 address.",
      )
  }
  let addr_b = match parse_addr(addr_b_text, 60002) {
    Some(ap) => ap
    None =>
      return err_json(
        "Answerer candidate address is not host:port with a valid IPv4 address.",
      )
  }
  let p_a = @rtc.Peer::new(
    @rtc.PeerRole::Offerer,
    { ufrag: a_ufrag, pwd: a_pwd, },
    addr_a,
    { alg: "sha-256", hash: "AA:11", },
  )
  let p_b = @rtc.Peer::new(
    @rtc.PeerRole::Answerer,
    { ufrag: b_ufrag, pwd: b_pwd, },
    addr_b,
    { alg: "sha-256", hash: "BB:22", },
  )
  let offer = p_a.create_sdp()
  p_b.set_remote_sdp(offer)
  let answer = p_b.create_sdp()
  p_a.set_remote_sdp(answer)
  let tx = b"moonrtc-tx01"
  let req = match p_a.build_ice_check(tx, nominate~) {
    Some(bytes) => bytes
    None => return err_json("The offerer could not build a connectivity check.")
  }
  let req_msg = try @stun.decode(req) catch {
    e => return err_json("STUN request does not decode: " + stun_error_text(e))
  } noraise {
    m => m
  }
  let (b_out, b_events) = p_b.receive(req, addr_a)
  if b_out.length() == 0 {
    return err_json(
      "The answerer rejected the binding request; check the passwords.",
    )
  }
  let resp = b_out[0]
  let resp_msg = try @stun.decode(resp) catch {
    e => return err_json("STUN response does not decode: " + stun_error_text(e))
  } noraise {
    m => m
  }
  let (a_out, a_events) = p_a.receive(resp, addr_b)
  let pairs : Array[String] = []
  for pair in p_a.ice.pairs {
    pairs.push(pair_json("offerer", pair))
  }
  for pair in p_b.ice.pairs {
    pairs.push(pair_json("answerer", pair))
  }
  "{\"ok\":true,\"nominate\":" +
  json_bool(nominate) +
  ",\"request\":" +
  stun_message_json(req_msg, req, @utf8.encode(b_pwd)) +
  ",\"response\":" +
  stun_message_json(resp_msg, resp, @utf8.encode(b_pwd)) +
  ",\"transcript\":{\"reply_count\":" +
  b_out.length().to_string() +
  ",\"offerer_outbound\":" +
  a_out.length().to_string() +
  ",\"answerer_events\":" +
  json_array(b_events.map(fn(e) { json_quote(event_name(e)) })) +
  ",\"offerer_events\":" +
  json_array(a_events.map(fn(e) { json_quote(event_name(e)) })) +
  "},\"states\":{\"offerer_peer\":" +
  json_quote(peer_state_name(p_a.state)) +
  ",\"answerer_peer\":" +
  json_quote(peer_state_name(p_b.state)) +
  ",\"offerer_ice\":" +
  json_quote(ice_state_name(p_a.ice.state)) +
  ",\"answerer_ice\":" +
  json_quote(ice_state_name(p_b.ice.state)) +
  ",\"offerer_selected\":" +
  selected_json(p_a.ice.selected_pair()) +
  ",\"answerer_selected\":" +
  selected_json(p_b.ice.selected_pair()) +
  "},\"pairs\":" +
  json_array(pairs) +
  "}"
}

///|
fn read_u16_be(b : BytesView, off : Int32) -> Int32 {
  (b[off].to_int() << 8) | b[off + 1].to_int()
}

///|
fn read_u32_be(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_int().reinterpret_as_uint() << 24) |
  (b[off + 1].to_int().reinterpret_as_uint() << 16) |
  (b[off + 2].to_int().reinterpret_as_uint() << 8) |
  b[off + 3].to_int().reinterpret_as_uint()
}

///|
fn bytes_fields(
  wire : BytesView,
  specs : Array[(Int32, Int32, String, String)],
) -> Array[String] {
  specs.map(fn(spec) {
    let (offset, length, label, detail) = spec
    field_json(
      offset,
      length,
      label,
      "0x" + hex_of(wire[offset:offset + length]),
      detail,
    )
  })
}

///|
fn rtp_fields(wire : BytesView, payload_len : Int32) -> Array[String] {
  let b0 = wire[0].to_int()
  let b1 = wire[1].to_int()
  let v = (b0 >> 6) & 3
  let p = (b0 >> 5) & 1
  let x = (b0 >> 4) & 1
  let cc = b0 & 15
  let m = (b1 >> 7) & 1
  let pt = b1 & 0x7f
  let seq = read_u16_be(wire, 2)
  let ts = read_u32_be(wire, 4)
  let ssrc = read_u32_be(wire, 8)
  let header_end = 12 + cc * 4
  let fields : Array[String] = [
    field_json(
      0,
      1,
      "V · P · X · CC",
      "0x" + hex_of(wire[0:1]),
      "V=" +
      v.to_string() +
      " P=" +
      p.to_string() +
      " X=" +
      x.to_string() +
      " CC=" +
      cc.to_string(),
    ),
    field_json(
      1,
      1,
      "M · PT",
      "0x" + hex_of(wire[1:2]),
      "marker=" +
      (if m == 1 { "1" } else { "0" }) +
      " payload_type=" +
      pt.to_string(),
    ),
    field_json(
      2,
      2,
      "Sequence number",
      "0x" + hex_of(wire[2:4]),
      seq.to_string(),
    ),
    field_json(4, 4, "Timestamp", "0x" + hex_of(wire[4:8]), ts.to_string()),
    field_json(8, 4, "SSRC", "0x" + hex_of(wire[8:12]), ssrc.to_string()),
  ]
  if header_end > 12 {
    fields.push(
      field_json(
        12,
        header_end - 12,
        "CSRC list",
        "0x" + hex_of(wire[12:header_end]),
        cc.to_string() + " contributing sources",
      ),
    )
  }
  if payload_len > 0 {
    fields.push(
      field_json(
        header_end,
        payload_len,
        "Payload",
        hex_of(wire[header_end:header_end + payload_len]),
        payload_len.to_string() + " bytes",
      ),
    )
  }
  fields
}

///|
fn rtp_lab_impl(
  pt_text : String,
  seq_text : String,
  ts_text : String,
  ssrc_text : String,
  marker_text : String,
  payload_text : String,
) -> String {
  let pt = parse_i32(pt_text, 96) & 0x7f
  let seq = parse_i32(seq_text, 42) & 0xffff
  let ts = parse_u32(ts_text, 90000U)
  let marker = parse_bool(marker_text)
  let ssrc = match parse_u32_strict(ssrc_text, 0x01020304U) {
    Some(v) => v
    None =>
      return err_json(
        "SSRC must be a decimal or 0x-prefixed 32-bit unsigned integer.",
      )
  }
  let payload = @utf8.encode(payload_text)
  let pkt : @rtp.Packet = {
    header: { marker, payload_type: pt, seq, timestamp: ts, ssrc, csrc: [], },
    payload,
  }
  let wire = pkt.encode()
  let decoded = try @rtp.Packet::decode(wire) catch {
    e => return err_json("RTP decode failed: " + rtp_error_text(e))
  } noraise {
    d => d
  }
  let sr : @rtp.RtcpPacket = @rtp.SenderReport(
    ssrc~,
    ntp_hi=0xEC1B2C3DU,
    ntp_lo=0x12345678U,
    rtp_ts=ts,
    packets=(seq + 10).reinterpret_as_uint(),
    octets=(payload.length() + 12).reinterpret_as_uint(),
  )
  let sr_wire = sr.encode()
  let sr_back = try @rtp.RtcpPacket::decode(sr_wire) catch {
    e => return err_json("RTCP decode failed: " + rtp_error_text(e))
  } noraise {
    d => d
  }
  let pli : @rtp.RtcpPacket = @rtp.Pli(sender_ssrc=ssrc, media_ssrc=0x55667788U)
  let pli_wire = pli.encode()
  let pli_back = try @rtp.RtcpPacket::decode(pli_wire) catch {
    e => return err_json("RTCP PLI decode failed: " + rtp_error_text(e))
  } noraise {
    d => d
  }
  let nack : @rtp.RtcpPacket = @rtp.Nack(
    sender_ssrc=ssrc,
    media_ssrc=0x55667788U,
    pid=seq,
    blp=0x0003,
  )
  let nack_wire = nack.encode()
  let nack_back = try @rtp.RtcpPacket::decode(nack_wire) catch {
    e => return err_json("RTCP NACK decode failed: " + rtp_error_text(e))
  } noraise {
    d => d
  }
  let tracker = @rtp.SeqTracker::new()
  let walk : Array[String] = []
  for sample in [65534, 65535, 0, 1] {
    let index = tracker.update(sample)
    walk.push(
      "{\"seq\":" +
      sample.to_string() +
      ",\"index\":" +
      json_quote(index.to_string()) +
      "}",
    )
  }
  let sr_fields = bytes_fields(sr_wire, [
    (
      0,
      1,
      "V · P · RC",
      "V=" + ((sr_wire[0].to_int() >> 6) & 3).to_string() + " P=0 RC=1",
    ),
    (1, 1, "PT", "200 = Sender Report"),
    (2, 2, "Length", read_u16_be(sr_wire, 2).to_string() + " words = 28 bytes"),
    (4, 4, "Sender SSRC", ssrc.to_string()),
    (8, 4, "NTP timestamp · MSW", "0x" + hex_of(sr_wire[8:12])),
    (12, 4, "NTP timestamp · LSW", "0x" + hex_of(sr_wire[12:16])),
    (16, 4, "RTP timestamp", ts.to_string()),
    (20, 4, "Sender packet count", (seq + 10).to_string()),
    (24, 4, "Sender octet count", (payload.length() + 12).to_string()),
  ])
  let pli_fields = bytes_fields(pli_wire, [
    (0, 1, "V · P · FMT", "V=2 FMT=1 (PLI)"),
    (1, 1, "PT", "206 = PSFB"),
    (2, 2, "Length", "2 words = 12 bytes"),
    (4, 4, "Sender SSRC", ssrc.to_string()),
    (8, 4, "Media SSRC", "0x55667788"),
  ])
  let nack_fields = bytes_fields(nack_wire, [
    (0, 1, "V · P · FMT", "V=2 FMT=1 (Generic NACK)"),
    (1, 1, "PT", "205 = RTPFB"),
    (2, 2, "Length", "3 words = 16 bytes"),
    (4, 4, "Sender SSRC", ssrc.to_string()),
    (8, 4, "Media SSRC", "0x55667788"),
    (12, 2, "Packet ID (PID)", seq.to_string()),
    (14, 2, "Bitmask of following lost packets (BLP)", "0x0003"),
  ])
  "{\"ok\":true,\"packet\":{\"hex\":" +
  json_quote(hex_of(wire)) +
  ",\"header_hex\":" +
  json_quote(hex_of(wire[:12])) +
  ",\"payload_hex\":" +
  json_quote(hex_of(wire[12:])) +
  ",\"byte_length\":" +
  wire.length().to_string() +
  ",\"fields\":" +
  json_array(rtp_fields(wire, payload.length())) +
  "},\"decoded\":{\"marker\":" +
  json_bool(decoded.header.marker) +
  ",\"payload_type\":" +
  decoded.header.payload_type.to_string() +
  ",\"seq\":" +
  decoded.header.seq.to_string() +
  ",\"timestamp\":" +
  decoded.header.timestamp.to_string() +
  ",\"ssrc\":" +
  decoded.header.ssrc.to_string() +
  ",\"payload_text\":" +
  json_quote(@utf8.decode_lossy(decoded.payload)) +
  ",\"payload_hex\":" +
  json_quote(hex_of(decoded.payload)) +
  ",\"matches_input\":" +
  json_bool(
    decoded.header.seq == seq &&
    decoded.header.timestamp == ts &&
    decoded.payload == payload,
  ) +
  "},\"rtcp\":{\"sender_report\":{\"hex\":" +
  json_quote(hex_of(sr_wire)) +
  ",\"fields\":" +
  json_array(sr_fields) +
  ",\"roundtrip\":" +
  json_bool(sr_back == sr) +
  "},\"pli\":{\"hex\":" +
  json_quote(hex_of(pli_wire)) +
  ",\"fields\":" +
  json_array(pli_fields) +
  ",\"roundtrip\":" +
  json_bool(pli_back == pli) +
  "},\"nack\":{\"hex\":" +
  json_quote(hex_of(nack_wire)) +
  ",\"fields\":" +
  json_array(nack_fields) +
  ",\"roundtrip\":" +
  json_bool(nack_back == nack) +
  "}},\"seq_walk\":" +
  json_array(walk) +
  "}"
}

///|
fn parse_u32_strict(text : String, fallback : UInt32) -> UInt32? {
  let trimmed = text.trim().to_owned()
  if trimmed.length() == 0 {
    return Some(fallback)
  }
  let (digits, radix) = if trimmed.has_prefix("0x") || trimmed.has_prefix("0X") {
    (trimmed[2:].to_owned(), 16)
  } else {
    (trimmed, 10)
  }
  try @string.parse_uint(digits, radix~) catch {
    _ => None
  } noraise {
    v => Some(v)
  }
}

///|
fn profile_of(name : String) -> @moontls_srtp.Profile? {
  let profile_key = name.trim().to_owned().to_lower()
  match profile_key {
    "aes128-cm-sha1-80" => Some(@moontls_srtp.Aes128CmSha1Tag80)
    "aes128-cm-sha1-32" => Some(@moontls_srtp.Aes128CmSha1Tag32)
    "null-sha1-80" => Some(@moontls_srtp.NullSha1Tag80)
    "null-sha1-32" => Some(@moontls_srtp.NullSha1Tag32)
    "aead-aes-128-gcm" => Some(@moontls_srtp.Aead128Gcm)
    "aead-aes-256-gcm" => Some(@moontls_srtp.Aead256Gcm)
    _ => None
  }
}

///|
fn tag_len(profile : @moontls_srtp.Profile) -> Int32 {
  match profile {
    @moontls_srtp.Aes128CmSha1Tag80 | @moontls_srtp.NullSha1Tag80 => 10
    @moontls_srtp.Aes128CmSha1Tag32 | @moontls_srtp.NullSha1Tag32 => 4
    @moontls_srtp.Aead128Gcm | @moontls_srtp.Aead256Gcm => 16
  }
}

///|
fn cipher_label(profile : @moontls_srtp.Profile) -> String {
  match profile {
    @moontls_srtp.Aes128CmSha1Tag80 | @moontls_srtp.Aes128CmSha1Tag32 =>
      "AES-128 counter mode"
    @moontls_srtp.NullSha1Tag80 | @moontls_srtp.NullSha1Tag32 =>
      "no encryption (authentication only)"
    @moontls_srtp.Aead128Gcm => "AES-128-GCM"
    @moontls_srtp.Aead256Gcm => "AES-256-GCM"
  }
}

///|
fn srtp_lab_impl(
  profile_name : String,
  key_hex : String,
  salt_hex : String,
  pt_text : String,
  seq_text : String,
  ssrc_text : String,
  payload_text : String,
) -> String {
  let profile = match profile_of(profile_name) {
    Some(p) => p
    None => return err_json("Unknown SRTP profile: " + profile_name)
  }
  let key = match parse_hex(key_hex) {
    Some(b) => b
    None => return err_json("Master key must be hexadecimal bytes.")
  }
  let salt = match parse_hex(salt_hex) {
    Some(b) => b
    None => return err_json("Master salt must be hexadecimal bytes.")
  }
  let keys = try @srtp.derive_session_keys(profile, key, salt) catch {
    e => return err_json("Key derivation failed: " + srtp_error_text(e))
  } noraise {
    k => k
  }
  let pt = parse_i32(pt_text, 111) & 0x7f
  let seq = parse_i32(seq_text, 7) & 0xffff
  let ssrc = match parse_u32_strict(ssrc_text, 0x0BADCAFEU) {
    Some(v) => v
    None =>
      return err_json(
        "SSRC must be a decimal or 0x-prefixed 32-bit unsigned integer.",
      )
  }
  let payload = @utf8.encode(payload_text)
  let plain_pkt : @rtp.Packet = {
    header: {
      marker: false,
      payload_type: pt,
      seq,
      timestamp: 96000U,
      ssrc,
      csrc: [],
    },
    payload,
  }
  let plain = plain_pkt.encode()
  let tx = try @srtp.Context::new(profile, key, salt) catch {
    e => return err_json("Context setup failed: " + srtp_error_text(e))
  } noraise {
    c => c
  }
  let rx = try @srtp.Context::new(profile, key, salt) catch {
    e => return err_json("Context setup failed: " + srtp_error_text(e))
  } noraise {
    c => c
  }
  let protected_pkt = try tx.protect_rtp(plain) catch {
    e => return err_json("SRTP protect failed: " + srtp_error_text(e))
  } noraise {
    b => b
  }
  let hlen = 12
  let tlen = tag_len(profile)
  let encrypted_len = protected_pkt.length() - hlen - tlen
  let pfields : Array[String] = [
    field_json(
      0,
      hlen,
      "RTP header · clear, authenticated",
      "0x" + hex_of(protected_pkt[:hlen]),
      "12 bytes; header is the AEAD associated data or HMAC input",
    ),
    field_json(
      hlen,
      encrypted_len,
      "Encrypted payload",
      hex_of(protected_pkt[hlen:hlen + encrypted_len]),
      cipher_label(profile),
    ),
    field_json(
      hlen + encrypted_len,
      tlen,
      "Authentication tag",
      "0x" + hex_of(protected_pkt[hlen + encrypted_len:]),
      tlen.to_string() + " bytes, truncated to the profile length",
    ),
  ]
  let opened = try rx.unprotect_rtp(protected_pkt) catch {
    e => return err_json("SRTP unprotect failed: " + srtp_error_text(e))
  } noraise {
    b => b
  }
  let decoded = try @rtp.Packet::decode(opened) catch {
    e => return err_json("Opened packet does not decode: " + rtp_error_text(e))
  } noraise {
    d => d
  }
  let bad = protected_pkt.to_array()
  bad[bad.length() - 1] = (bad[bad.length() - 1].to_int() ^ 0xff).to_byte()
  let rx_bad = try @srtp.Context::new(profile, key, salt) catch {
    e => return err_json("Context setup failed: " + srtp_error_text(e))
  } noraise {
    c => c
  }
  let mut tamper_error = ""
  try {
    let _ = rx_bad.unprotect_rtp(Bytes::from_array(bad))
  } catch {
    e => tamper_error = srtp_error_text(e)
  }
  let rtcp_plain = @rtp.SenderReport(
    ssrc~,
    ntp_hi=0xEC1B2C3DU,
    ntp_lo=0x12345678U,
    rtp_ts=96000U,
    packets=3U,
    octets=(payload.length() + 12).reinterpret_as_uint(),
  ).encode()
  let tx2 = try @srtp.Context::new(profile, key, salt) catch {
    e => return err_json("Context setup failed: " + srtp_error_text(e))
  } noraise {
    c => c
  }
  let rx2 = try @srtp.Context::new(profile, key, salt) catch {
    e => return err_json("Context setup failed: " + srtp_error_text(e))
  } noraise {
    c => c
  }
  let rtcp_protected = try tx2.protect_rtcp(rtcp_plain) catch {
    e => return err_json("SRTCP protect failed: " + srtp_error_text(e))
  } noraise {
    b => b
  }
  let rtcp_opened = try rx2.unprotect_rtcp(rtcp_protected) catch {
    e => return err_json("SRTCP unprotect failed: " + srtp_error_text(e))
  } noraise {
    b => b
  }
  "{\"ok\":true,\"profile\":" +
  json_quote(profile_name) +
  ",\"keys\":{\"cipher_key\":" +
  json_quote(hex_of(keys.cipher_key)) +
  ",\"auth_key\":" +
  json_quote(hex_of(keys.auth_key)) +
  ",\"cipher_salt\":" +
  json_quote(hex_of(keys.cipher_salt)) +
  "},\"plain\":{\"hex\":" +
  json_quote(hex_of(plain)) +
  ",\"fields\":" +
  json_array(rtp_fields(plain, payload.length())) +
  "},\"protected\":{\"hex\":" +
  json_quote(hex_of(protected_pkt)) +
  ",\"byte_length\":" +
  protected_pkt.length().to_string() +
  ",\"tag_length\":" +
  tlen.to_string() +
  ",\"fields\":" +
  json_array(pfields) +
  "},\"roundtrip\":{\"matches_plain\":" +
  json_bool(opened == plain) +
  ",\"payload_text\":" +
  json_quote(@utf8.decode_lossy(decoded.payload)) +
  ",\"payload_hex\":" +
  json_quote(hex_of(decoded.payload)) +
  "},\"tamper\":{\"rejected\":" +
  json_bool(tamper_error != "") +
  ",\"error\":" +
  json_quote(tamper_error) +
  "},\"srtcp\":{\"plain_hex\":" +
  json_quote(hex_of(rtcp_plain)) +
  ",\"protected_hex\":" +
  json_quote(hex_of(rtcp_protected)) +
  ",\"roundtrip\":" +
  json_bool(rtcp_opened == rtcp_plain) +
  "}}"
}

///|
fn chunk_type_name(chunk : @sctp.Chunk) -> String {
  match chunk {
    @sctp.Data(..) => "DATA"
    @sctp.Init(..) => "INIT"
    @sctp.InitAck(..) => "INIT ACK"
    @sctp.Sack(..) => "SACK"
    @sctp.Heartbeat(..) => "HEARTBEAT"
    @sctp.HeartbeatAck(..) => "HEARTBEAT ACK"
    @sctp.Abort => "ABORT"
    @sctp.Shutdown(..) => "SHUTDOWN"
    @sctp.ShutdownAck => "SHUTDOWN ACK"
    @sctp.CookieEcho(..) => "COOKIE ECHO"
    @sctp.CookieAck => "COOKIE ACK"
    @sctp.Reconfig(..) => "RE-CONFIG"
    @sctp.ForwardTsn(..) => "FORWARD TSN"
  }
}

///|
fn chunk_type_code(chunk : @sctp.Chunk) -> Int32 {
  match chunk {
    @sctp.Data(..) => 0
    @sctp.Init(..) => 1
    @sctp.InitAck(..) => 2
    @sctp.Sack(..) => 3
    @sctp.Heartbeat(..) => 4
    @sctp.HeartbeatAck(..) => 5
    @sctp.Abort => 6
    @sctp.Shutdown(..) => 7
    @sctp.ShutdownAck => 8
    @sctp.CookieEcho(..) => 10
    @sctp.CookieAck => 11
    @sctp.Reconfig(..) => 130
    @sctp.ForwardTsn(..) => 192
  }
}

///|
fn ppid_name(ppid : UInt32) -> String {
  match ppid.reinterpret_as_int() {
    50 => "50 · DCEP"
    51 => "51 · UTF-8 string"
    53 => "53 · binary"
    56 => "56 · legacy DCEP"
    _ => ppid.to_string() + " · unknown"
  }
}

///|
fn byte_hex(b : Byte) -> String {
  "0x" + hex_of(Bytes::from_array([b]))
}

///|
fn chunk_body_fields(
  chunk : @sctp.Chunk,
  off : Int32,
  wire : BytesView,
) -> Array[String] {
  match chunk {
    @sctp.Data(flags~, tsn~, stream_id~, seq~, ppid~, payload~) =>
      [
        field_json(
          off + 1,
          1,
          "Chunk flags",
          byte_hex(flags),
          "0x03 = ordered, unfragmented",
        ),
        field_json(
          off + 4,
          4,
          "Transmission Sequence Number",
          "0x" + hex_of(wire[off + 4:off + 8]),
          tsn.to_string(),
        ),
        field_json(
          off + 8,
          2,
          "Stream identifier",
          "0x" + hex_of(wire[off + 8:off + 10]),
          stream_id.to_string(),
        ),
        field_json(
          off + 10,
          2,
          "Stream sequence",
          "0x" + hex_of(wire[off + 10:off + 12]),
          seq.to_string(),
        ),
        field_json(
          off + 12,
          4,
          "PPID",
          "0x" + hex_of(wire[off + 12:off + 16]),
          ppid_name(ppid),
        ),
        field_json(
          off + 16,
          payload.length(),
          "Payload",
          hex_of(payload),
          if ppid.reinterpret_as_int() == 50 || ppid.reinterpret_as_int() == 51 {
            @utf8.decode_lossy(payload)
          } else {
            payload.length().to_string() + " bytes"
          },
        ),
      ]
    @sctp.Init(init_tag~, a_rwnd~, out_streams~, in_streams~, init_tsn~) =>
      [
        field_json(
          off + 4,
          4,
          "Initiate Tag",
          "0x" + hex_of(wire[off + 4:off + 8]),
          "0x" + hex_of_u32(init_tag),
        ),
        field_json(
          off + 8,
          4,
          "Advertised Receiver Window",
          "0x" + hex_of(wire[off + 8:off + 12]),
          a_rwnd.to_string(),
        ),
        field_json(
          off + 12,
          2,
          "Outbound Streams",
          "0x" + hex_of(wire[off + 12:off + 14]),
          out_streams.to_string(),
        ),
        field_json(
          off + 14,
          2,
          "Inbound Streams",
          "0x" + hex_of(wire[off + 14:off + 16]),
          in_streams.to_string(),
        ),
        field_json(
          off + 16,
          4,
          "Initial TSN",
          "0x" + hex_of(wire[off + 16:off + 20]),
          init_tsn.to_string(),
        ),
      ]
    @sctp.InitAck(
      init_tag~,
      a_rwnd~,
      out_streams~,
      in_streams~,
      init_tsn~,
      cookie~,
    ) =>
      [
        field_json(
          off + 4,
          4,
          "Initiate Tag",
          "0x" + hex_of(wire[off + 4:off + 8]),
          "0x" + hex_of_u32(init_tag),
        ),
        field_json(
          off + 8,
          4,
          "Advertised Receiver Window",
          "0x" + hex_of(wire[off + 8:off + 12]),
          a_rwnd.to_string(),
        ),
        field_json(
          off + 12,
          2,
          "Outbound Streams",
          "0x" + hex_of(wire[off + 12:off + 14]),
          out_streams.to_string(),
        ),
        field_json(
          off + 14,
          2,
          "Inbound Streams",
          "0x" + hex_of(wire[off + 14:off + 16]),
          in_streams.to_string(),
        ),
        field_json(
          off + 16,
          4,
          "Initial TSN",
          "0x" + hex_of(wire[off + 16:off + 20]),
          init_tsn.to_string(),
        ),
        field_json(
          off + 20,
          4,
          "State Cookie parameter header",
          "0x" + hex_of(wire[off + 20:off + 24]),
          "type 7, length " + (4 + cookie.length()).to_string(),
        ),
        field_json(
          off + 24,
          cookie.length(),
          "State Cookie",
          hex_of(cookie),
          @utf8.decode_lossy(cookie),
        ),
      ]
    @sctp.Reconfig(stream_ids~) =>
      [
        field_json(
          off + 4,
          wire.length() - (off + 4),
          "Stream reset IDs",
          stream_ids.length().to_string(),
          "RFC 6525 RE-CONFIG",
        ),
      ]
    @sctp.Sack(cum_tsn_ack~, a_rwnd~) =>
      [
        field_json(
          off + 4,
          4,
          "Cumulative TSN ACK",
          "0x" + hex_of(wire[off + 4:off + 8]),
          cum_tsn_ack.to_string(),
        ),
        field_json(
          off + 8,
          4,
          "Advertised Receiver Window",
          "0x" + hex_of(wire[off + 8:off + 12]),
          a_rwnd.to_string(),
        ),
        field_json(
          off + 12,
          2,
          "Gap ACK blocks",
          "0x" + hex_of(wire[off + 12:off + 14]),
          "0",
        ),
        field_json(
          off + 14,
          2,
          "Duplicate TSNs",
          "0x" + hex_of(wire[off + 14:off + 16]),
          "0",
        ),
      ]
    @sctp.Heartbeat(info~) =>
      [
        field_json(
          off + 4,
          info.length(),
          "Heartbeat Info",
          hex_of(info),
          info.length().to_string() + " bytes",
        ),
      ]
    @sctp.HeartbeatAck(info~) =>
      [
        field_json(
          off + 4,
          info.length(),
          "Heartbeat Info",
          hex_of(info),
          info.length().to_string() + " bytes",
        ),
      ]
    @sctp.Abort => []
    @sctp.Shutdown(cum_tsn_ack~) =>
      [
        field_json(
          off + 4,
          4,
          "Cumulative TSN ACK",
          "0x" + hex_of(wire[off + 4:off + 8]),
          cum_tsn_ack.to_string(),
        ),
      ]
    @sctp.ShutdownAck => []
    @sctp.CookieEcho(cookie~) =>
      [
        field_json(
          off + 4,
          cookie.length(),
          "State Cookie",
          hex_of(cookie),
          @utf8.decode_lossy(cookie),
        ),
      ]
    @sctp.CookieAck => []
    @sctp.ForwardTsn(new_cum_tsn~) =>
      [
        field_json(
          off + 4,
          4,
          "New Cumulative TSN",
          "0x" + hex_of(wire[off + 4:off + 8]),
          new_cum_tsn.to_string(),
        ),
      ]
  }
}

///|
fn sctp_packet_json(wire : Bytes) -> String {
  let pkt = try @sctp.Packet::decode(wire) catch {
    _ => return "null"
  } noraise {
    p => p
  }
  let fields : Array[String] = [
    field_json(
      0,
      2,
      "Source port",
      "0x" + hex_of(wire[0:2]),
      read_u16_be(wire, 0).to_string(),
    ),
    field_json(
      2,
      2,
      "Destination port",
      "0x" + hex_of(wire[2:4]),
      read_u16_be(wire, 2).to_string(),
    ),
    field_json(
      4,
      4,
      "Verification tag",
      "0x" + hex_of(wire[4:8]),
      "0x" + hex_of(wire[4:8]),
    ),
    field_json(
      8,
      4,
      "CRC32c checksum",
      "0x" + hex_of(wire[8:12]),
      "little-endian CRC32c over the packet",
    ),
  ]
  let names : Array[String] = []
  let mut off = 12
  for chunk in pkt.chunks {
    names.push(chunk_type_name(chunk))
    fields.push(
      field_json(
        off,
        1,
        "Chunk type",
        "0x" + hex_of(wire[off:off + 1]),
        chunk_type_name(chunk) + " (" + chunk_type_code(chunk).to_string() + ")",
      ),
    )
    let clen = read_u16_be(wire, off + 2)
    fields.push(
      field_json(
        off + 2,
        2,
        "Chunk length",
        "0x" + hex_of(wire[off + 2:off + 4]),
        clen.to_string() + " bytes",
      ),
    )
    for item in chunk_body_fields(chunk, off, wire) {
      fields.push(item)
    }
    let pad = (4 - clen % 4) % 4
    off += clen + pad
  }
  let src = pkt.src_port.to_string()
  let dst = pkt.dst_port.to_string()
  let vtag = "0x" + hex_of_u32(pkt.vtag)
  "{\"hex\":" +
  json_quote(hex_of(wire)) +
  ",\"byte_length\":" +
  wire.length().to_string() +
  ",\"source_port\":" +
  src +
  ",\"destination_port\":" +
  dst +
  ",\"vtag\":" +
  json_quote(vtag) +
  ",\"chunks\":" +
  json_array(names.map(fn(n) { json_quote(n) })) +
  ",\"fields\":" +
  json_array(fields) +
  "}"
}

///|
fn peer_receive_sctp(
  peer : @rtc.Peer,
  packet : Bytes,
) -> (Array[Bytes], Array[@dc.ChannelEvent], String?) {
  try peer.receive_sctp(packet) catch {
    e => ([], [], Some(sctp_error_text(e)))
  } noraise {
    result => (result.0, result.1, None)
  }
}

///|
fn step_json(
  step : String,
  direction : String,
  packet : Bytes,
  note : String,
) -> String {
  "{\"step\":" +
  json_quote(step) +
  ",\"direction\":" +
  json_quote(direction) +
  ",\"note\":" +
  json_quote(note) +
  ",\"packet\":" +
  sctp_packet_json(packet) +
  "}"
}

///|
fn find_dcep_payload(packet : Bytes) -> (Int32, Bytes)? {
  let pkt = try @sctp.Packet::decode(packet) catch {
    _ => return None
  } noraise {
    p => p
  }
  let mut off = 12
  for chunk in pkt.chunks {
    let clen = read_u16_be(packet, off + 2)
    match chunk {
      @sctp.Data(ppid~, payload~, ..) =>
        if ppid == @dc.ppid_dcep {
          return Some((off + 16, payload))
        }
      _ => ()
    }
    let pad = (4 - clen % 4) % 4
    off += clen + pad
  }
  None
}

///|
fn dcep_json(payload : Bytes, base_offset : Int32) -> String {
  let msg = match @dc.OpenMessage::decode(payload) {
    Some(m) => m
    None => return "null"
  }
  let ctype = match msg.channel_type {
    @dc.Reliable => "Reliable"
    @dc.ReliableUnordered => "ReliableUnordered"
    @dc.PartialReliableRexmit => "PartialReliableRexmit"
    @dc.PartialReliableRexmitUnordered => "PartialReliableRexmitUnordered"
    @dc.PartialReliableTimed => "PartialReliableTimed"
    @dc.PartialReliableTimedUnordered => "PartialReliableTimedUnordered"
  }
  let llen = msg.label.length()
  let plen = msg.protocol.length()
  let fields : Array[String] = [
    field_json(
      base_offset,
      1,
      "Message type",
      "0x" + hex_of(payload[0:1]),
      "3 = DATA_CHANNEL_OPEN",
    ),
    field_json(
      base_offset + 1,
      1,
      "Channel type",
      "0x" + hex_of(payload[1:2]),
      ctype,
    ),
    field_json(
      base_offset + 2,
      2,
      "Priority",
      "0x" + hex_of(payload[2:4]),
      msg.priority.to_string(),
    ),
    field_json(
      base_offset + 4,
      4,
      "Reliability parameter",
      "0x" + hex_of(payload[4:8]),
      msg.reliability_param.to_string(),
    ),
    field_json(
      base_offset + 8,
      2,
      "Label length",
      "0x" + hex_of(payload[8:10]),
      llen.to_string() + " bytes",
    ),
    field_json(
      base_offset + 10,
      2,
      "Protocol length",
      "0x" + hex_of(payload[10:12]),
      plen.to_string() + " bytes",
    ),
    field_json(
      base_offset + 12,
      llen,
      "Label",
      hex_of(payload[12:12 + llen]),
      msg.label,
    ),
  ]
  if plen > 0 {
    fields.push(
      field_json(
        base_offset + 12 + llen,
        plen,
        "Protocol",
        hex_of(payload[12 + llen:12 + llen + plen]),
        msg.protocol,
      ),
    )
  }
  "{\"offset\":" +
  base_offset.to_string() +
  ",\"hex\":" +
  json_quote(hex_of(payload)) +
  ",\"channel_type\":" +
  json_quote(ctype) +
  ",\"priority\":" +
  msg.priority.to_string() +
  ",\"reliability_param\":" +
  msg.reliability_param.to_string() +
  ",\"label\":" +
  json_quote(msg.label) +
  ",\"protocol\":" +
  json_quote(msg.protocol) +
  ",\"fields\":" +
  json_array(fields) +
  "}"
}

///|
fn sctp_lab_impl(label_in : String, text_in : String) -> String {
  let label = if label_in.trim().length() == 0 {
    "chat"
  } else {
    label_in.trim().to_owned()
  }
  let text = if text_in.length() == 0 { "hello moonrtc" } else { text_in }
  let addr_a = match parse_addr("127.0.0.1:60001", 60001) {
    Some(ap) => ap
    None => return err_json("loopback address failed to parse")
  }
  let addr_b = match parse_addr("127.0.0.1:60002", 60002) {
    Some(ap) => ap
    None => return err_json("loopback address failed to parse")
  }
  let p_a = @rtc.Peer::new(
    @rtc.PeerRole::Offerer,
    { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
    addr_a,
    { alg: "sha-256", hash: "AA:11", },
  )
  let p_b = @rtc.Peer::new(
    @rtc.PeerRole::Answerer,
    { ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", },
    addr_b,
    { alg: "sha-256", hash: "BB:22", },
  )
  let steps : Array[String] = []
  let init = p_a.initiate_sctp()
  steps.push(
    step_json(
      "INIT", "Offerer → Answerer", init, "Opens the 4-way handshake with the offerer's initiate tag and TSN.",
    ),
  )
  let (r1, _, e1) = peer_receive_sctp(p_b, init)
  if e1 is Some(msg) {
    return err_json("INIT failed: " + msg)
  }
  if r1.length() == 0 {
    return err_json("The answerer did not reply to INIT.")
  }
  let init_ack = r1[0]
  steps.push(
    step_json(
      "INIT ACK", "Answerer → Offerer", init_ack, "Answers with the state cookie parameter (type 7).",
    ),
  )
  let (r2, _, e2) = peer_receive_sctp(p_a, init_ack)
  if e2 is Some(msg) {
    return err_json("INIT ACK failed: " + msg)
  }
  if r2.length() == 0 {
    return err_json("The offerer did not echo the cookie.")
  }
  let cookie_echo = r2[0]
  steps.push(
    step_json(
      "COOKIE ECHO", "Offerer → Answerer", cookie_echo, "Returns the state cookie to prove reachability.",
    ),
  )
  let (r3, _, e3) = peer_receive_sctp(p_b, cookie_echo)
  if e3 is Some(msg) {
    return err_json("COOKIE ECHO failed: " + msg)
  }
  if r3.length() == 0 {
    return err_json("The answerer did not acknowledge the cookie.")
  }
  let cookie_ack = r3[0]
  steps.push(
    step_json(
      "COOKIE ACK", "Answerer → Offerer", cookie_ack, "Completes the handshake; both sides are established.",
    ),
  )
  let (r4, _, e4) = peer_receive_sctp(p_a, cookie_ack)
  if e4 is Some(msg) {
    return err_json("COOKIE ACK failed: " + msg)
  }
  let _ = r4
  let (dc_a, open_pkt) = p_a.open_channel(label)
  let open_json = sctp_packet_json(open_pkt)
  let dcep = match find_dcep_payload(open_pkt) {
    Some((offset, payload)) => dcep_json(payload, offset)
    None => "null"
  }
  let (r5, _, e5) = peer_receive_sctp(p_b, open_pkt)
  if e5 is Some(msg) {
    return err_json("Channel open failed: " + msg)
  }
  let ack_packets : Array[String] = []
  let mut ack_payload = ""
  for packet in r5 {
    match find_dcep_payload(packet) {
      Some((_, payload)) =>
        if @dc.is_ack(payload) {
          ack_payload = hex_of(payload)
        }
      None => ()
    }
    let (back, _, e_back) = peer_receive_sctp(p_a, packet)
    if e_back is Some(msg) {
      return err_json("Delivering the acknowledgement failed: " + msg)
    }
    let _ = back
    ack_packets.push(sctp_packet_json(packet))
  }
  let msg_pkt = p_a.send_text(dc_a.id, text)
  let (r7, evs7, e7) = peer_receive_sctp(p_b, msg_pkt)
  if e7 is Some(msg) {
    return err_json("Text delivery failed: " + msg)
  }
  let _ = r7
  let received_text = if evs7.length() > 0 {
    evs7[0].text.unwrap_or("")
  } else {
    ""
  }
  let received_channel = if evs7.length() > 0 { evs7[0].channel_id } else { -1 }
  let msg_json = sctp_packet_json(msg_pkt)
  "{\"ok\":true,\"label\":" +
  json_quote(label) +
  ",\"text\":" +
  json_quote(text) +
  ",\"handshake\":" +
  json_array(steps) +
  ",\"states\":{\"offerer\":" +
  json_quote(sctp_state_name(p_a.sctp.state)) +
  ",\"answerer\":" +
  json_quote(sctp_state_name(p_b.sctp.state)) +
  "},\"channel\":{\"id\":" +
  dc_a.id.to_string() +
  ",\"label\":" +
  json_quote(dc_a.label) +
  ",\"open\":" +
  json_bool(dc_a.open) +
  ",\"open_packet\":" +
  open_json +
  ",\"dcep\":" +
  dcep +
  ",\"ack_hex\":" +
  json_quote(ack_payload) +
  ",\"ack_packets\":" +
  json_array(ack_packets) +
  "},\"message\":{\"text\":" +
  json_quote(text) +
  ",\"channel_id\":" +
  dc_a.id.to_string() +
  ",\"ppid\":51,\"packet\":" +
  msg_json +
  ",\"received\":{\"channel_id\":" +
  received_channel.to_string() +
  ",\"text\":" +
  json_quote(received_text) +
  ",\"matches\":" +
  json_bool(received_text == text && received_channel == dc_a.id) +
  "}}}"
}

///|
fn turn_lab_impl(channel_text : String, payload_text : String) -> String {
  let channel = parse_i32(channel_text, 0x4001)
  let payload = @utf8.encode(payload_text)
  let frame : @turn.ChannelData = { channel, payload, }
  let wire = @turn.encode_channel_data(frame)
  let decoded = @turn.decode_channel_data(wire)
  let pad = (4 - payload.length() % 4) % 4
  let fields : Array[String] = [
    field_json(
      0,
      2,
      "Channel number",
      "0x" + hex_of(wire[0:2]),
      "0x" + hex4(channel),
    ),
    field_json(
      2,
      2,
      "Length",
      "0x" + hex_of(wire[2:4]),
      payload.length().to_string() + " bytes",
    ),
    field_json(
      4,
      payload.length(),
      "Payload",
      hex_of(payload),
      @utf8.decode_lossy(payload),
    ),
  ]
  if pad > 0 {
    fields.push(
      field_json(
        4 + payload.length(),
        pad,
        "Padding to 4-byte boundary",
        hex_of(wire[4 + payload.length():]),
        pad.to_string() + " zero bytes",
      ),
    )
  }
  "{\"ok\":true,\"channel\":" +
  channel.to_string() +
  ",\"valid\":" +
  json_bool(channel >= 0x4000 && channel <= 0x7fff) +
  ",\"hex\":" +
  json_quote(hex_of(wire)) +
  ",\"byte_length\":" +
  wire.length().to_string() +
  ",\"fields\":" +
  json_array(fields) +
  ",\"decode_ok\":" +
  json_bool(decoded == Some(frame)) +
  "}"
}

///|
fn demux_kind_name(kind : @demux.PacketKind) -> String {
  match kind {
    @demux.Stun => "Stun"
    @demux.TurnChannel => "TurnChannel"
    @demux.Dtls => "Dtls"
    @demux.RtpRtcp => "RtpRtcp"
    @demux.Unknown => "Unknown"
  }
}

///|
fn demux_probe_impl(hex_text : String) -> String {
  let bytes = match parse_hex(hex_text) {
    Some(b) => b
    None =>
      return err_json(
        "Expected hexadecimal digits (spaces, colons and hyphens are allowed).",
      )
  }
  if bytes.length() == 0 {
    return err_json("Provide at least one byte to classify.")
  }
  let kind = @demux.classify(bytes)
  let is_rtcp = @demux.is_rtcp(bytes)
  let first = bytes[0].to_int()
  let bits = StringBuilder()
  for i in 0..<8 {
    let shift = 7 - i
    bits.write_char(if ((first >> shift) & 1) == 1 { '1' } else { '0' })
  }
  "{\"ok\":true,\"length\":" +
  bytes.length().to_string() +
  ",\"hex\":" +
  json_quote(hex_of(bytes)) +
  ",\"first_byte\":" +
  first.to_string() +
  ",\"first_byte_hex\":" +
  json_quote("0x" + hex_of(bytes[0:1])) +
  ",\"bits\":" +
  json_quote(bits.to_string()) +
  ",\"kind\":" +
  json_quote(demux_kind_name(kind)) +
  ",\"rtcp\":" +
  json_bool(is_rtcp) +
  "}"
}

///|
fn demux_map_impl() -> String {
  let kinds : Array[String] = []
  for value in 0..<256 {
    let sample = Bytes::from_array([value.to_byte()])
    kinds.push(json_quote(demux_kind_name(@demux.classify(sample))))
  }
  "{\"ok\":true,\"kinds\":" + json_array(kinds) + "}"
}

///|
#export_name("sdp_negotiate")
pub fn exported_sdp_negotiate(
  offer_ufrag : String,
  offer_pwd : String,
  offer_addr : String,
  answer_ufrag : String,
  answer_pwd : String,
  answer_addr : String,
) -> String {
  sdp_negotiate_impl(
    offer_ufrag, offer_pwd, offer_addr, answer_ufrag, answer_pwd, answer_addr,
  )
}

///|
#export_name("ice_punch")
pub fn exported_ice_punch(
  ufrag_a : String,
  pwd_a : String,
  ufrag_b : String,
  pwd_b : String,
  addr_a : String,
  addr_b : String,
  nominate : String,
) -> String {
  ice_punch_impl(ufrag_a, pwd_a, ufrag_b, pwd_b, addr_a, addr_b, nominate)
}

///|
#export_name("rtp_lab")
pub fn exported_rtp_lab(
  payload_type : String,
  seq : String,
  timestamp : String,
  ssrc : String,
  marker : String,
  payload : String,
) -> String {
  rtp_lab_impl(payload_type, seq, timestamp, ssrc, marker, payload)
}

///|
#export_name("srtp_lab")
pub fn exported_srtp_lab(
  profile : String,
  key_hex : String,
  salt_hex : String,
  payload_type : String,
  seq : String,
  ssrc : String,
  payload : String,
) -> String {
  srtp_lab_impl(profile, key_hex, salt_hex, payload_type, seq, ssrc, payload)
}

///|
#export_name("sctp_lab")
pub fn exported_sctp_lab(label : String, text : String) -> String {
  sctp_lab_impl(label, text)
}

///|
#export_name("turn_lab")
pub fn exported_turn_lab(channel : String, payload : String) -> String {
  turn_lab_impl(channel, payload)
}

///|
#export_name("demux_probe")
pub fn exported_demux_probe(hex_text : String) -> String {
  demux_probe_impl(hex_text)
}

///|
#export_name("demux_map")
pub fn exported_demux_map() -> String {
  demux_map_impl()
}
