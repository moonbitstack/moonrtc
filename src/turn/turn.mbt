///|
/// A TURN ChannelData frame: a 16-bit channel number and opaque payload.
#derive(Eq, Debug)
pub(all) struct ChannelData {
  /// Channel number bound by `ChannelBind`, in `0x4000..=0x7fff`.
  channel : Int32
  /// Application data carried for the bound peer.
  payload : Bytes
}

///|
/// Encode a TURN ChannelData frame (RFC 8656 §12.4, channel `0x4000..=0x7fff`).
pub fn encode_channel_data(frame : ChannelData) -> Bytes {
  let out : Array[Byte] = []
  out.push(((frame.channel >> 8) & 0xff).to_byte())
  out.push((frame.channel & 0xff).to_byte())
  let len = frame.payload.length()
  out.push(((len >> 8) & 0xff).to_byte())
  out.push((len & 0xff).to_byte())
  for b in frame.payload {
    out.push(b)
  }
  let pad = (4 - len % 4) % 4
  for _i = 0; _i < pad; _i = _i + 1 {
    out.push(b'\x00')
  }
  Bytes::from_array(out)
}

///|
/// Decode a TURN ChannelData frame if valid (`0x4000..=0x7fff`).
pub fn decode_channel_data(packet : BytesView) -> ChannelData? {
  if packet.length() < 4 {
    return None
  }
  let ch = (packet[0].to_int() << 8) | packet[1].to_int()
  if ch < 0x4000 || ch > 0x7fff {
    return None
  }
  let len = (packet[2].to_int() << 8) | packet[3].to_int()
  if 4 + len > packet.length() {
    return None
  }
  Some({ channel: ch, payload: packet[4:4 + len].to_owned(), })
}

///|
/// Build a TURN `Allocate` Request (UDP transport = 17).
pub fn allocate_request(
  tx_id : Bytes,
  lifetime~ : UInt32 = 600U,
) -> @stun.Message {
  {
    class: @stun.Request,
    method_: @stun.Allocate,
    tx_id,
    attrs: [@stun.RequestedTransport(b'\x11'), @stun.Lifetime(lifetime)],
  }
}

///|
/// Build a TURN `Refresh` Request.
pub fn refresh_request(tx_id : Bytes, lifetime : UInt32) -> @stun.Message {
  {
    class: @stun.Request,
    method_: @stun.Refresh,
    tx_id,
    attrs: [@stun.Lifetime(lifetime)],
  }
}

///|
/// Build a TURN `CreatePermission` Request for a peer address.
pub fn create_permission_request(
  tx_id : Bytes,
  peer : @moonip.AddrPort,
) -> @stun.Message {
  {
    class: @stun.Request,
    method_: @stun.CreatePermission,
    tx_id,
    attrs: [@stun.XorPeerAddress(peer)],
  }
}

///|
/// Build a TURN `Send` Indication carrying application data for `peer`.
pub fn send_indication(
  tx_id : Bytes,
  peer : @moonip.AddrPort,
  data : Bytes,
) -> @stun.Message {
  {
    class: @stun.Indication,
    method_: @stun.Send,
    tx_id,
    attrs: [@stun.XorPeerAddress(peer), @stun.Other(0x0013, data)],
  }
}
