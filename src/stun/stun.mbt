///|
/// Fixed magic cookie in every STUN header (RFC 8489 §6).
pub let magic_cookie : UInt32 = 0x2112a442U

///|
/// XOR constant applied to the CRC-32 in the FINGERPRINT attribute.
pub let fingerprint_xor : UInt32 = 0x5354554eU

///|
/// Error raised while parsing a STUN message.
#derive(Eq, Debug)
pub(all) suberror StunError {
  /// The buffer ends before the header or an attribute completes.
  Truncated
  /// The message type, magic cookie or class is invalid.
  BadHeader
  /// An attribute has a length or value the codec cannot accept.
  BadAttribute(Int32)
  /// An address attribute carries an invalid family or address bytes.
  InvalidAddress
}

///|
pub impl Show for StunError with fn output(self, logger) {
  match self {
    Truncated => logger.write_string("Truncated")
    BadHeader => logger.write_string("BadHeader")
    BadAttribute(t) =>
      logger.write_string("BadAttribute(" + t.to_string() + ")")
    InvalidAddress => logger.write_string("InvalidAddress")
  }
}

///|
/// STUN message class encoded in the two class bits of the header.
#derive(Eq, Debug)
pub(all) enum Class {
  /// A request expecting a response.
  Request
  /// A one-way indication with no response.
  Indication
  /// A successful response carrying attributes such as XOR-MAPPED-ADDRESS.
  SuccessResponse
  /// An error response carrying ERROR-CODE.
  ErrorResponse
}

///|
/// STUN method encoded in the twelve method bits of the header.
#derive(Eq, Debug)
pub(all) enum Method {
  /// Binding: connectivity checks and address discovery.
  Binding
  /// TURN Allocate: request a relayed transport address.
  Allocate
  /// TURN Refresh: extend or release an allocation.
  Refresh
  /// TURN Send: carry data to a peer without a channel.
  Send
  /// TURN Data: data indication from a peer.
  Data
  /// TURN CreatePermission: allow traffic to a peer address.
  CreatePermission
  /// TURN ChannelBind: bind a channel number to a peer.
  ChannelBind
}

///|
/// A STUN attribute, typed by its attribute number and value layout.
#derive(Eq, Debug)
pub(all) enum Attr {
  /// MAPPED-ADDRESS (0x0001).
  MappedAddress(@moonip.AddrPort)
  /// XOR-MAPPED-ADDRESS (0x0020), masked with the magic cookie.
  XorMappedAddress(@moonip.AddrPort)
  /// USERNAME (0x0006).
  Username(String)
  /// MESSAGE-INTEGRITY (0x0008), a 20-byte HMAC-SHA1.
  MessageIntegrity(Bytes)
  /// ERROR-CODE (0x0009), numeric code and reason phrase.
  ErrorCode(Int32, String)
  /// REALM (0x0014).
  Realm(String)
  /// NONCE (0x0015).
  Nonce(String)
  /// XOR-PEER-ADDRESS (0x0012).
  XorPeerAddress(@moonip.AddrPort)
  /// XOR-RELAYED-ADDRESS (0x0016).
  XorRelayedAddress(@moonip.AddrPort)
  /// LIFETIME (0x000D) in seconds.
  Lifetime(UInt32)
  /// REQUESTED-TRANSPORT (0x0019), `17` for UDP.
  RequestedTransport(Byte)
  /// PRIORITY (0x0024).
  Priority(UInt32)
  /// USE-CANDIDATE (0x0025), an empty flag attribute.
  UseCandidate
  /// ICE-CONTROLLING (0x802A), 64-bit tie-breaker.
  IceControlling(UInt64)
  /// ICE-CONTROLLED (0x8029), 64-bit tie-breaker.
  IceControlled(UInt64)
  /// FINGERPRINT (0x8028), CRC-32 XOR the fingerprint constant.
  Fingerprint(UInt32)
  /// SOFTWARE (0x8022).
  Software(String)
  /// Any other attribute kept as `(type, raw value)`.
  Other(Int32, Bytes)
}

///|
/// A decoded STUN message.
#derive(Eq, Debug)
pub(all) struct Message {
  /// Message class.
  class : Class
  /// Message method.
  method_ : Method
  /// Twelve-byte transaction identifier.
  tx_id : Bytes
  /// Attributes in wire order.
  attrs : Array[Attr]
}

///|
fn push_bytes(out : Array[Byte], bytes : Bytes) -> Unit {
  for b in bytes {
    out.push(b)
  }
}

///|
fn put_u16(out : Array[Byte], v : Int32) -> Unit {
  let buf = Buffer()
  @fixed.write_u16(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn put_u32(out : Array[Byte], v : UInt32) -> Unit {
  let buf = Buffer()
  @fixed.write_u32(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn put_u64(out : Array[Byte], v : UInt64) -> Unit {
  let buf = Buffer()
  @fixed.write_u64(buf, v, order=@fixed.Big)
  push_bytes(out, buf.contents())
}

///|
fn get_u16(b : BytesView, off : Int32) -> Int32 {
  @fixed.read_u16(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn get_u32(b : BytesView, off : Int32) -> UInt32 {
  @fixed.read_u32(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn get_u64(b : BytesView, off : Int32) -> UInt64 {
  @fixed.read_u64(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn method_code(m : Method) -> Int32 {
  match m {
    Binding => 0x001
    Allocate => 0x003
    Refresh => 0x004
    Send => 0x006
    Data => 0x007
    CreatePermission => 0x008
    ChannelBind => 0x009
  }
}

///|
fn decode_method(code : Int32) -> Method raise StunError {
  match code {
    0x001 => Binding
    0x003 => Allocate
    0x004 => Refresh
    0x006 => Send
    0x007 => Data
    0x008 => CreatePermission
    0x009 => ChannelBind
    _ => raise BadHeader
  }
}

///|
fn msg_type_of(c : Class, m : Method) -> Int32 {
  let mc = method_code(m)
  let c_bits = match c {
    Request => 0x0000
    Indication => 0x0010
    SuccessResponse => 0x0100
    ErrorResponse => 0x0110
  }
  (mc & 0x000f) | ((mc & 0x0070) << 1) | ((mc & 0x0f80) << 2) | c_bits
}

///|
fn decode_msg_type(t : Int32) -> (Class, Method) raise StunError {
  let c0 = (t >> 4) & 1
  let c1 = (t >> 8) & 1
  let class = match (c1, c0) {
    (0, 0) => Request
    (0, 1) => Indication
    (1, 0) => SuccessResponse
    _ => ErrorResponse
  }
  let m = (t & 0x000f) | ((t & 0x00e0) >> 1) | ((t & 0x3e00) >> 2)
  (class, decode_method(m))
}

///|
fn encode_xor_addr(ap : @moonip.AddrPort, tx_id : Bytes, xor : Bool) -> Bytes {
  let out : Array[Byte] = []
  out.push(b'\x00')
  let addr = ap.addr()
  let raw_ip = addr.encode()
  let port = if xor {
    ap.port() ^ (magic_cookie >> 16).reinterpret_as_int()
  } else {
    ap.port()
  }
  if addr.is_v4() {
    out.push(b'\x01')
    put_u16(out, port)
    let cookie_bytes : Array[Byte] = []
    put_u32(cookie_bytes, magic_cookie)
    for i = 0; i < 4; i = i + 1 {
      let mask = if xor { cookie_bytes[i] } else { b'\x00' }
      out.push((raw_ip[i].to_int() ^ mask.to_int()).to_byte())
    }
  } else {
    out.push(b'\x02')
    put_u16(out, port)
    let mask_bytes : Array[Byte] = []
    put_u32(mask_bytes, magic_cookie)
    for i = 0; i < 12; i = i + 1 {
      mask_bytes.push(tx_id[i])
    }
    for i = 0; i < 16; i = i + 1 {
      let mask = if xor { mask_bytes[i] } else { b'\x00' }
      out.push((raw_ip[i].to_int() ^ mask.to_int()).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
fn decode_xor_addr(
  val : BytesView,
  tx_id : Bytes,
  xor : Bool,
) -> @moonip.AddrPort raise StunError {
  if val.length() < 4 {
    raise Truncated
  }
  let family = val[1].to_int()
  let raw_port = get_u16(val, 2)
  let port = if xor {
    raw_port ^ (magic_cookie >> 16).reinterpret_as_int()
  } else {
    raw_port
  }
  if family == 1 {
    if val.length() < 8 {
      raise Truncated
    }
    let cookie_bytes : Array[Byte] = []
    put_u32(cookie_bytes, magic_cookie)
    let ip : Array[Byte] = []
    for i = 0; i < 4; i = i + 1 {
      let mask = if xor { cookie_bytes[i] } else { b'\x00' }
      ip.push((val[4 + i].to_int() ^ mask.to_int()).to_byte())
    }
    let addr = try @moonip.Addr::decode(Bytes::from_array(ip)) catch {
      _ => raise InvalidAddress
    } noraise {
      a => a
    }
    try @moonip.AddrPort::new(addr, port) catch {
      _ => raise InvalidAddress
    } noraise {
      ap => ap
    }
  } else if family == 2 {
    if val.length() < 20 {
      raise Truncated
    }
    let mask_bytes : Array[Byte] = []
    put_u32(mask_bytes, magic_cookie)
    for i = 0; i < 12; i = i + 1 {
      mask_bytes.push(tx_id[i])
    }
    let ip : Array[Byte] = []
    for i = 0; i < 16; i = i + 1 {
      let mask = if xor { mask_bytes[i] } else { b'\x00' }
      ip.push((val[4 + i].to_int() ^ mask.to_int()).to_byte())
    }
    let addr = try @moonip.Addr::decode(Bytes::from_array(ip)) catch {
      _ => raise InvalidAddress
    } noraise {
      a => a
    }
    try @moonip.AddrPort::new(addr, port) catch {
      _ => raise InvalidAddress
    } noraise {
      ap => ap
    }
  } else {
    raise InvalidAddress
  }
}

///|
fn append_attr(out : Array[Byte], typ : Int32, val : BytesView) -> Unit {
  put_u16(out, typ)
  put_u16(out, val.length())
  for b in val {
    out.push(b)
  }
  let pad = (4 - val.length() % 4) % 4
  for _i = 0; _i < pad; _i = _i + 1 {
    out.push(b'\x00')
  }
}

///|
fn encode_attr(out : Array[Byte], attr : Attr, tx_id : Bytes) -> Unit {
  match attr {
    MappedAddress(ap) =>
      append_attr(out, 0x0001, encode_xor_addr(ap, tx_id, false))
    Username(s) => append_attr(out, 0x0006, @utf8.encode(s))
    MessageIntegrity(m) => append_attr(out, 0x0008, m)
    ErrorCode(code, reason) => {
      let buf : Array[Byte] = [b'\x00', b'\x00']
      buf.push((code / 100).to_byte())
      buf.push((code % 100).to_byte())
      for b in @utf8.encode(reason) {
        buf.push(b)
      }
      append_attr(out, 0x0009, Bytes::from_array(buf))
    }
    Lifetime(sec) => {
      let buf : Array[Byte] = []
      put_u32(buf, sec)
      append_attr(out, 0x000d, Bytes::from_array(buf))
    }
    XorPeerAddress(ap) =>
      append_attr(out, 0x0012, encode_xor_addr(ap, tx_id, true))
    XorRelayedAddress(ap) =>
      append_attr(out, 0x0016, encode_xor_addr(ap, tx_id, true))
    Realm(s) => append_attr(out, 0x0014, @utf8.encode(s))
    Nonce(s) => append_attr(out, 0x0015, @utf8.encode(s))
    RequestedTransport(proto) =>
      append_attr(
        out,
        0x0019,
        Bytes::from_array([proto, b'\x00', b'\x00', b'\x00']),
      )
    XorMappedAddress(ap) =>
      append_attr(out, 0x0020, encode_xor_addr(ap, tx_id, true))
    Priority(p) => {
      let buf : Array[Byte] = []
      put_u32(buf, p)
      append_attr(out, 0x0024, Bytes::from_array(buf))
    }
    UseCandidate => append_attr(out, 0x0025, b"")
    Software(s) => append_attr(out, 0x8022, @utf8.encode(s))
    Fingerprint(fp) => {
      let buf : Array[Byte] = []
      put_u32(buf, fp)
      append_attr(out, 0x8028, Bytes::from_array(buf))
    }
    IceControlled(tb) => {
      let buf : Array[Byte] = []
      put_u64(buf, tb)
      append_attr(out, 0x8029, Bytes::from_array(buf))
    }
    IceControlling(tb) => {
      let buf : Array[Byte] = []
      put_u64(buf, tb)
      append_attr(out, 0x802a, Bytes::from_array(buf))
    }
    Other(t, v) => append_attr(out, t, v)
  }
}

///|
fn set_header_len(out : Array[Byte], attr_bytes_len : Int32) -> Unit {
  out[2] = ((attr_bytes_len >> 8) & 0xff).to_byte()
  out[3] = (attr_bytes_len & 0xff).to_byte()
}

///|
/// Encode a STUN message, optionally appending `MESSAGE-INTEGRITY` (RFC 5389 §15.4)
/// and `FINGERPRINT` (RFC 5389 §15.5).
pub fn encode(
  msg : Message,
  integrity_key? : BytesView,
  with_fingerprint~ : Bool = false,
) -> Bytes {
  let out : Array[Byte] = []
  put_u16(out, msg_type_of(msg.class, msg.method_))
  put_u16(out, 0)
  put_u32(out, magic_cookie)
  for i = 0; i < 12; i = i + 1 {
    out.push(if i < msg.tx_id.length() { msg.tx_id[i] } else { b'\x00' })
  }
  for attr in msg.attrs {
    match attr {
      MessageIntegrity(_) | Fingerprint(_) => ()
      _ => encode_attr(out, attr, msg.tx_id)
    }
  }
  match integrity_key {
    Some(key) => {
      // Length includes the 24-byte MESSAGE-INTEGRITY attribute itself (4 + 20)
      set_header_len(out, out.length() - 20 + 24)
      let mac = @hmac.mac(key, Bytes::from_array(out), () => @sha1.Hasher::new())
      append_attr(out, 0x0008, mac)
    }
    None => ()
  }
  if with_fingerprint {
    set_header_len(out, out.length() - 20 + 8)
    let crc = @crc32.crc32(Bytes::from_array(out), kind=@crc32.Ieee) ^
      fingerprint_xor
    let buf : Array[Byte] = []
    put_u32(buf, crc)
    append_attr(out, 0x8028, Bytes::from_array(buf))
  }
  set_header_len(out, out.length() - 20)
  Bytes::from_array(out)
}

///|
/// Decode a wire-format STUN message.
pub fn decode(packet : BytesView) -> Message raise StunError {
  if packet.length() < 20 {
    raise Truncated
  }
  if (packet[0].to_int() & 0xc0) != 0 {
    raise BadHeader
  }
  let mtype = get_u16(packet, 0)
  let msg_len = get_u16(packet, 2)
  if get_u32(packet, 4) != magic_cookie {
    raise BadHeader
  }
  if msg_len % 4 != 0 || 20 + msg_len > packet.length() {
    raise Truncated
  }
  let (class, method_) = decode_msg_type(mtype)
  let tx_id = packet[8:20].to_owned()
  let attrs : Array[Attr] = []
  let mut off = 20
  let end = 20 + msg_len
  while off < end {
    if off + 4 > end {
      raise Truncated
    }
    let atype = get_u16(packet, off)
    let alen = get_u16(packet, off + 2)
    off += 4
    if off + alen > end {
      raise Truncated
    }
    let aval = packet[off:off + alen]
    let attr = match atype {
      0x0001 => MappedAddress(decode_xor_addr(aval, tx_id, false))
      0x0006 => Username(@utf8.decode_lossy(aval))
      0x0008 => {
        if alen != 20 {
          raise BadAttribute(atype)
        }
        MessageIntegrity(aval.to_owned())
      }
      0x0009 => {
        if alen < 4 {
          raise BadAttribute(atype)
        }
        let code = (aval[2].to_int() & 0x07) * 100 + aval[3].to_int()
        let reason = @utf8.decode_lossy(aval[4:])
        ErrorCode(code, reason)
      }
      0x000d => {
        if alen != 4 {
          raise BadAttribute(atype)
        }
        Lifetime(get_u32(aval, 0))
      }
      0x0012 => XorPeerAddress(decode_xor_addr(aval, tx_id, true))
      0x0014 => Realm(@utf8.decode_lossy(aval))
      0x0015 => Nonce(@utf8.decode_lossy(aval))
      0x0016 => XorRelayedAddress(decode_xor_addr(aval, tx_id, true))
      0x0019 => {
        if alen < 1 {
          raise BadAttribute(atype)
        }
        RequestedTransport(aval[0])
      }
      0x0020 => XorMappedAddress(decode_xor_addr(aval, tx_id, true))
      0x0024 => {
        if alen != 4 {
          raise BadAttribute(atype)
        }
        Priority(get_u32(aval, 0))
      }
      0x0025 => UseCandidate
      0x8022 => Software(@utf8.decode_lossy(aval))
      0x8028 => {
        if alen != 4 {
          raise BadAttribute(atype)
        }
        Fingerprint(get_u32(aval, 0))
      }
      0x8029 => {
        if alen != 8 {
          raise BadAttribute(atype)
        }
        IceControlled(get_u64(aval, 0))
      }
      0x802a => {
        if alen != 8 {
          raise BadAttribute(atype)
        }
        IceControlling(get_u64(aval, 0))
      }
      _ => Other(atype, aval.to_owned())
    }
    attrs.push(attr)
    let pad = (4 - alen % 4) % 4
    off += alen + pad
  }
  { class, method_, tx_id, attrs, }
}

///|
/// Verify the trailing `FINGERPRINT` attribute (RFC 5389 §15.5).
pub fn verify_fingerprint(packet : BytesView) -> Bool {
  if packet.length() < 28 {
    return false
  }
  let fp_off = packet.length() - 8
  if get_u16(packet, fp_off) != 0x8028 || get_u16(packet, fp_off + 2) != 4 {
    return false
  }
  let expected = get_u32(packet, fp_off + 4)
  let actual = @crc32.crc32(packet[:fp_off], kind=@crc32.Ieee) ^ fingerprint_xor
  actual == expected
}

///|
/// Verify `MESSAGE-INTEGRITY` (RFC 5389 §15.4) with the given HMAC-SHA1 key.
pub fn verify_integrity(packet : BytesView, key : BytesView) -> Bool {
  if packet.length() < 44 {
    return false
  }
  let mut off = 20
  let msg_len = get_u16(packet, 2)
  let end = 20 + msg_len
  if end > packet.length() {
    return false
  }
  while off + 4 <= end {
    let atype = get_u16(packet, off)
    let alen = get_u16(packet, off + 2)
    if atype == 0x0008 && alen == 20 && off + 24 <= end {
      let header_len = off - 20 + 24
      let buf : Array[Byte] = []
      for i = 0; i < off; i = i + 1 {
        buf.push(packet[i])
      }
      buf[2] = ((header_len >> 8) & 0xff).to_byte()
      buf[3] = (header_len & 0xff).to_byte()
      let computed = @hmac.mac(key, Bytes::from_array(buf), () => {
        @sha1.Hasher::new()
      })
      let actual = packet[off + 4:off + 24]
      if computed.length() != 20 {
        return false
      }
      for i = 0; i < 20; i = i + 1 {
        if computed[i] != actual[i] {
          return false
        }
      }
      return true
    }
    let pad = (4 - alen % 4) % 4
    off += 4 + alen + pad
  }
  false
}
