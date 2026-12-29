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
pub impl @moonward.ErrorClassified for StunError with fn error_class(self) {
  match self {
    Truncated | BadHeader | BadAttribute(_) | InvalidAddress =>
      @moonward.Refused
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
  /// MESSAGE-INTEGRITY-SHA256 (0x001C), a 32-byte HMAC-SHA256 (RFC 8489 §14.6).
  MessageIntegritySha256(Bytes)
  /// USERHASH (0x001E), SHA-256 anonymous username hash (RFC 8489 §14.4).
  Userhash(Bytes)
  /// PASSWORD-ALGORITHMS (0x8002, RFC 8489 §14.12).
  PasswordAlgorithms(Bytes)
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
  /// REQUESTED-TRANSPORT (0x0019), `17` for UDP or `6` for TCP.
  RequestedTransport(Byte)
  /// PRIORITY (0x0024).
  Priority(UInt32)
  /// USE-CANDIDATE (0x0025), an empty flag attribute.
  UseCandidate
  /// ICE-CONTROLLING (0x802A), 64-bit tie-breaker.
  IceControlling(UInt64)
  /// ICE-CONTROLLED (0x8029), 64-bit tie-breaker.
  IceControlled(UInt64)
  /// ALTERNATE-SERVER (0x8023, RFC 8489 §14.10).
  AlternateServer(@moonip.AddrPort)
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
fn set_header_len(out : Array[Byte], attr_bytes_len : Int32) -> Unit {
  out[2] = ((attr_bytes_len >> 8) & 0xff).to_byte()
  out[3] = (attr_bytes_len & 0xff).to_byte()
}
