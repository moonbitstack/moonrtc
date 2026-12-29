///|
/// Compute RFC 8489 §14.4 `USERHASH = SHA-256(username ":" realm)`.
pub fn compute_userhash(username : String, realm : String) -> Bytes {
  @sha2.hash(@utf8.encode((username + ":" + realm)[:])[:], kind=@sha2.Sha256)
}

///|
/// Encode a STUN message, optionally appending `MESSAGE-INTEGRITY` (RFC 8489 §14.5),
/// `MESSAGE-INTEGRITY-SHA256` (RFC 8489 §14.6) and `FINGERPRINT` (RFC 8489 §14.7).
pub fn encode(
  msg : Message,
  integrity_key? : BytesView,
  integrity_sha256_key? : BytesView,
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
      MessageIntegrity(_) | MessageIntegritySha256(_) | Fingerprint(_) => ()
      _ => encode_attr(out, attr, msg.tx_id)
    }
  }
  match integrity_key {
    Some(key) => {
      set_header_len(out, out.length() - 20 + 24)
      let mac = @hmac.mac(key, Bytes::from_array(out), () => @sha1.Hasher::new())
      append_attr(out, 0x0008, mac)
    }
    None => ()
  }
  match integrity_sha256_key {
    Some(key) => {
      set_header_len(out, out.length() - 20 + 36)
      let mac = @hmac.mac(key, Bytes::from_array(out), () => {
        @sha2.Hasher::new(kind=@sha2.Sha256)
      })
      append_attr(out, 0x001c, mac)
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
  let stop = 20 + msg_len
  while off < stop {
    if off + 4 > stop {
      raise Truncated
    }
    let atype = get_u16(packet, off)
    let alen = get_u16(packet, off + 2)
    off += 4
    if off + alen > stop {
      raise Truncated
    }
    attrs.push(decode_attr(atype, packet[off:off + alen], tx_id))
    let pad = (4 - alen % 4) % 4
    off += alen + pad
  }
  { class, method_, tx_id, attrs, }
}

///|
/// Verify the trailing `FINGERPRINT` attribute (RFC 8489 §14.7).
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
fn const_eq(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// Verify `MESSAGE-INTEGRITY` (RFC 8489 §14.5) with the given HMAC-SHA1 key.
pub fn verify_integrity(packet : BytesView, key : BytesView) -> Bool {
  if packet.length() < 44 {
    return false
  }
  let mut off = 20
  let msg_len = get_u16(packet, 2)
  let stop = 20 + msg_len
  if stop > packet.length() {
    return false
  }
  while off + 4 <= stop {
    let atype = get_u16(packet, off)
    let alen = get_u16(packet, off + 2)
    if atype == 0x0008 && alen == 20 && off + 24 <= stop {
      let hlen = off - 20 + 24
      let buf : Array[Byte] = []
      for i = 0; i < off; i = i + 1 {
        buf.push(packet[i])
      }
      set_header_len(buf, hlen)
      let computed = @hmac.mac(key, Bytes::from_array(buf), () => {
        @sha1.Hasher::new()
      })
      return const_eq(computed, packet[off + 4:off + 24])
    }
    let pad = (4 - alen % 4) % 4
    off += 4 + alen + pad
  }
  false
}

///|
/// Verify `MESSAGE-INTEGRITY-SHA256` (RFC 8489 §14.6) with the given HMAC-SHA256 key.
pub fn verify_integrity_sha256(packet : BytesView, key : BytesView) -> Bool {
  if packet.length() < 56 {
    return false
  }
  let mut off = 20
  let msg_len = get_u16(packet, 2)
  let stop = 20 + msg_len
  if stop > packet.length() {
    return false
  }
  while off + 4 <= stop {
    let atype = get_u16(packet, off)
    let alen = get_u16(packet, off + 2)
    if atype == 0x001c && alen == 32 && off + 36 <= stop {
      let hlen = off - 20 + 36
      let buf : Array[Byte] = []
      for i = 0; i < off; i = i + 1 {
        buf.push(packet[i])
      }
      set_header_len(buf, hlen)
      let computed = @hmac.mac(key, Bytes::from_array(buf), () => {
        @sha2.Hasher::new(kind=@sha2.Sha256)
      })
      return const_eq(computed, packet[off + 4:off + 36])
    }
    let pad = (4 - alen % 4) % 4
    off += 4 + alen + pad
  }
  false
}
