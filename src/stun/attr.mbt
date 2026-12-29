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
  item : BytesView,
  tx_id : Bytes,
  xor : Bool,
) -> @moonip.AddrPort raise StunError {
  if item.length() < 4 {
    raise Truncated
  }
  let family = item[1].to_int()
  let raw_port = get_u16(item, 2)
  let port = if xor {
    raw_port ^ (magic_cookie >> 16).reinterpret_as_int()
  } else {
    raw_port
  }
  if family == 1 {
    if item.length() < 8 {
      raise Truncated
    }
    let cookie_bytes : Array[Byte] = []
    put_u32(cookie_bytes, magic_cookie)
    let ip : Array[Byte] = []
    for i = 0; i < 4; i = i + 1 {
      let mask = if xor { cookie_bytes[i] } else { b'\x00' }
      ip.push((item[4 + i].to_int() ^ mask.to_int()).to_byte())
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
    if item.length() < 20 {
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
      ip.push((item[4 + i].to_int() ^ mask.to_int()).to_byte())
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
fn append_attr(out : Array[Byte], typ : Int32, item : BytesView) -> Unit {
  put_u16(out, typ)
  put_u16(out, item.length())
  for b in item {
    out.push(b)
  }
  let pad = (4 - item.length() % 4) % 4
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
    MessageIntegritySha256(m) => append_attr(out, 0x001c, m)
    Userhash(h) => append_attr(out, 0x001e, h)
    PasswordAlgorithms(b) => append_attr(out, 0x8002, b)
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
    AlternateServer(ap) =>
      append_attr(out, 0x8023, encode_xor_addr(ap, tx_id, false))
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
fn decode_attr(
  atype : Int32,
  aval : BytesView,
  tx_id : Bytes,
) -> Attr raise StunError {
  let alen = aval.length()
  match atype {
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
      ErrorCode(code, @utf8.decode_lossy(aval[4:]))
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
    0x001c => {
      if alen != 32 {
        raise BadAttribute(atype)
      }
      MessageIntegritySha256(aval.to_owned())
    }
    0x001e => {
      if alen != 32 {
        raise BadAttribute(atype)
      }
      Userhash(aval.to_owned())
    }
    0x0020 => XorMappedAddress(decode_xor_addr(aval, tx_id, true))
    0x0024 => {
      if alen != 4 {
        raise BadAttribute(atype)
      }
      Priority(get_u32(aval, 0))
    }
    0x0025 => UseCandidate
    0x8002 => PasswordAlgorithms(aval.to_owned())
    0x8022 => Software(@utf8.decode_lossy(aval))
    0x8023 => AlternateServer(decode_xor_addr(aval, tx_id, false))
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
}
