///|
/// JSON string literal with escapes for quotes, backslashes and controls.
fn json_quote(text : String) -> String {
  let buf = StringBuilder()
  buf.write_char('"')
  for i in 0..<text.length() {
    let ch = text[i]
    let code = ch.to_int()
    if code == 34 {
      buf.write_string("\\\"")
    } else if code == 92 {
      buf.write_string("\\\\")
    } else if code == 10 {
      buf.write_string("\\n")
    } else if code == 13 {
      buf.write_string("\\r")
    } else if code == 9 {
      buf.write_string("\\t")
    } else if code < 0x20 {
      let hex = "0123456789abcdef"
      buf.write_string("\\u00")
      buf.write_char(hex[(code >> 4) & 15].to_int().unsafe_to_char())
      buf.write_char(hex[code & 15].to_int().unsafe_to_char())
    } else {
      buf.write_char(code.unsafe_to_char())
    }
  }
  buf.write_char('"')
  buf.to_string()
}

///|
fn json_bool(value : Bool) -> String {
  if value {
    "true"
  } else {
    "false"
  }
}

///|
fn json_array(items : Array[String]) -> String {
  "[" + items.join(",") + "]"
}

///|
fn err_json(message : String) -> String {
  "{\"ok\":false,\"error\":" + json_quote(message) + "}"
}

///|
fn hex_digit(n : Int32) -> Char {
  let digits = "0123456789abcdef"
  digits[n & 15].to_int().unsafe_to_char()
}

///|
fn hex_of(bytes : BytesView) -> String {
  let buf = StringBuilder()
  for i in 0..<bytes.length() {
    let b = bytes[i].to_int()
    buf.write_char(hex_digit(b >> 4))
    buf.write_char(hex_digit(b))
  }
  buf.to_string()
}

///|
fn hex_nibble(ch : Char) -> Int32? {
  let c = ch.to_int()
  if c >= 48 && c <= 57 {
    Some(c - 48)
  } else if c >= 65 && c <= 70 {
    Some(c - 55)
  } else if c >= 97 && c <= 102 {
    Some(c - 87)
  } else {
    None
  }
}

///|
/// Parse hex digits, ignoring spaces, colons, hyphens and commas.
fn parse_hex(text : String) -> Bytes? {
  let nibbles : Array[Int32] = []
  for ch in text {
    if ch == ' ' ||
      ch == '\n' ||
      ch == '\r' ||
      ch == '\t' ||
      ch == ':' ||
      ch == '-' ||
      ch == ',' {
      continue
    }
    match hex_nibble(ch) {
      Some(v) => nibbles.push(v)
      None => return None
    }
  }
  if nibbles.length() % 2 != 0 {
    return None
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < nibbles.length() {
    out.push(((nibbles[i] << 4) | nibbles[i + 1]).to_byte())
    i += 2
  }
  Some(Bytes::from_array(out))
}

///|
fn parse_i32(text : String, fallback : Int32) -> Int32 {
  let trimmed = text.trim().to_owned()
  if trimmed.length() == 0 {
    return fallback
  }
  @string.parse_int(trimmed, radix=10) catch {
    _ => fallback
  }
}

///|
fn parse_u32(text : String, fallback : UInt32) -> UInt32 {
  let trimmed = text.trim().to_owned()
  if trimmed.length() == 0 {
    return fallback
  }
  if trimmed.has_prefix("0x") || trimmed.has_prefix("0X") {
    let hex_part = trimmed[2:].to_owned()
    @string.parse_uint(hex_part, radix=16) catch {
      _ => fallback
    }
  } else {
    @string.parse_uint(trimmed, radix=10) catch {
      _ => fallback
    }
  }
}

///|
fn parse_bool(text : String) -> Bool {
  let trimmed = text.trim().to_owned().to_lower()
  trimmed == "true" || trimmed == "1" || trimmed == "on" || trimmed == "yes"
}

///|
fn parse_addr(text : String, default_port : Int32) -> @moonip.AddrPort? {
  let trimmed = text.trim().to_owned()
  if trimmed.length() == 0 {
    return None
  }
  let (host, port) = match trimmed.find(":") {
    Some(at) => {
      let port_text = trimmed[at + 1:].to_owned()
      let p = parse_i32(port_text, default_port)
      (trimmed[:at].to_owned(), p)
    }
    None => (trimmed, default_port)
  }
  let addr = try @moonip.Addr::parse(host[:]) catch {
    _ => return None
  } noraise {
    a => a
  }
  Some(
    try @moonip.AddrPort::new(addr, port) catch {
      _ => return None
    } noraise {
      ap => ap
    },
  )
}

///|
fn field_json(
  offset : Int32,
  length : Int32,
  label : String,
  value : String,
  detail : String,
) -> String {
  "{\"offset\":" +
  offset.to_string() +
  ",\"length\":" +
  length.to_string() +
  ",\"label\":" +
  json_quote(label) +
  ",\"value\":" +
  json_quote(value) +
  ",\"detail\":" +
  json_quote(detail) +
  "}"
}
