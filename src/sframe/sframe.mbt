///|
/// Error raised by RFC 9605 SFrame protection and unprotection.
#derive(Eq, Debug)
pub(all) suberror SframeError {
  /// Invalid key or salt length.
  InvalidKey
  /// Frame header is truncated or malformed.
  InvalidFrame
  /// AEAD authentication tag verification failed.
  AuthFailed
}

///|
pub impl Show for SframeError with fn output(self, logger) {
  match self {
    InvalidKey => logger.write_string("InvalidKey")
    InvalidFrame => logger.write_string("InvalidFrame")
    AuthFailed => logger.write_string("AuthFailed")
  }
}

///|
pub impl @moonward.ErrorClassified for SframeError with fn error_class(self) {
  match self {
    InvalidKey | InvalidFrame | AuthFailed => @moonward.Refused
  }
}

///|
/// RFC 9605 §4.4 cipher suites.
#derive(Eq, Debug)
pub(all) enum CipherSuite {
  /// `AES_128_GCM_SHA256` (suite ID 0x0001).
  Aes128GcmSha256
  /// `AES_256_GCM_SHA512` (suite ID 0x0002).
  Aes256GcmSha512
  /// `AES_128_CTR_HMAC_SHA256` (suite ID 0x0003).
  Aes128CtrHmacSha256
}

///|
/// Decoded compact RFC 9605 SFrame header (`KID` + `CTR`).
#derive(Eq, Debug)
pub(all) struct Header {
  /// Key identifier.
  kid : UInt64
  /// Per-frame counter.
  ctr : UInt64
}

///|
fn minimal_be_bytes(v : UInt64) -> Bytes {
  if v == 0UL {
    return b"\x00"
  }
  let tmp : Array[Byte] = []
  let mut x = v
  while x > 0UL {
    tmp.push((x & 0xffUL).to_byte())
    x = x >> 8
  }
  let out : Array[Byte] = []
  for i = tmp.length() - 1; i >= 0; i = i - 1 {
    out.push(tmp[i])
  }
  Bytes::from_array(out)
}

///|
/// Encode a compact RFC 9605 §4.3 SFrame header with minimal variable-length `KID` and `CTR`.
pub fn Header::encode(self : Header) -> Bytes {
  let out : Array[Byte] = []
  let mut config = 0
  let use_ext_kid = self.kid >= 8UL
  let kid_bytes = if use_ext_kid { minimal_be_bytes(self.kid) } else { b"" }
  let ctr_bytes = minimal_be_bytes(self.ctr)
  if use_ext_kid {
    config = config | 0x08 | ((kid_bytes.length() - 1) & 0x07)
  } else {
    config = config | self.kid.to_int()
  }
  config = config | (((ctr_bytes.length() - 1) & 0x07) << 4)
  out.push(config.to_byte())
  for b in kid_bytes {
    out.push(b)
  }
  for b in ctr_bytes {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Decode a compact RFC 9605 §4.3 SFrame header, returning `(header, header_len)`.
pub fn Header::decode(raw : BytesView) -> (Header, Int32) raise SframeError {
  if raw.length() < 2 {
    raise InvalidFrame
  }
  let cfg = raw[0].to_int()
  let ext_kid = (cfg & 0x08) != 0
  let mut off = 1
  let kid : UInt64 = if ext_kid {
    let klen = (cfg & 0x07) + 1
    if off + klen > raw.length() {
      raise InvalidFrame
    }
    let mut k = 0UL
    for i = 0; i < klen; i = i + 1 {
      k = (k << 8) | raw[off + i].to_uint64()
    }
    off += klen
    k
  } else {
    (cfg & 0x07).to_uint64()
  }
  let clen = ((cfg >> 4) & 0x07) + 1
  if off + clen > raw.length() {
    raise InvalidFrame
  }
  let mut ctr = 0UL
  for i = 0; i < clen; i = i + 1 {
    ctr = (ctr << 8) | raw[off + i].to_uint64()
  }
  off += clen
  ({ kid, ctr, }, off)
}

///|
fn xor_nonce(salt : Bytes, ctr : UInt64, len : Int32) -> Bytes {
  let n : Array[Byte] = []
  for i = 0; i < len; i = i + 1 {
    n.push(if i < salt.length() { salt[i] } else { b'\x00' })
  }
  for i = 0; i < 8 && i < len; i = i + 1 {
    let pos = len - 1 - i
    let shift = i * 8
    n[pos] = (n[pos].to_int() ^ ((ctr >> shift) & 0xffUL).to_int()).to_byte()
  }
  Bytes::from_array(n)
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
/// RFC 9605 SFrame end-to-end media frame encryption context.
pub struct Context {
  suite : CipherSuite
  ratchet : &KeyRatchet
  mut counter : UInt64
}

///|
/// Create a new SFrame context with the chosen cipher suite and key ratchet.
pub fn Context::new(suite : CipherSuite, ratchet : &KeyRatchet) -> Context {
  { suite, ratchet, counter: 0UL, }
}

///|
/// Encrypt a media frame with `key_id` and optional unencrypted metadata `meta`.
pub fn Context::protect_frame(
  self : Context,
  key_id : UInt64,
  plaintext : BytesView,
  meta~ : BytesView = b"",
) -> Bytes raise SframeError {
  let ctr = self.counter
  self.counter += 1UL
  let hdr_bytes = Header::encode({ kid: key_id, ctr, })
  let aad_arr : Array[Byte] = []
  for b in hdr_bytes {
    aad_arr.push(b)
  }
  for b in meta {
    aad_arr.push(b)
  }
  let aad = Bytes::from_array(aad_arr)
  let (key, salt) = self.ratchet.key_for(key_id)
  let body = match self.suite {
    Aes128GcmSha256 | Aes256GcmSha512 => {
      let cipher = try @aes.Cipher::new(key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = xor_nonce(salt, ctr, 12)
      gcm.seal(nonce~, plain=plaintext, aad~)
    }
    Aes128CtrHmacSha256 => {
      let cipher = try @aes.Cipher::new(key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let iv = xor_nonce(salt, ctr, 16)
      let c = try @mode.Ctr::new(cipher, iv) catch {
        _ => raise InvalidKey
      } noraise {
        v => v
      }
      let ct = c.apply(plaintext)
      let mac_in : Array[Byte] = []
      for b in aad {
        mac_in.push(b)
      }
      for b in ct {
        mac_in.push(b)
      }
      let mac = @hmac.mac(key, Bytes::from_array(mac_in), () => {
        @sha2.Hasher::new(kind=@sha2.Sha256)
      })
      let out : Array[Byte] = []
      for b in ct {
        out.push(b)
      }
      for i = 0; i < 16; i = i + 1 {
        out.push(mac[i])
      }
      Bytes::from_array(out)
    }
  }
  let out : Array[Byte] = []
  for b in hdr_bytes {
    out.push(b)
  }
  for b in body {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// Decrypt and authenticate an SFrame-protected frame.
pub fn Context::unprotect_frame(
  self : Context,
  frame : BytesView,
  meta~ : BytesView = b"",
) -> Bytes raise SframeError {
  let (hdr, hlen) = Header::decode(frame)
  let aad_arr : Array[Byte] = []
  for i = 0; i < hlen; i = i + 1 {
    aad_arr.push(frame[i])
  }
  for b in meta {
    aad_arr.push(b)
  }
  let aad = Bytes::from_array(aad_arr)
  let body = frame[hlen:]
  let (key, salt) = self.ratchet.key_for(hdr.kid)
  match self.suite {
    Aes128GcmSha256 | Aes256GcmSha512 => {
      let cipher = try @aes.Cipher::new(key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = xor_nonce(salt, hdr.ctr, 12)
      try gcm.open(nonce~, cipher=body, aad~) catch {
        _ => raise AuthFailed
      } noraise {
        p => p
      }
    }
    Aes128CtrHmacSha256 => {
      if body.length() < 16 {
        raise InvalidFrame
      }
      let ct_len = body.length() - 16
      let ct = body[:ct_len]
      let tag = body[ct_len:]
      let mac_in : Array[Byte] = []
      for b in aad {
        mac_in.push(b)
      }
      for b in ct {
        mac_in.push(b)
      }
      let mac = @hmac.mac(key, Bytes::from_array(mac_in), () => {
        @sha2.Hasher::new(kind=@sha2.Sha256)
      })
      if !const_eq(mac[:16], tag) {
        raise AuthFailed
      }
      let cipher = try @aes.Cipher::new(key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let iv = xor_nonce(salt, hdr.ctr, 16)
      let c = try @mode.Ctr::new(cipher, iv) catch {
        _ => raise InvalidKey
      } noraise {
        v => v
      }
      c.apply(ct)
    }
  }
}
