///|
/// RFC 3711 §4.3.1 AES-CM key derivation PRF (with `kdr = 0`).
pub fn derive_key(
  master_key : BytesView,
  master_salt : BytesView,
  label : Byte,
  out_len : Int32,
) -> Bytes raise SrtpError {
  if master_salt.length() < 12 {
    raise InvalidKey
  }
  let iv_arr : Array[Byte] = []
  for i = 0; i < 16; i = i + 1 {
    iv_arr.push(if i < master_salt.length() { master_salt[i] } else { b'\x00' })
  }
  iv_arr[7] = (iv_arr[7].to_int() ^ label.to_int()).to_byte()
  iv_arr[14] = b'\x00'
  iv_arr[15] = b'\x00'
  let cipher = try @aes.Cipher::new(master_key) catch {
    _ => raise InvalidKey
  } noraise {
    c => c
  }
  let ctr = try @mode.Ctr::new(cipher, Bytes::from_array(iv_arr)) catch {
    _ => raise InvalidKey
  } noraise {
    c => c
  }
  ctr.apply(Bytes::make(out_len, b'\x00'))
}

///|
/// Session keys derived from one master key and salt (RFC 3711 §4.3).
#derive(Eq, Debug)
pub struct SessionKeys {
  /// Cipher key used by AES-CM or AES-GCM.
  cipher_key : Bytes
  /// Authentication key for HMAC-SHA1 profiles, empty for GCM.
  auth_key : Bytes
  /// Cipher salt mixed into the per-packet IV or nonce.
  cipher_salt : Bytes
  /// Header-extension encryption key derived with RFC 6904 label `0x06`.
  ext_key : Bytes
}

///|
/// Derive the RTP or SRTCP session keys for `profile` from a master key and
/// salt. Set `is_srtcp` to true for the SRTCP key set.
pub fn derive_session_keys(
  profile : @moontls_srtp.Profile,
  master_key : BytesView,
  master_salt : BytesView,
  is_srtcp~ : Bool = false,
) -> SessionKeys raise SrtpError {
  let k_len = profile.key_size()
  let s_len = profile.salt_size()
  let a_len = match profile {
    Aes128CmSha1Tag80 | Aes128CmSha1Tag32 | NullSha1Tag80 | NullSha1Tag32 => 20
    Aead128Gcm | Aead256Gcm => 0
  }
  let (l_enc, l_auth, l_salt) = if is_srtcp {
    (b'\x03', b'\x04', b'\x05')
  } else {
    (b'\x00', b'\x01', b'\x02')
  }
  let cipher_key = derive_key(master_key, master_salt, l_enc, k_len)
  let auth_key = if a_len > 0 {
    derive_key(master_key, master_salt, l_auth, a_len)
  } else {
    b""
  }
  let cipher_salt = derive_key(master_key, master_salt, l_salt, s_len)
  let ext_key = if is_srtcp {
    b""
  } else {
    derive_key(master_key, master_salt, b'\x06', k_len)
  }
  { cipher_key, auth_key, cipher_salt, ext_key, }
}

///|
fn put_u32_be(out : Array[Byte], v : UInt32) -> Unit {
  let buf = Buffer()
  @fixed.write_u32(buf, v, order=@fixed.Big)
  for b in buf.contents() {
    out.push(b)
  }
}

///|
fn get_u32_be(b : BytesView, off : Int32) -> UInt32 {
  @fixed.read_u32(b, at=off, order=@fixed.Big).unwrap()
}

///|
fn srtp_ctr_iv(salt : Bytes, ssrc : UInt32, index : UInt64) -> Bytes {
  let iv : Array[Byte] = []
  for i = 0; i < 14; i = i + 1 {
    iv.push(if i < salt.length() { salt[i] } else { b'\x00' })
  }
  iv.push(b'\x00')
  iv.push(b'\x00')
  iv[4] = (iv[4].to_int() ^ ((ssrc >> 24) & 0xffU).reinterpret_as_int()).to_byte()
  iv[5] = (iv[5].to_int() ^ ((ssrc >> 16) & 0xffU).reinterpret_as_int()).to_byte()
  iv[6] = (iv[6].to_int() ^ ((ssrc >> 8) & 0xffU).reinterpret_as_int()).to_byte()
  iv[7] = (iv[7].to_int() ^ (ssrc & 0xffU).reinterpret_as_int()).to_byte()
  for i = 0; i < 6; i = i + 1 {
    let shift = (5 - i) * 8
    iv[8 + i] = (iv[8 + i].to_int() ^ ((index >> shift) & 0xffUL).to_int()).to_byte()
  }
  Bytes::from_array(iv)
}

///|
fn srtp_gcm_nonce(salt : Bytes, ssrc : UInt32, index : UInt64) -> Bytes {
  let n : Array[Byte] = []
  for i = 0; i < 12; i = i + 1 {
    n.push(if i < salt.length() { salt[i] } else { b'\x00' })
  }
  n[2] = (n[2].to_int() ^ ((ssrc >> 24) & 0xffU).reinterpret_as_int()).to_byte()
  n[3] = (n[3].to_int() ^ ((ssrc >> 16) & 0xffU).reinterpret_as_int()).to_byte()
  n[4] = (n[4].to_int() ^ ((ssrc >> 8) & 0xffU).reinterpret_as_int()).to_byte()
  n[5] = (n[5].to_int() ^ (ssrc & 0xffU).reinterpret_as_int()).to_byte()
  for i = 0; i < 6; i = i + 1 {
    let shift = (5 - i) * 8
    n[6 + i] = (n[6 + i].to_int() ^ ((index >> shift) & 0xffUL).to_int()).to_byte()
  }
  Bytes::from_array(n)
}

///|
fn const_time_eq(a : BytesView, b : BytesView) -> Bool {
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
fn auth_tag_len(profile : @moontls_srtp.Profile) -> Int32 {
  match profile {
    Aes128CmSha1Tag80 | NullSha1Tag80 => 10
    Aes128CmSha1Tag32 | NullSha1Tag32 => 4
    Aead128Gcm | Aead256Gcm => 16
  }
}

///|
/// RFC 6904 §3.2 selective RTP header extension encryption / decryption using
/// AES-CTR keyed by the derived `ext_key`. Leaves the 4-byte extension preamble
/// untouched and XORs the extension element bytes in place.
pub fn crypt_ext_header(
  ext_key : BytesView,
  salt : Bytes,
  ssrc : UInt32,
  index : UInt64,
  header : BytesView,
) -> Bytes raise SrtpError {
  if header.length() < 16 || (header[0].to_int() & 0x10) == 0 {
    return header.to_owned()
  }
  let cc = header[0].to_int() & 0x0f
  let ext_data_start = 12 + cc * 4 + 4
  if ext_data_start >= header.length() {
    return header.to_owned()
  }
  let cipher = try @aes.Cipher::new(ext_key) catch {
    _ => raise InvalidKey
  } noraise {
    c => c
  }
  let iv = srtp_ctr_iv(salt, ssrc, index)
  let ctr = try @mode.Ctr::new(cipher, iv) catch {
    _ => raise InvalidKey
  } noraise {
    c => c
  }
  let enc = ctr.apply(header[ext_data_start:])
  let out : Array[Byte] = []
  for i = 0; i < ext_data_start; i = i + 1 {
    out.push(header[i])
  }
  for b in enc {
    out.push(b)
  }
  Bytes::from_array(out)
}
