///|
/// Open key-ratchet contract so callers can plug MLS (RFC 9420) group key trees
/// or enterprise KMS key rotation directly into RFC 9605 `SFrame`.
pub(open) trait KeyRatchet {
  /// Derive `(key, salt)` for a given `key_id` and cipher suite key/salt lengths.
  fn key_for(Self, UInt64) -> (Bytes, Bytes)
}

///|
/// Simple single-key ratchet returning the same `(key, salt)` for any `key_id`.
pub struct StaticKeyRatchet {
  key : Bytes
  salt : Bytes
}

///|
/// Create a static key ratchet from a pre-derived key and salt.
pub fn StaticKeyRatchet::new(key : Bytes, salt : Bytes) -> StaticKeyRatchet {
  { key, salt, }
}

///|
pub fn StaticKeyRatchet::key_for(
  self : StaticKeyRatchet,
  _key_id : UInt64,
) -> (Bytes, Bytes) {
  (self.key, self.salt)
}

///|
pub impl KeyRatchet for StaticKeyRatchet with fn key_for(self, key_id) {
  self.key_for(key_id)
}

///|
/// HKDF-SHA256 rotating key ratchet deriving per-`key_id` `(key, salt)` pairs
/// from a base secret per RFC 9605 §4.3.
pub struct HkdfKeyRatchet {
  base_secret : Bytes
  key_len : Int32
  salt_len : Int32
}

///|
/// Create an HKDF-SHA256 key ratchet deriving keys of `key_len` bytes and
/// salts of `salt_len` bytes.
pub fn HkdfKeyRatchet::new(
  base_secret : Bytes,
  key_len~ : Int32 = 16,
  salt_len~ : Int32 = 12,
) -> HkdfKeyRatchet {
  { base_secret, key_len, salt_len, }
}

///|
fn u64_be(v : UInt64) -> Bytes {
  let out : Array[Byte] = []
  for i = 0; i < 8; i = i + 1 {
    let shift = (7 - i) * 8
    out.push(((v >> shift) & 0xffUL).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// Derive a fresh `(key, salt)` pair bound to `key_id`.
pub fn HkdfKeyRatchet::key_for(
  self : HkdfKeyRatchet,
  key_id : UInt64,
) -> (Bytes, Bytes) {
  let info_k = Bytes::from_array(
    b"SFrame 1.0 Secret key ".to_array() + u64_be(key_id).to_array(),
  )
  let info_s = Bytes::from_array(
    b"SFrame 1.0 Secret salt ".to_array() + u64_be(key_id).to_array(),
  )
  let prk = @hkdf.extract(
    self.base_secret,
    () => @sha2.Hasher::new(kind=@sha2.Sha256),
    salt=b"",
  )
  let key = @hkdf.expand(prk, info=info_k, len=self.key_len)
  let salt = @hkdf.expand(prk, info=info_s, len=self.salt_len)
  (key, salt)
}

///|
pub impl KeyRatchet for HkdfKeyRatchet with fn key_for(self, key_id) {
  self.key_for(key_id)
}
