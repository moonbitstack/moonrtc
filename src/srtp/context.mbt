///|
/// Error raised by SRTP key derivation and packet protection.
#derive(Eq, Debug)
pub(all) suberror SrtpError {
  /// The master key, salt or derived key has an unusable size or value.
  InvalidKey
  /// The packet is shorter than its RTP header or authentication tag.
  InvalidPacket
  /// The authentication tag or GCM tag did not verify.
  AuthFailed
  /// The packet index was already seen (replay).
  Replay
}

///|
pub impl Show for SrtpError with fn output(self, logger) {
  match self {
    InvalidKey => logger.write_string("InvalidKey")
    InvalidPacket => logger.write_string("InvalidPacket")
    AuthFailed => logger.write_string("AuthFailed")
    Replay => logger.write_string("Replay")
  }
}

///|
pub impl @moonward.ErrorClassified for SrtpError with fn error_class(self) {
  match self {
    InvalidKey | InvalidPacket | AuthFailed => @moonward.Refused
    Replay => @moonward.Exceeded
  }
}

///|
/// One direction of an SRTP session: derived keys, RTP sequence tracker,
/// 128-bit sliding replay windows, and SRTCP index counter.
pub struct Context {
  profile : @moontls_srtp.Profile
  rtp_keys : SessionKeys
  rtcp_keys : SessionKeys
  tracker : @rtp.SeqTracker
  rtp_replay : ReplayWindow
  rtcp_replay : ReplayWindow
  mut srtcp_index : UInt32
  mut encrypt_header_ext : Bool
}

///|
/// Create a context for `profile` from a master key and salt, deriving both
/// the RTP and the SRTCP key sets.
pub fn Context::new(
  profile : @moontls_srtp.Profile,
  master_key : BytesView,
  master_salt : BytesView,
) -> Context raise SrtpError {
  {
    profile,
    rtp_keys: derive_session_keys(
      profile,
      master_key,
      master_salt,
      is_srtcp=false,
    ),
    rtcp_keys: derive_session_keys(
      profile,
      master_key,
      master_salt,
      is_srtcp=true,
    ),
    tracker: @rtp.SeqTracker::new(),
    rtp_replay: ReplayWindow::new(),
    rtcp_replay: ReplayWindow::new(),
    srtcp_index: 0U,
    encrypt_header_ext: false,
  }
}

///|
/// Enable or disable RFC 6904 RTP header extension encryption.
pub fn Context::set_header_ext_encryption(
  self : Context,
  enabled : Bool,
) -> Unit {
  self.encrypt_header_ext = enabled
}

///|
/// Create a context from DTLS-exported SRTP keys. `is_sender_client` selects
/// the client key and salt; the server side takes the server pair.
pub fn Context::from_dtls_keys(
  profile : @moontls_srtp.Profile,
  keys : @moontls_srtp.Keys,
  is_sender_client : Bool,
) -> Context raise SrtpError {
  if is_sender_client {
    Context::new(profile, keys.client_key, keys.client_salt)
  } else {
    Context::new(profile, keys.server_key, keys.server_salt)
  }
}

///|
/// Protect an RTP packet into SRTP.
pub fn Context::protect_rtp(
  self : Context,
  rtp_packet : BytesView,
) -> Bytes raise SrtpError {
  let hlen = try @rtp.header_len(rtp_packet) catch {
    _ => raise InvalidPacket
  } noraise {
    h => h
  }
  let seq = (rtp_packet[2].to_int() << 8) | rtp_packet[3].to_int()
  let ssrc = get_u32_be(rtp_packet, 8)
  let idx = self.tracker.update(seq)
  let roc = (idx >> 16).to_uint()
  let raw_header = rtp_packet[:hlen]
  let header = if self.encrypt_header_ext {
    crypt_ext_header(
      self.rtp_keys.ext_key,
      self.rtp_keys.cipher_salt,
      ssrc,
      idx,
      raw_header,
    )
  } else {
    raw_header.to_owned()
  }
  let payload = rtp_packet[hlen:]
  match self.profile {
    Aead128Gcm | Aead256Gcm => {
      let cipher = try @aes.Cipher::new(self.rtp_keys.cipher_key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = srtp_gcm_nonce(self.rtp_keys.cipher_salt, ssrc, idx)
      let sealed_pkt = gcm.seal(nonce~, plain=payload, aad=header)
      let out : Array[Byte] = []
      for b in header {
        out.push(b)
      }
      for b in sealed_pkt {
        out.push(b)
      }
      Bytes::from_array(out)
    }
    _ => {
      let enc_payload : Bytes = match self.profile {
        NullSha1Tag80 | NullSha1Tag32 => payload.to_owned()
        _ => {
          let cipher = try @aes.Cipher::new(self.rtp_keys.cipher_key) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          let iv = srtp_ctr_iv(self.rtp_keys.cipher_salt, ssrc, idx)
          let ctr = try @mode.Ctr::new(cipher, iv) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          ctr.apply(payload)
        }
      }
      let auth_input : Array[Byte] = []
      for b in header {
        auth_input.push(b)
      }
      for b in enc_payload {
        auth_input.push(b)
      }
      let roc_pos = auth_input.length()
      put_u32_be(auth_input, roc)
      let full_mac = @hmac.mac(
        self.rtp_keys.auth_key,
        Bytes::from_array(auth_input),
        () => @sha1.Hasher::new(),
      )
      let tlen = auth_tag_len(self.profile)
      let out : Array[Byte] = []
      for i = 0; i < roc_pos; i = i + 1 {
        out.push(auth_input[i])
      }
      for i = 0; i < tlen; i = i + 1 {
        out.push(full_mac[i])
      }
      Bytes::from_array(out)
    }
  }
}

///|
/// Verify and unprotect an SRTP packet back to plaintext RTP, enforcing the
/// 128-bit sliding anti-replay window.
pub fn Context::unprotect_rtp(
  self : Context,
  srtp_packet : BytesView,
) -> Bytes raise SrtpError {
  let tlen = auth_tag_len(self.profile)
  if srtp_packet.length() < 12 + tlen {
    raise InvalidPacket
  }
  let hlen = try
    @rtp.header_len(srtp_packet[:srtp_packet.length() - tlen])
  catch {
    _ => raise InvalidPacket
  } noraise {
    h => h
  }
  let seq = (srtp_packet[2].to_int() << 8) | srtp_packet[3].to_int()
  let ssrc = get_u32_be(srtp_packet, 8)
  let idx = self.tracker.estimate_index(seq)
  if !self.rtp_replay.check(idx) {
    raise Replay
  }
  let roc = (idx >> 16).to_uint()
  let raw_header = srtp_packet[:hlen]
  let plain_payload : Bytes = match self.profile {
    Aead128Gcm | Aead256Gcm => {
      let cipher = try @aes.Cipher::new(self.rtp_keys.cipher_key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = srtp_gcm_nonce(self.rtp_keys.cipher_salt, ssrc, idx)
      try gcm.open(nonce~, cipher=srtp_packet[hlen:], aad=raw_header) catch {
        _ => raise AuthFailed
      } noraise {
        p => p
      }
    }
    _ => {
      let body_end = srtp_packet.length() - tlen
      let auth_input : Array[Byte] = []
      for i = 0; i < body_end; i = i + 1 {
        auth_input.push(srtp_packet[i])
      }
      put_u32_be(auth_input, roc)
      let full_mac = @hmac.mac(
        self.rtp_keys.auth_key,
        Bytes::from_array(auth_input),
        () => @sha1.Hasher::new(),
      )
      if !const_time_eq(full_mac[:tlen], srtp_packet[body_end:]) {
        raise AuthFailed
      }
      let enc_payload = srtp_packet[hlen:body_end]
      match self.profile {
        NullSha1Tag80 | NullSha1Tag32 => enc_payload.to_owned()
        _ => {
          let cipher = try @aes.Cipher::new(self.rtp_keys.cipher_key) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          let iv = srtp_ctr_iv(self.rtp_keys.cipher_salt, ssrc, idx)
          let ctr = try @mode.Ctr::new(cipher, iv) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          ctr.apply(enc_payload)
        }
      }
    }
  }
  let _ = self.tracker.update(seq)
  self.rtp_replay.accept(idx)
  let header = if self.encrypt_header_ext {
    crypt_ext_header(
      self.rtp_keys.ext_key,
      self.rtp_keys.cipher_salt,
      ssrc,
      idx,
      raw_header,
    )
  } else {
    raw_header.to_owned()
  }
  let out : Array[Byte] = []
  for b in header {
    out.push(b)
  }
  for b in plain_payload {
    out.push(b)
  }
  Bytes::from_array(out)
}
