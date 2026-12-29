///|
/// Protect an RTCP packet into SRTCP (always encrypted with E-flag set).
pub fn Context::protect_rtcp(
  self : Context,
  rtcp_packet : BytesView,
) -> Bytes raise SrtpError {
  if rtcp_packet.length() < 8 {
    raise InvalidPacket
  }
  let ssrc = get_u32_be(rtcp_packet, 4)
  let idx = self.srtcp_index
  self.srtcp_index += 1U
  let e_idx = 0x80000000U | idx
  let header = rtcp_packet[:8]
  let body = rtcp_packet[8:]
  match self.profile {
    Aead128Gcm | Aead256Gcm => {
      let cipher = try @aes.Cipher::new(self.rtcp_keys.cipher_key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = srtp_gcm_nonce(
        self.rtcp_keys.cipher_salt,
        ssrc,
        idx.to_uint64(),
      )
      let aad : Array[Byte] = []
      for b in header {
        aad.push(b)
      }
      put_u32_be(aad, e_idx)
      let sealed_pkt = gcm.seal(nonce~, plain=body, aad=Bytes::from_array(aad))
      let out : Array[Byte] = []
      for b in header {
        out.push(b)
      }
      for b in sealed_pkt {
        out.push(b)
      }
      put_u32_be(out, e_idx)
      Bytes::from_array(out)
    }
    _ => {
      let enc_body : Bytes = match self.profile {
        NullSha1Tag80 | NullSha1Tag32 => body.to_owned()
        _ => {
          let cipher = try @aes.Cipher::new(self.rtcp_keys.cipher_key) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          let iv = srtp_ctr_iv(
            self.rtcp_keys.cipher_salt,
            ssrc,
            idx.to_uint64(),
          )
          let ctr = try @mode.Ctr::new(cipher, iv) catch {
            _ => raise InvalidKey
          } noraise {
            c => c
          }
          ctr.apply(body)
        }
      }
      let out : Array[Byte] = []
      for b in header {
        out.push(b)
      }
      for b in enc_body {
        out.push(b)
      }
      put_u32_be(out, e_idx)
      let full_mac = @hmac.mac(
        self.rtcp_keys.auth_key,
        Bytes::from_array(out),
        () => @sha1.Hasher::new(),
      )
      let tlen = auth_tag_len(self.profile)
      for i = 0; i < tlen; i = i + 1 {
        out.push(full_mac[i])
      }
      Bytes::from_array(out)
    }
  }
}

///|
/// Verify and unprotect an SRTCP packet back to plaintext RTCP, enforcing the
/// 128-bit sliding anti-replay window.
pub fn Context::unprotect_rtcp(
  self : Context,
  srtcp_packet : BytesView,
) -> Bytes raise SrtpError {
  let tlen = auth_tag_len(self.profile)
  if srtcp_packet.length() < 12 + tlen {
    raise InvalidPacket
  }
  let ssrc = get_u32_be(srtcp_packet, 4)
  match self.profile {
    Aead128Gcm | Aead256Gcm => {
      let idx_off = srtcp_packet.length() - 4
      let e_idx = get_u32_be(srtcp_packet, idx_off)
      let idx = e_idx & 0x7fffffffU
      if !self.rtcp_replay.check(idx.to_uint64()) {
        raise Replay
      }
      let header = srtcp_packet[:8]
      let aad : Array[Byte] = []
      for b in header {
        aad.push(b)
      }
      put_u32_be(aad, e_idx)
      let cipher = try @aes.Cipher::new(self.rtcp_keys.cipher_key) catch {
        _ => raise InvalidKey
      } noraise {
        c => c
      }
      let gcm = try @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise InvalidKey
      } noraise {
        g => g
      }
      let nonce = srtp_gcm_nonce(
        self.rtcp_keys.cipher_salt,
        ssrc,
        idx.to_uint64(),
      )
      let plain = try
        gcm.open(
          nonce~,
          cipher=srtcp_packet[8:idx_off],
          aad=Bytes::from_array(aad),
        )
      catch {
        _ => raise AuthFailed
      } noraise {
        p => p
      }
      self.rtcp_replay.accept(idx.to_uint64())
      let out : Array[Byte] = []
      for b in header {
        out.push(b)
      }
      for b in plain {
        out.push(b)
      }
      Bytes::from_array(out)
    }
    _ => {
      let body_end = srtcp_packet.length() - tlen
      let idx_off = body_end - 4
      let e_idx = get_u32_be(srtcp_packet, idx_off)
      let idx = e_idx & 0x7fffffffU
      if !self.rtcp_replay.check(idx.to_uint64()) {
        raise Replay
      }
      let full_mac = @hmac.mac(
        self.rtcp_keys.auth_key,
        srtcp_packet[:body_end],
        () => @sha1.Hasher::new(),
      )
      if !const_time_eq(full_mac[:tlen], srtcp_packet[body_end:]) {
        raise AuthFailed
      }
      self.rtcp_replay.accept(idx.to_uint64())
      let encrypted = (e_idx & 0x80000000U) != 0U
      let enc_body = srtcp_packet[8:idx_off]
      let plain_body : Bytes = if !encrypted {
        enc_body.to_owned()
      } else {
        match self.profile {
          NullSha1Tag80 | NullSha1Tag32 => enc_body.to_owned()
          _ => {
            let cipher = try @aes.Cipher::new(self.rtcp_keys.cipher_key) catch {
              _ => raise InvalidKey
            } noraise {
              c => c
            }
            let iv = srtp_ctr_iv(
              self.rtcp_keys.cipher_salt,
              ssrc,
              idx.to_uint64(),
            )
            let ctr = try @mode.Ctr::new(cipher, iv) catch {
              _ => raise InvalidKey
            } noraise {
              c => c
            }
            ctr.apply(enc_body)
          }
        }
      }
      let out : Array[Byte] = []
      for i = 0; i < 8; i = i + 1 {
        out.push(srtcp_packet[i])
      }
      for b in plain_body {
        out.push(b)
      }
      Bytes::from_array(out)
    }
  }
}
