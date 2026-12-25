// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Allocation lifecycle state of a Sans-I/O TURN client (RFC 8656).
#derive(Eq, Debug)
pub(all) enum ClientState {
  /// No allocation requested yet.
  Idle
  /// Initial unauthenticated or authenticated `Allocate` request in flight.
  Allocating
  /// Server returned `401 Unauthorized` with `REALM` and `NONCE`; ready to retry authenticated.
  Challenged
  /// Relay address allocated and active.
  Allocated
  /// Allocation failed or explicitly closed (`lifetime = 0`).
  Closed
}

///|
/// Sans-I/O TURN client state machine (RFC 8656): manages `Allocate`,
/// 401 long-term credential retry (`MD5(user:realm:pass)`), `CreatePermission`,
/// `ChannelBind` (`0x4000..=0x7fff`), and `ChannelData` / `Send` framing.
pub struct Client {
  server : @moonip.AddrPort
  username : String
  password : String
  mut state : ClientState
  mut realm : String?
  mut nonce : String?
  mut relayed : @moonip.AddrPort?
  mut lifetime : UInt32
  permissions : Map[String, Bool]
  channels : Map[String, Int32]
  peer_by_channel : Map[Int32, @moonip.AddrPort]
  mut next_channel : Int32
}

///|
/// Create a new Sans-I/O TURN client targeting `server`.
pub fn Client::new(
  server : @moonip.AddrPort,
  username~ : String = "",
  password~ : String = "",
) -> Client {
  {
    server,
    username,
    password,
    state: Idle,
    realm: None,
    nonce: None,
    relayed: None,
    lifetime: 0U,
    permissions: Map([]),
    channels: Map([]),
    peer_by_channel: Map([]),
    next_channel: 0x4000,
  }
}

///|
/// Compute the RFC 8489 §15.4 long-term credential key `MD5(user ":" realm ":" pass)`.
pub fn long_term_key(
  username : String,
  realm : String,
  password : String,
) -> Bytes {
  let raw = username + ":" + realm + ":" + password
  @md5.hash(@utf8.encode(raw[:])[:])
}

///|
fn Client::auth_key(self : Client) -> Bytes? {
  match self.realm {
    Some(r) if self.username.length() > 0 =>
      Some(long_term_key(self.username, r, self.password))
    _ => None
  }
}

///|
fn Client::encode_msg(self : Client, msg : @stun.Message) -> Bytes {
  let attrs = msg.attrs.copy()
  match (self.realm, self.nonce) {
    (Some(r), Some(n)) if self.username.length() > 0 => {
      attrs.push(@stun.Username(self.username))
      attrs.push(@stun.Realm(r))
      attrs.push(@stun.Nonce(n))
    }
    _ => ()
  }
  let full : @stun.Message = { ..msg, attrs, }
  match self.auth_key() {
    Some(k) => @stun.encode(full, integrity_key=k[:], with_fingerprint=true)
    None => @stun.encode(full, with_fingerprint=true)
  }
}

///|
/// Build an `Allocate` request datagram (unauthenticated on first call, or
/// carrying `USERNAME`/`REALM`/`NONCE`/`MESSAGE-INTEGRITY` after a 401 challenge).
pub fn Client::allocate(
  self : Client,
  tx_id : Bytes,
  lifetime~ : UInt32 = 600U,
) -> Bytes {
  self.state = Allocating
  self.encode_msg(allocate_request(tx_id, lifetime~))
}

///|
/// Process an incoming STUN/TURN response from the relay server.
/// On `401 Unauthorized`, captures `REALM`/`NONCE`, moves to `Challenged`,
/// and returns `Some(retry_allocate_bytes)` ready to send immediately.
pub fn Client::handle_response(
  self : Client,
  packet : BytesView,
  retry_tx_id~ : Bytes = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
) -> Bytes? raise @stun.StunError {
  let msg = @stun.decode(packet)
  match (msg.method_, msg.class) {
    (@stun.Allocate, @stun.ErrorResponse) => {
      let mut code = 0
      for attr in msg.attrs {
        match attr {
          @stun.ErrorCode(c, _) => code = c
          @stun.Realm(r) => self.realm = Some(r)
          @stun.Nonce(n) => self.nonce = Some(n)
          _ => ()
        }
      }
      if code == 401 && self.realm is Some(_) && self.nonce is Some(_) {
        self.state = Challenged
        return Some(self.allocate(retry_tx_id))
      }
      self.state = Closed
      None
    }
    (@stun.Allocate, @stun.SuccessResponse) => {
      for attr in msg.attrs {
        match attr {
          @stun.XorRelayedAddress(ap) => self.relayed = Some(ap)
          @stun.Lifetime(lt) => self.lifetime = lt
          _ => ()
        }
      }
      self.state = Allocated
      None
    }
    (@stun.Refresh, @stun.SuccessResponse) => {
      for attr in msg.attrs {
        match attr {
          @stun.Lifetime(lt) => {
            self.lifetime = lt
            if lt == 0U {
              self.state = Closed
            }
          }
          _ => ()
        }
      }
      None
    }
    _ => None
  }
}

///|
/// Current client allocation state.
pub fn Client::state(self : Client) -> ClientState {
  self.state
}

///|
/// Allocated relay address assigned by the TURN server, if any.
pub fn Client::relayed_addr(self : Client) -> @moonip.AddrPort? {
  self.relayed
}

///|
/// Build a `CreatePermission` request for `peer` and record the permission locally.
pub fn Client::create_permission(
  self : Client,
  tx_id : Bytes,
  peer : @moonip.AddrPort,
) -> Bytes {
  self.permissions[peer.addr().to_string()] = true
  self.encode_msg(create_permission_request(tx_id, peer))
}

///|
/// Bind a TURN channel number (`0x4000..=0x7fff`) for `peer` and return `(channel, wire_request)`.
pub fn Client::bind_channel(
  self : Client,
  tx_id : Bytes,
  peer : @moonip.AddrPort,
) -> (Int32, Bytes) {
  let key = peer.addr().to_string() + ":" + peer.port().to_string()
  let ch = match self.channels.get(key) {
    Some(existing) => existing
    None => {
      let assigned = self.next_channel
      self.next_channel = if assigned >= 0x7fff { 0x4000 } else { assigned + 1 }
      self.channels[key] = assigned
      self.peer_by_channel[assigned] = peer
      assigned
    }
  }
  self.permissions[peer.addr().to_string()] = true
  let ch_bytes = Bytes::from_array([
    ((ch >> 8) & 0xff).to_byte(),
    (ch & 0xff).to_byte(),
    b'\x00',
    b'\x00',
  ])
  let msg : @stun.Message = {
    class: @stun.Request,
    method_: @stun.ChannelBind,
    tx_id,
    attrs: [@stun.Other(0x000c, ch_bytes), @stun.XorPeerAddress(peer)],
  }
  (ch, self.encode_msg(msg))
}

///|
/// Frame `payload` destined for `peer`: uses compact `ChannelData` when a
/// channel is bound, otherwise falls back to a STUN `Send` indication.
pub fn Client::wrap_data(
  self : Client,
  peer : @moonip.AddrPort,
  payload : Bytes,
  tx_id~ : Bytes = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02",
) -> Bytes {
  let key = peer.addr().to_string() + ":" + peer.port().to_string()
  match self.channels.get(key) {
    Some(channel) => encode_channel_data({ channel, payload, })
    None => @stun.encode(send_indication(tx_id, peer, payload))
  }
}

///|
/// Unwrap a relayed `ChannelData` frame into `(peer, payload)` using the local channel table.
pub fn Client::unwrap_channel(
  self : Client,
  packet : BytesView,
) -> (@moonip.AddrPort, Bytes)? {
  match decode_channel_data(packet) {
    Some(frame) =>
      match self.peer_by_channel.get(frame.channel) {
        Some(peer) => Some((peer, frame.payload))
        None => None
      }
    None => None
  }
}

///|
/// Build a `Refresh` request (`lifetime = 0` releases the allocation).
pub fn Client::refresh(
  self : Client,
  tx_id : Bytes,
  lifetime : UInt32,
) -> Bytes {
  self.encode_msg(refresh_request(tx_id, lifetime))
}
