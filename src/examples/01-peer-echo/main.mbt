///|
fn main {
  try {
    let addr_a = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 60001)
    let addr_b = @moonip.AddrPort::new(@moonip.Addr::v4(127, 0, 0, 1), 60002)
    let a = @moonrtc.Peer::new(
      @moonrtc.PeerRole::Offerer,
      { ufrag: "ua", pwd: "pwd-a-22-bytes-minimum!", },
      addr_a,
      { alg: "sha-256", hash: "AA:11", },
    )
    let b = @moonrtc.Peer::new(
      @moonrtc.PeerRole::Answerer,
      { ufrag: "ub", pwd: "pwd-b-22-bytes-minimum!", },
      addr_b,
      { alg: "sha-256", hash: "BB:22", },
    )
    b.set_remote_sdp(@sdp.parse(@sdp.encode(a.create_sdp())))
    a.set_remote_sdp(@sdp.parse(@sdp.encode(b.create_sdp())))

    let stun_req = a.build_ice_check(b"txid-12bytes", nominate=true).unwrap()
    let (b_rep, _) = b.receive(stun_req, addr_a)
    let _ = a.receive(b_rep[0], addr_b)

    let key = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
    let salt = b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad"
    a.set_srtp_keys(@moontls_srtp.Aes128CmSha1Tag80, key, salt, key, salt)
    b.set_srtp_keys(@moontls_srtp.Aes128CmSha1Tag80, key, salt, key, salt)

    let init = a.initiate_sctp()
    let (s1, _) = b.receive_sctp(init)
    let (s2, _) = a.receive_sctp(s1[0])
    let (s3, _) = b.receive_sctp(s2[0])
    let _ = a.receive_sctp(s3[0])

    let (dc_a, open_pkt) = a.open_channel("echo")
    let (acks, _) = b.receive_sctp(open_pkt)
    let _ = a.receive_sctp(acks[0])

    let msg_pkt = a.send_text(dc_a.id, "hello moonrtc")
    let (_, evs) = b.receive_sctp(msg_pkt)
    println("Peer B received: " + evs[0].text.unwrap_or(""))
  } catch {
    e => println("error: " + e.to_string())
  }
}
