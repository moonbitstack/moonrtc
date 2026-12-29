///|
/// RFC 7587 Opus TOC metadata parsed from the leading byte of an Opus packet.
#derive(Eq, Debug)
pub(all) struct OpusToc {
  /// Configuration index (`0..31`).
  config : Int32
  /// Stereo flag (`true` for stereo, `false` for mono).
  stereo : Bool
  /// Frame count code (`0..3`).
  frame_code : Int32
}

///|
/// Parse the RFC 6716 / RFC 7587 TOC byte of an Opus packet.
pub fn parse_opus_toc(packet : BytesView) -> OpusToc raise CodecError {
  if packet.length() == 0 {
    raise Truncated
  }
  let b = packet[0].to_int()
  { config: (b >> 3) & 0x1f, stereo: (b & 0x04) != 0, frame_code: b & 0x03, }
}

///|
/// Return true when an Opus payload is a DTX comfort-noise / empty frame (`<= 2` bytes).
pub fn is_opus_dtx(packet : BytesView) -> Bool {
  packet.length() <= 2
}

///|
/// RFC 7587 Opus pass-through RTP payloader.
pub struct OpusPayloader(Unit)

///|
/// Create a new Opus payloader.
pub fn OpusPayloader::new() -> OpusPayloader {
  OpusPayloader(())
}

///|
/// Wrap a single Opus frame as one RTP payload.
pub fn OpusPayloader::payload(
  _self : OpusPayloader,
  frame : BytesView,
  _mtu : Int32,
) -> Array[Bytes] {
  if frame.length() == 0 {
    []
  } else {
    [frame.to_owned()]
  }
}

///|
pub impl Payloader for OpusPayloader with fn payload(self, frame, mtu) {
  self.payload(frame, mtu)
}

///|
/// RFC 7587 Opus pass-through RTP depayloader.
pub struct OpusDepayloader(Unit)

///|
/// Create a new Opus depayloader.
pub fn OpusDepayloader::new() -> OpusDepayloader {
  OpusDepayloader(())
}

///|
/// Return the Opus frame bytes verbatim.
pub fn OpusDepayloader::depayload(
  _self : OpusDepayloader,
  pkt : BytesView,
) -> Bytes? raise CodecError {
  if pkt.length() == 0 {
    raise Truncated
  }
  Some(pkt.to_owned())
}

///|
pub impl Depayloader for OpusDepayloader with fn depayload(self, pkt) {
  self.depayload(pkt)
}

///|
/// G.711 PCMU/PCMA pass-through payloader (RFC 3551).
pub struct G711Payloader(Unit)

///|
/// Create a new G.711 payloader.
pub fn G711Payloader::new() -> G711Payloader {
  G711Payloader(())
}

///|
/// Packetize G.711 samples into MTU-bounded chunks.
pub fn G711Payloader::payload(
  _self : G711Payloader,
  samples : BytesView,
  mtu : Int32,
) -> Array[Bytes] {
  if samples.length() == 0 || mtu <= 0 {
    return []
  }
  let out : Array[Bytes] = []
  let mut off = 0
  while off < samples.length() {
    let stop = if off + mtu < samples.length() {
      off + mtu
    } else {
      samples.length()
    }
    out.push(samples[off:stop].to_owned())
    off = stop
  }
  out
}

///|
pub impl Payloader for G711Payloader with fn payload(self, samples, mtu) {
  self.payload(samples, mtu)
}
