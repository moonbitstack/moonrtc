///|
/// Error raised while depayloading RTP media fragments.
#derive(Eq, Debug)
pub(all) suberror CodecError {
  /// Fragment ended prematurely.
  Truncated
  /// Payload header format does not match the codec specification.
  InvalidPayload
}

///|
pub impl Show for CodecError with fn output(self, logger) {
  match self {
    Truncated => logger.write_string("Truncated")
    InvalidPayload => logger.write_string("InvalidPayload")
  }
}

///|
pub impl @moonward.ErrorClassified for CodecError with fn error_class(self) {
  match self {
    Truncated | InvalidPayload => @moonward.Refused
  }
}

///|
/// Open RTP payloader contract so custom codecs or sensor frames can mount
/// directly onto moonrtc's RTP pipeline.
pub(open) trait Payloader {
  /// Split an encoded frame into MTU-bounded RTP payloads.
  fn payload(Self, BytesView, Int32) -> Array[Bytes]
}

///|
/// Open RTP depayloader contract paired with `Payloader`.
pub(open) trait Depayloader {
  /// Feed one RTP payload and return the reassembled frame once complete.
  fn depayload(Self, BytesView) -> Bytes? raise CodecError
}
