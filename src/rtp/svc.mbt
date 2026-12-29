///|
/// Decode Target Indication (DTI) for one SVC decode target.
#derive(Eq, Debug)
pub(all) enum DecodeTargetIndication {
  /// Not present in this decode target (`0`).
  NotPresent
  /// Discardable frame (`1`).
  Discardable
  /// Switch point frame (`2`).
  Switch
  /// Required frame (`3`).
  Required
}

///|
/// Compact representation of the AOMedia WebRTC `DependencyDescriptor` RTP
/// header extension carrying SVC spatial/temporal layer metadata.
#derive(Eq, Debug)
pub(all) struct DependencyDescriptor {
  /// True on the first packet of a frame.
  start_of_frame : Bool
  /// True on the last packet of a frame.
  end_of_frame : Bool
  /// Frame dependency template id (`0..63`).
  template_id : Int32
  /// 16-bit frame number.
  frame_number : Int32
  /// Spatial layer index (`0..3`).
  spatial_id : Int32
  /// Temporal layer index (`0..3`).
  temporal_id : Int32
  /// Reference frame deltas relative to `frame_number`.
  ref_deltas : Array[Int32]
}

///|
/// Encode a `DependencyDescriptor` into compact bytes suitable for an RFC 8285
/// RTP header extension entry.
pub fn DependencyDescriptor::encode(self : DependencyDescriptor) -> Bytes {
  let out : Array[Byte] = []
  let b0 = (if self.start_of_frame { 0x80 } else { 0 }) |
    (if self.end_of_frame { 0x40 } else { 0 }) |
    (self.template_id & 0x3f)
  out.push(b0.to_byte())
  put_u16(out, self.frame_number & 0xffff)
  let layer = ((self.spatial_id & 0x03) << 6) |
    ((self.temporal_id & 0x03) << 4) |
    (self.ref_deltas.length() & 0x0f)
  out.push(layer.to_byte())
  for d in self.ref_deltas {
    out.push((d & 0xff).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// Decode a `DependencyDescriptor` extension payload.
pub fn DependencyDescriptor::decode(
  raw : BytesView,
) -> DependencyDescriptor raise RtpError {
  if raw.length() < 4 {
    raise Truncated
  }
  let b0 = raw[0].to_int()
  let start_of_frame = (b0 & 0x80) != 0
  let end_of_frame = (b0 & 0x40) != 0
  let template_id = b0 & 0x3f
  let frame_number = get_u16(raw, 1)
  let layer = raw[3].to_int()
  let spatial_id = (layer >> 6) & 0x03
  let temporal_id = (layer >> 4) & 0x03
  let nrefs = layer & 0x0f
  if raw.length() < 4 + nrefs {
    raise Truncated
  }
  let ref_deltas : Array[Int32] = []
  for i = 0; i < nrefs; i = i + 1 {
    ref_deltas.push(raw[4 + i].to_int())
  }
  {
    start_of_frame,
    end_of_frame,
    template_id,
    frame_number,
    spatial_id,
    temporal_id,
    ref_deltas,
  }
}

///|
/// Return true when a frame at `(spatial_id, temporal_id)` should be forwarded
/// for a subscriber requesting `(max_spatial, max_temporal)`.
pub fn DependencyDescriptor::should_forward(
  self : DependencyDescriptor,
  max_spatial : Int32,
  max_temporal : Int32,
) -> Bool {
  self.spatial_id <= max_spatial && self.temporal_id <= max_temporal
}

///|
/// Verify that every referenced frame number implied by `ref_deltas` exists in
/// `available_frames` (no dangling reference chain after dropping higher layers).
pub fn DependencyDescriptor::refs_satisfied(
  self : DependencyDescriptor,
  available_frames : Array[Int32],
) -> Bool {
  for d in self.ref_deltas {
    let target = (self.frame_number - d) & 0xffff
    let mut found = false
    for f in available_frames {
      if (f & 0xffff) == target {
        found = true
        break
      }
    }
    if !found {
      return false
    }
  }
  true
}

///|
/// Parse an RFC 8851 RID or Repaired-RID extension entry payload as UTF-8 ASCII.
pub fn decode_rid_ext(raw : BytesView) -> String {
  let sb = StringBuilder()
  for b in raw {
    sb.write_char(b.to_int().unsafe_to_char())
  }
  sb.to_string()
}
