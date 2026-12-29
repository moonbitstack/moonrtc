///|
/// An open DataChannel as tracked by the `Manager`.
#derive(Eq, Debug)
pub(all) struct DataChannel {
  /// SCTP stream identifier carrying the channel.
  id : Int32
  /// Channel label announced in DCEP.
  label : String
  /// Subprotocol announced in DCEP.
  protocol : String
  /// Reliability and ordering mode.
  channel_type : ChannelType
  /// True when the channel was pre-negotiated out-of-band (`negotiated=true`).
  negotiated : Bool
  /// True once the peer acknowledged the channel and traffic may flow.
  mut open : Bool
  /// Bytes queued above the transport not yet drained.
  mut buffered_amount : Int32
  /// Threshold below which `is_low_watermark` returns true.
  mut buffered_amount_low_threshold : Int32
}

///|
/// An inbound DataChannel message or state change.
#derive(Eq, Debug)
pub(all) struct ChannelEvent {
  /// Stream identifier the event belongs to.
  channel_id : Int32
  /// UTF-8 text when the message carried `ppid_string`.
  text : String?
  /// Raw bytes when the message carried `ppid_binary`.
  binary : Bytes?
}

///|
/// State machine for DataChannels carried by one SCTP association.
pub struct Manager {
  assoc : @sctp.Association
  channels : Map[Int32, DataChannel]
  mut next_stream_id : Int32
}

///|
/// Wrap an SCTP association. `is_dtls_client` selects the even stream ids a
/// DTLS client owns; the server side takes odd ids.
pub fn Manager::new(
  assoc : @sctp.Association,
  is_dtls_client : Bool,
) -> Manager {
  {
    assoc,
    channels: Map([]),
    next_stream_id: if is_dtls_client {
      0
    } else {
      1
    },
  }
}

///|
/// Open a new in-band DCEP DataChannel and return `(channel, sctp_packet)`.
pub fn Manager::open_channel(
  self : Manager,
  label : String,
  protocol~ : String = "",
  channel_type~ : ChannelType = Reliable,
) -> (DataChannel, Bytes) {
  let id = self.next_stream_id
  self.next_stream_id += 2
  let dc : DataChannel = {
    id,
    label,
    protocol,
    channel_type,
    negotiated: false,
    open: false,
    buffered_amount: 0,
    buffered_amount_low_threshold: 0,
  }
  self.channels[id] = dc
  let msg : OpenMessage = {
    channel_type,
    priority: 0,
    reliability_param: 0U,
    label,
    protocol,
  }
  (dc, self.assoc.send(id, ppid_dcep, msg.encode()))
}

///|
/// Register an out-of-band pre-negotiated DataChannel (`negotiated=true`) on
/// a fixed `stream_id` without sending DCEP OPEN.
pub fn Manager::open_negotiated(
  self : Manager,
  id : Int32,
  label : String,
  protocol~ : String = "",
  channel_type~ : ChannelType = Reliable,
) -> DataChannel {
  let dc : DataChannel = {
    id,
    label,
    protocol,
    channel_type,
    negotiated: true,
    open: true,
    buffered_amount: 0,
    buffered_amount_low_threshold: 0,
  }
  self.channels[id] = dc
  dc
}

///|
/// Close a DataChannel and emit an RFC 6525 SCTP `RE-CONFIG` stream reset packet.
pub fn Manager::close_channel(self : Manager, channel_id : Int32) -> Bytes {
  match self.channels.get(channel_id) {
    Some(dc) => {
      dc.open = false
      dc.buffered_amount = 0
    }
    None => ()
  }
  self.assoc.send_reconfig([channel_id])
}

///|
/// Acknowledge drained outbound bytes for backpressure tracking and return
/// true when `buffered_amount <= buffered_amount_low_threshold`.
pub fn Manager::on_drained(
  self : Manager,
  channel_id : Int32,
  bytes : Int32,
) -> Bool {
  match self.channels.get(channel_id) {
    Some(dc) => {
      let next = dc.buffered_amount - bytes
      dc.buffered_amount = if next > 0 { next } else { 0 }
      dc.buffered_amount <= dc.buffered_amount_low_threshold
    }
    None => true
  }
}

///|
/// Encode `text` as a UTF-8 DataChannel message on `channel_id` and return
/// the SCTP packet to transmit. Unordered channels set the unordered flag.
pub fn Manager::send_text(
  self : Manager,
  channel_id : Int32,
  text : String,
) -> Bytes {
  let payload = @utf8.encode(text)
  let unordered = match self.channels.get(channel_id) {
    Some(dc) => {
      dc.buffered_amount += payload.length()
      dc.channel_type == ReliableUnordered ||
      dc.channel_type == PartialReliableRexmitUnordered ||
      dc.channel_type == PartialReliableTimedUnordered
    }
    None => false
  }
  self.assoc.send(channel_id, ppid_string, payload, unordered~)
}

///|
/// Send raw bytes as a binary DataChannel message on `channel_id`.
pub fn Manager::send_binary(
  self : Manager,
  channel_id : Int32,
  data : Bytes,
) -> Bytes {
  match self.channels.get(channel_id) {
    Some(dc) => dc.buffered_amount += data.length()
    None => ()
  }
  self.assoc.send(channel_id, ppid_binary, data)
}

///|
/// Process incoming SCTP data frames drained from `assoc`, returning
/// `(outbound_sctp_packets, received_channel_events)`.
pub fn Manager::poll_events(
  self : Manager,
) -> (Array[Bytes], Array[ChannelEvent]) {
  let out_pkts : Array[Bytes] = []
  let events : Array[ChannelEvent] = []
  for item in self.assoc.drain_received() {
    if item.ppid == ppid_dcep {
      if is_ack(item.payload) {
        match self.channels.get(item.stream_id) {
          Some(dc) => dc.open = true
          None => ()
        }
      } else {
        match OpenMessage::decode(item.payload) {
          Some(open_msg) => {
            self.channels[item.stream_id] = {
              id: item.stream_id,
              label: open_msg.label,
              protocol: open_msg.protocol,
              channel_type: open_msg.channel_type,
              negotiated: false,
              open: true,
              buffered_amount: 0,
              buffered_amount_low_threshold: 0,
            }
            out_pkts.push(
              self.assoc.send(item.stream_id, ppid_dcep, encode_ack()),
            )
          }
          None => ()
        }
      }
    } else if item.ppid == ppid_string {
      events.push({
        channel_id: item.stream_id,
        text: Some(@utf8.decode_lossy(item.payload)),
        binary: None,
      })
    } else if item.ppid == ppid_binary {
      events.push({
        channel_id: item.stream_id,
        text: None,
        binary: Some(item.payload),
      })
    }
  }
  (out_pkts, events)
}
