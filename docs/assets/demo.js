/* Live workbench: runs the compiled moonrtc engine (../engine/moonrtc.js)
   against the inputs typed on the page and renders the real results. */

const PALETTE_SIZE = 8;

const dom = {
  tabs: Array.from(document.querySelectorAll("[data-lab-tab]")),
  panels: Array.from(document.querySelectorAll("[data-lab-panel]")),
  links: Array.from(document.querySelectorAll("[data-lab-link]"))
};

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  node.replaceChildren();
  return node;
}

function val(selector) {
  const node = document.querySelector(selector);
  return node ? String(node.value || "") : "";
}

function checked(selector) {
  const node = document.querySelector(selector);
  return !!(node && node.checked);
}

function status(name, text, kind) {
  const node = document.querySelector('[data-status="' + name + '"]');
  if (!node) return;
  node.textContent = text;
  node.classList.toggle("is-ok", kind === "ok");
  node.classList.toggle("is-error", kind === "error");
}

function msSince(start) {
  return Math.max(1, Math.round(performance.now() - start));
}

function refreshScrollbar() {
  window.dispatchEvent(new Event("resize"));
}

function emptyNote(text) {
  return el("p", "empty-note", text);
}

function copyBtn(getText) {
  const button = el("button", "copy-btn", "Copy");
  button.type = "button";
  button.setAttribute("data-copy", "");
  button.setAttribute("data-label", "Copy");
  button.addEventListener("click", function () {
    const text = getText();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(function () {});
    }
    button.textContent = "Copied";
    button.classList.add("is-done");
    window.setTimeout(function () {
      button.textContent = "Copy";
      button.classList.remove("is-done");
    }, 1300);
  });
  return button;
}

function plate(title, meta, children) {
  const wrap = el("section", "plate");
  const head = el("div", "plate-head");
  head.append(el("h4", null, title));
  if (meta) head.append(el("span", "plate-meta", meta));
  const body = el("div", "plate-body");
  (children || []).forEach(function (child) {
    if (child) body.append(child);
  });
  wrap.append(head, body);
  return wrap;
}

function kv(pairs) {
  const grid = el("dl", "kv");
  pairs.forEach(function (pair) {
    if (!pair) return;
    const item = el("div");
    item.append(el("dt", null, pair[0]), el("dd", null, pair[1]));
    grid.append(item);
  });
  return grid;
}

function chip(text, kind) {
  return el("span", "state-chip" + (kind ? " " + kind : ""), text);
}

function verdict(text, kind) {
  return el("span", "verdict" + (kind ? " " + kind : ""), text);
}

function table(headers, rows) {
  const tableNode = el("table", "data-table");
  const thead = el("thead");
  const headRow = el("tr");
  headers.forEach(function (header) {
    headRow.append(el("th", null, header));
  });
  thead.append(headRow);
  const tbody = el("tbody");
  rows.forEach(function (row) {
    const tr = el("tr");
    row.forEach(function (entry) {
      const cellNode = el("td");
      if (entry && typeof entry === "object") {
        cellNode.textContent = entry.text;
        if (entry.cls) cellNode.className = entry.cls;
      } else {
        cellNode.textContent = entry === undefined || entry === null ? "" : String(entry);
      }
      tr.append(cellNode);
    });
    tbody.append(tr);
  });
  tableNode.append(thead, tbody);
  const wrap = el("div", "table-scroll");
  wrap.append(tableNode);
  return wrap;
}

function shortValue(text, max) {
  const limit = max || 34;
  const string = String(text || "");
  return string.length > limit ? string.slice(0, limit) + "…" : string;
}

function hexView(hex, fields) {
  const container = el("div", "hexview");
  const pairs = String(hex || "").match(/[0-9a-fA-F]{2}/g) || [];
  const owners = new Array(pairs.length).fill(-1);
  (fields || []).forEach(function (field, index) {
    for (let i = field.offset; i < field.offset + field.length && i < pairs.length; i += 1) {
      owners[i] = index;
    }
  });
  for (let start = 0; start < pairs.length; start += 8) {
    const line = el("div", "hex-line");
    line.append(el("span", "hex-offset", start.toString(16).padStart(4, "0")));
    const bytes = el("span", "hex-bytes");
    for (let i = start; i < Math.min(start + 8, pairs.length); i += 1) {
      const fieldIndex = owners[i];
      const byte = el("span", "hex-byte" + (fieldIndex < 0 ? " is-plain" : ""), pairs[i].toLowerCase());
      if (fieldIndex >= 0) {
        const field = fields[fieldIndex];
        byte.style.setProperty("--fc", "var(--f" + (fieldIndex % PALETTE_SIZE) + ")");
        byte.title = field.label + " · " + field.detail;
      }
      bytes.append(byte);
    }
    line.append(bytes);
    container.append(line);
  }
  return container;
}

function fieldLegend(fields) {
  const list = el("ul", "field-legend");
  (fields || []).forEach(function (field, index) {
    const item = el("li");
    const swatch = el("span", "swatch");
    swatch.style.setProperty("--fc", "var(--f" + (index % PALETTE_SIZE) + ")");
    const label = el("div");
    label.append(el("span", "legend-label", field.label));
    if (field.detail) label.append(el("span", "legend-detail", field.detail));
    const value = el("span", "legend-value", shortValue(field.value, 40));
    value.title = field.value;
    item.append(swatch, label, value);
    list.append(item);
  });
  return list;
}

/* ------------------------------------------------------------------ */
/* Lab 1: SDP offer / answer                                          */
/* ------------------------------------------------------------------ */

function sdpPanel(role, part, state) {
  const summary = part.summary;
  const media = (summary.media && summary.media[0]) || {};
  const candidate = (media.candidates && media.candidates[0]) || {};
  const panel = el("div", "sdp-panel");
  const head = el("div", "sdp-panel-head");
  head.append(el("span", "sdp-role", role), copyBtn(function () { return part.text; }));
  const pre = el("pre");
  pre.textContent = part.text.replace(/\r\n/g, "\n");
  const facts = kv([
    ["setup", String(media.setup || "—")],
    ["bundle", (summary.bundle || []).join(", ") + " · mid " + (media.mid || "—")],
    ["media", (media.kind || "—") + " · " + (media.proto || "—") + " · sctp-port " + (media.sctp_port || "—")],
    ["candidate", (candidate.address || "—") + ":" + (candidate.port || "—") + " · " + (candidate.type || "—") + " · priority " + (candidate.priority || "—")],
    ["ice", (summary.ice ? summary.ice.ufrag : "—") + " / " + (summary.ice ? summary.ice.pwd : "—")],
    ["fingerprint", (summary.fingerprint ? summary.fingerprint.alg + " " + summary.fingerprint.hash : "—")],
    ["peer state", state]
  ]);
  panel.append(head, pre, facts);
  return panel;
}

function renderSdp(out, data) {
  clear(out);
  if (!data.ok) {
    out.append(emptyNote(data.error || "Negotiation failed."));
    refreshScrollbar();
    return;
  }
  const stack = el("div", "stack-2");
  stack.append(
    sdpPanel("Offer · Offerer", data.offer, data.states.offerer),
    sdpPanel("Answer · Answerer", data.answer, data.states.answerer)
  );
  out.append(stack);

  const offerLines = data.offer.text.split("\r\n").filter(Boolean).length;
  const answerLines = data.answer.text.split("\r\n").filter(Boolean).length;
  const transcript = table(
    ["Step", "Engine call", "Observed result"],
    [
      ["1 · Offer", "Peer::new(Offerer) → create_sdp()", "v=0 · BUNDLE " + data.offer.summary.bundle.join(" ") + " · setup " + data.offer.summary.media[0].setup],
      ["2 · Serialize", "@sdp.encode(offer)", offerLines + " lines · " + data.offer.text.length + " characters"],
      ["3 · Apply offer", "bob.set_remote_sdp(@sdp.parse(offer))", "state " + data.states.answerer + " · " + data.answer.summary.media[0].candidates.length + " candidate parsed"],
      ["4 · Answer", "bob.create_sdp() → @sdp.encode", answerLines + " lines · setup " + data.answer.summary.media[0].setup],
      ["5 · Apply answer", "alice.set_remote_sdp(@sdp.parse(answer))", "state " + data.states.offerer]
    ]
  );
  const band = el("div", "verdict-row");
  band.append(
    verdict("offer setup " + data.offer.summary.media[0].setup, "ok"),
    verdict("answer setup " + data.answer.summary.media[0].setup, "ok"),
    verdict("peers " + data.states.offerer + " / " + data.states.answerer, "ok")
  );
  out.append(
    plate("Negotiation transcript", "accepted SDP offer → answer", [transcript, band])
  );
  refreshScrollbar();
}

function runSdp() {
  if (!engine) return;
  const start = performance.now();
  let data;
  try {
    data = JSON.parse(engine.sdp_negotiate(
      val("#sdp-offer-ufrag"),
      val("#sdp-offer-pwd"),
      val("#sdp-offer-addr"),
      val("#sdp-answer-ufrag"),
      val("#sdp-answer-pwd"),
      val("#sdp-answer-addr")
    ));
  } catch (error) {
    data = { ok: false, error: "Engine call failed: " + error.message };
  }
  status("sdp", data.ok ? "engine replied in " + msSince(start) + " ms" : (data.error || "failed"), data.ok ? "ok" : "error");
  renderSdp(document.querySelector('[data-out="sdp"]'), data);
}

/* ------------------------------------------------------------------ */
/* Lab 2: STUN / ICE                                                  */
/* ------------------------------------------------------------------ */

function stunPlate(title, message) {
  const body = [];
  const band = el("div", "verdict-row");
  band.append(
    verdict("MESSAGE-INTEGRITY " + (message.integrity_ok ? "verified" : "failed"), message.integrity_ok ? "ok" : "bad"),
    verdict("FINGERPRINT " + (message.fingerprint_ok ? "verified" : "failed"), message.fingerprint_ok ? "ok" : "bad")
  );
  const hex = el("code", "hex-inline", message.hex);
  const attrs = table(
    ["Attribute", "Value", "Detail"],
    message.attrs.map(function (attr) {
      return [{ text: attr.name, cls: "mono nowrap" }, { text: shortValue(attr.value, 44), cls: "mono" }, attr.detail || ""];
    })
  );
  body.push(band, hex, attrs);
  return plate(title, message.class + " · " + message.method + " · tx " + message.tx_id, body);
}

const ICE_TRACK = ["New", "Checking", "Connected", "Completed"];

function stateTrack(current, failed) {
  const track = el("div", "state-track");
  const currentIndex = ICE_TRACK.indexOf(current);
  ICE_TRACK.forEach(function (name, index) {
    const classes = ["state-node"];
    if (currentIndex >= 0 && index < currentIndex) classes.push("is-reached");
    if (name === current) classes.push("is-current");
    track.append(el("div", classes.join(" "), name));
  });
  if (failed) track.append(el("div", "state-node is-failed", "Failed"));
  return track;
}

function pairLabel(selected) {
  if (!selected) return "no selected pair";
  return selected.local + " → " + selected.remote + " · priority " + selected.priority;
}

function renderIce(out, data) {
  clear(out);
  if (!data.ok) {
    out.append(emptyNote(data.error || "Connectivity check failed."));
    refreshScrollbar();
    return;
  }
  const stunPanels = el("div", "stack-2");
  stunPanels.append(stunPlate("STUN Binding Request", data.request), stunPlate("STUN Binding Response", data.response));

  const states = data.states;
  const ladder = el("div", "state-ladder");
  const offererLabel = el("div", "track-label");
  offererLabel.append(el("strong", null, "Offerer · controlling · peer " + states.offerer_peer));
  const offererTrack = stateTrack(states.offerer_ice, states.offerer_ice === "Failed");
  const answererLabel = el("div", "track-label");
  answererLabel.append(el("strong", null, "Answerer · controlled · peer " + states.answerer_peer));
  const answererTrack = stateTrack(states.answerer_ice, states.answerer_ice === "Failed");
  ladder.append(
    offererLabel, offererTrack,
    el("div", "track-label", "selected pair · " + pairLabel(states.offerer_selected)),
    answererLabel, answererTrack,
    el("div", "track-label", "selected pair · " + pairLabel(states.answerer_selected))
  );

  const band = el("div", "verdict-row");
  band.append(
    verdict("USE-CANDIDATE " + (data.nominate ? "present" : "omitted"), data.nominate ? "ok" : ""),
    verdict("offerer ICE " + states.offerer_ice, states.offerer_ice === "Completed" ? "ok" : ""),
    verdict("answerer ICE " + states.answerer_ice, states.answerer_ice === "Completed" ? "ok" : "")
  );

  const pairs = table(
    ["Side", "Local", "Remote", "Priority", "Pair state", "Nominated", "Selected"],
    data.pairs.map(function (pair) {
      const selected = (pair.side === "offerer" ? states.offerer_selected : states.answerer_selected);
      const isSelected = !!(selected && selected.local === pair.local && selected.remote === pair.remote);
      return [
        pair.side,
        { text: pair.local, cls: "mono" },
        { text: pair.remote, cls: "mono" },
        { text: pair.priority, cls: "mono" },
        pair.state,
        pair.nominated ? "yes" : "no",
        isSelected ? "yes" : "—"
      ];
    })
  );

  out.append(
    stunPanels,
    plate("ICE state machine", "states read from ice.Agent after the exchange", [ladder, band]),
    plate("Candidate pairs", "priority follows RFC 8445 §6.1.2.3", [pairs])
  );
  refreshScrollbar();
}

function runIce() {
  if (!engine) return;
  const start = performance.now();
  let data;
  try {
    data = JSON.parse(engine.ice_punch(
      val("#ice-ufrag-a"),
      val("#ice-pwd-a"),
      val("#ice-ufrag-b"),
      val("#ice-pwd-b"),
      val("#ice-addr-a"),
      val("#ice-addr-b"),
      checked("#ice-nominate") ? "true" : "false"
    ));
  } catch (error) {
    data = { ok: false, error: "Engine call failed: " + error.message };
  }
  status("ice", data.ok ? "engine replied in " + msSince(start) + " ms" : (data.error || "failed"), data.ok ? "ok" : "error");
  renderIce(document.querySelector('[data-out="ice"]'), data);
}

/* ------------------------------------------------------------------ */
/* Lab 3: RTP / SRTP packets                                          */
/* ------------------------------------------------------------------ */

function renderPacket(out, rtp, srtp) {
  clear(out);
  if (!rtp.ok) {
    out.append(emptyNote(rtp.error || "RTP encoding failed."));
    refreshScrollbar();
    return;
  }
  const rtpBody = [hexView(rtp.packet.hex, rtp.packet.fields), fieldLegend(rtp.packet.fields)];
  const rtpFacts = kv([
    ["wire length", rtp.packet.byte_length + " bytes (12-byte fixed header + " + (rtp.packet.byte_length - 12) + " payload)"],
    ["marker / payload type", (rtp.decoded.marker ? "1" : "0") + " / " + rtp.decoded.payload_type],
    ["sequence", String(rtp.decoded.seq)],
    ["timestamp", String(rtp.decoded.timestamp)],
    ["ssrc", "0x" + rtp.decoded.ssrc.toString(16).padStart(8, "0")],
    ["payload", rtp.decoded.payload_text + " · " + rtp.decoded.payload_hex]
  ]);
  const band = el("div", "verdict-row");
  band.append(
    verdict("decode matches input " + (rtp.decoded.matches_input ? "yes" : "no"), rtp.decoded.matches_input ? "ok" : "bad"),
    verdict("header + payload = " + rtp.packet.byte_length + " bytes", "ok")
  );
  rtpBody.push(rtpFacts, band);
  out.append(plate("RTP packet · field anatomy", rtp.packet.byte_length + " bytes", rtpBody));

  if (!srtp.ok) {
    out.append(plate("SRTP protection", srtp.error || "failed", [emptyNote(srtp.error || "SRTP failed.")]));
  } else {
    const srtpBody = [
      hexView(srtp.protected.hex, srtp.protected.fields),
      fieldLegend(srtp.protected.fields)
    ];
    const keys = table(
      ["Derived material", "Length", "Hex"],
      [
        ["cipher key", srtp.keys.cipher_key.length / 2 + " bytes", { text: srtp.keys.cipher_key, cls: "mono" }],
        ["auth key", srtp.keys.auth_key.length / 2 + " bytes", { text: srtp.keys.auth_key || "—", cls: "mono" }],
        ["cipher salt", srtp.keys.cipher_salt.length / 2 + " bytes", { text: srtp.keys.cipher_salt, cls: "mono" }]
      ]
    );
    const srtpBand = el("div", "verdict-row");
    srtpBand.append(
      verdict("round-trip matches plain: " + (srtp.roundtrip.matches_plain ? "yes" : "no"), srtp.roundtrip.matches_plain ? "ok" : "bad"),
      verdict("tampered tag " + (srtp.tamper.rejected ? "rejected" : "accepted") + (srtp.tamper.error ? " · " + srtp.tamper.error : ""), srtp.tamper.rejected ? "ok" : "bad"),
      verdict("SRTCP round-trip: " + (srtp.srtcp.roundtrip ? "ok" : "no"), srtp.srtcp.roundtrip ? "ok" : "bad")
    );
    const srtcp = el("code", "hex-inline", srtp.srtcp.protected_hex);
    srtpBody.push(
      keys,
      srtpBand,
      el("p", "legend-detail", "SRTCP protected packet (" + srtp.srtcp.plain_hex.length / 2 + " → " + srtp.srtcp.protected_hex.length / 2 + " bytes)"),
      srtcp
    );
    out.append(
      plate(
        "SRTP protection",
        srtp.profile + " · " + srtp.protected.byte_length + " bytes · tag " + srtp.protected.tag_length + " bytes",
        srtpBody
      )
    );
  }

  const rtcpRows = [
    ["Sender Report (200)", rtp.rtcp.sender_report.hex, rtp.rtcp.sender_report.fields.length, rtp.rtcp.sender_report.roundtrip ? "matches input" : "mismatch"],
    ["PLI (206 / FMT 1)", rtp.rtcp.pli.hex, rtp.rtcp.pli.fields.length, rtp.rtcp.pli.roundtrip ? "matches input" : "mismatch"],
    ["NACK (205 / FMT 1)", rtp.rtcp.nack.hex, rtp.rtcp.nack.fields.length, rtp.rtcp.nack.roundtrip ? "matches input" : "mismatch"]
  ].map(function (row) {
    return [{ text: row[0], cls: "mono" }, { text: row[1], cls: "mono" }, row[2], row[3]];
  });
  out.append(
    plate("RTCP control packets", "encoded then decoded back through RtcpPacket::decode", [
      table(["Packet", "Wire bytes", "Annotated fields", "Decode check"], rtcpRows)
    ])
  );

  out.append(
    plate("Sequence number wrap · SeqTracker", "48-bit index = (ROC << 16) | seq", [
      table(
        ["Sequence number", "Rollover counter", "Index"],
        rtp.seq_walk.map(function (item) {
          const index = BigInt(item.index);
          return [String(item.seq), String(index >> 16n), { text: item.index, cls: "mono" }];
        })
      )
    ])
  );
  refreshScrollbar();
}

function runPacket() {
  if (!engine) return;
  const start = performance.now();
  const pt = val("#pk-pt");
  const seq = val("#pk-seq");
  const ssrc = val("#pk-ssrc");
  const payload = val("#pk-payload");
  const marker = checked("#pk-marker") ? "true" : "false";
  let rtp;
  let srtp;
  try {
    rtp = JSON.parse(engine.rtp_lab(pt, seq, "96000", ssrc, marker, payload));
    srtp = JSON.parse(engine.srtp_lab(val("#pk-profile"), val("#pk-key"), val("#pk-salt"), pt, seq, ssrc, payload));
  } catch (error) {
    rtp = { ok: false, error: "Engine call failed: " + error.message };
    srtp = { ok: false, error: "Engine call failed: " + error.message };
  }
  const good = rtp.ok && srtp.ok;
  status(
    "packet",
    good ? "engine replied in " + msSince(start) + " ms" : (rtp.error || srtp.error || "failed"),
    good ? "ok" : "error"
  );
  renderPacket(document.querySelector('[data-out="packet"]'), rtp, srtp);
}

/* ------------------------------------------------------------------ */
/* Lab 4: SCTP / DataChannel                                          */
/* ------------------------------------------------------------------ */

function fieldDetails(packet) {
  const details = el("details");
  details.append(el("summary", null, "Field breakdown · " + packet.fields.length + " fields · " + packet.chunks.join(", ")));
  const rows = packet.fields.map(function (field) {
    return [
      field.label,
      "0x" + field.offset.toString(16) + " · " + field.length + " B",
      { text: shortValue(field.value, 40), cls: "mono" },
      field.detail || ""
    ];
  });
  details.append(table(["Field", "Offset", "Value", "Detail"], rows));
  return details;
}

function renderData(out, data) {
  clear(out);
  if (!data.ok) {
    out.append(emptyNote(data.error || "Handshake failed."));
    refreshScrollbar();
    return;
  }
  const timeline = el("ol", "timeline");
  data.handshake.forEach(function (step, index) {
    const item = el("li", "tl-step");
    const head = el("div", "tl-head");
    head.append(el("span", "tl-step-name", step.step), el("span", "tl-direction", step.direction), chip(step.packet.byte_length + " bytes"));
    item.append(head, el("p", "tl-note", step.note), el("code", "hex-inline", step.packet.hex));
    const details = fieldDetails(step.packet);
    if (index === 0) details.open = true;
    item.append(details);
    timeline.append(item);
  });
  const stateBand = el("div", "verdict-row");
  stateBand.append(
    verdict("offerer " + data.states.offerer, "ok"),
    verdict("answerer " + data.states.answerer, "ok"),
    verdict("handshake packets " + data.handshake.length, "ok")
  );
  out.append(plate("SCTP four-way handshake", "INIT → INIT ACK → COOKIE ECHO → COOKIE ACK", [timeline, stateBand]));

  const channel = data.channel;
  const dcep = channel.dcep;
  const channelBody = [];
  if (dcep) {
    channelBody.push(hexView(channel.open_packet.hex, dcep.fields), fieldLegend(dcep.fields));
    channelBody.push(kv([
      ["stream id", String(channel.id)],
      ["channel type", dcep.channel_type],
      ["priority", String(dcep.priority)],
      ["reliability parameter", String(dcep.reliability_param)],
      ["label", dcep.label],
      ["protocol", dcep.protocol || "(empty)"],
      ["DCEP ACK payload", channel.ack_hex || "—"],
      ["channel open", String(channel.open)]
    ]));
  } else {
    channelBody.push(emptyNote("No DCEP OPEN message could be decoded."));
  }
  const channelBand = el("div", "verdict-row");
  channelBand.append(
    verdict("DCEP OPEN decoded", dcep ? "ok" : "bad"),
    verdict("acknowledged: " + (channel.open ? "yes" : "no"), channel.open ? "ok" : "bad")
  );
  channelBody.push(channelBand);
  out.append(plate("DataChannel open · DCEP", "SCTP DATA · PPID 50 · stream " + channel.id, channelBody));

  const message = data.message;
  const received = el("div", "received-box");
  received.append(
    "Answerer received ",
    el("strong", null, "\"" + message.received.text + "\""),
    " on stream " + message.received.channel_id
  );
  const messageBand = el("div", "verdict-row");
  messageBand.append(
    verdict("message matches input: " + (message.received.matches ? "yes" : "no"), message.received.matches ? "ok" : "bad"),
    verdict("PPID " + message.ppid + " · UTF-8 string", "ok")
  );
  out.append(
    plate("Text message over DATA chunk", "stream " + message.channel_id + " · " + message.packet.byte_length + " bytes on the wire", [
      hexView(message.packet.hex, message.packet.fields),
      fieldLegend(message.packet.fields),
      received,
      messageBand
    ])
  );
  refreshScrollbar();
}

function runData() {
  if (!engine) return;
  const start = performance.now();
  let data;
  try {
    data = JSON.parse(engine.sctp_lab(val("#dc-label"), val("#dc-text")));
  } catch (error) {
    data = { ok: false, error: "Engine call failed: " + error.message };
  }
  status("data", data.ok ? "engine replied in " + msSince(start) + " ms" : (data.error || "failed"), data.ok ? "ok" : "error");
  renderData(document.querySelector('[data-out="data"]'), data);
}

/* ------------------------------------------------------------------ */
/* Lab 5: RFC 7983 demux                                              */
/* ------------------------------------------------------------------ */

const KIND_STYLE = {
  Stun: { color: "var(--f0)", label: "STUN" },
  Dtls: { color: "var(--f1)", label: "DTLS" },
  TurnChannel: { color: "var(--f2)", label: "TURN" },
  RtpRtcp: { color: "var(--f3)", label: "RTP / RTCP" },
  Unknown: { color: "var(--line-strong)", label: "Unassigned" }
};

const DEMUX_SAMPLES = {};
let demuxKinds = [];

function groupRuns(kinds) {
  const runs = [];
  let start = 0;
  for (let i = 1; i <= kinds.length; i += 1) {
    if (i === kinds.length || kinds[i] !== kinds[start]) {
      runs.push({ kind: kinds[start], from: start, to: i - 1 });
      start = i;
    }
  }
  return runs;
}

function rangeText(run) {
  return run.from === run.to ? String(run.from) : run.from + "–" + run.to;
}

function buildRuler(kinds) {
  const ruler = document.querySelector("[data-ruler]");
  const legend = document.querySelector("[data-demux-legend]");
  if (!ruler || !legend) return;
  clear(ruler);
  clear(legend);
  const runs = groupRuns(kinds);
  runs.forEach(function (run) {
    const style = KIND_STYLE[run.kind] || KIND_STYLE.Unknown;
    const band = el("div", "ruler-band");
    const width = ((run.to - run.from + 1) / 256) * 100;
    band.style.left = (run.from / 256) * 100 + "%";
    band.style.width = width + "%";
    band.style.setProperty("--fc", style.color);
    band.setAttribute("data-kind", run.kind);
    band.setAttribute("data-from", String(run.from));
    band.title = run.kind + " · leading bytes " + rangeText(run) + " (" + (run.to - run.from + 1) + " values)";
    band.textContent = width >= 12 ? style.label : (width >= 6 && run.kind !== "Unknown" ? style.label.split(" ")[0] : "");
    band.addEventListener("click", function () {
      const input = document.querySelector("#demux-input");
      if (input) {
        input.value = run.from.toString(16).padStart(2, "0") + " 00 01 02 03";
        runProbe(input.value);
      }
    });
    ruler.append(band);
  });
  runs.forEach(function (run) {
    if (run.kind === "Unknown" && run.from > 0 && run.to < 255) {
      /* keep each unexplained gap as its own entry below */
    }
    const style = KIND_STYLE[run.kind] || KIND_STYLE.Unknown;
    const item = el("li");
    const swatch = el("span", "swatch");
    swatch.style.setProperty("--fc", style.color);
    const label = el("div");
    label.append(el("span", "legend-label", run.kind));
    label.append(el("span", "legend-detail", "leading byte " + rangeText(run) + " · " + (run.to - run.from + 1) + " values"));
    item.append(swatch, label, el("span", "legend-value", "0x" + run.from.toString(16).padStart(2, "0") + "–0x" + run.to.toString(16).padStart(2, "0")));
    legend.append(item);
  });
  const meta = document.querySelector("[data-ruler-meta]");
  if (meta) meta.textContent = "256 leading bytes classified by demux.classify · live from the compiled engine";
}

function renderProbe(out, data) {
  clear(out);
  if (!data.ok) {
    out.append(emptyNote(data.error || "Probe failed."));
    refreshScrollbar();
    return;
  }
  const readout = el("div", "readout");
  function cell(label, value) {
    const node = el("div", "readout-cell");
    node.append(el("span", null, label), el("strong", null, value));
    return node;
  }
  readout.append(
    cell("First byte", data.first_byte + " · " + data.first_byte_hex),
    cell("Bits", data.bits),
    cell("Packet kind", data.kind),
    cell("RTCP flag", data.rtcp ? "true (64–95 masked PT)" : "false"),
    cell("Length", data.length + " byte" + (data.length === 1 ? "" : "s"))
  );
  const verdictText = "@demux.classify → " + data.kind + " · @demux.is_rtcp → " + (data.rtcp ? "true" : "false");
  const band = el("div", "verdict-row");
  band.append(verdict(verdictText, data.kind === "Unknown" ? "" : "ok"));
  out.append(plate("Classification", "leading byte 0x" + data.first_byte_hex.slice(2), [readout, band, hexView(data.hex, null)]));
  Array.from(document.querySelectorAll(".ruler-band")).forEach(function (bandNode) {
    bandNode.classList.toggle("is-hit", bandNode.getAttribute("data-kind") === data.kind);
  });
  refreshScrollbar();
}

function runProbe(hexText) {
  if (!engine) return;
  const input = document.querySelector("#demux-input");
  if (input && hexText !== undefined) input.value = hexText;
  const start = performance.now();
  let data;
  try {
    data = JSON.parse(engine.demux_probe(val("#demux-input")));
  } catch (error) {
    data = { ok: false, error: "Engine call failed: " + error.message };
  }
  status("demux", data.ok ? "classified in " + msSince(start) + " ms" : (data.error || "failed"), data.ok ? "ok" : "error");
  renderProbe(document.querySelector('[data-out="demux-probe"]'), data);
}

function initDemux() {
  const map = JSON.parse(engine.demux_map());
  demuxKinds = map.kinds;
  buildRuler(demuxKinds);

  const ice = JSON.parse(engine.ice_punch(
    "moonr", "moonrtc-offer-password",
    "moona", "moonrtc-answer-password",
    "203.0.113.10:60001", "203.0.113.20:60002",
    "true"
  ));
  const rtp = JSON.parse(engine.rtp_lab("111", "4100", "96000", "0x0badcafe", "true", "opus frame 001"));
  const turn = JSON.parse(engine.turn_lab("16385", "relay"));
  if (ice.ok) DEMUX_SAMPLES.stun = ice.request.hex;
  if (rtp.ok) {
    DEMUX_SAMPLES.rtp = rtp.packet.hex;
    DEMUX_SAMPLES.rtcp = rtp.rtcp.sender_report.hex;
  }
  if (turn.ok) DEMUX_SAMPLES.turn = turn.hex;
  DEMUX_SAMPLES.dtls = "16 fe fd 00 01 00 00 00 00 00 00 00";
  DEMUX_SAMPLES.unknown = "50 00 01 02";

  Array.from(document.querySelectorAll("#demux-presets [data-preset]")).forEach(function (button) {
    button.addEventListener("click", function () {
      const key = button.getAttribute("data-preset");
      if (DEMUX_SAMPLES[key]) runProbe(DEMUX_SAMPLES[key]);
    });
  });
  const runButton = document.querySelector("#demux-run");
  if (runButton) runButton.addEventListener("click", function () { runProbe(); });
  const input = document.querySelector("#demux-input");
  if (input) {
    input.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        runProbe();
      }
    });
    input.value = DEMUX_SAMPLES.stun || input.value;
  }
  runProbe();
}

/* ------------------------------------------------------------------ */
/* Tabs, engine loading and boot                                      */
/* ------------------------------------------------------------------ */

let engine = null;

function activateLab(name, focusTab) {
  const valid = dom.tabs.some(function (tab) { return tab.getAttribute("data-lab-tab") === name; });
  const target = valid ? name : "sdp";
  dom.tabs.forEach(function (tab) {
    const on = tab.getAttribute("data-lab-tab") === target;
    tab.setAttribute("aria-selected", on ? "true" : "false");
    tab.tabIndex = on ? 0 : -1;
    if (on && focusTab) tab.focus();
  });
  dom.panels.forEach(function (panel) {
    panel.hidden = panel.getAttribute("data-lab-panel") !== target;
  });
  dom.links.forEach(function (link) {
    link.classList.toggle("is-active", link.getAttribute("data-lab-link") === target);
  });
  try {
    window.history.replaceState(null, "", "#lab-" + target);
  } catch (error) {
    /* file:// pages may refuse history updates; ignore. */
  }
  refreshScrollbar();
}

function bindTabs() {
  dom.tabs.forEach(function (tab, index) {
    tab.addEventListener("click", function () {
      activateLab(tab.getAttribute("data-lab-tab"), false);
    });
    tab.addEventListener("keydown", function (event) {
      let next = null;
      if (event.key === "ArrowRight") next = (index + 1) % dom.tabs.length;
      if (event.key === "ArrowLeft") next = (index - 1 + dom.tabs.length) % dom.tabs.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = dom.tabs.length - 1;
      if (next === null) return;
      event.preventDefault();
      activateLab(dom.tabs[next].getAttribute("data-lab-tab"), true);
    });
  });
  dom.links.forEach(function (link) {
    link.addEventListener("click", function (event) {
      event.preventDefault();
      const name = link.getAttribute("data-lab-link");
      activateLab(name, false);
      const sheet = document.querySelector(".doc-sheet");
      if (sheet) sheet.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    });
  });
  const rawHash = (window.location.hash || "").replace(/^#/, "");
  const initial = rawHash.indexOf("lab-") === 0 ? rawHash.slice(4) : "";
  activateLab(initial || "sdp", false);
}

function bindForms() {
  const handlers = { sdp: runSdp, ice: runIce, packet: runPacket, data: runData };
  Array.from(document.querySelectorAll("[data-form]")).forEach(function (form) {
    const name = form.getAttribute("data-form");
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (handlers[name]) handlers[name]();
    });
  });
}

function showEngineMissing(message) {
  ["sdp", "ice", "packet", "data", "demux-probe"].forEach(function (name) {
    const out = document.querySelector('[data-out="' + name + '"]');
    const st = document.querySelector('[data-status="' + name + '"]');
    if (st) {
      st.textContent = "engine bundle missing";
      st.classList.add("is-error");
    }
    if (out) {
      clear(out);
      out.append(emptyNote("The compiled engine is not present. Build it with `moon build --target js --release src/examples/browser` and copy the bundle to docs/engine/moonrtc.js (the Docs workflow does this on every push)."));
    }
  });
  const rulerMeta = document.querySelector("[data-ruler-meta]");
  if (rulerMeta) rulerMeta.textContent = "engine bundle missing — run the Docs workflow";
  if (window.console && message) console.warn("moonrtc engine unavailable:", message);
}

bindForms();
bindTabs();

import("../engine/moonrtc.js")
  .then(function (module) {
    engine = module;
    runSdp();
    runIce();
    runPacket();
    runData();
    initDemux();
  })
  .catch(function (error) {
    showEngineMissing(error && error.message ? error.message : String(error));
  });
