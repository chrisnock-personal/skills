"""Loss, reordering, duplicates and jitter for one RTP stream (RFC 3550).

Jitter follows RFC 3550 section 6.4.1 and appendix A.8. Corrections, each stated in the report:
- 16-bit sequence wrap is handled (appendix A.1); a jump of more than 3000 restarts the stream.
- Duplicates and late (reordered) packets are left out of the jitter sum, so they do not
  look like delay.
- A packet with the marker bit set that follows with no sequence gap is the start of a
  talk spurt after silence (DTX or silence suppression, RFC 3551 section 4.1). The timing
  reference is reset there, so the silence is not counted as jitter.
- The clock rate is estimated from the stream (RTP timestamp against arrival time) and
  snapped to a common rate. If no common rate fits, the stream is "not checked".
- Packets whose payload type differs from the stream's main one (such as RFC 4733 keypress
  events, type 101) are counted for loss and sequence, but left out of the jitter sum. A
  keypress holds a fixed timestamp for hundreds of milliseconds, which is not delay.
- Peak and mean jitter are both kept. Loss is also measured in 5-second windows, so a short
  burst is not hidden by the average of a long call.
"""

MIN_PACKETS = 50
MAX_DROPOUT = 3000
LOSS_LIMIT_PCT = 1.0
WINDOW_LOSS_LIMIT_PCT = 5.0
WINDOW_PACKETS = 250          # 5 seconds at 20 ms per packet
JITTER_LIMIT_MS = 30.0
COMMON_CLOCKS = (8000, 16000, 24000, 32000, 44100, 48000, 90000)


def _signed32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= (1 << 31) else v


def main_payload_type(stream):
    """The payload type carried by most packets of the stream (None if not recorded)."""
    counts = {}
    for p in stream:
        counts[p.get("pt")] = counts.get(p.get("pt"), 0) + 1
    return max(counts, key=counts.get) if counts else None


def estimate_clock(stream):
    """Clock rate from timestamps against arrival times, or None if no common rate fits."""
    main = main_payload_type(stream)
    stream = [p for p in stream if p.get("pt") == main]
    pairs = [(a, b) for a, b in zip(stream, stream[1:])
             if (b["seq"] - a["seq"]) & 0xFFFF == 1 and not b["marker"]]
    if len(pairs) < 20:
        return None
    a, b = pairs[0][0], pairs[-1][1]
    dts = (b["ts"] - a["ts"]) & 0xFFFFFFFF
    dt = b["t"] - a["t"]
    if dt <= 0 or dts == 0 or dts > 0x7FFFFFFF:
        return None
    rate = dts / dt
    best = min(COMMON_CLOCKS, key=lambda c: abs(c - rate))
    return best if abs(best - rate) <= 0.04 * best else None


def analyse(stream, clock=None):
    """stream: packets in arrival order, each with t (seconds), seq, ts, marker."""
    res = {"packets": len(stream), "unique": 0, "expected": 0, "lost": 0, "loss_pct": 0.0,
           "worst_window_loss_pct": 0.0, "duplicates": 0, "reordered": 0, "dtx_resets": 0, "event_packets": 0,
           "clock": clock, "jitter_ms": 0.0, "jitter_mean_ms": 0.0,
           "verdict": None, "detail": ""}
    if len(stream) < MIN_PACKETS:
        res["verdict"] = "not checked"
        res["detail"] = "only %d packets (need %d)" % (len(stream), MIN_PACKETS)
        return res
    if clock is None:
        clock = estimate_clock(stream)
        res["clock"] = clock
    if clock is None:
        res["verdict"] = "not checked"
        res["detail"] = "clock rate unknown: no common rate (8 to 90 kHz) fits the timestamps"
        return res

    main = main_payload_type(stream)
    base = max_seq = ext_max = None
    cycles = 0
    seen = set()
    jitter, peak, jsum, jn = 0.0, 0.0, 0.0, 0
    prev = None      # (arrival in RTP clock units, RTP timestamp) of the last counted packet
    last_ext = None  # extended sequence number of the last accepted packet
    for p in stream:
        seq = p["seq"]
        if base is None:
            base = max_seq = seq
            ext = seq
            ext_max = seq
        else:
            delta = (seq - max_seq) & 0xFFFF
            if delta < 0x8000:
                if delta > MAX_DROPOUT:
                    res["verdict"] = "not checked"
                    res["detail"] = ("sequence jumped by more than %d: the stream restarted, "
                                     "so loss is not reliable" % MAX_DROPOUT)
                    return res
                if seq < max_seq:          # forward across the 65536 wrap
                    cycles += 65536
                max_seq = seq
                ext = cycles + seq
            else:                          # an older packet, possibly from before the wrap
                ext = (cycles - 65536 + seq) if seq > max_seq else (cycles + seq)
        if ext in seen:
            res["duplicates"] += 1
            continue
        seen.add(ext)
        if ext < ext_max:
            res["reordered"] += 1
            continue                       # late: not used for jitter
        ext_max = ext
        if p.get("pt") != main:
            res["event_packets"] += 1     # e.g. keypress events: loss only, no jitter
            continue
        arrival = p["t"] * clock
        if prev is None:
            prev, last_ext = (arrival, p["ts"]), ext
            continue
        if p["marker"] and ext - last_ext <= 1:
            res["dtx_resets"] += 1        # talk spurt after silence: reset the reference
            prev, last_ext = (arrival, p["ts"]), ext
            continue
        d = (arrival - prev[0]) - _signed32(p["ts"] - prev[1])
        jitter += (abs(d) - jitter) / 16.0
        peak = max(peak, jitter)
        jsum, jn = jsum + jitter, jn + 1
        prev, last_ext = (arrival, p["ts"]), ext

    res["unique"] = len(seen)
    res["expected"] = ext_max - base + 1
    res["lost"] = max(res["expected"] - res["unique"], 0)
    res["loss_pct"] = round(100.0 * res["lost"] / res["expected"], 2) if res["expected"] else 0.0
    worst = 0.0
    for start in range(base, ext_max + 1, WINDOW_PACKETS):
        n = min(start + WINDOW_PACKETS, ext_max + 1) - start
        if n >= MIN_PACKETS:
            got = sum(1 for x in range(start, start + n) if x in seen)
            worst = max(worst, 100.0 * (n - got) / n)
    res["worst_window_loss_pct"] = round(worst, 2)
    res["jitter_ms"] = round(peak / clock * 1000.0, 1)
    res["jitter_mean_ms"] = round((jsum / jn if jn else 0.0) / clock * 1000.0, 1)

    reasons = []
    if res["loss_pct"] >= LOSS_LIMIT_PCT:
        reasons.append("loss %.2f%% (limit %.1f%%)" % (res["loss_pct"], LOSS_LIMIT_PCT))
    if worst >= WINDOW_LOSS_LIMIT_PCT:
        reasons.append("loss %.1f%% in one 5 s window (limit %.0f%%)" % (worst, WINDOW_LOSS_LIMIT_PCT))
    if res["jitter_ms"] > JITTER_LIMIT_MS:
        reasons.append("jitter peak %.1f ms (limit %.0f ms)" % (res["jitter_ms"], JITTER_LIMIT_MS))
    res["verdict"] = "needs work" if reasons else "fine"
    summary = "loss %.2f%%, jitter peak %.1f ms, mean %.1f ms, clock %d Hz" % (
        res["loss_pct"], res["jitter_ms"], res["jitter_mean_ms"], clock)
    res["detail"] = "; ".join(reasons) if reasons else summary
    return res
