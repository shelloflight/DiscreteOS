//! RFC 9293 + RFC 7323 + RFC 5681 high-throughput TCP connection state machine
//! (`no_std`, zero-unsafe, bounded buffers, Window Scaling, Fast Retransmit, dynamic SRTT/RTO).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::Ipv4Addr;
use crate::wire::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpSegment};

pub const DEFAULT_MSS: u16 = 1400;
pub const MAX_BUF: usize = 262_144;
pub const LOCAL_WSCALE: u8 = 4; // 16x receive window scale -> advertises up to 256 KiB
const MAX_OOO_SEGS: usize = 128;
const MAX_OOO_BYTES: usize = 196_608;
const INIT_RTO_MS: u64 = 200;
const MIN_RTO_MS: u64 = 60;
const MAX_RTO_MS: u64 = 3_000;
const DELAYED_ACK_MS: u64 = 20;
const MAX_RETRIES: u8 = 8;
const FIN_WAIT2_MS: u64 = 2_000;
const TIME_WAIT_MS: u64 = 500;
const ZWP_INTERVAL_MS: u64 = 500;
const INIT_CWND: usize = 10 * (DEFAULT_MSS as usize); // RFC 6928 IW10
const MAX_BURST_SEGS: usize = 16;

#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// Outbound TCP segment produced by [`TcpConn`].
#[derive(Clone, Debug)]
pub struct OutSegment {
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub payload: Vec<u8>,
}

pub struct TcpConn {
    pub id: u32,
    pub state: TcpState,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub snd_wnd: u32,
    pub rcv_nxt: u32,
    pub peer_mss: u16,
    pub local_wscale: u8,
    pub peer_wscale: u8,
    pub tx_buf: VecDeque<u8>,
    pub rx_buf: VecDeque<u8>,
    /// Out-of-order received segments `(seq, bytes)` awaiting gap fill.
    pub ooo: Vec<(u32, Vec<u8>)>,
    /// Sequence number of an out-of-order FIN received ahead of `rcv_nxt`.
    pub peer_fin_seq: Option<u32>,
    /// Most recently advertised receive window in bytes (for window-update ACKs).
    pub last_acked_wnd: u32,
    /// True once the local application has called `tcp_close` (safe to reap once `Closed`).
    pub app_closed: bool,
    pub fin_queued: bool,
    pub fin_sent: bool,
    pub peer_closed: bool,
    pub reset: bool,
    pub dup_acks: u8,
    /// RFC 5681 congestion window and slow-start threshold (bytes).
    pub cwnd: usize,
    pub ssthresh: usize,
    /// Next zero-window probe deadline (ms, 0 = inactive).
    pub zwp_next_ms: u64,
    pub srtt_ms: u64,
    pub rttvar_ms: u64,
    pub rtt_probe: Option<(u32, u64)>,
    pub rto_ms: u64,
    pub last_tx_ms: u64,
    pub retries: u8,
    pub unacked_rx: u8,
    pub ack_deadline_ms: u64,
    pub time_wait_until: u64,
    pub fin_wait2_until: u64,
}

impl TcpConn {
    pub fn new_client(
        id: u32,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        iss: u32,
    ) -> Self {
        Self {
            id,
            state: TcpState::SynSent,
            local_port,
            remote_ip,
            remote_port,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: 65_535,
            rcv_nxt: 0,
            peer_mss: DEFAULT_MSS,
            local_wscale: 0,
            peer_wscale: 0,
            tx_buf: VecDeque::new(),
            rx_buf: VecDeque::new(),
            ooo: Vec::new(),
            peer_fin_seq: None,
            last_acked_wnd: 65_535,
            app_closed: false,
            fin_queued: false,
            fin_sent: false,
            peer_closed: false,
            reset: false,
            dup_acks: 0,
            cwnd: INIT_CWND,
            ssthresh: MAX_BUF,
            zwp_next_ms: 0,
            srtt_ms: 0,
            rttvar_ms: 0,
            rtt_probe: None,
            rto_ms: INIT_RTO_MS,
            last_tx_ms: 0,
            retries: 0,
            unacked_rx: 0,
            ack_deadline_ms: 0,
            time_wait_until: 0,
            fin_wait2_until: 0,
        }
    }

    pub fn new_listen(id: u32, local_port: u16) -> Self {
        Self {
            id,
            state: TcpState::Listen,
            local_port,
            remote_ip: [0; 4],
            remote_port: 0,
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: 65_535,
            rcv_nxt: 0,
            peer_mss: DEFAULT_MSS,
            local_wscale: 0,
            peer_wscale: 0,
            tx_buf: VecDeque::new(),
            rx_buf: VecDeque::new(),
            ooo: Vec::new(),
            peer_fin_seq: None,
            last_acked_wnd: 65_535,
            app_closed: false,
            fin_queued: false,
            fin_sent: false,
            peer_closed: false,
            reset: false,
            dup_acks: 0,
            cwnd: INIT_CWND,
            ssthresh: MAX_BUF,
            zwp_next_ms: 0,
            srtt_ms: 0,
            rttvar_ms: 0,
            rtt_probe: None,
            rto_ms: INIT_RTO_MS,
            last_tx_ms: 0,
            retries: 0,
            unacked_rx: 0,
            ack_deadline_ms: 0,
            time_wait_until: 0,
            fin_wait2_until: 0,
        }
    }

    fn rcv_window_bytes(&self) -> u32 {
        MAX_BUF.saturating_sub(self.rx_buf.len()) as u32
    }

    fn rcv_window_hdr(&self, flags: u8) -> u16 {
        let avail = self.rcv_window_bytes();
        // RFC 7323 §2.2: SYN segment window fields are never scaled.
        if (flags & TCP_SYN) != 0 {
            avail.min(65_535) as u16
        } else {
            (avail >> self.local_wscale).min(65_535) as u16
        }
    }

    fn update_rtt(&mut self, sample_ms: u64) {
        let sample = sample_ms.max(1);
        if self.srtt_ms == 0 {
            self.srtt_ms = sample;
            self.rttvar_ms = sample / 2;
        } else {
            let diff = self.srtt_ms.abs_diff(sample);
            self.rttvar_ms = (3 * self.rttvar_ms + diff) / 4;
            self.srtt_ms = (7 * self.srtt_ms + sample) / 8;
        }
        self.rto_ms = self.srtt_ms.saturating_add((4 * self.rttvar_ms).max(40)).clamp(MIN_RTO_MS, MAX_RTO_MS);
    }

    fn seg(
        &mut self,
        seq: u32,
        flags: u8,
        mss: Option<u16>,
        wscale: Option<u8>,
        payload: Vec<u8>,
    ) -> OutSegment {
        let wnd_hdr = self.rcv_window_hdr(flags);
        if (flags & TCP_ACK) != 0 {
            self.unacked_rx = 0;
            self.ack_deadline_ms = 0;
            let advertised = if (flags & TCP_SYN) != 0 {
                u32::from(wnd_hdr)
            } else {
                u32::from(wnd_hdr) << self.local_wscale
            };
            self.last_acked_wnd = advertised;
        }
        OutSegment {
            dst_ip: self.remote_ip,
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq,
            ack: if (flags & TCP_ACK) != 0 { self.rcv_nxt } else { 0 },
            flags,
            window: wnd_hdr,
            mss,
            wscale,
            payload,
        }
    }

    /// Emit initial SYN for an active open (advertising MSS + RFC 7323 Window Scale).
    pub fn start_connect(&mut self, now_ms: u64) -> OutSegment {
        self.state = TcpState::SynSent;
        let seq = self.snd_una;
        self.snd_nxt = seq.wrapping_add(1);
        self.last_tx_ms = now_ms;
        self.rtt_probe = Some((self.snd_nxt, now_ms));
        self.retries = 0;
        self.rto_ms = INIT_RTO_MS;
        self.seg(seq, TCP_SYN, Some(DEFAULT_MSS), Some(LOCAL_WSCALE), Vec::new())
    }

    /// Queue application data for transmission; returns bytes accepted.
    pub fn enqueue_tx(&mut self, data: &[u8]) -> usize {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) || self.fin_queued {
            return 0;
        }
        let avail = MAX_BUF.saturating_sub(self.tx_buf.len());
        let take = data.len().min(avail);
        self.tx_buf.extend(&data[..take]);
        take
    }

    /// Read received application data into `out`; returns bytes copied and emits a window-update
    /// ACK if freeing buffer space reopened a small or zero advertised receive window.
    pub fn read_rx(&mut self, out: &mut [u8], out_segs: &mut Vec<OutSegment>) -> usize {
        let take = out.len().min(self.rx_buf.len());
        if take > 0 {
            let (front, back) = self.rx_buf.as_slices();
            let n1 = take.min(front.len());
            out[..n1].copy_from_slice(&front[..n1]);
            if take > n1 {
                out[n1..take].copy_from_slice(&back[..take - n1]);
            }
            self.rx_buf.drain(..take);
        }
        if take > 0 && matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            // Drain any buffered out-of-order segments that now fit in `rx_buf`.
            self.drain_ooo();
            let wnd = u32::from(self.rcv_window_hdr(TCP_ACK)) << self.local_wscale;
            let reopen_low = self.last_acked_wnd < 16_384 && wnd >= 32_768;
            let reopen_zero = self.last_acked_wnd < 4_096 && wnd >= 8_192;
            let big_delta = wnd.saturating_sub(self.last_acked_wnd) >= 16_384;
            if reopen_zero || reopen_low || big_delta {
                let s = self.seg(self.snd_nxt, TCP_ACK, None, None, Vec::new());
                out_segs.push(s);
            }
        }
        take
    }

    fn drain_ooo(&mut self) {
        loop {
            let mut progressed = false;
            self.ooo.sort_by_key(|a| a.0.wrapping_sub(self.rcv_nxt));
            while let Some(&(seg_seq, _)) = self.ooo.first() {
                let seg_len = self.ooo[0].1.len() as u32;
                let seg_end = seg_seq.wrapping_add(seg_len);
                if seq_le(seg_end, self.rcv_nxt) {
                    self.ooo.remove(0);
                    continue;
                }
                if seq_le(seg_seq, self.rcv_nxt) && seq_gt(seg_end, self.rcv_nxt) {
                    let skip = self.rcv_nxt.wrapping_sub(seg_seq) as usize;
                    let space = MAX_BUF.saturating_sub(self.rx_buf.len());
                    let avail = self.ooo[0].1.len() - skip;
                    let take = avail.min(space);
                    if take == 0 {
                        break;
                    }
                    self.rx_buf.extend(&self.ooo[0].1[skip..skip + take]);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
                    if take == avail {
                        self.ooo.remove(0);
                    }
                    progressed = true;
                } else {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    /// Initiate graceful FIN close.
    pub fn close(&mut self, now_ms: u64, out: &mut Vec<OutSegment>) {
        self.app_closed = true;
        match self.state {
            TcpState::Closed | TcpState::Listen | TcpState::SynSent => {
                self.state = TcpState::Closed;
            }
            TcpState::SynReceived | TcpState::Established | TcpState::CloseWait => {
                self.fin_queued = true;
                self.flush_tx(now_ms, out);
            }
            _ => {}
        }
    }

    /// Flush unsent bytes (and queued FIN) up to the peer's receive window and congestion window.
    pub fn flush_tx(&mut self, now_ms: u64, out: &mut Vec<OutSegment>) {
        if !matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::LastAck
        ) {
            return;
        }
        let mss = usize::from(self.peer_mss.clamp(536, DEFAULT_MSS));
        let mut burst = 0usize;
        loop {
            if burst >= MAX_BURST_SEGS {
                break;
            }
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            if in_flight >= self.tx_buf.len() {
                self.zwp_next_ms = 0;
                break;
            }
            if self.snd_wnd == 0 {
                if in_flight == 0 && self.zwp_next_ms == 0 {
                    self.zwp_next_ms = now_ms.saturating_add(ZWP_INTERVAL_MS);
                }
                break;
            }
            self.zwp_next_ms = 0;
            let eff_wnd = (self.snd_wnd as usize).min(self.cwnd.max(mss));
            if in_flight >= eff_wnd {
                break;
            }
            let rem_buf = self.tx_buf.len() - in_flight;
            let rem_wnd = eff_wnd - in_flight;
            let chunk_len = rem_buf.min(rem_wnd).min(mss);
            if chunk_len == 0 {
                break;
            }
            let mut payload = Vec::with_capacity(chunk_len);
            for i in 0..chunk_len {
                if let Some(&b) = self.tx_buf.get(in_flight + i) {
                    payload.push(b);
                }
            }
            let seq = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(payload.len() as u32);
            let mut flags = TCP_ACK | TCP_PSH;
            if self.fin_queued && !self.fin_sent && (self.snd_nxt.wrapping_sub(self.snd_una) as usize) == self.tx_buf.len() {
                flags |= TCP_FIN;
                self.fin_sent = true;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.state = match self.state {
                    TcpState::CloseWait => TcpState::LastAck,
                    _ => TcpState::FinWait1,
                };
            }
            if self.last_tx_ms == 0 {
                self.last_tx_ms = now_ms;
            }
            if self.rtt_probe.is_none() {
                self.rtt_probe = Some((self.snd_nxt, now_ms));
            }
            out.push(self.seg(seq, flags, None, None, payload));
            burst += 1;
        }

        if self.fin_queued
            && !self.fin_sent
            && (self.snd_nxt.wrapping_sub(self.snd_una) as usize) == self.tx_buf.len()
        {
            let seq = self.snd_nxt;
            self.fin_sent = true;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.state = match self.state {
                TcpState::CloseWait => TcpState::LastAck,
                _ => TcpState::FinWait1,
            };
            self.last_tx_ms = now_ms;
            out.push(self.seg(seq, TCP_FIN | TCP_ACK, None, None, Vec::new()));
        }
    }

    fn emit_retransmit_head(&mut self, out: &mut Vec<OutSegment>) {
        let mss = usize::from(self.peer_mss.clamp(536, DEFAULT_MSS));
        if !self.tx_buf.is_empty() {
            let take = self.tx_buf.len().min(mss);
            let mut payload = Vec::with_capacity(take);
            for i in 0..take {
                if let Some(&b) = self.tx_buf.get(i) {
                    payload.push(b);
                }
            }
            let mut flags = TCP_ACK | TCP_PSH;
            if self.fin_sent && take == self.tx_buf.len() {
                flags |= TCP_FIN;
            }
            out.push(self.seg(self.snd_una, flags, None, None, payload));
        } else if self.fin_sent {
            out.push(self.seg(self.snd_una, TCP_FIN | TCP_ACK, None, None, Vec::new()));
        }
    }

    /// Handle an incoming TCP segment matching this connection.
    pub fn on_segment(&mut self, src_ip: Ipv4Addr, seg: &TcpSegment<'_>, iss: u32, now_ms: u64, out: &mut Vec<OutSegment>) {
        if let Some(m) = seg.mss {
            self.peer_mss = m.clamp(536, DEFAULT_MSS);
        }

        if self.state == TcpState::Listen {
            if (seg.flags & TCP_RST) != 0 || (seg.flags & TCP_ACK) != 0 {
                return;
            }
            if (seg.flags & TCP_SYN) != 0 {
                self.remote_ip = src_ip;
                self.remote_port = seg.src_port;
                self.rcv_nxt = seg.seq.wrapping_add(1);
                self.snd_una = iss;
                self.snd_nxt = iss.wrapping_add(1);
                self.snd_wnd = u32::from(seg.window);
                let reply_ws = if let Some(ws) = seg.wscale {
                    self.local_wscale = LOCAL_WSCALE;
                    self.peer_wscale = ws;
                    Some(LOCAL_WSCALE)
                } else {
                    self.local_wscale = 0;
                    self.peer_wscale = 0;
                    None
                };
                self.state = TcpState::SynReceived;
                self.last_tx_ms = now_ms;
                self.retries = 0;
                self.rto_ms = INIT_RTO_MS;
                out.push(self.seg(iss, TCP_SYN | TCP_ACK, Some(DEFAULT_MSS), reply_ws, Vec::new()));
            }
            return;
        }

        if (seg.flags & TCP_RST) != 0 {
            if self.state == TcpState::SynSent {
                if (seg.flags & TCP_ACK) != 0 && seg.ack == self.snd_nxt {
                    self.reset = true;
                    self.state = TcpState::Closed;
                }
            } else if seq_le(self.rcv_nxt, seg.seq)
                && seq_lt(seg.seq, self.rcv_nxt.wrapping_add(self.rcv_window_bytes().max(1)))
            {
                self.reset = true;
                self.state = TcpState::Closed;
            }
            return;
        }

        if self.state == TcpState::SynSent {
            if (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && seg.ack == self.snd_nxt {
                if let Some((probe_seq, sent_at)) = self.rtt_probe.take()
                    && seq_le(probe_seq, seg.ack)
                    && self.retries == 0
                {
                    self.update_rtt(now_ms.saturating_sub(sent_at));
                }
                if let Some(ws) = seg.wscale {
                    self.local_wscale = LOCAL_WSCALE;
                    self.peer_wscale = ws;
                } else {
                    self.local_wscale = 0;
                    self.peer_wscale = 0;
                }
                self.snd_una = seg.ack;
                self.snd_wnd = u32::from(seg.window); // SYN-ACK window is unscaled (RFC 7323)
                self.rcv_nxt = seg.seq.wrapping_add(1);
                self.state = TcpState::Established;
                self.last_tx_ms = 0;
                self.retries = 0;
                out.push(self.seg(self.snd_nxt, TCP_ACK, None, None, Vec::new()));
                self.flush_tx(now_ms, out);
            }
            return;
        }

        // Process ACK for all synchronized states.
        if (seg.flags & TCP_ACK) != 0 {
            if seq_gt(seg.ack, self.snd_una) && seq_le(seg.ack, self.snd_nxt) {
                let mut acked = seg.ack.wrapping_sub(self.snd_una) as usize;
                if let Some((probe_seq, sent_at)) = self.rtt_probe
                    && seq_le(probe_seq, seg.ack)
                {
                    self.rtt_probe = None;
                    if self.retries == 0 {
                        self.update_rtt(now_ms.saturating_sub(sent_at));
                    }
                }
                self.snd_una = seg.ack;
                self.dup_acks = 0;
                self.retries = 0;
                if self.srtt_ms == 0 {
                    self.rto_ms = INIT_RTO_MS;
                }
                if self.state == TcpState::SynReceived {
                    self.state = TcpState::Established;
                    acked = acked.saturating_sub(1); // SYN consumed 1 seq
                }
                let drain = acked.min(self.tx_buf.len());
                self.tx_buf.drain(..drain);
                // RFC 5681 slow start / congestion avoidance.
                if drain > 0 {
                    let mss = usize::from(self.peer_mss.clamp(536, DEFAULT_MSS));
                    if self.cwnd < self.ssthresh {
                        self.cwnd = self.cwnd.saturating_add(drain.min(2 * mss)).min(MAX_BUF);
                    } else {
                        let inc = ((mss * mss) / self.cwnd.max(mss)).max(1);
                        self.cwnd = self.cwnd.saturating_add(inc).min(MAX_BUF);
                    }
                }
                self.last_tx_ms = if self.snd_una == self.snd_nxt { 0 } else { now_ms };

                // Did the ACK cover our FIN?
                if self.fin_sent && self.snd_una == self.snd_nxt {
                    match self.state {
                        TcpState::FinWait1 => {
                            self.state = TcpState::FinWait2;
                            self.fin_wait2_until = now_ms.saturating_add(FIN_WAIT2_MS);
                        }
                        TcpState::Closing => {
                            self.state = TcpState::TimeWait;
                            self.time_wait_until = now_ms.saturating_add(TIME_WAIT_MS);
                        }
                        TcpState::LastAck => self.state = TcpState::Closed,
                        _ => {}
                    }
                }
            } else if seg.ack == self.snd_una
                && seg.payload.is_empty()
                && (seg.flags & TCP_FIN) == 0
                && self.snd_una != self.snd_nxt
                && matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::CloseWait)
            {
                // RFC 5681 Fast Retransmit & Fast Recovery on 3 duplicate ACKs.
                self.dup_acks = self.dup_acks.saturating_add(1);
                if self.dup_acks == 3 {
                    let mss = usize::from(self.peer_mss.clamp(536, DEFAULT_MSS));
                    let flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
                    self.ssthresh = (flight / 2).max(2 * mss);
                    self.cwnd = self.ssthresh;
                    self.rtt_probe = None;
                    self.last_tx_ms = now_ms;
                    self.emit_retransmit_head(out);
                }
            }
            self.snd_wnd = u32::from(seg.window) << self.peer_wscale;
        }

        // Process incoming payload (in-order + bounded out-of-order reassembly).
        let mut ack_now = false;
        let mut ack_defer = false;
        if !seg.payload.is_empty() {
            let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
            if seq_le(seg.seq, self.rcv_nxt) && seq_gt(seg_end, self.rcv_nxt) {
                let skip = self.rcv_nxt.wrapping_sub(seg.seq) as usize;
                let fresh = &seg.payload[skip..];
                let space = MAX_BUF.saturating_sub(self.rx_buf.len());
                let take = fresh.len().min(space);
                self.rx_buf.extend(&fresh[..take]);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
                self.drain_ooo();
                // RFC 5681 §4.2 delayed ACK: ACK every 2nd in-order segment (or immediately on
                // small/PSH segments, low window, or when OOO gaps were just filled).
                self.unacked_rx = self.unacked_rx.saturating_add(1);
                if self.unacked_rx >= 2 || seg.payload.len() < usize::from(self.peer_mss) || !self.ooo.is_empty() {
                    ack_now = true;
                } else {
                    ack_defer = true;
                }
            } else if seq_gt(seg.seq, self.rcv_nxt) {
                let ahead = seg.seq.wrapping_sub(self.rcv_nxt) as usize;
                let ooo_bytes: usize = self.ooo.iter().map(|(_, v)| v.len()).sum();
                if ahead < MAX_BUF
                    && self.ooo.len() < MAX_OOO_SEGS
                    && ooo_bytes.saturating_add(seg.payload.len()) <= MAX_OOO_BYTES
                    && !self.ooo.iter().any(|(s, v)| *s == seg.seq && v.len() >= seg.payload.len())
                {
                    self.ooo.push((seg.seq, seg.payload.to_vec()));
                }
                ack_now = true;
            } else {
                ack_now = true;
            }
        }

        // Process FIN (record out-of-order FIN until gap fills, then consume when aligned).
        let fin_seq = seg.seq.wrapping_add(seg.payload.len() as u32);
        if (seg.flags & TCP_FIN) != 0
            && (fin_seq == self.rcv_nxt
                || (seq_gt(fin_seq, self.rcv_nxt) && (fin_seq.wrapping_sub(self.rcv_nxt) as usize) <= MAX_BUF))
        {
            self.peer_fin_seq = Some(fin_seq);
        }
        if !self.peer_closed && self.peer_fin_seq == Some(self.rcv_nxt) {
            self.peer_fin_seq = None;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.peer_closed = true;
            ack_now = true;
            match self.state {
                TcpState::SynReceived | TcpState::Established => self.state = TcpState::CloseWait,
                TcpState::FinWait1 => self.state = TcpState::Closing,
                TcpState::FinWait2 => {
                    self.state = TcpState::TimeWait;
                    self.time_wait_until = now_ms.saturating_add(TIME_WAIT_MS);
                }
                _ => {}
            }
        }

        let before = out.len();
        self.flush_tx(now_ms, out);
        if ack_now && out.len() == before {
            let ack = self.seg(self.snd_nxt, TCP_ACK, None, None, Vec::new());
            out.push(ack);
        } else if ack_defer && out.len() == before && self.ack_deadline_ms == 0 {
            self.ack_deadline_ms = now_ms.saturating_add(DELAYED_ACK_MS);
        }
    }

    /// Periodic timer tick for delayed ACKs, retransmissions, FIN-WAIT-2, and TIME-WAIT expiry.
    pub fn tick(&mut self, now_ms: u64, out: &mut Vec<OutSegment>) {
        if self.unacked_rx > 0 && self.ack_deadline_ms != 0 && now_ms >= self.ack_deadline_ms {
            let ack = self.seg(self.snd_nxt, TCP_ACK, None, None, Vec::new());
            out.push(ack);
        }
        if self.state == TcpState::TimeWait && now_ms >= self.time_wait_until {
            self.state = TcpState::Closed;
            return;
        }
        if self.state == TcpState::FinWait2 && self.fin_wait2_until != 0 && now_ms >= self.fin_wait2_until {
            self.state = TcpState::Closed;
            return;
        }
        // Zero-window persist probe: prompt the peer for a window update when snd_wnd == 0.
        if self.snd_wnd == 0
            && self.zwp_next_ms != 0
            && now_ms >= self.zwp_next_ms
            && self.snd_una == self.snd_nxt
            && !self.tx_buf.is_empty()
            && matches!(self.state, TcpState::Established | TcpState::CloseWait)
        {
            let probe = self.seg(self.snd_una.wrapping_sub(1), TCP_ACK, None, None, Vec::new());
            out.push(probe);
            self.zwp_next_ms = now_ms.saturating_add(ZWP_INTERVAL_MS);
            return;
        }
        // Drain remaining buffered TX if paced by MAX_BURST_SEGS.
        if self.snd_wnd > 0
            && !self.tx_buf.is_empty()
            && (self.snd_nxt.wrapping_sub(self.snd_una) as usize) < self.tx_buf.len()
        {
            self.flush_tx(now_ms, out);
        }
        if self.last_tx_ms == 0 || self.snd_una == self.snd_nxt {
            return;
        }
        if now_ms.saturating_sub(self.last_tx_ms) < self.rto_ms {
            return;
        }
        if self.retries >= MAX_RETRIES {
            self.reset = true;
            self.state = TcpState::Closed;
            return;
        }
        let mss = usize::from(self.peer_mss.clamp(536, DEFAULT_MSS));
        let flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        self.ssthresh = (flight / 2).max(2 * mss);
        self.cwnd = (2 * mss).min(MAX_BUF);
        self.retries += 1;
        self.rtt_probe = None;
        self.rto_ms = (self.rto_ms * 2).min(MAX_RTO_MS);
        self.last_tx_ms = now_ms;

        match self.state {
            TcpState::SynSent => {
                out.push(self.seg(self.snd_una, TCP_SYN, Some(DEFAULT_MSS), Some(LOCAL_WSCALE), Vec::new()));
            }
            TcpState::SynReceived => {
                let ws = if self.local_wscale > 0 { Some(self.local_wscale) } else { None };
                out.push(self.seg(self.snd_una, TCP_SYN | TCP_ACK, Some(DEFAULT_MSS), ws, Vec::new()));
            }
            TcpState::Established | TcpState::FinWait1 | TcpState::CloseWait | TcpState::LastAck | TcpState::Closing => {
                self.emit_retransmit_head(out);
            }
            _ => {}
        }
    }
}
