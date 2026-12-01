//! Built-in PulseAudio native protocol server (`/run/user/1000/pulse/native`), bridged
//! non-blockingly onto D-OS's `audio.playback` capability (`audio.dsvc`) via zero-copy `IoRing`s.
//!
//! Security & capability model:
//! - Only served when D-CMPL holds an explicit `audio.playback` endpoint handle.
//! - Strictly playback-only: `PA_COMMAND_CREATE_RECORD_STREAM` is refused with `PA_ERR_ACCESS`,
//!   and `GET_SOURCE_INFO_LIST` reports no capture sources.
//! - Runs per-app inside the app's own D-CMPL Linux server; packet sizes, stream counts, and
//!   buffered PCM bytes are strictly bounded.
//! - Advertises native protocol version 29 with SHM and memfd disabled so `libpulse` sends inline
//!   PCM memblocks over the Unix stream socket without allocating 64 MiB shared-memory pools.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use libd::audio::{
    self, DeviceEntry, FMT_F32_LE, FMT_S16_LE, FMT_S24_LE, FMT_S32_LE, FMT_U8, OP_CLOSE_STREAM,
    OP_KICK, OP_OPEN_PLAY, OP_SET_STREAM_VOL, RING_WRITE,
};
use libd::proto::{HEADER, Header};
use libd::ring::{IoRing, Sqe};
use libd::sys::{self, Handle, MsgHandle};

use super::sock::{Msg, UnixSock};

/// PulseAudio native protocol version advertised by this server (SHM & memfd bits clear).
const SERVER_VERSION: u32 = 29;
const CONTROL_CHANNEL: u32 = 0xFFFF_FFFF;
const INVALID_INDEX: u32 = 0xFFFF_FFFF;
const PA_VOLUME_NORM: u32 = 0x10000;

const MAX_PACKET: usize = 1 << 20;
const MAX_CLIENTS: usize = 64;
const MAX_STREAMS: usize = 32;
const MAX_STREAM_BUF: usize = 512 * 1024;
const RING_SLOTS: u32 = 8;
const RING_SLOT_BYTES: u32 = 8192;
const AUDIO_CALL_NS: u64 = 500_000_000;

// ---- PulseAudio native commands (src/pulsecore/native-common.h) ---------------------------------

const PA_COMMAND_ERROR: u32 = 0;
const PA_COMMAND_REPLY: u32 = 2;
const PA_COMMAND_CREATE_PLAYBACK_STREAM: u32 = 3;
const PA_COMMAND_DELETE_PLAYBACK_STREAM: u32 = 4;
const PA_COMMAND_CREATE_RECORD_STREAM: u32 = 5;
const PA_COMMAND_EXIT: u32 = 7;
const PA_COMMAND_AUTH: u32 = 8;
const PA_COMMAND_SET_CLIENT_NAME: u32 = 9;
const PA_COMMAND_LOOKUP_SINK: u32 = 10;
const PA_COMMAND_LOOKUP_SOURCE: u32 = 11;
const PA_COMMAND_DRAIN_PLAYBACK_STREAM: u32 = 12;
const PA_COMMAND_STAT: u32 = 13;
const PA_COMMAND_GET_PLAYBACK_LATENCY: u32 = 14;
const PA_COMMAND_GET_SERVER_INFO: u32 = 20;
const PA_COMMAND_GET_SINK_INFO: u32 = 21;
const PA_COMMAND_GET_SINK_INFO_LIST: u32 = 22;
const PA_COMMAND_GET_SOURCE_INFO: u32 = 23;
const PA_COMMAND_GET_SOURCE_INFO_LIST: u32 = 24;
const PA_COMMAND_GET_MODULE_INFO_LIST: u32 = 26;
const PA_COMMAND_GET_CLIENT_INFO_LIST: u32 = 28;
const PA_COMMAND_GET_SINK_INPUT_INFO: u32 = 29;
const PA_COMMAND_GET_SINK_INPUT_INFO_LIST: u32 = 30;
const PA_COMMAND_GET_SOURCE_OUTPUT_INFO_LIST: u32 = 32;
const PA_COMMAND_GET_SAMPLE_INFO_LIST: u32 = 34;
const PA_COMMAND_SUBSCRIBE: u32 = 35;
const PA_COMMAND_SET_SINK_INPUT_VOLUME: u32 = 37;
const PA_COMMAND_CORK_PLAYBACK_STREAM: u32 = 41;
const PA_COMMAND_FLUSH_PLAYBACK_STREAM: u32 = 42;
const PA_COMMAND_TRIGGER_PLAYBACK_STREAM: u32 = 43;
const PA_COMMAND_SET_PLAYBACK_STREAM_NAME: u32 = 46;
const PA_COMMAND_PREBUF_PLAYBACK_STREAM: u32 = 60;
const PA_COMMAND_REQUEST: u32 = 61;
const PA_COMMAND_SET_SINK_INPUT_MUTE: u32 = 69;
const PA_COMMAND_SET_PLAYBACK_STREAM_BUFFER_ATTR: u32 = 72;
const PA_COMMAND_UPDATE_PLAYBACK_STREAM_SAMPLE_RATE: u32 = 74;
const PA_COMMAND_UPDATE_PLAYBACK_STREAM_PROPLIST: u32 = 81;
const PA_COMMAND_UPDATE_CLIENT_PROPLIST: u32 = 82;
const PA_COMMAND_REMOVE_PLAYBACK_STREAM_PROPLIST: u32 = 84;
const PA_COMMAND_REMOVE_CLIENT_PROPLIST: u32 = 85;
const PA_COMMAND_STARTED: u32 = 86;
const PA_COMMAND_GET_CARD_INFO_LIST: u32 = 89;

// ---- PulseAudio error codes (<pulse/def.h>) -----------------------------------------------------

const PA_ERR_ACCESS: u32 = 1;
const PA_ERR_COMMAND: u32 = 2;
const PA_ERR_INVALID: u32 = 3;
const PA_ERR_NOENTITY: u32 = 5;
const PA_ERR_INTERNAL: u32 = 10;

// ---- PulseAudio sample formats (<pulse/sample.h>) -----------------------------------------------

const PA_SAMPLE_U8: u8 = 0;
const PA_SAMPLE_S16LE: u8 = 3;
const PA_SAMPLE_FLOAT32LE: u8 = 5;
const PA_SAMPLE_S32LE: u8 = 7;
const PA_SAMPLE_S24LE: u8 = 9;

const PA_ENCODING_PCM: u8 = 1;

// ---- Tagstruct type tags (src/pulsecore/tagstruct.h) --------------------------------------------

const TAG_STRING: u8 = b't';
const TAG_STRING_NULL: u8 = b'N';
const TAG_U32: u8 = b'L';
const TAG_U8: u8 = b'B';
const TAG_U64: u8 = b'R';
const TAG_S64: u8 = b'r';
const TAG_SAMPLE_SPEC: u8 = b'a';
const TAG_ARBITRARY: u8 = b'x';
const TAG_BOOL_TRUE: u8 = b'1';
const TAG_BOOL_FALSE: u8 = b'0';
const TAG_TIMEVAL: u8 = b'T';
const TAG_USEC: u8 = b'U';
const TAG_CHANNEL_MAP: u8 = b'm';
const TAG_CVOLUME: u8 = b'v';
const TAG_PROPLIST: u8 = b'P';
const TAG_VOLUME: u8 = b'V';
const TAG_FORMAT_INFO: u8 = b'f';

#[derive(Clone, Copy)]
struct SampleSpec {
    format: u8,
    channels: u8,
    rate: u32,
}

impl SampleSpec {
    fn to_dos_format(self) -> Option<u8> {
        match self.format {
            PA_SAMPLE_U8 => Some(FMT_U8),
            PA_SAMPLE_S16LE => Some(FMT_S16_LE),
            PA_SAMPLE_S24LE => Some(FMT_S24_LE),
            PA_SAMPLE_S32LE => Some(FMT_S32_LE),
            PA_SAMPLE_FLOAT32LE => Some(FMT_F32_LE),
            _ => None,
        }
    }

    fn bytes_per_sample(self) -> usize {
        match self.format {
            PA_SAMPLE_U8 => 1,
            PA_SAMPLE_S16LE => 2,
            PA_SAMPLE_S24LE => 3,
            PA_SAMPLE_S32LE | PA_SAMPLE_FLOAT32LE => 4,
            _ => 0,
        }
    }

    fn frame_bytes(self) -> usize {
        (self.channels as usize).saturating_mul(self.bytes_per_sample())
    }
}

#[derive(Clone)]
struct ChannelMap {
    channels: u8,
    map: [u8; 32],
}

impl ChannelMap {
    fn default_for(channels: u8) -> Self {
        let mut map = [0u8; 32];
        match channels {
            1 => map[0] = 0, // PA_CHANNEL_POSITION_MONO
            2 => {
                map[0] = 1; // FRONT_LEFT
                map[1] = 2; // FRONT_RIGHT
            }
            3 => {
                map[0] = 1;
                map[1] = 2;
                map[2] = 3; // FRONT_CENTER
            }
            4 => {
                map[0] = 1;
                map[1] = 2;
                map[2] = 5; // REAR_LEFT
                map[3] = 6; // REAR_RIGHT
            }
            6 => {
                map[0] = 1;
                map[1] = 2;
                map[2] = 3;
                map[3] = 7; // LFE
                map[4] = 5;
                map[5] = 6;
            }
            _ => {
                for (i, slot) in map.iter_mut().take(channels as usize).enumerate() {
                    *slot = (i as u8).saturating_add(1);
                }
            }
        }
        Self { channels, map }
    }
}

#[derive(Clone)]
struct CVolume {
    channels: u8,
    values: [u32; 32],
}

impl CVolume {
    fn norm(channels: u8) -> Self {
        Self { channels, values: [PA_VOLUME_NORM; 32] }
    }

    fn avg_percent(&self) -> u8 {
        if self.channels == 0 {
            return 100;
        }
        let n = (self.channels as usize).min(32);
        let sum: u64 = self.values[..n].iter().map(|&v| u64::from(v.min(PA_VOLUME_NORM))).sum();
        let avg = sum / n as u64;
        ((avg * 100 + (u64::from(PA_VOLUME_NORM) / 2)) / u64::from(PA_VOLUME_NORM)).min(100) as u8
    }
}

// ---- Tagstruct reader & writer ------------------------------------------------------------------

struct TagReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TagReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        if self.byte()? != TAG_U8 {
            return None;
        }
        self.byte()
    }

    fn u32(&mut self) -> Option<u32> {
        if self.byte()? != TAG_U32 {
            return None;
        }
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bool(&mut self) -> Option<bool> {
        match self.byte()? {
            TAG_BOOL_TRUE => Some(true),
            TAG_BOOL_FALSE => Some(false),
            _ => None,
        }
    }

    fn string(&mut self) -> Option<Option<&'a [u8]>> {
        match self.byte()? {
            TAG_STRING_NULL => Some(None),
            TAG_STRING => {
                let start = self.pos;
                let rel = self.buf[start..].iter().position(|&c| c == 0)?;
                self.pos = start + rel + 1;
                Some(Some(&self.buf[start..start + rel]))
            }
            _ => None,
        }
    }

    fn arbitrary(&mut self) -> Option<&'a [u8]> {
        if self.byte()? != TAG_ARBITRARY {
            return None;
        }
        let lb = self.take(4)?;
        let len = u32::from_be_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
        self.take(len)
    }

    fn timeval(&mut self) -> Option<(u32, u32)> {
        if self.byte()? != TAG_TIMEVAL {
            return None;
        }
        let b = self.take(8)?;
        let sec = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let usec = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        Some((sec, usec))
    }

    fn sample_spec(&mut self) -> Option<SampleSpec> {
        if self.byte()? != TAG_SAMPLE_SPEC {
            return None;
        }
        let b = self.take(6)?;
        Some(SampleSpec {
            format: b[0],
            channels: b[1],
            rate: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
        })
    }

    fn channel_map(&mut self) -> Option<ChannelMap> {
        if self.byte()? != TAG_CHANNEL_MAP {
            return None;
        }
        let channels = self.byte()?;
        if channels > 32 {
            return None;
        }
        let raw = self.take(channels as usize)?;
        let mut map = [0u8; 32];
        map[..channels as usize].copy_from_slice(raw);
        Some(ChannelMap { channels, map })
    }

    fn cvolume(&mut self) -> Option<CVolume> {
        if self.byte()? != TAG_CVOLUME {
            return None;
        }
        let channels = self.byte()?;
        if channels > 32 {
            return None;
        }
        let mut values = [PA_VOLUME_NORM; 32];
        for v in values.iter_mut().take(channels as usize) {
            let b = self.take(4)?;
            *v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        Some(CVolume { channels, values })
    }

    fn proplist(&mut self) -> Option<Vec<(String, String)>> {
        if self.byte()? != TAG_PROPLIST {
            return None;
        }
        let mut out = Vec::new();
        loop {
            match self.string()? {
                None => return Some(out),
                Some(k) => {
                    let _vlen = self.u32()?;
                    let raw = self.arbitrary()?;
                    if out.len() < 64 {
                        let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
                        if let (Ok(ks), Ok(vs)) = (core::str::from_utf8(k), core::str::from_utf8(trimmed)) {
                            out.push((String::from(ks), String::from(vs)));
                        }
                    }
                }
            }
        }
    }

    fn skip_format_info(&mut self) -> Option<()> {
        if self.byte()? != TAG_FORMAT_INFO {
            return None;
        }
        let _enc = self.u8()?;
        let _props = self.proplist()?;
        Some(())
    }
}

struct TagWriter {
    buf: Vec<u8>,
}

impl TagWriter {
    fn new(cmd: u32, tag: u32) -> Self {
        let mut w = Self { buf: Vec::with_capacity(64) };
        w.u32(cmd);
        w.u32(tag);
        w
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(TAG_U8);
        self.buf.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.buf.push(TAG_U32);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.push(TAG_U64);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn s64(&mut self, v: i64) {
        self.buf.push(TAG_S64);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn usec(&mut self, v: u64) {
        self.buf.push(TAG_USEC);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn bool(&mut self, v: bool) {
        self.buf.push(if v { TAG_BOOL_TRUE } else { TAG_BOOL_FALSE });
    }

    fn string(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.buf.push(TAG_STRING);
                self.buf.extend_from_slice(v.as_bytes());
                self.buf.push(0);
            }
            None => self.buf.push(TAG_STRING_NULL),
        }
    }

    fn timeval(&mut self, sec: u32, usec: u32) {
        self.buf.push(TAG_TIMEVAL);
        self.buf.extend_from_slice(&sec.to_be_bytes());
        self.buf.extend_from_slice(&usec.to_be_bytes());
    }

    fn sample_spec(&mut self, ss: SampleSpec) {
        self.buf.push(TAG_SAMPLE_SPEC);
        self.buf.push(ss.format);
        self.buf.push(ss.channels);
        self.buf.extend_from_slice(&ss.rate.to_be_bytes());
    }

    fn channel_map(&mut self, cm: &ChannelMap) {
        self.buf.push(TAG_CHANNEL_MAP);
        self.buf.push(cm.channels);
        self.buf.extend_from_slice(&cm.map[..cm.channels as usize]);
    }

    fn volume(&mut self, v: u32) {
        self.buf.push(TAG_VOLUME);
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn cvolume(&mut self, cv: &CVolume) {
        self.buf.push(TAG_CVOLUME);
        self.buf.push(cv.channels);
        for &v in cv.values.iter().take(cv.channels as usize) {
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn proplist(&mut self, props: &[(&str, &str)]) {
        self.buf.push(TAG_PROPLIST);
        for &(k, v) in props {
            self.string(Some(k));
            let len = v.len() + 1;
            self.u32(len as u32);
            self.buf.push(TAG_ARBITRARY);
            self.buf.extend_from_slice(&(len as u32).to_be_bytes());
            self.buf.extend_from_slice(v.as_bytes());
            self.buf.push(0);
        }
        self.buf.push(TAG_STRING_NULL);
    }

    fn format_info_pcm(&mut self) {
        self.buf.push(TAG_FORMAT_INFO);
        self.u8(PA_ENCODING_PCM);
        self.proplist(&[]);
    }

    fn frame(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.buf.len());
        out.extend_from_slice(&(self.buf.len() as u32).to_be_bytes());
        out.extend_from_slice(&CONTROL_CHANNEL.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&self.buf);
        out
    }
}

// ---- Non-blocking `audio.dsvc` playback stream --------------------------------------------------

struct AudioOut {
    ch: Handle,
    stream_id: u64,
    ring: IoRing,
    next_slot: u32,
    next_id: u32,
    in_flight: VecDeque<usize>,
    in_flight_bytes: usize,
    period_frames: u32,
}

impl AudioOut {
    fn open(ch: Handle, spec: SampleSpec) -> Result<Self, i64> {
        let dos_fmt = spec.to_dos_format().ok_or(sys::ERR_INVALID_ARGS)?;
        let ring = IoRing::create(RING_SLOTS, RING_SLOTS * RING_SLOT_BYTES)?;
        let dup = sys::handle_duplicate(
            ring.vmo(),
            sys::RIGHT_READ | sys::RIGHT_WRITE | sys::RIGHT_MAP | sys::RIGHT_INSPECT | sys::RIGHT_TRANSFER,
        )?;
        let mut req = [0u8; HEADER];
        Header {
            txid: 0,
            op: OP_OPEN_PLAY,
            status: 0,
            a: audio::pack_params(spec.rate, spec.channels, dos_fmt),
            b: 0, // automatic / active output routing
        }
        .put(&mut req);
        let mut rep = [0u8; HEADER];
        let mut rh = [0 as Handle; 1];
        let (n, nh) = sys::channel_call_h(
            ch,
            &req,
            &[MsgHandle { handle: dup, rights: sys::RIGHTS_SAME }],
            &mut rep,
            &mut rh,
            AUDIO_CALL_NS,
        )?;
        if nh > 0 && rh[0] != 0 {
            sys::handle_close(rh[0]);
        }
        let h = Header::get(&rep[..n]).ok_or(sys::ERR_INVALID_ARGS)?;
        if h.status != 0 {
            return Err(i64::from(h.status));
        }
        Ok(Self {
            ch,
            stream_id: h.a,
            ring,
            next_slot: 0,
            next_id: 1,
            in_flight: VecDeque::new(),
            in_flight_bytes: 0,
            period_frames: (h.b as u32).max(64),
        })
    }

    fn set_volume(&self, vol: u8, muted: bool) {
        if self.stream_id == 0 || self.ch == 0 {
            return;
        }
        let mut req = [0u8; HEADER];
        Header {
            txid: 0,
            op: OP_SET_STREAM_VOL,
            status: 0,
            a: self.stream_id,
            b: u64::from(vol.min(100)) | (u64::from(muted) << 8),
        }
        .put(&mut req);
        let mut rep = [0u8; HEADER];
        let _ = sys::channel_call(self.ch, &req, &mut rep, AUDIO_CALL_NS);
    }

    /// Pop all completed CQEs and return total bytes consumed by `audio.dsvc`.
    fn drain_cq(&mut self) -> usize {
        let mut consumed = 0usize;
        while let Some(cqe) = self.ring.pop_cq() {
            let n = self.in_flight.pop_front().unwrap_or(cqe.a as usize);
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(n);
            consumed += n;
        }
        consumed
    }

    /// Submit one PCM chunk non-blockingly if a ring slot is free.
    fn submit(&mut self, data: &[u8]) -> bool {
        if self.in_flight.len() >= RING_SLOTS as usize || data.is_empty() || data.len() > RING_SLOT_BYTES as usize {
            return false;
        }
        let slot = self.next_slot % RING_SLOTS;
        let off = slot * RING_SLOT_BYTES;
        if let Some(dst) = self.ring.data_mut(off, data.len() as u32) {
            dst.copy_from_slice(data);
        } else {
            return false;
        }
        let sqe = Sqe {
            id: self.next_id,
            op: RING_WRITE,
            a: self.stream_id,
            b: 0,
            buf_off: off,
            buf_len: data.len() as u32,
        };
        if !self.ring.push_sq(sqe) {
            return false;
        }
        self.next_id = self.next_id.wrapping_add(1);
        self.next_slot = self.next_slot.wrapping_add(1);
        self.in_flight.push_back(data.len());
        self.in_flight_bytes += data.len();
        let mut kick = [0u8; HEADER];
        Header { txid: 0, op: OP_KICK, status: 0, a: self.stream_id, b: 0 }.put(&mut kick);
        let _ = sys::channel_write(self.ch, &kick);
        true
    }

    fn close_inner(&mut self) {
        if self.stream_id == 0 || self.ch == 0 {
            return;
        }
        let mut req = [0u8; HEADER];
        Header { txid: 0, op: OP_CLOSE_STREAM, status: 0, a: self.stream_id, b: 0 }.put(&mut req);
        let mut rep = [0u8; HEADER];
        let _ = sys::channel_call(self.ch, &req, &mut rep, AUDIO_CALL_NS);
        self.stream_id = 0;
    }
}

impl Drop for AudioOut {
    fn drop(&mut self) {
        self.close_inner();
    }
}

// ---- Playback stream state ----------------------------------------------------------------------

struct PulseStream {
    channel: u32,
    index: u32,
    name: String,
    spec: SampleSpec,
    cmap: ChannelMap,
    cvol: CVolume,
    muted: bool,
    corked: bool,
    started: bool,
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    pcm: VecDeque<u8>,
    requested_bytes: usize,
    write_index: i64,
    read_index: i64,
    last_cqe_ns: u64,
    drain_tags: VecDeque<u32>,
    out: AudioOut,
}

impl PulseStream {
    fn frame_bytes(&self) -> usize {
        self.spec.frame_bytes().max(1)
    }

    fn bytes_per_sec(&self) -> u64 {
        u64::from(self.spec.rate).saturating_mul(self.frame_bytes() as u64).max(1)
    }

    /// Preferred per-SQE submission chunk (~15 ms, aligned to frame size, within `RING_SLOT_BYTES`).
    fn chunk_bytes(&self) -> usize {
        let fb = self.frame_bytes();
        let target = ((self.bytes_per_sec() * 15) / 1000) as usize;
        let max_slot = (RING_SLOT_BYTES as usize / fb) * fb;
        let aligned = (target / fb).max(64) * fb;
        aligned.clamp(fb, max_slot.max(fb))
    }

    /// Estimated current `read_index` (smoothly interpolated between CQEs, clamped to `write_index`).
    fn smooth_read_index(&self) -> i64 {
        if self.corked || self.out.in_flight_bytes == 0 || self.last_cqe_ns == 0 {
            return self.read_index;
        }
        let elapsed_ns = sys::clock_ns().saturating_sub(self.last_cqe_ns);
        let fb = self.frame_bytes() as u64;
        let est_frames = (elapsed_ns.saturating_mul(u64::from(self.spec.rate))) / 1_000_000_000;
        let est_bytes = (est_frames.saturating_mul(fb) as usize).min(self.out.in_flight_bytes);
        self.read_index.saturating_add(est_bytes as i64).min(self.write_index)
    }

    /// Drain completed CQEs from `audio.dsvc` and submit queued PCM non-blockingly.
    /// Returns `(consumed_bytes, submitted_any)`.
    fn pump_audio(&mut self) -> (usize, bool) {
        let consumed = self.out.drain_cq();
        if consumed > 0 {
            self.read_index = self.read_index.saturating_add(consumed as i64);
            self.last_cqe_ns = sys::clock_ns();
        }
        let mut submitted = false;
        if !self.corked {
            let fb = self.frame_bytes();
            let chunk = self.chunk_bytes();
            let mut scratch = [0u8; RING_SLOT_BYTES as usize];
            while self.out.in_flight.len() < RING_SLOTS as usize && self.pcm.len() >= fb {
                let avail = (self.pcm.len() / fb) * fb;
                let n = avail.min(chunk);
                if n == 0 {
                    break;
                }
                for b in scratch.iter_mut().take(n) {
                    *b = self.pcm.pop_front().unwrap_or(0);
                }
                if !self.out.submit(&scratch[..n]) {
                    // Put back on unexpected push failure.
                    for &b in scratch[..n].iter().rev() {
                        self.pcm.push_front(b);
                    }
                    break;
                }
                if self.last_cqe_ns == 0 {
                    self.last_cqe_ns = sys::clock_ns();
                }
                submitted = true;
            }
        }
        (consumed, submitted)
    }

    fn buffered_bytes(&self) -> usize {
        self.pcm.len().saturating_add(self.out.in_flight_bytes)
    }
}

// ---- Per-client PulseAudio connection -----------------------------------------------------------

struct Client {
    id: u32,
    sock: Rc<RefCell<UnixSock>>,
    version: u32,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    streams: BTreeMap<u32, PulseStream>,
    next_channel: u32,
    dead: bool,
}

impl Client {
    fn new(id: u32, sock: Rc<RefCell<UnixSock>>) -> Self {
        Self {
            id,
            sock,
            version: SERVER_VERSION,
            inbuf: Vec::new(),
            out: Vec::new(),
            streams: BTreeMap::new(),
            next_channel: 0,
            dead: false,
        }
    }

    fn send(&mut self, tw: TagWriter) {
        self.out.extend_from_slice(&tw.frame());
    }

    fn send_empty_reply(&mut self, tag: u32) {
        self.send(TagWriter::new(PA_COMMAND_REPLY, tag));
    }

    fn send_error(&mut self, tag: u32, code: u32) {
        let mut tw = TagWriter::new(PA_COMMAND_ERROR, tag);
        tw.u32(code);
        self.send(tw);
    }

    fn flush(&mut self) -> bool {
        if self.out.is_empty() {
            return false;
        }
        let data = core::mem::take(&mut self.out);
        let peer = self.sock.borrow().peer.upgrade();
        if let Some(p) = peer
            && let Ok(mut g) = p.try_borrow_mut()
        {
            if g.closed {
                self.dead = true;
                return false;
            }
            g.push(Msg { data, off: 0, fds: Vec::new(), from: None, cred: (0, 1000, 1000) });
            return true;
        }
        self.dead = true;
        false
    }
}

// ---- Cached sink metadata from `audio.dsvc` -----------------------------------------------------

struct SinkCache {
    name: String,
    rate: u32,
    channels: u8,
    volume: u8,
    muted: bool,
    updated_ns: u64,
}

impl SinkCache {
    fn default_sink() -> Self {
        Self {
            name: String::from("D-OS Audio"),
            rate: 48_000,
            channels: 2,
            volume: 100,
            muted: false,
            updated_ns: 0,
        }
    }

    fn refresh(&mut self, audio_ep: Handle) {
        let now = sys::clock_ns();
        if self.updated_ns != 0 && now.saturating_sub(self.updated_ns) < 1_000_000_000 {
            return;
        }
        self.updated_ns = now;
        let mut devs = [DeviceEntry::empty(); 8];
        if let Ok(n) = audio::list_devices(audio_ep, &mut devs)
            && let Some(d) = devs[..n].iter().find(|d| d.active_out && d.online).or_else(|| devs[..n].iter().find(|d| d.online))
        {
            let nm = d.name_str();
            if !nm.is_empty() {
                self.name = String::from(nm);
            }
            self.rate = d.rate.clamp(8_000, 192_000);
            self.channels = d.channels.clamp(1, 2);
            self.volume = d.volume.min(100);
            self.muted = d.muted;
        }
    }

    fn pa_volume(&self) -> u32 {
        (u32::from(self.volume) * PA_VOLUME_NORM) / 100
    }
}

// ---- PulseAudio server --------------------------------------------------------------------------

pub struct PulseServer {
    audio_ep: Handle,
    arm_needed: bool,
    clients: Vec<Client>,
    next_client_id: u32,
    next_stream_index: u32,
    sink: SinkCache,
}

impl PulseServer {
    pub fn new(audio_ep: Handle) -> Self {
        Self {
            audio_ep,
            arm_needed: audio_ep != 0,
            clients: Vec::new(),
            next_client_id: 1,
            next_stream_index: 1,
            sink: SinkCache::default_sink(),
        }
    }

    pub fn take_arm_request(&mut self) -> bool {
        core::mem::take(&mut self.arm_needed)
    }

    pub fn add_client(&mut self, sock: Rc<RefCell<UnixSock>>) -> bool {
        if self.clients.len() >= MAX_CLIENTS {
            return false;
        }
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.wrapping_add(1).max(1);
        self.clients.push(Client::new(id, sock));
        true
    }

    /// True if any client holds an active (non-corked) playback stream that may produce CQEs or drains.
    pub fn has_active_streams(&self) -> bool {
        self.clients.iter().any(|c| {
            c.streams
                .values()
                .any(|s| !s.corked && (!s.pcm.is_empty() || s.out.in_flight_bytes > 0 || !s.drain_tags.is_empty()))
        })
    }

    /// Process incoming client frames, pump `audio.dsvc` rings, send `PA_COMMAND_REQUEST` /
    /// drain completions, and flush outgoing frames. Returns `true` if any client socket changed.
    pub fn pump(&mut self) -> bool {
        let mut woke = false;
        let audio_ep = self.audio_ep;
        for ci in 0..self.clients.len() {
            // 1. Drain incoming bytes from UnixSock.
            {
                let c = &mut self.clients[ci];
                let mut g = c.sock.borrow_mut();
                if g.rx_bytes() > 0 {
                    let max = g.rx_bytes().min(MAX_PACKET);
                    let (data, _fds, _, _) = g.take(max, false, true);
                    c.inbuf.extend_from_slice(&data);
                }
                if g.eof && g.rx_bytes() == 0 && c.inbuf.is_empty() {
                    c.dead = true;
                }
            }

            // 2. Parse and dispatch complete pstream frames (20-byte header + payload).
            loop {
                let (plen, channel, offset, flags) = {
                    let c = &self.clients[ci];
                    if c.dead || c.inbuf.len() < 20 {
                        break;
                    }
                    let plen = u32::from_be_bytes([c.inbuf[0], c.inbuf[1], c.inbuf[2], c.inbuf[3]]) as usize;
                    let channel = u32::from_be_bytes([c.inbuf[4], c.inbuf[5], c.inbuf[6], c.inbuf[7]]);
                    let off_hi = u32::from_be_bytes([c.inbuf[8], c.inbuf[9], c.inbuf[10], c.inbuf[11]]);
                    let off_lo = u32::from_be_bytes([c.inbuf[12], c.inbuf[13], c.inbuf[14], c.inbuf[15]]);
                    let flags = u32::from_be_bytes([c.inbuf[16], c.inbuf[17], c.inbuf[18], c.inbuf[19]]);
                    let offset = ((off_hi as i64) << 32) | (off_lo as i64);
                    if plen > MAX_PACKET {
                        self.clients[ci].dead = true;
                        break;
                    }
                    if c.inbuf.len() < 20 + plen {
                        break;
                    }
                    (plen, channel, offset, flags)
                };
                let payload: Vec<u8> = self.clients[ci].inbuf.drain(..20 + plen).skip(20).collect();
                if channel == CONTROL_CHANNEL {
                    self.handle_command(ci, &payload);
                } else if flags & 0xC000_0000 == 0 {
                    // Inline PCM memblock packet for playback stream `channel`.
                    self.handle_pcm_data(ci, channel, offset, flags & 0xFF, &payload);
                }
            }

            // 3. Pump every playback stream's `audio.dsvc` IoRing and issue flow-control requests.
            if audio_ep != 0 {
                let c = &mut self.clients[ci];
                let mut requests: Vec<(u32, u32)> = Vec::new();
                let mut drains: Vec<u32> = Vec::new();
                for s in c.streams.values_mut() {
                    let _ = s.pump_audio();
                    // Issue PA_COMMAND_REQUEST whenever buffered + already-requested falls below tlength.
                    if !s.corked {
                        let buffered = s.buffered_bytes();
                        let in_pipe = buffered.saturating_add(s.requested_bytes);
                        let tlen = s.tlength as usize;
                        let want = tlen.saturating_sub(in_pipe);
                        let fb = s.frame_bytes();
                        let thresh = (s.minreq as usize).max(fb);
                        if want >= thresh || (buffered == 0 && want >= fb) {
                            let req = (want / fb) * fb;
                            if req > 0 {
                                s.requested_bytes = s.requested_bytes.saturating_add(req);
                                requests.push((s.channel, req as u32));
                            }
                        }
                    }
                    // Complete pending drains once all queued & in-flight audio is consumed.
                    if !s.drain_tags.is_empty() && s.pcm.is_empty() && s.out.in_flight_bytes == 0 {
                        while let Some(tag) = s.drain_tags.pop_front() {
                            drains.push(tag);
                        }
                    }
                }
                for (ch, nbytes) in requests {
                    let mut tw = TagWriter::new(PA_COMMAND_REQUEST, INVALID_INDEX);
                    tw.u32(ch);
                    tw.u32(nbytes);
                    c.send(tw);
                }
                for tag in drains {
                    c.send_empty_reply(tag);
                }
            }

            // 4. Flush outgoing frames back to client UnixSock.
            if self.clients[ci].flush() {
                woke = true;
            }
        }
        self.clients.retain(|c| !c.dead);
        woke
    }

    fn handle_pcm_data(&mut self, ci: usize, channel: u32, offset: i64, seek_mode: u32, data: &[u8]) {
        let c = &mut self.clients[ci];
        let version = c.version;
        let Some(s) = c.streams.get_mut(&channel) else {
            return;
        };
        // Handle relative rewind/advance if requested (seek_mode 0 = PA_SEEK_RELATIVE).
        if seek_mode == 0 && offset < 0 {
            let rewind = (-offset) as usize;
            let drop_n = rewind.min(s.pcm.len());
            for _ in 0..drop_n {
                s.pcm.pop_back();
            }
            s.write_index = s.write_index.saturating_sub(drop_n as i64);
        }
        s.requested_bytes = s.requested_bytes.saturating_sub(data.len());
        let cap = (s.maxlength as usize).min(MAX_STREAM_BUF);
        let room = cap.saturating_sub(s.pcm.len());
        let take = data.len().min(room);
        s.pcm.extend(&data[..take]);
        s.write_index = s.write_index.saturating_add(data.len() as i64);
        let send_started = !s.started && !s.corked && version >= 14;
        if send_started {
            s.started = true;
        }
        let _ = s.pump_audio();
        if send_started {
            let mut tw = TagWriter::new(PA_COMMAND_STARTED, INVALID_INDEX);
            tw.u32(channel);
            c.send(tw);
        }
    }

    fn handle_command(&mut self, ci: usize, payload: &[u8]) {
        let mut r = TagReader::new(payload);
        let Some(cmd) = r.u32() else { return };
        let Some(tag) = r.u32() else { return };

        match cmd {
            PA_COMMAND_AUTH => {
                let raw_ver = r.u32().unwrap_or(SERVER_VERSION);
                let client_ver = raw_ver & 0xFFFF;
                let _cookie = r.arbitrary();
                let negotiated = client_ver.clamp(12, SERVER_VERSION);
                self.clients[ci].version = negotiated;
                // Bit 31 (SHM) and Bit 30 (MEMFD) intentionally left 0: inline stream mode.
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                tw.u32(negotiated);
                self.clients[ci].send(tw);
            }
            PA_COMMAND_SET_CLIENT_NAME => {
                let version = self.clients[ci].version;
                if version >= 13 {
                    let _ = r.proplist();
                    let cid = self.clients[ci].id;
                    let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                    tw.u32(cid);
                    self.clients[ci].send(tw);
                } else {
                    let _ = r.string();
                    self.clients[ci].send_empty_reply(tag);
                }
            }
            PA_COMMAND_GET_SERVER_INFO => {
                self.sink.refresh(self.audio_ep);
                let version = self.clients[ci].version;
                let ss = SampleSpec { format: PA_SAMPLE_S16LE, channels: self.sink.channels, rate: self.sink.rate };
                let cm = ChannelMap::default_for(ss.channels);
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                tw.string(Some("pulseaudio"));
                tw.string(Some("17.0"));
                tw.string(Some("user"));
                tw.string(Some("dos"));
                tw.sample_spec(ss);
                tw.string(Some("dos_sink"));
                tw.string(None); // playback-only: no capture source
                tw.u32(0x444F_5330);
                if version >= 15 {
                    tw.channel_map(&cm);
                }
                self.clients[ci].send(tw);
            }
            PA_COMMAND_GET_SINK_INFO => {
                let idx = r.u32().unwrap_or(INVALID_INDEX);
                let name = r.string().unwrap_or(None).and_then(|b| core::str::from_utf8(b).ok());
                let matched = idx == 0
                    || (idx == INVALID_INDEX && matches!(name, None | Some("") | Some("dos_sink") | Some("@DEFAULT_SINK@")));
                if !matched {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                    return;
                }
                self.sink.refresh(self.audio_ep);
                let version = self.clients[ci].version;
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                self.write_sink_info(&mut tw, version);
                self.clients[ci].send(tw);
            }
            PA_COMMAND_GET_SINK_INFO_LIST => {
                self.sink.refresh(self.audio_ep);
                let version = self.clients[ci].version;
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                self.write_sink_info(&mut tw, version);
                self.clients[ci].send(tw);
            }
            PA_COMMAND_LOOKUP_SINK => {
                let name = r.string().unwrap_or(None).and_then(|b| core::str::from_utf8(b).ok());
                if matches!(name, None | Some("") | Some("dos_sink") | Some("@DEFAULT_SINK@")) {
                    let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                    tw.u32(0);
                    self.clients[ci].send(tw);
                } else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                }
            }
            PA_COMMAND_GET_SOURCE_INFO | PA_COMMAND_LOOKUP_SOURCE => {
                self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
            }
            PA_COMMAND_GET_SOURCE_INFO_LIST
            | PA_COMMAND_GET_CARD_INFO_LIST
            | PA_COMMAND_GET_MODULE_INFO_LIST
            | PA_COMMAND_GET_CLIENT_INFO_LIST
            | PA_COMMAND_GET_SOURCE_OUTPUT_INFO_LIST
            | PA_COMMAND_GET_SAMPLE_INFO_LIST => {
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_CREATE_RECORD_STREAM => {
                // Playback-only capability: capture is strictly refused.
                self.clients[ci].send_error(tag, PA_ERR_ACCESS);
            }
            PA_COMMAND_CREATE_PLAYBACK_STREAM => {
                self.cmd_create_playback_stream(ci, tag, &mut r);
            }
            PA_COMMAND_DELETE_PLAYBACK_STREAM => {
                if let Some(ch) = r.u32() {
                    self.clients[ci].streams.remove(&ch);
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_GET_PLAYBACK_LATENCY => {
                let Some(ch) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let (tv_sec, tv_usec) = r.timeval().unwrap_or((0, 0));
                let version = self.clients[ci].version;
                let Some(s) = self.clients[ci].streams.get(&ch) else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                    return;
                };
                let read_idx = s.smooth_read_index();
                let write_idx = s.write_index;
                let playing = !s.corked && (s.out.in_flight_bytes > 0 || !s.pcm.is_empty());
                let sink_usec = (u64::from(s.out.period_frames) * 2 * 1_000_000) / u64::from(s.spec.rate).max(1);
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                tw.usec(sink_usec);
                tw.usec(0); // source_usec
                tw.bool(playing);
                tw.timeval(tv_sec, tv_usec);
                tw.timeval(tv_sec, tv_usec);
                tw.s64(write_idx);
                tw.s64(read_idx);
                if version >= 13 {
                    tw.u64(0); // underrun_for
                    tw.u64(read_idx.max(0) as u64); // playing_for
                }
                self.clients[ci].send(tw);
            }
            PA_COMMAND_CORK_PLAYBACK_STREAM => {
                let Some(ch) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let cork = r.bool().unwrap_or(false);
                let version = self.clients[ci].version;
                let mut send_started = false;
                if let Some(s) = self.clients[ci].streams.get_mut(&ch) {
                    s.corked = cork;
                    if !cork {
                        let _ = s.pump_audio();
                        if !s.started && version >= 14 {
                            s.started = true;
                            send_started = true;
                        }
                    }
                }
                self.clients[ci].send_empty_reply(tag);
                if send_started {
                    let mut tw = TagWriter::new(PA_COMMAND_STARTED, INVALID_INDEX);
                    tw.u32(ch);
                    self.clients[ci].send(tw);
                }
            }
            PA_COMMAND_FLUSH_PLAYBACK_STREAM => {
                if let Some(ch) = r.u32()
                    && let Some(s) = self.clients[ci].streams.get_mut(&ch)
                {
                    s.pcm.clear();
                    s.write_index = s.read_index.saturating_add(s.out.in_flight_bytes as i64);
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_TRIGGER_PLAYBACK_STREAM | PA_COMMAND_PREBUF_PLAYBACK_STREAM => {
                if let Some(ch) = r.u32()
                    && let Some(s) = self.clients[ci].streams.get_mut(&ch)
                {
                    let _ = s.pump_audio();
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_DRAIN_PLAYBACK_STREAM => {
                let Some(ch) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                if let Some(s) = self.clients[ci].streams.get_mut(&ch) {
                    let _ = s.pump_audio();
                    if s.pcm.is_empty() && s.out.in_flight_bytes == 0 {
                        self.clients[ci].send_empty_reply(tag);
                    } else {
                        s.drain_tags.push_back(tag);
                    }
                } else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                }
            }
            PA_COMMAND_SET_SINK_INPUT_VOLUME => {
                let Some(idx) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let Some(cv) = r.cvolume() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                if let Some(s) = self.clients[ci].streams.values_mut().find(|s| s.index == idx) {
                    s.cvol = cv;
                    s.out.set_volume(s.cvol.avg_percent(), s.muted);
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_SET_SINK_INPUT_MUTE => {
                let Some(idx) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let muted = r.bool().unwrap_or(false);
                if let Some(s) = self.clients[ci].streams.values_mut().find(|s| s.index == idx) {
                    s.muted = muted;
                    s.out.set_volume(s.cvol.avg_percent(), s.muted);
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_GET_SINK_INPUT_INFO => {
                let idx = r.u32().unwrap_or(INVALID_INDEX);
                let version = self.clients[ci].version;
                let cid = self.clients[ci].id;
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                if let Some(s) = self.clients[ci].streams.values().find(|s| s.index == idx) {
                    write_sink_input_info(&mut tw, s, cid, version);
                    self.clients[ci].send(tw);
                } else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                }
            }
            PA_COMMAND_GET_SINK_INPUT_INFO_LIST => {
                let version = self.clients[ci].version;
                let cid = self.clients[ci].id;
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                for s in self.clients[ci].streams.values() {
                    write_sink_input_info(&mut tw, s, cid, version);
                }
                self.clients[ci].send(tw);
            }
            PA_COMMAND_SET_PLAYBACK_STREAM_BUFFER_ATTR => {
                let Some(ch) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let req_max = r.u32().unwrap_or(INVALID_INDEX);
                let req_tlen = r.u32().unwrap_or(INVALID_INDEX);
                let req_prebuf = r.u32().unwrap_or(INVALID_INDEX);
                let req_minreq = r.u32().unwrap_or(INVALID_INDEX);
                let version = self.clients[ci].version;
                let Some(s) = self.clients[ci].streams.get_mut(&ch) else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                    return;
                };
                let (maxlength, tlength, prebuf, minreq) = normalize_buf_attr(s.spec, req_max, req_tlen, req_prebuf, req_minreq);
                s.maxlength = maxlength;
                s.tlength = tlength;
                s.prebuf = prebuf;
                s.minreq = minreq;
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                tw.u32(maxlength);
                tw.u32(tlength);
                tw.u32(prebuf);
                tw.u32(minreq);
                if version >= 13 {
                    tw.usec(20_000);
                }
                self.clients[ci].send(tw);
            }
            PA_COMMAND_UPDATE_PLAYBACK_STREAM_SAMPLE_RATE => {
                let Some(ch) = r.u32() else {
                    self.clients[ci].send_error(tag, PA_ERR_INVALID);
                    return;
                };
                let rate = r.u32().unwrap_or(48_000).clamp(8_000, 192_000);
                let audio_ep = self.audio_ep;
                let Some(s) = self.clients[ci].streams.get_mut(&ch) else {
                    self.clients[ci].send_error(tag, PA_ERR_NOENTITY);
                    return;
                };
                if s.spec.rate != rate {
                    let mut new_spec = s.spec;
                    new_spec.rate = rate;
                    if let Ok(new_out) = AudioOut::open(audio_ep, new_spec) {
                        new_out.set_volume(s.cvol.avg_percent(), s.muted);
                        s.spec = new_spec;
                        s.out = new_out;
                    }
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_SET_PLAYBACK_STREAM_NAME => {
                if let Some(ch) = r.u32()
                    && let Some(Some(raw)) = r.string()
                    && let Ok(nm) = core::str::from_utf8(raw)
                    && let Some(s) = self.clients[ci].streams.get_mut(&ch)
                {
                    s.name = String::from(nm);
                }
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_SUBSCRIBE
            | PA_COMMAND_UPDATE_PLAYBACK_STREAM_PROPLIST
            | PA_COMMAND_UPDATE_CLIENT_PROPLIST
            | PA_COMMAND_REMOVE_PLAYBACK_STREAM_PROPLIST
            | PA_COMMAND_REMOVE_CLIENT_PROPLIST => {
                self.clients[ci].send_empty_reply(tag);
            }
            PA_COMMAND_STAT => {
                let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
                for _ in 0..5 {
                    tw.u32(0);
                }
                self.clients[ci].send(tw);
            }
            PA_COMMAND_EXIT => {
                self.clients[ci].send_error(tag, PA_ERR_ACCESS);
            }
            _ => {
                self.clients[ci].send_error(tag, PA_ERR_COMMAND);
            }
        }
    }

    fn cmd_create_playback_stream(&mut self, ci: usize, tag: u32, r: &mut TagReader<'_>) {
        if self.audio_ep == 0 {
            self.clients[ci].send_error(tag, PA_ERR_ACCESS);
            return;
        }
        if self.clients[ci].streams.len() >= MAX_STREAMS {
            self.clients[ci].send_error(tag, PA_ERR_INTERNAL);
            return;
        }
        let version = self.clients[ci].version;
        let mut name = String::from("playback");
        if version < 13
            && let Some(Some(s)) = r.string()
            && let Ok(st) = core::str::from_utf8(s)
        {
            name = String::from(st);
        }
        let Some(mut spec) = r.sample_spec() else {
            self.clients[ci].send_error(tag, PA_ERR_INVALID);
            return;
        };
        let Some(mut cmap) = r.channel_map() else {
            self.clients[ci].send_error(tag, PA_ERR_INVALID);
            return;
        };
        let _sink_idx = r.u32();
        let _sink_name = r.string();
        let req_max = r.u32().unwrap_or(INVALID_INDEX);
        let corked = r.bool().unwrap_or(false);
        let req_tlen = r.u32().unwrap_or(INVALID_INDEX);
        let req_prebuf = r.u32().unwrap_or(INVALID_INDEX);
        let req_minreq = r.u32().unwrap_or(INVALID_INDEX);
        let _syncid = r.u32();
        let mut cvol = r.cvolume().unwrap_or_else(|| CVolume::norm(spec.channels.clamp(1, 8)));

        let mut muted = false;
        let mut volume_set = false;
        let mut muted_set = false;
        if version >= 12 {
            // no_remap, no_remix, fix_format, fix_rate, fix_channels, no_move, variable_rate
            for _ in 0..7 {
                let _ = r.bool();
            }
        }
        if version >= 13 {
            muted = r.bool().unwrap_or(false);
            let _adjust_latency = r.bool();
            if let Some(props) = r.proplist() {
                for (k, v) in props {
                    if k == "media.name" && !v.is_empty() {
                        name = v;
                    }
                }
            }
        }
        if version >= 14 {
            volume_set = r.bool().unwrap_or(false);
            let _early_requests = r.bool();
        }
        if version >= 15 {
            muted_set = r.bool().unwrap_or(false);
            let _dont_inhibit = r.bool();
            let _fail_on_suspend = r.bool();
        }
        if version >= 17 {
            let _relative_volume = r.bool();
        }
        if version >= 18 {
            let _passthrough = r.bool();
        }
        if version >= 21
            && let Some(n_formats) = r.u8()
        {
            for _ in 0..n_formats {
                if r.skip_format_info().is_none() {
                    break;
                }
            }
        }

        // Validate / normalize sample spec for `audio.dsvc`.
        if spec.channels == 0 {
            spec.channels = 2;
        }
        spec.channels = spec.channels.clamp(1, 8);
        if spec.rate == 0 {
            spec.rate = 48_000;
        }
        spec.rate = spec.rate.clamp(8_000, 192_000);
        if spec.to_dos_format().is_none() {
            spec.format = PA_SAMPLE_S16LE;
        }
        if cmap.channels != spec.channels {
            cmap = ChannelMap::default_for(spec.channels);
        }
        if !volume_set || cvol.channels != spec.channels {
            cvol = CVolume::norm(spec.channels);
        }
        if !muted_set {
            muted = false;
        }

        let out = match AudioOut::open(self.audio_ep, spec) {
            Ok(o) => o,
            Err(_) => {
                self.clients[ci].send_error(tag, PA_ERR_INTERNAL);
                return;
            }
        };
        if volume_set || muted {
            out.set_volume(cvol.avg_percent(), muted);
        }

        let (maxlength, tlength, prebuf, minreq) = normalize_buf_attr(spec, req_max, req_tlen, req_prebuf, req_minreq);
        let channel = self.clients[ci].next_channel;
        self.clients[ci].next_channel = channel.wrapping_add(1);
        let index = self.next_stream_index;
        self.next_stream_index = index.wrapping_add(1).max(1);

        let stream = PulseStream {
            channel,
            index,
            name,
            spec,
            cmap: cmap.clone(),
            cvol,
            muted,
            corked,
            started: false,
            maxlength,
            tlength,
            prebuf,
            minreq,
            pcm: VecDeque::new(),
            requested_bytes: tlength as usize,
            write_index: 0,
            read_index: 0,
            last_cqe_ns: 0,
            drain_tags: VecDeque::new(),
            out,
        };
        self.clients[ci].streams.insert(channel, stream);

        let mut tw = TagWriter::new(PA_COMMAND_REPLY, tag);
        tw.u32(channel);
        tw.u32(index);
        tw.u32(tlength); // initial requested_bytes credit
        if version >= 9 {
            tw.u32(maxlength);
            tw.u32(tlength);
            tw.u32(prebuf);
            tw.u32(minreq);
        }
        if version >= 12 {
            tw.sample_spec(spec);
            tw.channel_map(&cmap);
            tw.u32(0); // sink_index
            tw.string(Some("dos_sink"));
            tw.bool(false); // sink_suspended
        }
        if version >= 13 {
            tw.usec(20_000); // configured_sink_latency
        }
        if version >= 21 {
            tw.format_info_pcm();
        }
        self.clients[ci].send(tw);
    }

    fn write_sink_info(&self, tw: &mut TagWriter, version: u32) {
        let ss = SampleSpec { format: PA_SAMPLE_S16LE, channels: self.sink.channels, rate: self.sink.rate };
        let cm = ChannelMap::default_for(ss.channels);
        let vol = self.sink.pa_volume();
        let mut cv = CVolume::norm(ss.channels);
        for v in cv.values.iter_mut().take(ss.channels as usize) {
            *v = vol;
        }
        tw.u32(0); // index
        tw.string(Some("dos_sink"));
        tw.string(Some(&self.sink.name));
        tw.sample_spec(ss);
        tw.channel_map(&cm);
        tw.u32(INVALID_INDEX); // owner_module
        tw.cvolume(&cv);
        tw.bool(self.sink.muted);
        tw.u32(0); // monitor_source
        tw.string(Some("dos_sink.monitor"));
        tw.usec(15_000); // latency
        tw.string(Some("module-dos-audio.c"));
        tw.u32(0x22); // PA_SINK_LATENCY | PA_SINK_DECIBEL_VOLUME
        if version >= 13 {
            tw.proplist(&[("device.description", &self.sink.name), ("device.class", "sound")]);
            tw.usec(20_000); // configured_latency
        }
        if version >= 15 {
            tw.volume(PA_VOLUME_NORM); // base_volume
            tw.u32(0); // PA_SINK_RUNNING
            tw.u32(PA_VOLUME_NORM + 1); // n_volume_steps
            tw.u32(INVALID_INDEX); // card
        }
        if version >= 16 {
            tw.u32(0); // n_ports
            tw.string(None); // active_port
        }
        if version >= 21 {
            tw.u8(1); // n_formats
            tw.format_info_pcm();
        }
    }
}

fn write_sink_input_info(tw: &mut TagWriter, s: &PulseStream, client_id: u32, version: u32) {
    tw.u32(s.index);
    tw.string(Some(&s.name));
    tw.u32(INVALID_INDEX); // owner_module
    tw.u32(client_id);
    tw.u32(0); // sink index
    tw.sample_spec(s.spec);
    tw.channel_map(&s.cmap);
    tw.cvolume(&s.cvol);
    tw.usec(20_000); // buffer_usec
    tw.usec(15_000); // sink_usec
    tw.string(Some("copy")); // resample_method
    tw.string(Some("protocol-native.c")); // driver
    if version >= 11 {
        tw.bool(s.muted);
    }
    if version >= 13 {
        tw.proplist(&[("media.name", &s.name)]);
    }
    if version >= 19 {
        tw.bool(s.corked);
    }
    if version >= 20 {
        tw.bool(true); // has_volume
        tw.bool(true); // volume_writable
    }
    if version >= 21 {
        tw.format_info_pcm();
    }
}

fn normalize_buf_attr(spec: SampleSpec, req_max: u32, req_tlen: u32, req_prebuf: u32, req_minreq: u32) -> (u32, u32, u32, u32) {
    let fb = spec.frame_bytes().max(1) as u32;
    let align = |v: u32| (v / fb).max(1) * fb;
    let bps = spec.rate.saturating_mul(fb).max(fb);
    let default_tlen = align(((bps as u64 * 80) / 1000) as u32).clamp(align(4096), align(262_144));
    let tlength = if req_tlen == INVALID_INDEX || req_tlen == 0 {
        default_tlen
    } else {
        align(req_tlen).clamp(fb.saturating_mul(64), align(262_144))
    };
    let maxlength = if req_max == INVALID_INDEX || req_max < tlength {
        align(tlength.saturating_mul(2)).clamp(align(65_536), align(MAX_STREAM_BUF as u32))
    } else {
        align(req_max).clamp(tlength, align(MAX_STREAM_BUF as u32))
    };
    let minreq = if req_minreq == INVALID_INDEX || req_minreq == 0 {
        align(tlength / 4).clamp(fb.saturating_mul(32), tlength)
    } else {
        align(req_minreq).clamp(fb, tlength)
    };
    let prebuf = if req_prebuf == INVALID_INDEX {
        minreq
    } else {
        align(req_prebuf.min(tlength))
    };
    (maxlength, tlength, prebuf, minreq)
}
