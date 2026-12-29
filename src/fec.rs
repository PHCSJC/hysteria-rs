use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const FEC_TYPE_DATA: u8 = 0x01;
pub const FEC_TYPE_PARITY: u8 = 0x02;

pub const FEC_DATA_HDR: usize = 6;
pub const FEC_PARITY_HDR: usize = 8;
pub const FEC_LEN_PREFIX: usize = 2;
pub const FEC_MAX_OVERHEAD: usize = FEC_PARITY_HDR + FEC_LEN_PREFIX;

pub const FEC_MAX_DATA: usize = 8;
pub const FEC_MAX_PARITY: usize = 2;
pub const FEC_FLUSH_DELAY: Duration = Duration::from_millis(8);
pub const FEC_SMALL_DUP_MAX: usize = 300;
pub const FEC_MAX_GROUPS: usize = 512;
pub const FEC_GROUP_TTL: Duration = Duration::from_secs(2);
pub const FEC_SWEEP_INTERVAL: Duration = Duration::from_millis(200);

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: [[u8; 256]; 256],
}

fn gf() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut mul = [[0u8; 256]; 256];
        let mut x = 1usize;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        for a in 1..256 {
            for b in 1..256 {
                mul[a][b] = exp[log[a] as usize + log[b] as usize];
            }
        }
        GfTables { exp, log, mul }
    })
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    let t = gf();
    debug_assert_ne!(a, 0);
    t.exp[255 - t.log[a as usize] as usize]
}

#[inline]
fn cauchy(parity_idx: usize, data_idx: usize, parity_cnt: usize) -> u8 {
    gf_inv((parity_idx as u8) ^ ((parity_cnt + data_idx) as u8))
}

#[inline]
fn mul_add(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
        return;
    }
    let row = &gf().mul[coeff as usize];
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[*s as usize];
    }
}

fn invert_gf(m: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = m.len();
    let mut inv = vec![vec![0u8; n]; n];
    let mut work = m.to_vec();
    for i in 0..n {
        inv[i][i] = 1;
    }
    for col in 0..n {
        let pivot = (col..n).find(|&r| work[r][col] != 0)?;
        if pivot != col {
            work.swap(col, pivot);
            inv.swap(col, pivot);
        }
        let scale = gf_inv(work[col][col]);
        if scale != 1 {
            let row = &gf().mul[scale as usize];
            for j in 0..n {
                work[col][j] = row[work[col][j] as usize];
                inv[col][j] = row[inv[col][j] as usize];
            }
        }
        let wc = work[col].clone();
        let ic = inv[col].clone();
        for r in 0..n {
            if r == col || work[r][col] == 0 {
                continue;
            }
            let f = work[r][col];
            mul_add(&mut work[r], &wc, f);
            mul_add(&mut inv[r], &ic, f);
        }
    }
    Some(inv)
}

fn choose_parity(data_cnt: usize, max_orig_len: usize) -> usize {
    match data_cnt {
        0 => 0,
        1 if max_orig_len <= FEC_SMALL_DUP_MAX => 1,
        1 => 0,
        2..=4 => 1,
        _ => FEC_MAX_PARITY,
    }
}

fn encode_parity(gid: u16, shards: &[Vec<u8>], max_len: usize, m: usize) -> Vec<Vec<u8>> {
    let k = shards.len();
    let mut out = Vec::with_capacity(m);
    for p in 0..m {
        let mut pkt = vec![0u8; FEC_PARITY_HDR + max_len];
        pkt[0] = FEC_TYPE_PARITY;
        pkt[1..3].copy_from_slice(&gid.to_be_bytes());
        pkt[3] = (k + p) as u8;
        pkt[4] = k as u8;
        pkt[5] = m as u8;
        pkt[6..8].copy_from_slice(&(max_len as u16).to_be_bytes());
        let body = &mut pkt[FEC_PARITY_HDR..];
        for (j, sh) in shards.iter().enumerate() {
            mul_add(body, sh, cauchy(p, j, m));
        }
        out.push(pkt);
    }
    out
}

pub struct FecEncoder {
    group_id: u16,
    shards: Vec<Vec<u8>>,
    max_len: usize,
    first_at: Option<Instant>,
}

impl Default for FecEncoder {
    fn default() -> Self {
        Self {
            group_id: 0,
            shards: Vec::with_capacity(FEC_MAX_DATA),
            max_len: 0,
            first_at: None,
        }
    }
}

impl FecEncoder {
    /// Encodes one data shard (returned immediately for zero delay) plus optional
    /// parity shards when the group fills.
    pub fn push(&mut self, payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let orig_len = payload.len();
        let shard_len = FEC_LEN_PREFIX + orig_len;
        let gid = self.group_id;
        let idx = self.shards.len();

        let mut data_pkt = Vec::with_capacity(FEC_DATA_HDR + orig_len);
        data_pkt.push(FEC_TYPE_DATA);
        data_pkt.extend_from_slice(&gid.to_be_bytes());
        data_pkt.push(idx as u8);
        data_pkt.extend_from_slice(&(orig_len as u16).to_be_bytes());
        data_pkt.extend_from_slice(payload);

        let mut rs = Vec::with_capacity(shard_len);
        rs.extend_from_slice(&(orig_len as u16).to_be_bytes());
        rs.extend_from_slice(payload);
        if self.shards.is_empty() {
            self.first_at = Some(Instant::now());
        }
        if shard_len > self.max_len {
            self.max_len = shard_len;
        }
        self.shards.push(rs);

        let parities = if self.shards.len() >= FEC_MAX_DATA {
            self.take_parity()
        } else {
            Vec::new()
        };
        (data_pkt, parities)
    }

    pub fn flush_if_due(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if let Some(t0) = self.first_at {
            if !self.shards.is_empty() && now.duration_since(t0) >= FEC_FLUSH_DELAY {
                return self.take_parity();
            }
        }
        Vec::new()
    }

    fn take_parity(&mut self) -> Vec<Vec<u8>> {
        let gid = self.group_id;
        let shards = std::mem::take(&mut self.shards);
        let max_len = self.max_len;
        self.max_len = 0;
        self.first_at = None;
        self.group_id = self.group_id.wrapping_add(1);
        let m = choose_parity(shards.len(), max_len.saturating_sub(FEC_LEN_PREFIX));
        if m == 0 {
            return Vec::new();
        }
        encode_parity(gid, &shards, max_len, m)
    }
}

struct FecGroup {
    at: Instant,
    k: usize,
    m: usize,
    shard_len: usize,
    completed: bool,
    delivered: [bool; FEC_MAX_DATA],
    shards: [Option<Vec<u8>>; FEC_MAX_DATA + FEC_MAX_PARITY],
}

impl FecGroup {
    fn new(at: Instant) -> Self {
        Self {
            at,
            k: 0,
            m: 0,
            shard_len: 0,
            completed: false,
            delivered: [false; FEC_MAX_DATA],
            shards: Default::default(),
        }
    }
}

pub struct FecDecoder {
    groups: HashMap<u16, FecGroup>,
    last_sweep: Instant,
}

impl Default for FecDecoder {
    fn default() -> Self {
        Self {
            groups: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

impl FecDecoder {
    pub fn feed(&mut self, raw: &[u8]) -> Vec<Vec<u8>> {
        if raw.len() < FEC_DATA_HDR {
            return Vec::new();
        }
        let typ = raw[0];
        let gid = u16::from_be_bytes([raw[1], raw[2]]);
        let idx = raw[3] as usize;
        let now = Instant::now();

        if self.groups.len() >= FEC_MAX_GROUPS
            || now.duration_since(self.last_sweep) >= FEC_SWEEP_INTERVAL
        {
            self.groups.retain(|_, g| now.duration_since(g.at) <= FEC_GROUP_TTL);
            self.last_sweep = now;
        }
        if !self.groups.contains_key(&gid) && self.groups.len() >= FEC_MAX_GROUPS {
            if let Some((&oldest_id, _)) = self.groups.iter().min_by_key(|(_, g)| g.at) {
                self.groups.remove(&oldest_id);
            }
        }
        let g = self.groups.entry(gid).or_insert_with(|| FecGroup::new(now));
        if g.completed {
            return Vec::new();
        }
        g.at = now;

        let mut out = Vec::new();
        match typ {
            FEC_TYPE_DATA => {
                if idx >= FEC_MAX_DATA {
                    return Vec::new();
                }
                let orig_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
                if orig_len != raw.len() - FEC_DATA_HDR || g.delivered[idx] {
                    return Vec::new();
                }
                g.delivered[idx] = true;
                out.push(raw[FEC_DATA_HDR..].to_vec());
                g.shards[idx] = Some(raw[4..].to_vec());
            }
            FEC_TYPE_PARITY => {
                if raw.len() < FEC_PARITY_HDR {
                    return Vec::new();
                }
                let k = raw[4] as usize;
                let m = raw[5] as usize;
                let shard_len = u16::from_be_bytes([raw[6], raw[7]]) as usize;
                if k == 0 || k > FEC_MAX_DATA || m == 0 || m > FEC_MAX_PARITY {
                    return Vec::new();
                }
                if idx < k || idx >= k + m || shard_len < FEC_LEN_PREFIX || shard_len != raw.len() - FEC_PARITY_HDR {
                    return Vec::new();
                }
                if g.k != 0 && (g.k != k || g.m != m || g.shard_len != shard_len) {
                    return Vec::new();
                }
                g.k = k;
                g.m = m;
                g.shard_len = shard_len;
                if g.shards[idx].is_none() {
                    g.shards[idx] = Some(raw[FEC_PARITY_HDR..].to_vec());
                }
            }
            _ => return Vec::new(),
        }

        if let Some(rec) = try_recover(g) {
            out.extend(rec);
        }
        out
    }
}

fn try_recover(g: &mut FecGroup) -> Option<Vec<Vec<u8>>> {
    let (k, m) = (g.k, g.m);
    if k == 0 || g.completed {
        return None;
    }
    let delivered_cnt = (0..k).filter(|&i| g.delivered[i]).count();
    if delivered_cnt == k {
        g.completed = true;
        g.shards = Default::default();
        return None;
    }
    let mut sel = Vec::with_capacity(k);
    for i in 0..(k + m) {
        if g.shards[i].is_some() {
            sel.push(i);
            if sel.len() == k {
                break;
            }
        }
    }
    if sel.len() < k {
        return None;
    }
    let mut sub = Vec::with_capacity(k);
    for &idx in &sel {
        let mut r = vec![0u8; k];
        if idx < k {
            r[idx] = 1;
        } else {
            let p = idx - k;
            for j in 0..k {
                r[j] = cauchy(p, j, m);
            }
        }
        sub.push(r);
    }
    let inv = invert_gf(&sub)?;
    let mut recovered = Vec::new();
    for r in 0..k {
        if g.delivered[r] {
            continue;
        }
        let mut rebuilt = vec![0u8; g.shard_len];
        for (c, &idx) in sel.iter().enumerate() {
            if let Some(sh) = &g.shards[idx] {
                mul_add(&mut rebuilt, sh, inv[r][c]);
            }
        }
        let orig_len = u16::from_be_bytes([rebuilt[0], rebuilt[1]]) as usize;
        if orig_len <= rebuilt.len() - FEC_LEN_PREFIX {
            recovered.push(rebuilt[FEC_LEN_PREFIX..FEC_LEN_PREFIX + orig_len].to_vec());
            g.delivered[r] = true;
        }
    }
    g.completed = true;
    g.shards = Default::default();
    Some(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fec_recover_any_two_dropped() {
        let mut enc = FecEncoder::default();
        let payloads: Vec<Vec<u8>> = (0..FEC_MAX_DATA)
            .map(|i| vec![(i * 29 + 7) as u8; 50 + i * 110])
            .collect();
        let mut sent = Vec::new();
        for p in &payloads {
            let (d, ps) = enc.push(p);
            sent.push(d);
            sent.extend(ps);
        }
        assert_eq!(sent.len(), FEC_MAX_DATA + FEC_MAX_PARITY);

        for i in 0..FEC_MAX_DATA {
            for j in (i + 1)..FEC_MAX_DATA {
                let mut dec = FecDecoder::default();
                let mut got = Vec::new();
                for (idx, pkt) in sent.iter().enumerate() {
                    if idx == i || idx == j {
                        continue;
                    }
                    got.extend(dec.feed(pkt));
                }
                assert_eq!(got.len(), payloads.len());
                for p in &payloads {
                    assert!(got.contains(p));
                }
            }
        }
    }

    #[test]
    fn fec_small_dup_and_large_no_dup() {
        let mut enc = FecEncoder::default();
        let dns = vec![0x5Au8; 64];
        let (d, ps) = enc.push(&dns);
        assert!(ps.is_empty());
        let flushed = enc.flush_if_due(Instant::now() + FEC_FLUSH_DELAY + Duration::from_millis(5));
        assert_eq!(flushed.len(), 1);
        let mut dec = FecDecoder::default();
        assert_eq!(dec.feed(&flushed[0]), vec![dns]);
        assert_eq!(dec.feed(&d).len(), 0); // already delivered by parity recovery

        let big = vec![0x33u8; 800];
        let _ = enc.push(&big);
        let flushed2 = enc.flush_if_due(Instant::now() + FEC_FLUSH_DELAY + Duration::from_millis(5));
        assert!(flushed2.is_empty());
    }
}
