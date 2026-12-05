//! The ClientHello of an HTTP/3 visitor, read off its QUIC Initial packets
//! on their way into `quinn`: its JA4 fingerprint (`q13d...`, as JA4 names
//! QUIC) and the key exchange group the handshake takes. Over TCP both come
//! from the connection itself (crate::edge::ja4, rustls); quinn keeps the
//! ClientHello to itself, but an Initial packet is sealed with keys anyone
//! can derive from its Destination Connection ID (RFC 9001, section 5.2),
//! so the same bytes can be read here, as crate::edge::quic_mux already
//! does to route by server name.
//!
//! Initials are noted per source address as they arrive; a connection asks
//! for its address once its handshake is done ([`take`]). The table is
//! bounded and forgets what nobody asked for within [`KEEP`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a ClientHello is kept for its connection to ask for it.
const KEEP: Duration = Duration::from_secs(30);
/// The most source addresses held at once (a flood of Initials from forged
/// addresses fills it, and then is not read until it empties again).
const MAX_SOURCES: usize = 32_768;
/// The most bytes of CRYPTO frames held for one source.
const MAX_HELD: usize = super::quic_mux::MAX_HELLO;

/// What the ClientHello of a QUIC connection showed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub ja4: String,
    pub kex: String,
}

struct Entry {
    dcid: Vec<u8>,
    frames: Vec<(usize, Vec<u8>)>,
    seen: Option<Seen>,
    at: Instant,
}

fn table() -> &'static Mutex<HashMap<SocketAddr, Entry>> {
    static TABLE: std::sync::OnceLock<Mutex<HashMap<SocketAddr, Entry>>> = std::sync::OnceLock::new();
    TABLE.get_or_init(Default::default)
}

/// A datagram from `peer` on its way to the QUIC endpoint: when it is a
/// client's Initial, its CRYPTO frames are kept until the ClientHello is whole.
pub fn observe(peer: SocketAddr, datagram: &[u8]) {
    // the cheap test first: most datagrams are short-header packets
    if datagram.len() < 1200 || !super::quic_mux::is_initial_header(datagram) {
        return;
    }
    let now = Instant::now();
    {
        // a retransmitted Initial of a hello already read costs nothing more
        let table = table().lock().unwrap_or_else(|e| e.into_inner());
        if table.get(&peer).is_some_and(|e| e.seen.is_some() && now.duration_since(e.at) < KEEP && datagram.get(6..6 + e.dcid.len()) == Some(&e.dcid[..]) && datagram.get(5) == Some(&(e.dcid.len() as u8))) {
            return;
        }
    }
    // a coalesced datagram starts with the Initial; the rest is not needed
    let Some((dcid, frames)) = super::quic_mux::initial_crypto(datagram) else { return };
    if frames.is_empty() {
        return;
    }
    let mut table = table().lock().unwrap_or_else(|e| e.into_inner());
    if table.len() >= MAX_SOURCES && !table.contains_key(&peer) {
        table.retain(|_, e| now.duration_since(e.at) < KEEP);
        if table.len() >= MAX_SOURCES {
            return;
        }
    }
    let entry = table.entry(peer).or_insert_with(|| Entry { dcid: dcid.clone(), frames: Vec::new(), seen: None, at: now });
    if entry.dcid != dcid || now.duration_since(entry.at) >= KEEP {
        // a new connection from the same address and port
        *entry = Entry { dcid, frames: Vec::new(), seen: None, at: now };
    }
    if entry.seen.is_some() {
        return;
    }
    let held: usize = entry.frames.iter().map(|(_, d)| d.len()).sum();
    if held + frames.iter().map(|(_, d)| d.len()).sum::<usize>() > MAX_HELD {
        return;
    }
    entry.frames.extend(frames);
    let hello = super::quic_mux::contiguous(&entry.frames);
    if let Some(seen) = read(&hello) {
        entry.seen = Some(seen);
        entry.frames = Vec::new();
    }
}

/// What the ClientHello of the connection from `peer` showed, once (empty
/// strings where nothing was seen).
pub fn take(peer: SocketAddr) -> Seen {
    let mut table = table().lock().unwrap_or_else(|e| e.into_inner());
    match table.remove(&peer) {
        Some(Entry { seen: Some(seen), at, .. }) if at.elapsed() < KEEP => seen,
        _ => Seen::default(),
    }
}

/// A whole ClientHello handshake message: its JA4 (as QUIC: `q...`) and the
/// group the key exchange takes. None while it is not whole yet.
fn read(hello: &[u8]) -> Option<Seen> {
    if hello.len() < 4 || hello[0] != 1 {
        return None;
    }
    let len = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
    let message = hello.get(..4 + len)?;
    // crate::edge::ja4 reads a TLS record: one is put around the message
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&u16::try_from(message.len()).ok()?.to_be_bytes());
    record.extend_from_slice(message);
    let ja4 = super::ja4::of(&record).map(|j| format!("q{}", &j[1..])).unwrap_or_default();
    Some(Seen { ja4, kex: kex(&message[4..]).unwrap_or_default() })
}

/// The group a TLS 1.3 server takes: the first the client lists in
/// `supported_groups` that the server has (rustls; see crate::edge::tls::crypto).
fn kex(body: &[u8]) -> Option<String> {
    let mut at = 2 + 32;
    at += 1 + *body.get(at)? as usize;
    at += 2 + u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]) as usize;
    at += 1 + *body.get(at)? as usize;
    let end = (at + 2 + u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]) as usize).min(body.len());
    at += 2;
    while at + 4 <= end {
        let (id, len) = (u16::from_be_bytes([body[at], body[at + 1]]), u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize);
        let ext = body.get(at + 4..at + 4 + len)?;
        at += 4 + len;
        if id != 0x000a {
            continue;
        }
        let ours: Vec<rustls::NamedGroup> = super::tls::crypto().kx_groups.iter().map(|g| g.name()).collect();
        return ext
            .get(2..)?
            .chunks_exact(2)
            .map(|b| rustls::NamedGroup::from(u16::from_be_bytes([b[0], b[1]])))
            .find(|group| ours.contains(group))
            .map(|group| format!("{group:?}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello with these groups and an ALPN of h3.
    fn hello(groups: &[u16]) -> Vec<u8> {
        let mut ext = Vec::new();
        let mut push = |id: u16, body: Vec<u8>| {
            ext.extend_from_slice(&id.to_be_bytes());
            ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
            ext.extend(body);
        };
        push(0x0000, [&[0, 14, 0, 0, 11][..], b"example.com"].concat());
        push(0x0010, vec![0, 3, 2, b'h', b'3']);
        let list: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
        push(0x000a, [((list.len()) as u16).to_be_bytes().to_vec(), list].concat());
        push(0x002b, vec![2, 3, 4]);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
        body.extend([1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut msg = vec![1, 0, 0, 0];
        msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        msg
    }

    #[test]
    fn a_whole_hello_gives_a_quic_ja4_and_the_group_the_server_takes() {
        // GREASE and an unknown group first, then the hybrid and X25519: the hybrid is taken
        let seen = read(&hello(&[0x0a0a, 0x9999, 0x11ec, 0x001d])).unwrap();
        assert!(seen.ja4.starts_with("q13d0204h3_"), "{}", seen.ja4);
        assert_eq!(seen.kex, "X25519MLKEM768");
        assert_eq!(read(&hello(&[0x001d, 0x11ec])).unwrap().kex, "X25519");
        assert_eq!(read(&hello(&[0x9999])).unwrap().kex, "");
        // not whole yet
        let whole = hello(&[0x001d]);
        assert_eq!(read(&whole[..whole.len() - 1]), None);
    }
}
