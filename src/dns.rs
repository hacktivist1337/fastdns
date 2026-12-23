//! Minimal DNS packet handling (A + CNAME) and a shared UDP client.
use rand::Rng;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

#[derive(Default, Debug, Clone)]
pub struct Answer {
    pub rcode: u8,
    pub cnames: Vec<String>, // in chain order
    pub ips: Vec<Ipv4Addr>,
}

impl Answer {
    pub fn has_data(&self) -> bool {
        !self.ips.is_empty() || !self.cnames.is_empty()
    }
}

fn build_query(id: u16, name: &str, qtype: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(name.len() + 18);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.extend_from_slice(&[0, 0, qtype, 0, 1]); // type, IN
    p
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Reads a compressed name; returns (name, next position).
fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            return Some((name, end.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            end.get_or_insert(pos + 2);
            pos = (u16_at(b, pos)? & 0x3FFF) as usize;
            jumps += 1;
            if jumps > 20 {
                return None;
            }
            continue;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &c in b.get(pos + 1..pos + 1 + len)? {
            // keep control characters off the terminal
            name.push(if c.is_ascii_graphic() { c.to_ascii_lowercase() as char } else { '?' });
        }
        if name.len() > 255 {
            return None;
        }
        pos += 1 + len;
    }
}

fn parse(b: &[u8]) -> Option<(u16, String, Answer)> {
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 == 0 || u16_at(b, 4)? != 1 {
        return None;
    }
    let (qname, mut pos) = read_name(b, 12)?;
    pos += 4;
    let mut ans = Answer { rcode: (flags & 0x0F) as u8, ..Default::default() };
    for _ in 0..u16_at(b, 6)? {
        // keep whatever records are readable in a truncated (TC) packet
        let Some((_, p)) = read_name(b, pos) else { break };
        let (Some(typ), Some(len)) = (u16_at(b, p), u16_at(b, p + 8)) else { break };
        let data = p + 10;
        let Some(rd) = b.get(data..data + len as usize) else { break };
        match typ {
            1 if rd.len() == 4 => ans.ips.push(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            5 => ans.cnames.push(read_name(b, data)?.0),
            _ => {}
        }
        pos = data + len as usize;
    }
    ans.ips.sort_unstable();
    ans.ips.dedup();
    Some((id, qname, ans))
}

type Pending = Mutex<HashMap<u16, (String, SocketAddr, oneshot::Sender<Answer>)>>;

struct Sock {
    udp: UdpSocket,
    pending: Pending,
}

pub struct Client {
    socks: Vec<Arc<Sock>>,
    next_sock: AtomicUsize,
    timeout: Duration,
    retries: usize,
}

impl Client {
    pub fn new(sockets: usize, timeout: Duration, retries: usize) -> std::io::Result<Self> {
        use socket2::{Domain, Socket, Type};
        let mut socks = Vec::new();
        for _ in 0..sockets {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
            let _ = s.set_recv_buffer_size(4 << 20);
            let _ = s.set_send_buffer_size(4 << 20);
            s.set_nonblocking(true)?;
            s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
            let sock = Arc::new(Sock {
                udp: UdpSocket::from_std(s.into())?,
                pending: Default::default(),
            });
            let rx = sock.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, from)) = rx.udp.recv_from(&mut buf).await else {
                        tokio::task::yield_now().await;
                        continue;
                    };
                    let Some((id, qname, ans)) = parse(&buf[..n]) else { continue };
                    let mut map = rx.pending.lock().unwrap();
                    // verify txid + source address + question name
                    if map.get(&id).is_some_and(|(q, a, _)| *a == from && *q == qname) {
                        if let Some((_, _, tx)) = map.remove(&id) {
                            let _ = tx.send(ans);
                        }
                    }
                }
            });
            socks.push(sock);
        }
        Ok(Client { socks, next_sock: AtomicUsize::new(0), timeout, retries })
    }

    async fn query_once(&self, name: &str, server: SocketAddr, qtype: u8) -> Option<Answer> {
        let sock = &self.socks[self.next_sock.fetch_add(1, Ordering::Relaxed) % self.socks.len()];
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut map = sock.pending.lock().unwrap();
            let mut id: u16 = rand::thread_rng().gen();
            while map.contains_key(&id) {
                id = rand::thread_rng().gen();
            }
            map.insert(id, (name.to_string(), server, tx));
            id
        };
        let res = match sock.udp.send_to(&build_query(id, name, qtype), server).await {
            Ok(_) => tokio::time::timeout(self.timeout, rx).await.ok().and_then(|r| r.ok()),
            Err(_) => None,
        };
        if res.is_none() {
            sock.pending.lock().unwrap().remove(&id);
        }
        res
    }

    /// Uses the next resolver on each attempt. NOERROR/NXDOMAIN are final answers.
    async fn query_type(&self, name: &str, servers: &[SocketAddr], start: usize, qtype: u8) -> Option<Answer> {
        for i in 0..=self.retries {
            if let Some(a) = self.query_once(name, servers[(start + i) % servers.len()], qtype).await {
                if a.rcode == 0 || a.rcode == 3 {
                    return Some(a);
                }
            }
        }
        None
    }

    /// Asks for A first. If there is no usable reply (e.g. SERVFAIL from a broken CNAME target), asks for CNAME.
    pub async fn query(&self, name: &str, servers: &[SocketAddr], start: usize) -> Option<Answer> {
        if let Some(a) = self.query_type(name, servers, start, 1).await {
            return Some(a);
        }
        self.query_type(name, servers, start, 5).await.filter(|a| !a.cnames.is_empty())
    }
}
