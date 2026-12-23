//! Wildcard detection. Comparisons use ONLY replies from trusted resolvers,
//! so resolvers returning different IPs do not hide a wildcard.
use crate::dns::{Answer, Client};
use rand::{distributions::Alphanumeric, Rng};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use tokio::task::JoinSet;

const ROUND_SAMPLES: usize = 12; // minimum queries per probe round, however few trusted resolvers there are
const MAX_ROUNDS: usize = 10; // extra rounds for rotating (round-robin/CDN) IPs

#[derive(Default)]
pub struct Sig {
    wild: bool,
    ips: HashSet<Ipv4Addr>,
    cnames: HashSet<String>,
    rounds: usize,
    saturated: bool,
    stale: usize,   // consecutive rounds that brought nothing new
    rotating: bool, // pool never ends: compare by /24
}

/// Normalizes a wildcard CNAME that contains the queried label (*.x -> label.cdn.net).
fn norm(cname: &str, qname: &str) -> String {
    let label = qname.split('.').next().unwrap_or("");
    cname.split('.').map(|p| if p == label { "*" } else { p }).collect::<Vec<_>>().join(".")
}

impl Sig {
    fn matches(&self, name: &str, a: &Answer) -> bool {
        match a.cnames.first() {
            // With a CNAME compare the target: a different CNAME to the same IP is a real record
            Some(c) => self.cnames.contains(&norm(c, name)),
            None => !a.ips.is_empty() && a.ips.iter().all(|ip| {
                self.ips.contains(ip)
                    || (self.rotating && self.ips.iter().any(|w| w.octets()[..3] == ip.octets()[..3]))
            }),
        }
    }
}

type Zone = Arc<tokio::sync::Mutex<Option<Sig>>>;

pub struct Detector {
    client: Arc<Client>,
    pub trusted: Arc<Vec<SocketAddr>>,
    zones: Mutex<HashMap<String, Zone>>,
    wild: RwLock<HashSet<String>>, // -wildcard-pass memory
}

impl Detector {
    pub fn new(client: Arc<Client>, trusted: Vec<SocketAddr>) -> Self {
        Detector { client, trusted: Arc::new(trusted), zones: Default::default(), wild: Default::default() }
    }

    pub fn known_wild(&self, parent: &str) -> bool {
        self.wild.read().unwrap().contains(parent)
    }

    /// Queries random names. Returns false if nothing replied (result is not cached).
    async fn probe(&self, parent: &str, sig: &mut Sig) -> bool {
        let mut set = JoinSet::new();
        for _ in 0..ROUND_SAMPLES.div_ceil(self.trusted.len()) {
            let label: String = rand::thread_rng().sample_iter(&Alphanumeric).take(14).map(char::from).collect();
            let name = format!("{}.{}", label.to_lowercase(), parent);
            for i in 0..self.trusted.len() {
                let (c, t, n) = (self.client.clone(), self.trusted.clone(), name.clone());
                set.spawn(async move { (c.query(&n, &t, i).await, n) });
            }
        }
        let (mut replied, mut grew) = (false, false);
        while let Some(r) = set.join_next().await {
            let Ok((Some(a), name)) = r else { continue };
            replied = true;
            if a.has_data() {
                sig.wild = true;
                if let Some(c) = a.cnames.first() {
                    grew |= sig.cnames.insert(norm(c, &name));
                }
                for ip in a.ips {
                    grew |= sig.ips.insert(ip);
                }
            }
        }
        if replied {
            sig.rounds += 1;
            sig.stale = if grew { 0 } else { sig.stale + 1 };
            sig.saturated = sig.stale >= 2 || sig.rounds >= MAX_ROUNDS;
            sig.rotating |= grew && sig.rounds >= MAX_ROUNDS;
        }
        replied
    }

    fn zone(&self, parent: &str) -> Zone {
        self.zones.lock().unwrap().entry(parent.to_string()).or_default().clone()
    }

    /// Is there a wildcard under parent? With `candidate`, also reports whether it matches.
    /// None: could not be determined.
    pub async fn check(&self, parent: &str, candidate: Option<(&str, &Answer)>) -> Option<(bool, bool)> {
        let zone = self.zone(parent);
        let mut guard = zone.lock().await;
        if guard.is_none() {
            let mut sig = Sig::default();
            if !self.probe(parent, &mut sig).await {
                return None;
            }
            if sig.wild {
                self.wild.write().unwrap().insert(parent.to_string());
            }
            *guard = Some(sig);
        }
        let sig = guard.as_mut().unwrap();
        let mut hit = false;
        if let Some((name, ans)) = candidate {
            if sig.wild {
                hit = sig.matches(name, ans);
                // No match may mean the pool is incomplete: expand until saturated
                while !hit && !sig.saturated {
                    if !self.probe(parent, sig).await {
                        break;
                    }
                    hit = sig.matches(name, ans);
                }
            }
        }
        Some((sig.wild, hit))
    }
}
