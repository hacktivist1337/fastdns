mod dns;
mod wildcard;

use std::io::{BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_RESOLVERS: [&str; 4] = ["8.8.8.8", "1.1.1.1", "8.8.4.4", "1.0.0.1"];

const VERSION: &str = "v1.0";
const AUTHOR: &str = "@hacktivist1337";

const BANNER: &str = r"
███████╗ █████╗ ███████╗████████╗██████╗ ███╗   ██╗███████╗
██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔══██╗████╗  ██║██╔════╝
█████╗  ███████║███████╗   ██║   ██║  ██║██╔██╗ ██║███████╗
██╔══╝  ██╔══██║╚════██║   ██║   ██║  ██║██║╚██╗██║╚════██║
██║     ██║  ██║███████║   ██║   ██████╔╝██║ ╚████║███████║
╚═╝     ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═════╝ ╚═╝  ╚═══╝╚══════╝";

/// Printed to stderr so that piped results stay clean.
fn banner() {
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let paint = |code: &str, text: &str| {
        if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
    };
    for (i, line) in BANNER.trim_matches('\n').lines().enumerate() {
        let code = ["1;91", "1;93", "1;92", "1;96", "1;94", "1;95"][i % 6];
        eprintln!("{}", paint(code, line));
    }
    let width = BANNER.lines().map(|l| l.chars().count()).max().unwrap_or(0);
    let left = format!("fast A/CNAME resolver  {VERSION}");
    let pad = width.saturating_sub(left.len() + AUTHOR.len());
    eprintln!("{}{}{}\n", paint("2", &left), " ".repeat(pad), paint("1;96", AUTHOR));
}

const HELP: &str = "fastdns v1.0 - fast A/CNAME resolver

Usage:
  cat subs.txt | fastdns [options]
  fastdns -list subs.txt [options]

  -list <file>      File containing subdomains (reads stdin if omitted)
  -r <file>         Resolver list, IP or IP:port (default: Google + Cloudflare)
  -t <n>            Number of concurrent resolutions (default: 500)
  -cores <n>        Number of OS threads (default: CPU count)
  -timeout <sec>    Query timeout in seconds (default: 2)
  -retries <n>      Retries per query (default: 2, 3 attempts in total)
  -wildcard         It performs filtering by querying across all wildcard targets
  -wildcard-pass    Skips subdomains matching detected wildcard patterns without DNS resolution
  -d <domain>       Root domain (if auto-detection is wrong)
  -trusted <file>   Resolvers used to verify wildcards (default: Google + Cloudflare)
  -o <file>         Also write results to a file
  -silent           Print results only (no banner, no statistics)
  -version          Print version and exit
  -records          Print CNAME/A records next to each name
";

#[derive(Default)]
struct Stats {
    total: AtomicU64,
    found: AtomicU64,
    wild: AtomicU64,
    passed: AtomicU64,
    failed: AtomicU64,
    unverified: AtomicU64,
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn load_resolvers(path: &str) -> Vec<SocketAddr> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
    let v: Vec<SocketAddr> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            l.parse::<SocketAddr>().ok().or_else(|| l.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        })
        .filter(SocketAddr::is_ipv4)
        .collect();
    if v.is_empty() {
        die(format!("{path}: no valid IPv4 resolver"));
    }
    v
}

fn normalize(line: &str) -> Option<String> {
    let n = line.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_graphic()));
    ok.then_some(n)
}

/// All parents from the root domain downwards; the first item is the root domain.
/// "a.b.example.com" -> ["example.com", "b.example.com"]
fn parents(name: &str, root: Option<&str>) -> Vec<String> {
    let l: Vec<&str> = name.split('.').collect();
    let root_len = match root {
        Some(r) if name == r || name.ends_with(&format!(".{r}")) => r.split('.').count(),
        _ => {
            const SLD: [&str; 18] = ["com", "net", "org", "gov", "edu", "co", "ac", "gen", "k12",
                "bel", "pol", "av", "dr", "bbs", "web", "tsk", "info", "or"];
            let n = l.len();
            if n >= 3 && l[n - 1].len() == 2 && SLD.contains(&l[n - 2]) { 3 } else { 2 }
        }
    };
    if l.len() <= root_len {
        return Vec::new();
    }
    (1..=l.len() - root_len).rev().map(|i| l[i..].join(".")).collect()
}

struct App {
    client: Arc<dns::Client>,
    resolvers: Vec<SocketAddr>,
    detector: wildcard::Detector,
    wildcard: bool,
    pass: bool,
    records: bool,
    root: Option<String>,
    next: AtomicUsize,
    stats: Stats,
}

impl App {
    /// -wildcard-pass: skip without resolving? Single-level names (xx.example.com) are never skipped.
    async fn should_pass(&self, chain: &[String]) -> bool {
        if chain.len() < 2 {
            return false;
        }
        if chain[1..].iter().any(|p| self.detector.known_wild(p)) {
            return true;
        }
        // If only the root wildcard is known, test the immediate parent once so that real
        // sub-zones (such as dev.example.com) are not lost. The candidate is not queried.
        if self.detector.known_wild(&chain[0]) {
            if let Some((wild, _)) = self.detector.check(chain.last().unwrap(), None).await {
                return wild;
            }
        }
        false
    }

    async fn resolve(&self, name: String) -> Option<String> {
        let s = &self.stats;
        s.total.fetch_add(1, Relaxed);
        let chain = if self.wildcard { parents(&name, self.root.as_deref()) } else { Vec::new() };
        if self.pass && self.should_pass(&chain).await {
            s.passed.fetch_add(1, Relaxed);
            return None;
        }
        let start = self.next.fetch_add(1, Relaxed);
        let Some(mut ans) = self.client.query(&name, &self.resolvers, start).await else {
            s.failed.fetch_add(1, Relaxed);
            return None;
        };
        if !ans.has_data() {
            return None;
        }
        if !chain.is_empty() {
            // Verify positive results on a trusted resolver (against fake or differing replies)
            // Without -r the answer already came from a trusted resolver, so do not ask again
            if self.resolvers != *self.detector.trusted {
                match self.client.query(&name, &self.detector.trusted, start).await {
                    Some(t) if t.has_data() => ans = t,
                    Some(_) => return None,
                    None => { s.unverified.fetch_add(1, Relaxed); }
                }
            }
            let mut wild = false;
            // check every parent so the memory gets filled
            for p in &chain {
                match self.detector.check(p, Some((&name, &ans))).await {
                    Some((_, hit)) => wild |= hit,
                    None => { s.unverified.fetch_add(1, Relaxed); }
                }
            }
            if wild {
                s.wild.fetch_add(1, Relaxed);
                return None;
            }
        }
        s.found.fetch_add(1, Relaxed);
        if !self.records {
            return Some(name);
        }
        let mut line = name;
        for c in &ans.cnames {
            line.push_str(" CNAME ");
            line.push_str(c);
        }
        if !ans.ips.is_empty() {
            let ips: Vec<String> = ans.ips.iter().map(ToString::to_string).collect();
            line.push_str(" A ");
            line.push_str(&ips.join(","));
        }
        Some(line)
    }
}

fn main() {
    let (mut list, mut rfile, mut tfile, mut out, mut root) = (None, None, None, None, None);
    let (mut threads, mut cores, mut timeout, mut retries) = (500usize, 0usize, 2.0f64, 2usize);
    let (mut wildcard, mut pass, mut silent) = (false, false, false);
    let mut records = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| die(format!("{a} requires a value")));
        let num = |v: String| v.parse::<usize>().unwrap_or_else(|_| die(format!("invalid number: {v}")));
        match a.as_str() {
            "-list" => list = Some(val()),
            "-r" => rfile = Some(val()),
            "-trusted" => tfile = Some(val()),
            "-o" => out = Some(val()),
            "-d" => root = normalize(&val()),
            "-t" => threads = num(val()).clamp(1, 50_000),
            "-cores" => cores = num(val()),
            "-retries" => retries = num(val()).min(20),
            "-timeout" => timeout = val().parse().ok().filter(|t| *t > 0.0 && *t <= 60.0)
                .unwrap_or_else(|| die("timeout must be between 0 and 60 seconds")),
            "-wildcard" => wildcard = true,
            "-wildcard-pass" => { wildcard = true; pass = true; }
            "-silent" => silent = true,
            "-records" => records = true,
            "-h" | "-help" | "--help" => {
                banner();
                return print!("{HELP}");
            }
            "-V" | "-version" | "--version" => return println!("fastdns {VERSION}"),
            _ => die(format!("unknown parameter: {a} (-h)")),
        }
    }
    if !silent {
        banner();
    }
    let defaults = || DEFAULT_RESOLVERS.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), 53)).collect();
    let resolvers: Vec<SocketAddr> = rfile.as_deref().map_or_else(defaults, load_resolvers);
    let trusted: Vec<SocketAddr> = tfile.as_deref().map_or_else(defaults, load_resolvers);
    let input: Box<dyn BufRead + Send> = match &list {
        Some(p) => Box::new(BufReader::new(std::fs::File::open(p).unwrap_or_else(|e| die(format!("{p}: {e}"))))),
        None => Box::new(BufReader::new(std::io::stdin())),
    };
    let mut file = out.as_ref().map(|p| {
        BufWriter::new(std::fs::File::create(p).unwrap_or_else(|e| die(format!("{p}: {e}"))))
    });

    let mut rt = tokio::runtime::Builder::new_multi_thread();
    if cores > 0 {
        rt.worker_threads(cores);
    }
    rt.enable_all().build().unwrap_or_else(|e| die(e)).block_on(async move {
        let sockets = (threads / 200 + 1).clamp(4, 64);
        let client = Arc::new(
            dns::Client::new(sockets, Duration::from_secs_f64(timeout), retries).unwrap_or_else(|e| die(e)),
        );
        let app = Arc::new(App {
            detector: wildcard::Detector::new(client.clone(), trusted),
            client, resolvers, wildcard, pass, records, root,
            next: AtomicUsize::new(0),
            stats: Stats::default(),
        });
        let started = Instant::now();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(threads * 2);
        std::thread::spawn(move || {
            let mut seen = std::collections::HashSet::new(); // duplicate input lines are processed once
            for line in input.split(b'\n').map_while(Result::ok) {
                if let Some(n) = normalize(&String::from_utf8_lossy(&line)) {
                    if seen.insert(n.clone()) && tx.blocking_send(n).is_err() {
                        break;
                    }
                }
            }
        });

        let (otx, orx) = std::sync::mpsc::channel::<String>();
        let writer = std::thread::spawn(move || {
            // write to the file immediately (survives Ctrl+C), print to screen after the scan
            let mut all = Vec::new();
            while let Ok(first) = orx.recv() {
                for line in std::iter::once(first).chain(orx.try_iter()) {
                    if let Some(f) = file.as_mut() {
                        if let Err(e) = writeln!(f, "{line}") {
                            die(format!("cannot write to file: {e}"));
                        }
                    }
                    all.push(line);
                }
                if let Some(Err(e)) = file.as_mut().map(|f| f.flush()) {
                    die(format!("cannot write to file: {e}"));
                }
            }
            let mut w = BufWriter::new(std::io::stdout().lock());
            for line in &all {
                if writeln!(w, "{line}").is_err() {
                    std::process::exit(0); // pipe closed (| head)
                }
            }
            let _ = w.flush();
        });

        let limit = Arc::new(tokio::sync::Semaphore::new(threads));
        while let Some(name) = rx.recv().await {
            let permit = limit.clone().acquire_owned().await.unwrap();
            let (app, otx) = (app.clone(), otx.clone());
            tokio::spawn(async move {
                if let Some(line) = app.resolve(name).await {
                    let _ = otx.send(line);
                }
                drop(permit);
            });
        }
        let _all = limit.acquire_many(threads as u32).await.unwrap();
        drop(otx);
        let _ = writer.join();

        if !silent {
            let s = &app.stats;
            eprintln!(
                "total={} found={} wildcard_removed={} passed={} unanswered={} unverified={} time={:.2}s",
                s.total.load(Relaxed), s.found.load(Relaxed), s.wild.load(Relaxed),
                s.passed.load(Relaxed), s.failed.load(Relaxed), s.unverified.load(Relaxed),
                started.elapsed().as_secs_f64()
            );
        }
    });
}
