# fastdns v1.0

Fast A/CNAME resolver with wildcard filtering, written in Rust.

## Installation

Requires Rust 1.75 or newer ([install Rust](https://rustup.rs)).

```bash
git clone https://github.com/hacktivist1337/fastdns.git
cd fastdns
cargo build --release
sudo cp target/release/fastdns /usr/local/bin/
```

## Parameters

| Parameter | Description | Default |
|---|---|---|
| `-list <file>` | File containing subdomains | stdin |
| `-r <file>` | Resolver list, one IPv4 or IPv4:port per line | Google + Cloudflare |
| `-t <n>` | Number of concurrent resolutions | 500 |
| `-cores <n>` | Number of OS threads | CPU count |
| `-timeout <sec>` | Query timeout in seconds | 2 |
| `-retries <n>` | Retries per query | 2 |
| `-wildcard` | It performs filtering by querying across all wildcard targets | off |
| `-wildcard-pass` | Skips subdomains matching detected wildcard patterns without DNS resolution | off |
| `-d <domain>` | Root domain, if auto-detection is wrong | auto |
| `-trusted <file>` | Resolvers used to verify wildcards | Google + Cloudflare |
| `-o <file>` | Also write results to a file | - |
| `-records` | Print CNAME/A records next to each name | off |
| `-silent` | Print results only (no banner, no statistics) | off |
| `-version` | Print version and exit | - |
| `-h` | Show help | - |

## Usage

```bash
# Resolve a list
fastdns -list subdomains.txt

# Read from stdin
cat subdomains.txt | fastdns -silent

# Filter wildcards and save results
fastdns -list subdomains.txt -wildcard -o resolved.txt

# Large brute-force lists
fastdns -list subdomains.txt -wildcard-pass

# Custom resolvers
fastdns -list subdomains.txt -r resolvers.txt -t 1000

# Show records
fastdns -list subdomains.txt -records
```

## Notes

- A name is printed if it has an A or a CNAME record.
- Results are printed when the scan finishes. The `-o` file is written during the scan.
- A real record identical to the wildcard record cannot be told apart and is filtered.
- `-wildcard-pass` can miss real records below a wildcard. Use `-wildcard` if completeness matters.

## Author

[@hacktivist1337](https://x.com/hacktivist1337)
