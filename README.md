# roughtime

[![Go
Reference](https://pkg.go.dev/badge/github.com/tannerryan/roughtime.svg)](https://pkg.go.dev/github.com/tannerryan/roughtime)
[![License](https://img.shields.io/github/license/tannerryan/roughtime.svg)](LICENSE)

A Go implementation of [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html)
with client and [protocol](protocol) packages, a server, and command-line tools.

Clients and protocol APIs default to RFC version 1. Flex mode also supports
Google-Roughtime, IETF drafts 01-19, and the experimental ML-DSA-44 extension.
Use `-flex` in client commands or `protocol.Flex` in Go. The high-level client
offers drafts 05-19. Use the protocol package or debug command for drafts 01-04.

## Build

Building all five commands requires Unix, Go 1.27.5 or newer, and Make.

```sh
make build
```

The binaries are in the repository root. Run each with `-h` to list its flags.

## Server

Generate an Ed25519 root key and start a local server. Skip key generation if
you already have a seed file.

```sh
mkdir -p -m 700 keys
./roughtime -keygen keys/root.key
./roughtime -root-key-file keys/root.key -listen-address 127.0.0.1
```

The server listens for RFC 10049 over UDP and TCP on port 5319 by default. Set
`-port` to choose another port. Add `-flex-port 2002` for a separate listener
that also accepts IETF drafts and Google-Roughtime. Without `-listen-address`,
both listeners bind to all interfaces.

Seed files must be regular files of at most 4 KiB, without group or other
permissions. Store them in a private directory and restrict access through any
filesystem ACLs. Key generation requires hard-link support in that directory.
The server rejects symlinks as seed files and never overwrites keys. Delegations
refresh automatically. With `-offline-delegation`, keys are read once and the
server stops when the delegation leaves its validity window.

The server advertises 3 seconds of total uncertainty, including clock error,
leap-second ambiguity, and timestamp rounding. Keep the host clock synchronized
so the combined error fits that bound. The server does not measure or correct
clock error.

By default, the server alters about 1% of replies to test client validation.
Some fail verification by design. Use `-grease-rate 0` to disable this. UDP and
TCP replies never exceed the request size. If a TCP request is too short for a
reply, the server closes the connection.

Google-Roughtime uses UDP only. Typed draft replies use the drafts 16-19 Merkle
convention.

### ML-DSA-44

Both ports support this experimental TCP extension. Generate its root with
`-pq-keygen` and enable it with `-pq-root-key-file`. Client commands require
`-flex` for ML-DSA-44 on either port. Both roots may be configured. With two
roots, RFC, drafts 10+, and ML-DSA-44 TCP requests need `SRV` to select a root.

The ML-DSA-44 extension follows the RFC v1 wire format with version ID
`0x90000001` and larger keys and signatures. The client and stamp commands send
8192-byte packets including framing, or 8192-byte bodies with `-standard-size`.
Signatures cover the RFC context prefix and message with an empty FIPS 204
context.

### Metrics

`-metrics-addr` enables unauthenticated `/metrics` and `/healthz` endpoints.
Bind to loopback unless external access controls protect them.

### Docker

```sh
docker build -t roughtime .
mkdir -p -m 700 keys
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/keys:/keys" \
  roughtime -keygen /keys/root.key
docker run --rm --read-only --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 5319:5319/udp -p 5319:5319/tcp -v "$PWD/keys:/keys:ro" \
  roughtime -root-key-file /keys/root.key
```

The host user owns the generated key. The image defaults to UID 65532. For both
ports, add `-flex-port 2002` and publish port 2002 as well.

## Commands

### roughtime-client

In a second terminal, read the local server's public key and query it. For a
remote server, use a public key you trust in base64 or hex.

```sh
PUBKEY=$(./roughtime -pubkey keys/root.key | awk '/base64/ {print $NF}')
./roughtime-client -addr 127.0.0.1:5319 -pubkey "$PUBKEY"
```

Strict server-list measurements require at least three witnesses with distinct
roots and endpoint-domain groups, queried twice in the same random order through
one causal chain. The default samples up to five witnesses. `-all` queries every
compatible entry. Domain grouping is a heuristic. Choose independent operators.
Use `-name` for a single entry. Unfiltered strict list queries require both
passes even with `-two-pass=false`.

Flex mode defaults to one pass. `-two-pass` requires a complete measurement, and
`-chain=false` queries concurrently. Single queries and partial chains are not
complete RFC measurements.

Strict requests have a 1024-byte body plus a 12-byte frame. In flex mode, framed
Ed25519 requests total 1024 bytes unless `-standard-size` is set. Strict mode
adds a TCP fallback for each UDP endpoint. Retries use fresh nonces unless the
caller supplies one. A fixed nonce shares one timeout across attempts and retry
backoff.

Authenticated causal contradictions are saved locally to a private temporary
JSON file. The client prints its path.

Drift depends on network asymmetry. Clock status checks overlap between the
signed window and local exchange interval. The median does not prove agreement.

Use `-servers` to query a list. The bundled `ecosystem.json` mixes RFC, draft,
and experimental servers. Use `-flex` to query all three.

```sh
./roughtime-client -flex -servers ecosystem.json -all
```

RFC server lists use integer versions, `publicKeyType: "ed25519"`, base64 keys,
and UDP or TCP endpoints. Optional `sources` and `reports` URLs must use HTTPS.
The client and stamp commands read mixed lists even in strict mode, which offers
only version 1 and skips ML-DSA-44 and Google-Roughtime entries. Direct flex
queries offer RFC and drafts. Select Google through a server list.

### roughtime-debug

Inspect authenticated response fields and timing. Strict mode probes version 1.
`-flex` scans versions compatible with the supplied key and transport, including
both forms of the shared draft-12 version. `-ver` selects one version.

```sh
./roughtime-debug -addr 127.0.0.1:5319 -pubkey "$PUBKEY"
```

`-scan-timeout` bounds the run. Flex UDP draft probes try both padding sizes.
Single-leaf replies cannot distinguish the drafts 14-15 and 16-19 Merkle orders.

### roughtime-bench

Generate load against servers you control. Strict mode authenticates replies,
uses fresh cryptographic nonces, and shares retry backoff across workers. Each
query opens a connection.

```sh
./roughtime-bench -addr 127.0.0.1:5319 -pubkey "$PUBKEY" -duration 10s
```

Flex mode uses persistent sockets without reconnect backoff. Add `-verify` to
authenticate replies. Otherwise, malformed replies may count as successes.
Throughput counts successes. RTT excludes verification. Percentiles sample up to
100,000 replies. Results are not a production-capacity estimate.

### roughtime-stamp

Stamping queries three witnesses twice in the same order. Strict verification
requires two passes across at least three distinct roots and endpoint-domain
groups. Flex mode also accepts self-contained one-pass receipts with at least
two distinct trusted roots. Supply a trusted server list as `servers.json`.

```sh
./roughtime-stamp -doc document.pdf -servers servers.json -out document.proof
./roughtime-stamp -mode verify -doc document.pdf -servers servers.json \
  -in document.proof
```

The document is hashed before querying and saving the proof. Verification checks
document binding, the causal chain, and witness trust. The command displays the
earliest upper bound attested by a majority of distinct roots. That bound
assumes a majority of roots give accurate times. Retain a trusted server list
with the document and proof. Key revocation policy is the caller's
responsibility.

`-out` replaces any existing proof after syncing the file. On Unix the command
also syncs the parent directory. Verification works offline.

The first witness and network observers see the document's SHA-256 digest, which
can reveal repeat stamps or known contents. Input must be a regular file,
possibly reached through a symlink.

Stamping saves authenticated contradictions in `<out>.malfeasance.*` even when
some witnesses fail to reply.

## Go API

The zero `Client` uses strict mode. Use `Query` for one server, `QueryAll` for
concurrent queries, or `QueryChain` and `QueryChainWithNonce` for causal chains.
Chain methods query the supplied order once. Complete RFC measurements require
independent operators and both passes supplied by the caller.

Use `ParseEcosystem` for RFC server lists. For mixed lists such as
`ecosystem.json`, use `ParseEcosystemWithMode(data, protocol.Flex)`.

Applications that change trust roots can call `client.ForgetServer(publicKey)`
to release a retired root's retry state. It returns false while that root has an
active or waiting query. The package-level `ForgetServer` manages the shared
client's state.

```go
client := &roughtime.Client{}
response, err := client.Query(ctx, roughtime.Server{
    PublicKey: rootPublicKey,
    Addresses: []roughtime.Address{{Transport: "udp", Address: "example.com:5319"}},
})
```

Set `Client.Mode = protocol.Flex` for compatibility. Protocol parsers,
verifiers, and builders also default to strict mode. Their `WithMode` or
`WithOptions` forms enable flex behavior. Proofs retain their selected mode.
Require both `proof.Verify()` and `proof.Trust(trustedServers)` to succeed.
These authenticate the chain and witnesses without establishing measurement
completeness.

See the [protocol
API](https://pkg.go.dev/github.com/tannerryan/roughtime/protocol) for encoding
options. Flex verification accepts both Merkle orders for drafts 07-09, 11, and
typed drafts 14-19. RFC paths use RFC ordering. Cloudflare's Go client expects
the opposite Merkle order from this server for drafts 08 and 11, so it rejects
batched replies for those drafts.

Google chains use double hashing. Flex mode also verifies single-hash Google
proofs. For drafts 02-04, this library uses the full SHA-512 digest for 64-byte
chain nonces. MJD leap seconds add one second of uncertainty when converted to
Go time.

`NewCertificate` advertises version 1. Use `NewCertificateWithVersions` for
other version sets. Flex mode accepts draft signature contexts in version-1
packets, including RFC Appendix B. Strict mode requires RFC protocol contexts.
[Erratum 9238](https://errata.rfc-editor.org/search/?rfc_number=10049) proposes
a corrected Appendix B example.

## Development

```sh
make deps        # install development tools
make test        # tests
make test-race   # race detector
make fuzz        # parser and verifier fuzzers
make lint        # go vet and staticcheck
make vuln        # reachable-vulnerability scan
make check       # dependencies, vendor, format, lint, security, build, race
```

Regenerate vendor files with `go mod vendor`. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright (c) 2026 Tanner Ryan. All rights reserved. Use of this source code is
governed by the [BSD 2-Clause License](LICENSE).
