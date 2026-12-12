// Copyright (c) 2026 Tanner Ryan. All rights reserved. Use of this source code
// is governed by a BSD-style license that can be found in the LICENSE file.

// Command roughtime-stamp creates document-bound, two-pass timestamp receipts
// from three endpoint-domain groups and verifies receipts without network I/O.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/tannerryan/roughtime"
	"github.com/tannerryan/roughtime/internal/fileutil"
	"github.com/tannerryan/roughtime/internal/version"
	"github.com/tannerryan/roughtime/protocol"
)

var (
	// flex enables draft and experimental timestamp proofs.
	flex = flag.Bool("flex", false, "also support implemented drafts and ML-DSA-44 proofs")
	// mode selects receipt creation or verification.
	mode = flag.String("mode", "stamp", "stamp or verify")
	// docPath is the document path flag.
	docPath = flag.String("doc", "", "document to timestamp")
	// serversFile is the trust-store ecosystem path.
	serversFile = flag.String("servers", "ecosystem.json", "ecosystem JSON")
	// outPath is the created proof path.
	outPath = flag.String("out", "", "proof output path, replaces the existing file (stamp mode)")
	// inPath is the proof path to verify.
	inPath = flag.String("in", "", "proof input path (verify mode)")
	// timeout bounds each exchange attempt.
	timeout = flag.Duration("timeout", 2*time.Second, "timeout per attempt, or total retry budget for the first witness nonce")
	// retries caps attempts per server.
	retries = flag.Int("retries", 3, "max attempts per server")
	// standardSize selects message-sized rather than legacy packet-sized
	// padding.
	standardSize = flag.Bool("standard-size", false, "use full-body padding in flex stamp mode (strict mode always uses it)")
	// showVersion requests version output and exit.
	showVersion = flag.Bool("version", false, "print version and exit")
)

const (
	// maxFileBytes caps ecosystems and proofs read by the command.
	maxFileBytes = 4 * 1024 * 1024
	// stampWitnesses is the required endpoint-domain group count.
	stampWitnesses = 3
)

// main parses flags and runs the timestamp command.
func main() {
	flag.Parse()
	if *showVersion {
		fmt.Printf("roughtime-stamp %s (github.com/tannerryan/roughtime)\n\n%s\n", version.Full(), version.Copyright)
		return
	}
	if err := validateFlags(); err != nil {
		fmt.Fprintln(os.Stderr, "roughtime-stamp:", display(err.Error()))
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "roughtime-stamp:", display(err.Error()))
		os.Exit(1)
	}
}

// validateFlags rejects invalid mode and path combinations.
func validateFlags() error {
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected positional args: %v", flag.Args())
	}
	if *docPath == "" {
		return errors.New("-doc is required")
	}
	if *timeout <= 0 || *retries < 1 {
		return errors.New("-timeout must be positive and -retries must be at least 1")
	}
	switch *mode {
	case "stamp":
		if *outPath == "" {
			return errors.New("-out is required for -mode stamp")
		}
		if *inPath != "" {
			return errors.New("-in is only valid for -mode verify")
		}
		if err := rejectSamePath("-out", *outPath, "-doc", *docPath); err != nil {
			return err
		}
		return rejectSamePath("-out", *outPath, "-servers", *serversFile)
	case "verify":
		if *inPath == "" {
			return errors.New("-in is required for -mode verify")
		}
		if *outPath != "" {
			return errors.New("-out is only valid for -mode stamp")
		}
		return nil
	default:
		return fmt.Errorf("unknown -mode %q (want stamp or verify)", *mode)
	}
}

// run dispatches to stamp or verify mode.
func run(ctx context.Context) error {
	if *mode == "stamp" {
		return stamp(ctx)
	}
	return verify(ctx)
}

// stamp creates and persists a document-bound receipt.
func stamp(ctx context.Context) error {
	servers, err := loadServers(*serversFile)
	if err != nil {
		return err
	}
	servers = filterCompatible(servers)
	witnesses := roughtime.SampleByOperator(servers, stampWitnesses)
	if len(witnesses) != stampWitnesses {
		return fmt.Errorf("need %d compatible endpoint-domain groups, got %d", stampWitnesses, len(witnesses))
	}
	digest, size, err := hashDocument(ctx, *docPath)
	if err != nil {
		return err
	}

	client := roughtime.Client{Mode: protocolMode(), Timeout: *timeout, MaxAttempts: *retries, StandardPacketSize: *standardSize}
	chain, err := client.QueryChainWithNonce(ctx, twoPassOrder(witnesses), digest)
	if err != nil {
		return fmt.Errorf("query chain: %w", err)
	}
	proof, err := chain.Proof()
	if proof.Len() != 2*stampWitnesses {
		printFailures(chain.Results)
	}
	if err != nil {
		return fmt.Errorf("completed 0 of %d required witness queries: %w", 2*stampWitnesses, err)
	}
	data, err := proof.MarshalGzip()
	if err != nil {
		return fmt.Errorf("serializing proof: %w", err)
	}
	parsed, err := checkStampProof(data, servers, *outPath)
	if err != nil {
		return err
	}
	links, err := parsed.Links()
	if err != nil {
		return err
	}
	seed, err := parsed.SeedNonce()
	if err != nil || !bytes.Equal(seed, digest) {
		return errors.New("serialized proof is not bound to the document")
	}
	profile := analyzeProof(links, servers)
	if !profile.twoPass || profile.passSize != stampWitnesses {
		return errors.New("proof does not contain two same-order passes across three endpoint-domain groups")
	}

	current, _, err := hashDocument(ctx, *docPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, digest) {
		return errors.New("document changed before proof persistence")
	}
	if err := writeProofAtomic(ctx, *outPath, data); err != nil {
		return err
	}
	printReceipt(*docPath, size, digest, *outPath, len(data), links, profile)
	return nil
}

// A partial chain can prove a contradiction even when it cannot serve as a
// receipt.
func checkStampProof(data []byte, servers []roughtime.Server, path string) (*roughtime.Proof, error) {
	parsed, err := roughtime.ParseProofWithMode(data, protocolMode())
	if err != nil {
		return nil, fmt.Errorf("checking serialized proof: %w", err)
	}
	if err := parsed.Trust(servers); err != nil {
		return nil, fmt.Errorf("serialized proof trust: %w", err)
	}
	if err := parsed.Verify(); err != nil {
		if errors.Is(err, roughtime.ErrCausalOrder) {
			evidence, saveErr := writeMalfeasance(path, data)
			if saveErr != nil {
				return nil, fmt.Errorf("serialized proof verify: %w. Saving evidence: %v", err, saveErr)
			}
			return nil, fmt.Errorf("serialized proof verify: %w. Evidence saved to %s", err, display(evidence))
		}
		return nil, fmt.Errorf("serialized proof verify: %w", err)
	}
	if parsed.Len() != 2*stampWitnesses {
		return nil, fmt.Errorf("completed %d of %d required witness queries", parsed.Len(), 2*stampWitnesses)
	}
	return parsed, nil
}

// verify validates a stored receipt against its document and trust store.
func verify(ctx context.Context) error {
	servers, err := loadServers(*serversFile)
	if err != nil {
		return err
	}
	raw, err := readBoundedFile(*inPath)
	if err != nil {
		return err
	}
	proof, err := roughtime.ParseProofWithMode(raw, protocolMode())
	if err != nil {
		return fmt.Errorf("parsing proof: %w", err)
	}
	if proof.Len() < 2 {
		return errors.New("proof requires at least two links")
	}
	if err := proof.Trust(servers); err != nil {
		return fmt.Errorf("trust: %w", err)
	}
	if err := proof.Verify(); err != nil {
		return fmt.Errorf("chain verify: %w", err)
	}
	links, err := proof.Links()
	if err != nil {
		return err
	}
	digest, size, err := hashDocument(ctx, *docPath)
	if err != nil {
		return err
	}
	seed, err := proof.SeedNonce()
	if err != nil || !bytes.Equal(seed, digest) {
		return errors.New("proof does not cover document")
	}
	if distinctKeys(links) < 2 {
		return errors.New("proof requires at least two distinct witnesses")
	}
	profile := analyzeProof(links, servers)
	if !*flex && !profile.twoPass {
		return errors.New("strict receipts require two same-order passes across at least three endpoint-domain groups")
	}
	printVerification(*docPath, size, digest, *inPath, len(raw), links, profile)
	return nil
}

// twoPassOrder repeats witnesses in the same order.
func twoPassOrder(witnesses []roughtime.Server) []roughtime.Server {
	return append(slices.Clone(witnesses), witnesses...)
}

// hashDocument returns a regular file's SHA-256 digest and size.
func hashDocument(ctx context.Context, path string) ([]byte, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	f, err := fileutil.OpenRegular(path)
	if err != nil {
		return nil, 0, fmt.Errorf("opening document: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat document: %w", err)
	}
	hash := sha256.New()
	remaining := info.Size()
	buffer := make([]byte, min(max(info.Size(), 32*1024), 1024*1024))
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		n, readErr := f.Read(buffer)
		remaining -= int64(n)
		if remaining < 0 || errors.Is(readErr, io.EOF) && remaining != 0 {
			return nil, 0, fmt.Errorf("%s changed while hashing", path)
		}
		if n > 0 {
			_, _ = hash.Write(buffer[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, 0, fmt.Errorf("hashing document: %w", readErr)
		}
	}
	after, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat document after hashing: %w", err)
	}
	if after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) || after.Mode() != info.Mode() {
		return nil, 0, fmt.Errorf("%s changed while hashing", path)
	}
	pathInfo, err := os.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("stat document path after hashing: %w", err)
	}
	if !os.SameFile(after, pathInfo) {
		return nil, 0, fmt.Errorf("%s changed while hashing", path)
	}
	return hash.Sum(nil), info.Size(), nil
}

// rejectSamePath rejects paths that name the same file.
func rejectSamePath(aName, aPath, bName, bPath string) error {
	if aPath == bPath {
		return fmt.Errorf("%s must not be the same path as %s", aName, bName)
	}
	aInfo, aErr := os.Stat(aPath)
	bInfo, bErr := os.Stat(bPath)
	if aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo) {
		return fmt.Errorf("%s must not refer to the same file as %s", aName, bName)
	}
	return nil
}

// distinctKeys counts distinct witness root keys.
func distinctKeys(links []roughtime.ProofLink) int {
	keys := make(map[string]struct{}, len(links))
	for _, link := range links {
		keys[string(link.PublicKey)] = struct{}{}
	}
	return len(keys)
}

// proofProfile summarizes receipt structure and witness diversity.
type proofProfile struct {
	twoPass  bool
	passSize int
	groups   int
}

// analyzeProof identifies two-pass receipts and counts endpoint-domain groups.
func analyzeProof(links []roughtime.ProofLink, servers []roughtime.Server) proofProfile {
	endpointGroups := endpointGroupsByRoot(servers)
	profile := proofProfile{}
	seen := make(map[string]struct{})
	for _, link := range links {
		if group := endpointGroups[string(link.PublicKey)]; group != "" {
			seen[group] = struct{}{}
		}
	}
	profile.groups = len(seen)
	if len(links) < 2*stampWitnesses || len(links)%2 != 0 {
		return profile
	}
	n := len(links) / 2
	keys := make(map[string]struct{}, n)
	groups := make(map[string]struct{}, n)
	for i := range n {
		key := string(links[i].PublicKey)
		if key == "" || key != string(links[n+i].PublicKey) || endpointGroups[key] == "" {
			return profile
		}
		keys[key] = struct{}{}
		groups[endpointGroups[key]] = struct{}{}
	}
	if len(keys) == n && len(groups) == n {
		profile.twoPass = true
		profile.passSize = n
		profile.groups = n
	}
	return profile
}

// endpointGroupsByRoot maps each usable root to one endpoint-domain group. An
// empty value marks roots with usable aliases in different groups.
func endpointGroupsByRoot(servers []roughtime.Server) map[string]string {
	endpointGroups := make(map[string]string, len(servers))
	for _, server := range servers {
		server, err := roughtime.NormalizeServerWithMode(server, protocolMode())
		if err != nil {
			continue
		}
		key := string(server.PublicKey)
		group := roughtime.OperatorKey(server)
		if previous, ok := endpointGroups[key]; ok && previous != group {
			endpointGroups[key] = ""
		} else if !ok {
			endpointGroups[key] = group
		}
	}
	return endpointGroups
}

// loadServers reads and parses a bounded ecosystem file.
func loadServers(path string) ([]roughtime.Server, error) {
	data, err := readBoundedFile(path)
	if err != nil {
		return nil, err
	}
	// List syntax is independent of the protocol mode used for queries.
	return roughtime.ParseEcosystemWithMode(data, protocol.Flex)
}

// readBoundedFile accepts files up to maxFileBytes.
func readBoundedFile(path string) ([]byte, error) {
	f, err := fileutil.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", display(path), maxFileBytes)
	}
	return data, nil
}

// writeProofAtomic writes and syncs the proof before replacing path.
func writeProofAtomic(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dirPath, _ := filepath.Split(path)
	dirPath = cmp.Or(dirPath, ".")
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("opening proof directory: %w", err)
	}
	defer func() { _ = dir.Close() }()
	f, err := os.CreateTemp(dirPath, filepath.Base(path)+".tmp.*")
	if err != nil {
		return fmt.Errorf("creating proof: %w", err)
	}
	tmp := f.Name()
	cleanup := func() { _ = f.Close(); _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("writing proof: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("syncing proof: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("renaming proof: %w", err)
	}
	if err := syncProofDirectory(dir); err != nil {
		return fmt.Errorf("proof was replaced, but directory sync failed. Crash durability is unknown: %w", err)
	}
	return nil
}

// writeMalfeasance saves causal evidence without replacing the requested
// receipt.
func writeMalfeasance(path string, data []byte) (string, error) {
	dirPath, _ := filepath.Split(path)
	dirPath = cmp.Or(dirPath, ".")
	dir, err := os.Open(dirPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	f, err := os.CreateTemp(dirPath, filepath.Base(path)+".malfeasance.*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := syncProofDirectory(dir); err != nil {
		return name, fmt.Errorf("evidence was written to %s, but directory sync failed. Crash durability is unknown: %w", display(name), err)
	}
	return name, nil
}

func syncProofDirectory(dir *os.File) error {
	// Windows does not support flushing a directory handle this way.
	if runtime.GOOS == "windows" {
		return nil
	}
	return dir.Sync()
}

// filterCompatible retains non-Google witness roots that map to one
// endpoint-domain group.
func filterCompatible(servers []roughtime.Server) []roughtime.Server {
	endpointGroups := endpointGroupsByRoot(servers)
	out := make([]roughtime.Server, 0, len(endpointGroups))
	seen := make(map[string]struct{}, len(endpointGroups))
	for _, server := range servers {
		if strings.EqualFold(server.Version, roughtime.VersionLabelGoogle) || server.Version == "3000600613" {
			continue
		}
		server, err := roughtime.NormalizeServerWithMode(server, protocolMode())
		if err != nil {
			continue
		}
		key := string(server.PublicKey)
		if endpointGroups[key] == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, server)
	}
	return out
}

// display sanitizes untrusted terminal text.
func display(value string) string { return roughtime.SanitizeForDisplay(value) }

// protocolMode returns the mode selected by -flex.
func protocolMode() protocol.Mode {
	if *flex {
		return protocol.Flex
	}
	return protocol.Strict
}

// printFailures prints failed witness queries.
func printFailures(results []roughtime.Result) {
	for _, result := range results {
		if result.Err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", display(result.Server.Name), display(result.Err.Error()))
		}
	}
}
