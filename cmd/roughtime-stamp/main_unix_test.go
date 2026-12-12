// Copyright (c) 2026 Tanner Ryan. All rights reserved. Use of this source code
// is governed by a BSD-style license that can be found in the LICENSE file.

//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStampRejectsFIFO covers document and receipt inputs.
func TestStampRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hashDocument(context.Background(), path); err == nil {
		t.Fatal("hashDocument accepted a FIFO")
	}
	if _, err := readBoundedFile(path); err == nil {
		t.Fatal("readBoundedFile accepted a FIFO")
	}
}

func TestProofUsesResolvedParent(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "real", "child")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	path := link + "/../receipt"
	if err := writeProofAtomic(t.Context(), path, []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hashDocument(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if err := rejectSamePath("-out", path, "-doc", filepath.Join(dir, "real", "receipt")); err == nil {
		t.Fatal("missed alias of the document")
	}
}
