//go:build darwin

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/internal/runner"
	"github.com/0xv1n/macnoise/pkg/module"
)

func TestArchiveExfilRecipePostsCreatedArchive(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar is required to archive the decoy")
	}
	dir := t.TempDir()
	recipe, err := os.ReadFile(filepath.Join("..", "..", "configs", "scenarios", "recipes", "http_exfil.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "recipes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recipes", "http_exfil.yaml"), recipe, 0o600); err != nil {
		t.Fatal(err)
	}

	archivePath := filepath.Join(dir, "payload.tar.gz")
	type postedArchive struct {
		body []byte
		file []byte
		err  error
	}
	received := make(chan postedArchive, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("HTTP method = %s, want POST", request.Method)
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		file, fileErr := os.ReadFile(archivePath)
		received <- postedArchive{body: body, file: file, err: fileErr}
	}))
	defer server.Close()

	scenario := fmt.Sprintf(`version: 1
name: archive exfil test
steps:
  - id: stage
    module: file_create
    params:
      base_dir: %q
      filename: decoy.txt
      content: staged decoy
  - id: archive
    module: file_archive
    params:
      source_path:
        output: stage.directory
      output_path: %q
      tool: tar
  - id: exfil
    include: recipes/http_exfil.yaml
    inputs:
      target: %q
      body: ""
      body_file:
        output: archive.path
`, filepath.Join(dir, "stage"), archivePath, server.URL)
	path := filepath.Join(dir, "scenario.yaml")
	if err := os.WriteFile(path, []byte(scenario), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := runner.RunScenario(context.Background(), path, func(module.TelemetryEvent) error { return nil }, runner.Options{})
	if err != nil || report.Status != "passed" {
		t.Fatalf("scenario = %+v, error = %v", report, err)
	}
	select {
	case got := <-received:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if len(got.body) == 0 || !bytes.Equal(got.body, got.file) {
			t.Fatalf("HTTP body has %d bytes; want exact %d-byte archive", len(got.body), len(got.file))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("local HTTP server received no archive")
	}
}
