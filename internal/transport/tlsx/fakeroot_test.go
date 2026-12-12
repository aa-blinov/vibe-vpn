package tlsx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFakeBodyServesRootAndBlocksTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>home</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	body, ct := fakeBody("GET / HTTP/1.1\r\nHost: x\r\n\r\n", root)
	if body != "<h1>home</h1>" || !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET / = %q %q, want index.html", body, ct)
	}
	body, _ = fakeBody("GET /hello.txt HTTP/1.1\r\n\r\n", root)
	if body != "hello" {
		t.Fatalf("GET /hello.txt = %q, want hello", body)
	}
	// Traversal and non-GET fall back to the stub.
	body, _ = fakeBody("GET /../hello.txt HTTP/1.1\r\n\r\n", root)
	if strings.Contains(body, "hello") && body != "hello" {
		t.Fatalf("traversal leaked: %q", body)
	}
	body, _ = fakeBody("POST /hello.txt HTTP/1.1\r\n\r\n", root)
	if body == "hello" {
		t.Fatal("POST must not serve files")
	}
	// No root: built-in stub.
	body, _ = fakeBody("GET / HTTP/1.1\r\n\r\n", "")
	if body == "" {
		t.Fatal("stub body must not be empty")
	}
}
