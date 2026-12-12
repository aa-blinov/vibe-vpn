package metrics

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDashboardListsMetrics(t *testing.T) {
	srv, err := Serve("127.0.0.1:0", func() map[string]float64 {
		return map[string]float64{"vibe_sessions": 3}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resp, err := http.Get("http://" + srv.Addr() + "/") // #nosec G107 -- loopback test server
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "vibe_sessions") {
		t.Fatalf("dashboard missing metric: %s", body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("dashboard content-type = %q", resp.Header.Get("Content-Type"))
	}
}
