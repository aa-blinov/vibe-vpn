package main

import "testing"

func TestClientArgsFromService(t *testing.T) {
	cases := []struct{ in, want []string }{
		// Process command line as SCM launches it (the real case).
		{[]string{`E:\vibe-vpn\vibe-vpn.exe`, "client", "--config", "client.yaml"}, []string{"--config", "client.yaml"}},
		{[]string{"vibe-vpn", "client", "--config", "client.yaml"}, []string{"--config", "client.yaml"}},
		{[]string{"vibe-vpn", "--config", "client.yaml"}, []string{"--config", "client.yaml"}},
		{[]string{"vibe-vpn"}, []string{}},
		{[]string{}, []string{}},
	}
	for _, tc := range cases {
		got := clientArgsFromService(tc.in)
		if len(got) != len(tc.want) {
			t.Fatalf("clientArgsFromService(%v) = %v, want %v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("clientArgsFromService(%v) = %v, want %v", tc.in, got, tc.want)
			}
		}
	}
}

func TestLooksLikeServiceExists(t *testing.T) {
	for _, out := range []string{
		"[SC] CreateService FAILED 231: A service with the name already exists.",
		"service ALREADY EXISTS on this system",
	} {
		if !looksLikeServiceExists(out) {
			t.Errorf("should recognise service-exists output: %q", out)
		}
	}
	for _, out := range []string{"", "[SC] OpenService FAILED 5: Access is denied.", "service created successfully"} {
		if looksLikeServiceExists(out) {
			t.Errorf("should not match: %q", out)
		}
	}
}
