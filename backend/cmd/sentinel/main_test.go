package main

import "testing"

func TestDatabaseTransport(t *testing.T) {
	for _, tc := range []struct {
		endpoint  string
		allow, ok bool
	}{
		{"http://127.0.0.1:8123", false, true},
		{"http://[::1]:8123", false, true},
		{"http://localhost:8123", false, true},
		{"http://localhost.invalid", false, false},
		{"https://db.internal", false, true},
		{"http://db.internal", false, false},
		{"http://db.internal", true, true},
		{"https://username@db.internal", false, false},
		{"file:///db", true, false},
		{"https://db.internal?user=test", true, false},
	} {
		if validEndpoint(tc.endpoint, tc.allow) != tc.ok {
			t.Fatal(tc)
		}
	}
}

func TestMissingCredentialsFailClosed(t *testing.T) {
	if err := run(t.Context(), config{days: 30, clickhouse: "http://127.0.0.1:8123", secrets: t.TempDir()}); err == nil {
		t.Fatal("started without credentials")
	}
}
