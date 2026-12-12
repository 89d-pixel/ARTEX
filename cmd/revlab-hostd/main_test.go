package main

import (
	"strings"
	"testing"
)

func TestCheckListenSecurity(t *testing.T) {
	cases := []struct {
		listen   string
		token    string
		insecure bool
		wantErr  bool
	}{
		{"127.0.0.1:9100", "", false, false},
		{"localhost:9100", "", false, false},
		{"[::1]:9100", "", false, false},
		{"0.0.0.0:9100", "", false, true},
		{":9100", "", false, true}, // all interfaces
		{"[::]:9100", "", false, true},
		{"192.168.1.20:9100", "", false, true},
		{"0.0.0.0:9100", "s3cret", false, false},
		{"0.0.0.0:9100", "", true, false},
		{"not-an-addr", "", false, true},
	}
	for _, tc := range cases {
		err := checkListenSecurity(tc.listen, tc.token, tc.insecure)
		if (err != nil) != tc.wantErr {
			t.Errorf("checkListenSecurity(%q, token=%v, insecure=%v) = %v, wantErr %v", tc.listen, tc.token != "", tc.insecure, err, tc.wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "REVLAB_HOSTD_TOKEN") {
			t.Errorf("error for %q does not tell the operator how to fix it: %v", tc.listen, err)
		}
	}
}

func TestListensOnAllInterfaces(t *testing.T) {
	for addr, want := range map[string]bool{":9100": true, "0.0.0.0:9100": true, "[::]:9100": true, "127.0.0.1:9100": false, "10.0.0.2:9100": false} {
		if got := listensOnAllInterfaces(addr); got != want {
			t.Errorf("listensOnAllInterfaces(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" tauri://localhost, ,https://a.example ,")
	if len(got) != 2 || got[0] != "tauri://localhost" || got[1] != "https://a.example" {
		t.Fatalf("splitList = %q", got)
	}
}
