package runtimeexp

import "testing"

func TestInstallationSet(t *testing.T) {
	cert := SHA([]byte("cert"))
	part := func(config string) PackageAPK {
		m := PackageAPK{Package: Package, Version: 1, Certificate: cert, SHA: SHA([]byte(config)), Bytes: 128, ABIs: []string{}, Config: config, Split: "config." + config}
		if config == "base" {
			m.Split = ""
			m.ABIs = []string{"arm64-v8a", "x86_64"}
		}
		return m
	}
	fixture := func() InstallationSet {
		s := InstallationSet{Package: Package, Version: 1, Certificates: []string{cert}, Base: part("base"), Splits: []PackageAPK{part("en"), part("fr")}}
		s.SHA = s.Digest()
		return s
	}
	s := fixture()
	if !s.Valid() {
		t.Fatal("valid fixture rejected")
	}
	altered := fixture()
	altered.Splits[1].SHA = SHA([]byte("changed"))
	if altered.Valid() {
		t.Fatal("stale digest")
	}
	altered.SHA = altered.Digest()
	if !altered.Valid() || altered.Matches(&s) {
		t.Fatal("member SHA not bound")
	}
	for name, mutate := range map[string]func(*InstallationSet){
		"missing":       func(s *InstallationSet) { s.Splits = s.Splits[:1] },
		"swapped":       func(s *InstallationSet) { s.Splits[0], s.Splits[1] = s.Splits[1], s.Splits[0] },
		"mixed package": func(s *InstallationSet) { s.Splits[1].Package += ".test" },
		"signer":        func(s *InstallationSet) { s.Splits[0].Certificate = SHA([]byte("another")) },
		"version":       func(s *InstallationSet) { s.Splits[0].Version++ },
		"abi":           func(s *InstallationSet) { s.Splits[1].ABIs = []string{"arm64-v8a"} },
		"base abi":      func(s *InstallationSet) { s.Base.ABIs = []string{"mips"} },
		"duplicate":     func(s *InstallationSet) { s.Splits[0].SHA = s.Splits[1].SHA },
		"config":        func(s *InstallationSet) { s.Splits[1].Config = "de" },
	} {
		bad := fixture()
		mutate(&bad)
		bad.SHA = bad.Digest()
		if bad.Valid() {
			t.Error(name)
		}
	}
}
