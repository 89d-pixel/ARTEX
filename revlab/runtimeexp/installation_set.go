package runtimeexp

import "slices"

// PackageAPK keeps P3's wire representation when no configuration is set.
type PackageAPK struct {
	Package     string   `json:"package"`
	Version     int      `json:"version_code"`
	Certificate string   `json:"signature"`
	SHA         string   `json:"sha256"`
	Bytes       int64    `json:"bytes"`
	ABIs        []string `json:"abis"`
	Split       string   `json:"split,omitempty"`
	Config      string   `json:"config,omitempty"`
}

// The profile has exactly two language resource splits. Neither file names,
// device paths nor the export ZIP participate in this identity.
type InstallationSet struct {
	Package      string       `json:"package"`
	Version      int          `json:"version_code"`
	Certificates []string     `json:"certificate_sha256"`
	Base         PackageAPK   `json:"base"`
	Splits       []PackageAPK `json:"splits"`
	SHA          string       `json:"installation_set_sha256,omitempty"`
}

func (s InstallationSet) Digest() string {
	s.SHA = ""
	return JSONSHA(s)
}

func (s InstallationSet) Files() []PackageAPK { return append([]PackageAPK{s.Base}, s.Splits...) }

func (s *InstallationSet) Valid() bool {
	if s == nil || s.Package != Package || s.Version != 1 || len(s.Certificates) != 1 || !DigestPattern.MatchString(s.Certificates[0]) || len(s.Splits) != 2 || s.Base.Split != "" || s.Base.Config != "base" || !slices.Equal(s.Base.ABIs, []string{"arm64-v8a", "x86_64"}) {
		return false
	}
	for i, lang := range []string{"en", "fr"} {
		m := s.Splits[i]
		if m.Split != "config."+lang || m.Config != lang || m.ABIs == nil || len(m.ABIs) != 0 {
			return false
		}
	}
	seen := map[string]bool{}
	for _, m := range s.Files() {
		if m.Package != s.Package || m.Version != s.Version || m.Certificate != s.Certificates[0] || m.Bytes <= 0 || m.Bytes > 32<<20 || !DigestPattern.MatchString(m.SHA) || seen[m.SHA] {
			return false
		}
		seen[m.SHA] = true
	}
	return s.Digest() == s.SHA && !seen[s.SHA]
}

func (s *InstallationSet) Matches(other *InstallationSet) bool {
	return s.Valid() && other.Valid() && s.SHA == other.SHA
}

func (s *InstallationSet) CandidateFor(original *InstallationSet) bool {
	return s.Valid() && original.Valid() && s.Base.SHA != original.Base.SHA && slices.Equal(s.Certificates, original.Certificates)
}

// Refuse ambiguous registrations rather than choosing one by map iteration.
func PackageFixture(registry map[string]Fixture, target string) (Fixture, bool) {
	var match Fixture
	found := false
	for _, f := range registry {
		if f.APK.SHA256 != target {
			continue
		}
		if found || f.Package != Package || len(f.APK.CertificateSHA256) != 1 {
			return Fixture{}, false
		}
		if s := f.InstallationSet; s != nil && (!s.Valid() || s.Base.SHA != target || !slices.Equal(f.APK.CertificateSHA256, s.Certificates)) {
			return Fixture{}, false
		}
		match, found = f, true
	}
	return match, found
}
