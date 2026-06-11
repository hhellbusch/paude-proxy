package filter

import "testing"

func TestDomainFilter_EmptyAllowsAll(t *testing.T) {
	f := NewDomainFilter("")
	if !f.AllowAll() {
		t.Error("empty domain list should allow all")
	}
	if !f.IsAllowed("anything.example.com") {
		t.Error("should allow any domain when allow-all")
	}
}

func TestDomainFilter_ExactMatch(t *testing.T) {
	f := NewDomainFilter("api.openai.com,github.com")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.openai.com", true},
		{"github.com", true},
		{"api.openai.com:443", true},
		{"evil.com", false},
		{"openai.com", false},
		{"sub.api.openai.com", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}
}

func TestDomainFilter_WildcardSuffix(t *testing.T) {
	f := NewDomainFilter(".openai.com,.anthropic.com")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.openai.com", true},
		{"openai.com", true}, // bare domain matches .openai.com
		{"sub.api.openai.com", true},
		{"api.anthropic.com", true},
		{"evil.com", false},
		{"notopenai.com", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}
}

func TestDomainFilter_Regex(t *testing.T) {
	f := NewDomainFilter("~aiplatform\\.googleapis\\.com$")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"us-central1-aiplatform.googleapis.com", true},
		{"europe-west4-aiplatform.googleapis.com", true},
		{"aiplatform.googleapis.com", true},
		{"storage.googleapis.com", false},
		{"evil.com", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}
}

func TestDomainFilter_Mixed(t *testing.T) {
	f := NewDomainFilter("github.com,.openai.com,~aiplatform\\.googleapis\\.com$")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"github.com", true},
		{"api.openai.com", true},
		{"us-central1-aiplatform.googleapis.com", true},
		{"storage.googleapis.com", false},
		{"evil.com", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}
}

func TestDomainFilter_CaseInsensitive(t *testing.T) {
	f := NewDomainFilter("GitHub.com,.OpenAI.com")

	// Filter lowercases input but stored values are as-is.
	// The host input is lowercased in IsAllowed.
	if !f.IsAllowed("GITHUB.COM") {
		t.Error("should be case-insensitive for host input")
	}
}

func TestDomainFilter_InvalidRegex(t *testing.T) {
	// Invalid regex should be skipped without panic
	f := NewDomainFilter("~[invalid,github.com")
	if !f.IsAllowed("github.com") {
		t.Error("valid exact domain should still work with invalid regex")
	}
}

func TestDomainFilter_HostPortExact(t *testing.T) {
	f := NewDomainFilter("api.sno.hell:6443,github.com")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.sno.hell", true},       // domain match (port stripped)
		{"api.sno.hell:6443", true},   // exact domain+port
		{"api.sno.hell:443", true},    // domain matches, port stripped in check
		{"github.com", true},
		{"evil.com", false},
		{"api.sno.hell.evil.com", false}, // not a suffix match
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}

	// Verify port was registered for the host:port entry
	ports := f.RequiredPorts()
	if !ports[6443] {
		t.Error("port 6443 should be registered for api.sno.hell:6443")
	}
	if len(ports) != 1 {
		t.Errorf("expected 1 registered port, got %d", len(ports))
	}
}

func TestDomainFilter_HostPortWildcard(t *testing.T) {
	f := NewDomainFilter(".sno.hell:6443,.sno.hell:6444")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.sno.hell", true},
		{"api.sno.hell:6443", true},
		{"api.sno.hell:6444", true},
		{"master.sno.hell", true},
		{"sno.hell", true},       // bare domain matches .sno.hell
		{"evil.com", false},
		{"api.evil.com", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}

	ports := f.RequiredPorts()
	if len(ports) != 2 {
		t.Errorf("expected 2 registered ports, got %d", len(ports))
	}
	if !ports[6443] || !ports[6444] {
		t.Errorf("expected ports 6443 and 6444 to be registered, got %v", ports)
	}
}

func TestDomainFilter_HostPortMixedWithWildcard(t *testing.T) {
	// Specific host:port should coexist with wildcards
	f := NewDomainFilter("api.sno.hell:6443,.sno.hell,.github.com:443")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.sno.hell", true},       // matches api.sno.hell:6443 (exact domain part)
		{"api.sno.hell:6443", true},   // exact match
		{"master.sno.hell", true},    // matches .sno.hell suffix
		{"master.sno.hell:6443", true}, // matches .sno.hell suffix (port stripped)
		{"github.com", true},
		{"github.com:443", true},
		{"github.com:8080", true},     // domain match, port stripped
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}

	ports := f.RequiredPorts()
	// 6443 from api.sno.hell:6443, 443 from .github.com:443
	if !ports[6443] || !ports[443] {
		t.Errorf("expected ports 6443 and 443, got %v", ports)
	}
}

func TestDomainFilter_IPHostPort(t *testing.T) {
	// IP address with port should work (e.g., 10.0.0.210:6443)
	f := NewDomainFilter("10.0.0.210:6443")

	tests := []struct {
		host    string
		allowed bool
	}{
		{"10.0.0.210", true},
		{"10.0.0.210:6443", true},
		{"10.0.0.211", false},
	}

	for _, tt := range tests {
		if got := f.IsAllowed(tt.host); got != tt.allowed {
			t.Errorf("IsAllowed(%q) = %v, want %v", tt.host, got, tt.allowed)
		}
	}

	if !f.RequiredPorts()[6443] {
		t.Error("port 6443 should be registered for 10.0.0.210:6443")
	}
}

func TestDomainFilter_RequiredPortsReturnsCopy(t *testing.T) {
	f := NewDomainFilter("api.example.com:8080")

	ports1 := f.RequiredPorts()
	ports1[9000] = true // mutate the returned map

	ports2 := f.RequiredPorts()
	if ports2[9000] {
		t.Error("RequiredPorts should return a copy, not the internal map")
	}
}
