package filter

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// DomainFilter checks whether a hostname is allowed based on
// an allowlist of exact domains, wildcard suffixes, and regex patterns.
// An empty allowlist means all domains are allowed.
//
// Port-specific entries use "host:port" syntax (e.g. "api.example.com:6443")
// or ".domain:port" for wildcard+port. Ports registered this way are added
// to the proxy's SSLPorts/SafePorts, but the domain filter still restricts
// which hosts may reach them, achieving host:port specificity.
type DomainFilter struct {
	mu        sync.RWMutex
	exact     map[string]bool
	suffixes  []string
	regexes   []*regexp.Regexp
	portMap   map[int]bool // ports registered via host:port entries
	allowAll  bool
}

// NewDomainFilter creates a filter from a comma-separated domain list.
// Supports four formats:
//   - Exact domain: "api.example.com"
//   - Wildcard suffix: ".example.com" (matches example.com and *.example.com)
//   - Regex: "~pattern" (matched against the full hostname)
//   - Host:port: "api.example.com:6443" (exact domain + registered port)
//   - Wildcard+port: ".example.com:6443" (suffix + registered port)
//
// An empty string means allow all domains.
func NewDomainFilter(domainList string) *DomainFilter {
	f := &DomainFilter{
		exact:   make(map[string]bool),
		portMap: make(map[int]bool),
	}

	domainList = strings.TrimSpace(domainList)
	if domainList == "" {
		f.allowAll = true
		return f
	}

	for _, d := range strings.Split(domainList, ",") {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		d = strings.ToLower(d)

		if strings.HasPrefix(d, "~") {
			pattern := d[1:]
			re, err := regexp.Compile(pattern)
			if err != nil {
				// Skip invalid regex, log would be better but keep it simple
				continue
			}
			f.regexes = append(f.regexes, re)
		} else if strings.HasPrefix(d, ".") {
			// Wildcard suffix: .example.com matches example.com and *.example.com
			f.suffixes = append(f.suffixes, d)
			// Also match the bare domain (e.g., .example.com matches example.com)
			f.exact[d[1:]] = true

			// Extract port if present (e.g., ".example.com:6443")
			if port := extractPortFromSuffix(d); port > 0 {
				f.portMap[port] = true
			}
		} else {
			// Exact domain, possibly with port (e.g., "api.example.com:6443")
			domain, port := splitDomainPort(d)
			f.exact[domain] = true
			if port > 0 {
				f.portMap[port] = true
			}
		}
	}

	return f
}

// splitDomainPort splits "host:port" into (host, port).
// If no port is present, returns (host, 0).
// Handles both IPv4 (10.0.0.1:6443) and bare hostnames.
func splitDomainPort(s string) (host string, port int) {
	// Find the last colon — but only if it's a port separator (not IPv6 brackets)
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		if p, err := strconv.Atoi(s[idx+1:]); err == nil && p > 0 && p <= 65535 {
			return s[:idx], p
		}
	}
	return s, 0
}

// extractPortFromSuffix extracts the port from a wildcard suffix like ".domain:6443".
func extractPortFromSuffix(s string) int {
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		if p, err := strconv.Atoi(s[idx+1:]); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

// RequiredPorts returns the set of ports that were registered via
// host:port entries. Callers should add these to the proxy's PortFilter
// so CONNECT tunnels to those ports are allowed. The domain filter
// still restricts which hosts may reach each port.
func (f *DomainFilter) RequiredPorts() map[int]bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.portMap) == 0 {
		return nil
	}
	// Return a copy to prevent external mutation
	ports := make(map[int]bool, len(f.portMap))
	for p, v := range f.portMap {
		ports[p] = v
	}
	return ports
}

// IsAllowed checks whether the given hostname (with or without port)
// is permitted.
func (f *DomainFilter) IsAllowed(host string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.allowAll {
		return true
	}

	// Strip port if present
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}
	host = strings.ToLower(host)

	// Check exact match
	if f.exact[host] {
		return true
	}

	// Check wildcard suffixes
	for _, suffix := range f.suffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}

	// Check regex patterns
	for _, re := range f.regexes {
		if re.MatchString(host) {
			return true
		}
	}

	return false
}

// AllowAll returns true if the filter permits all domains.
func (f *DomainFilter) AllowAll() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.allowAll
}
