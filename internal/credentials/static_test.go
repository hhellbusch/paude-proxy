package credentials

import (
	"net/http"
	"testing"
)

func TestHeaderInjector_NilRequest(t *testing.T) {
	inj := &HeaderInjector{Header: "X-Custom", Value: "test"}

	// Should handle nil request gracefully
	if inj.Inject(nil) {
		t.Error("nil request should return false")
	}
}

func TestHeaderInjector_NilHeader(t *testing.T) {
	inj := &HeaderInjector{Header: "X-Custom", Value: "test"}

	req := &http.Request{
		Header: nil,
	}

	if inj.Inject(req) {
		t.Error("request with nil Header should return false")
	}
}

func TestBearerInjector_NilRequest(t *testing.T) {
	inj := &BearerInjector{Token: "test-token"}

	if inj.Inject(nil) {
		t.Error("nil request should return false")
	}
}

func TestBearerInjector_NilHeader(t *testing.T) {
	inj := &BearerInjector{Token: "test-token"}

	req := &http.Request{
		Header: nil,
	}

	if inj.Inject(req) {
		t.Error("request with nil Header should return false")
	}
}

func TestAPIKeyInjector_NilRequest(t *testing.T) {
	inj := &APIKeyInjector{HeaderName: "x-api-key", Key: "test-key"}

	if inj.Inject(nil) {
		t.Error("nil request should return false")
	}
}

func TestAPIKeyInjector_NilHeader(t *testing.T) {
	inj := &APIKeyInjector{HeaderName: "x-api-key", Key: "test-key"}

	req := &http.Request{
		Header: nil,
	}

	if inj.Inject(req) {
		t.Error("request with nil Header should return false")
	}
}

func TestBasicInjector_NilRequest(t *testing.T) {
	inj := &BasicInjector{Username: "x-access-token", Token: "test-token"}

	if inj.Inject(nil) {
		t.Error("nil request should return false")
	}
}

func TestBasicInjector_NilHeader(t *testing.T) {
	inj := &BasicInjector{Username: "x-access-token", Token: "test-token"}

	req := &http.Request{
		Header: nil,
	}

	if inj.Inject(req) {
		t.Error("request with nil Header should return false")
	}
}

func TestBasicInjector_DefaultUsername(t *testing.T) {
	inj := &BasicInjector{Token: "ghp_test"}

	req, _ := http.NewRequest("GET", "https://github.com/test", nil)
	if !inj.Inject(req) {
		t.Fatal("inject should succeed")
	}

	auth := req.Header.Get("Authorization")
	if auth == "" {
		t.Fatal("Authorization header should be set")
	}
	if len(auth) < 6 || auth[:6] != "Basic " {
		t.Errorf("expected Basic auth prefix, got: %s", auth)
	}
}
