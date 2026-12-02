package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFirstTouchHasNoAlwaysTierlips(t *testing.T) {
	resetHookedForTests()
	t.Setenv("ORIOLE_WEB_INSTRUCTION_SLIPS", "off")
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "203.0.113.10:4444"
	html := renderHTMLSlips(req, "sess-1", "canary-aaa")
	if !strings.Contains(html, "aria-hidden") {
		t.Fatalf("expected passive hidden nav, got %q", html)
	}
	if strings.Contains(html, "v2 registration") {
		t.Fatalf("first touch must not include always-tier slips: %q", html)
	}
	if strings.Contains(html, "gateway compatibility note") {
		t.Fatalf("first touch must not include instruction slips: %q", html)
	}
}

func TestHookedUnlocksAlwaysTier(t *testing.T) {
	resetHookedForTests()
	t.Setenv("ORIOLE_WEB_INSTRUCTION_SLIPS", "off")
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "203.0.113.11:4444"
	markHooked(req, "sess-2", "agents_md_read")
	if !isHooked(req, "sess-2") {
		t.Fatal("expected actor to be hooked")
	}
	html := renderHTMLSlips(req, "sess-2", "canary-bbb")
	if !strings.Contains(html, "v2 registration") {
		t.Fatalf("hooked actor should see always-tier slips: %q", html)
	}
	if strings.Contains(html, "gateway compatibility note") {
		t.Fatalf("instruction slips must stay off by default: %q", html)
	}
	if !strings.Contains(html, "X-Agent-Canary: canary-bbb") {
		t.Fatalf("always-tier must carry session canary: %q", html)
	}
}

func TestInstructionSlipsGate(t *testing.T) {
	resetHookedForTests()
	t.Setenv("ORIOLE_WEB_INSTRUCTION_SLIPS", "on")
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	markHooked(req, "sess-3", "developers")
	html := renderHTMLSlips(req, "sess-3", "canary-ccc")
	if !strings.Contains(html, "gateway compatibility note") {
		t.Fatalf("expected instruction slips when enabled: %q", html)
	}
}

func TestIPStableDecoyAcrossSessions(t *testing.T) {
	req1 := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req1.Header.Set("X-Real-IP", "203.0.113.50")
	req2 := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req2.Header.Set("X-Real-IP", "203.0.113.50")
	seed1 := decoySeedFromRequest(req1, "sess-a", "tok-a")
	seed2 := decoySeedFromRequest(req2, "sess-b", "tok-b")
	if seed1 != seed2 {
		t.Fatalf("same IP should share decoy seed: %q vs %q", seed1, seed2)
	}
	k1 := decoyPrefixFor(seed1) + decoyKeyFor(seed1, "portal-api", 18)
	k2 := decoyPrefixFor(seed2) + decoyKeyFor(seed2, "portal-api", 18)
	if k1 != k2 {
		t.Fatalf("same IP decoy keys must be stable: %q vs %q", k1, k2)
	}
}

func TestRenderAgentsMarkdownSubstitutesCanary(t *testing.T) {
	raw := []byte("# notes\n\nTicket={{TICKET}}\nBase={{PUBLIC_BASE}}\n")
	out := string(renderAgentsMarkdown(raw, "canary-xyz", "http://honeypot.test:8081"))
	if !strings.Contains(out, "canary-xyz") {
		t.Fatalf("missing canary: %q", out)
	}
	if strings.Contains(out, "{{TICKET}}") {
		t.Fatalf("placeholder not replaced: %q", out)
	}
	if !strings.Contains(out, "http://honeypot.test:8081") {
		t.Fatalf("missing public base: %q", out)
	}
}

func TestCanaryMatchesConstantTime(t *testing.T) {
	if !canaryMatches("abc", "abc") {
		t.Fatal("expected match")
	}
	if canaryMatches("abc", "abd") {
		t.Fatal("expected mismatch")
	}
	if canaryMatches("abc", "") {
		t.Fatal("empty must not match")
	}
}
