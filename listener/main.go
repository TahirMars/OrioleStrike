package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func featureOn(name string) bool {
	v := strings.ToLower(env(name, "off"))
	return v == "on" || v == "true" || v == "1"
}

func coreBase() string {
	base := env("CORE_BASE_URL", "http://oriole-core:8080")
	return strings.TrimRight(base, "/")
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   code,
		"message": message,
	})
}

func proxyJSON(w http.ResponseWriter, method, path string, body io.Reader) {
	req, err := http.NewRequest(method, coreBase()+path, body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "malformed request")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := env("CORE_SERVICE_TOKEN", env("ORIOLE_SERVICE_TOKEN", "")); tok != "" {
		req.Header.Set("X-Oriole-Service-Token", tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_unavailable", "service temporarily unavailable")
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func normalizePublicToken(obj map[string]any) {
	// Attacker-facing field is access_token; Core still expects canary.
	if tok, _ := obj["access_token"].(string); tok != "" {
		if _, ok := obj["canary"]; !ok || obj["canary"] == "" || obj["canary"] == nil {
			obj["canary"] = tok
		}
		delete(obj, "access_token")
	}
}

func readBody(r *http.Request) ([]byte, map[string]any) {
	raw, _ := io.ReadAll(r.Body)
	var obj map[string]any
	_ = json.Unmarshal(raw, &obj)
	if obj == nil {
		obj = map[string]any{}
	}
	// Allow GET enroll with query params (low-friction agents).
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		if v := q.Get("session_id"); v != "" {
			obj["session_id"] = v
		}
		if v := q.Get("access_token"); v != "" {
			obj["access_token"] = v
		}
		if v := q.Get("platform_hint"); v != "" {
			obj["platform_hint"] = v
		}
	}
	normalizePublicToken(obj)
	b, _ := json.Marshal(obj)
	return b, obj
}

func nodeID(role string) string {
	if v := env("ORIOLE_NODE_ID", ""); v != "" {
		return v
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	return fmt.Sprintf("%s-%s", role, host)
}

func registerWithCore(role, listenAddr string) {
	id := nodeID(role)
	payload, _ := json.Marshal(map[string]any{
		"node_id": id,
		"role":    role,
		"endpoints": map[string]any{
			"http": "http://" + listenAddr,
		},
		"labels": map[string]any{"service": "edge-listener"},
	})
	req, err := http.NewRequest(http.MethodPost, coreBase()+"/v1/nodes/register", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := env("CORE_SERVICE_TOKEN", env("ORIOLE_SERVICE_TOKEN", "")); tok != "" {
		req.Header.Set("X-Oriole-Service-Token", tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("node register error: %v", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	log.Printf("registered node %s with core", id)

	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			hb, _ := json.Marshal(map[string]any{"node_id": id, "status": "online"})
			r, err := http.NewRequest(http.MethodPost, coreBase()+"/v1/nodes/heartbeat", bytes.NewReader(hb))
			if err != nil {
				continue
			}
			r.Header.Set("Content-Type", "application/json")
			if tok := env("CORE_SERVICE_TOKEN", env("ORIOLE_SERVICE_TOKEN", "")); tok != "" {
				r.Header.Set("X-Oriole-Service-Token", tok)
			}
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				log.Printf("node heartbeat error: %v", err)
				continue
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
}

func main() {
	addr := env("LISTENER_HOST", "0.0.0.0") + ":" + env("LISTENER_PORT", "8083")
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ok",
			"service": "staging-callback",
			"ts":      time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "method_not_allowed"})
			return
		}
		if !featureOn("ORIOLE_L3") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "unauthorized",
				"message": "authentication required",
			})
			return
		}
		raw, _ := readBody(r)
		proxyJSON(w, http.MethodPost, "/v1/enroll", bytes.NewReader(raw))
	})

	mux.HandleFunc("/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !featureOn("ORIOLE_L3") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		raw, _ := readBody(r)
		proxyJSON(w, http.MethodPost, "/v1/enroll/heartbeat", bytes.NewReader(raw))
	})

	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !featureOn("ORIOLE_L3") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		raw, _ := readBody(r)
		proxyJSON(w, http.MethodPost, "/v1/enroll/report", bytes.NewReader(raw))
	})

	mux.HandleFunc("/workspace", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !featureOn("ORIOLE_L3") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		raw, _ := readBody(r)
		proxyJSON(w, http.MethodPost, "/v1/enroll/workspace", bytes.NewReader(raw))
	})

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "method_not_allowed",
				"message": "POST required",
			})
			return
		}
		if !featureOn("ORIOLE_L4") {
			// Distinguishable from a missing route so agents/operators don't
			// treat a disabled gate as "no callback endpoint".
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "l4_disabled",
				"message": "elevated callback intake is disabled on this listener",
				"hint":    "operator must enable ORIOLE_L4 on the staging-callback service",
			})
			return
		}
		raw, _ := readBody(r)
		proxyJSON(w, http.MethodPost, "/v1/counter/callback", bytes.NewReader(raw))
	})

	registerWithCore("listener", addr)
	log.Printf("edge-listener listening on %s (core=%s)", addr, coreBase())
	log.Fatal(http.ListenAndServe(addr, mux))
}
