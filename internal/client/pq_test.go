package client

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Tests for post-quantum TLS to the control plane (skills#125,
// gateway#40) against real TLS servers.

func pqServer(t *testing.T, configure func(*tls.Config)) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{}
	if configure != nil {
		configure(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &tls.Config{RootCAs: pool}
}

func pqGet(hc *http.Client, url string) error {
	resp, err := hc.Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func clientConfig(base *tls.Config, strict bool) *tls.Config {
	c := base.Clone()
	c.MinVersion = tls.VersionTLS12
	c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if strict {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return c
}

func classical(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }

func TestPQ_RecordsHybridAndExposesTheMetric(t *testing.T) {
	srv, roots := pqServer(t, nil)
	reg := prometheus.NewRegistry()
	rec := NewRecorder(reg)
	hc := NewHTTPClient(clientConfig(roots, false), WithPostQuantum(false, rec))
	if err := pqGet(hc, srv.URL); err != nil {
		t.Fatal(err)
	}
	if tr := rec.Last(); tr == nil || *tr != (Transport{"1.3", "X25519MLKEM768"}) || !tr.PostQuantum() {
		t.Fatalf("recorded = %+v", tr)
	}
	if v := testutil.ToFloat64(rec.info.WithLabelValues("1.3", "X25519MLKEM768", "true")); v != 1 {
		t.Fatalf("metric = %v; want 1", v)
	}
}

func TestPQ_DefaultFallsBackToClassical(t *testing.T) {
	srv, roots := pqServer(t, classical)
	rec := NewRecorder(nil)
	hc := NewHTTPClient(clientConfig(roots, false), WithPostQuantum(false, rec))
	if err := pqGet(hc, srv.URL); err != nil {
		t.Fatalf("default mode against a classical server: %v", err)
	}
	if tr := rec.Last(); tr == nil || tr.KeyExchange != "x25519" || tr.PostQuantum() {
		t.Fatalf("recorded = %+v; want classical", tr)
	}
}

func TestPQ_StrictRefusesClassicalAndTLS12(t *testing.T) {
	for name, configure := range map[string]func(*tls.Config){
		"classical groups": classical,
		"TLS 1.2 only":     func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
	} {
		t.Run(name, func(t *testing.T) {
			srv, roots := pqServer(t, configure)
			hc := NewHTTPClient(clientConfig(roots, true), WithPostQuantum(true, nil))
			if err := pqGet(hc, srv.URL); !errors.Is(err, ErrNotPostQuantum) {
				t.Fatalf("err = %v; want ErrNotPostQuantum", err)
			}
		})
	}
}

func TestPQ_StrictSecondWallRefusesAClassicalResponse(t *testing.T) {
	// A TLS config that wrongly offers a classical group: the transport
	// still refuses the response.
	srv, roots := pqServer(t, classical)
	hc := NewHTTPClient(clientConfig(roots, false), WithPostQuantum(true, nil))
	if err := pqGet(hc, srv.URL); !errors.Is(err, ErrNotPostQuantum) {
		t.Fatalf("err = %v; want ErrNotPostQuantum", err)
	}
}

func TestPQ_HeartbeatCarriesTheRecordedTransport(t *testing.T) {
	var got map[string]any
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = map[string]any{}
		_ = json.Unmarshal(b, &got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"server_time":"2026-12-12T10:00:00Z","next_heartbeat_seconds":30,"claim_poll_seconds":5,"contract_version":"1"}`)
	}))
	rec := NewRecorder(nil)
	c = c.WithRecorder(rec)
	req := HeartbeatRequest{ReplicaID: "7f3c9e2a-1b2c-4d5e-8f90-123456789abc", GatewayVersion: "0.3.0", ContractVersions: []string{"1"}, Status: "ok"}

	_, _ = c.Heartbeat(t.Context(), req)
	if _, ok := got["transport"]; ok {
		t.Fatalf("transport sent before any was recorded: %v", got)
	}
	rec.record(Transport{TLSVersion: "1.3", KeyExchange: "X25519MLKEM768"})
	_, _ = c.Heartbeat(t.Context(), req)
	tr, ok := got["transport"].(map[string]any)
	if !ok || tr["tls_version"] != "1.3" || tr["key_exchange"] != "X25519MLKEM768" {
		t.Fatalf("transport = %v", got["transport"])
	}
}

func TestTransportOf(t *testing.T) {
	for _, c := range []struct {
		cs   tls.ConnectionState
		want Transport
	}{
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, Transport{"1.3", "X25519MLKEM768"}},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: 0x11EB}, Transport{"1.3", "SecP256r1MLKEM768"}},
		{tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP384}, Transport{"1.2", "secp384r1"}},
		{tls.ConnectionState{Version: tls.VersionTLS12}, Transport{"1.2", "unknown"}},
	} {
		if got := transportOf(&c.cs); got != c.want {
			t.Errorf("transportOf(%x, %v) = %+v; want %+v", c.cs.Version, c.cs.CurveID, got, c.want)
		}
	}
}
