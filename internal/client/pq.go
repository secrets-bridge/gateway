package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// Post-quantum TLS to the control plane (skills#125, gateway#40).

// ErrNotPostQuantum is returned in strict mode when a control-plane
// connection did not negotiate the X25519MLKEM768 hybrid key exchange.
var ErrNotPostQuantum = errors.New("control plane did not negotiate post-quantum TLS (X25519MLKEM768); SB_REQUIRE_PQ_TLS is set")

// Transport is the TLS a control-plane response arrived over, in the
// heartbeat's wire form (api#359): TLSVersion "1.2" or "1.3",
// KeyExchange an IANA TLS Supported Groups name, either "unknown" when
// it can't be named.
type Transport struct {
	TLSVersion  string `json:"tls_version"`
	KeyExchange string `json:"key_exchange"`
}

// PostQuantum reports whether the key exchange is a post-quantum hybrid.
func (t Transport) PostQuantum() bool {
	switch t.KeyExchange {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return true
	}
	return false
}

// Recorder keeps the TLS of the latest control-plane response and, when
// built with a registerer, exposes it as secrets_bridge_gateway_cp_tls_info.
type Recorder struct {
	last atomic.Pointer[Transport]
	info *prometheus.GaugeVec
}

// NewRecorder returns an empty Recorder. reg may be nil (no metric).
func NewRecorder(reg prometheus.Registerer) *Recorder {
	r := &Recorder{}
	if reg != nil {
		r.info = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "secrets_bridge_gateway_cp_tls_info",
			Help: "TLS of the latest control-plane response: version, key exchange group and whether it is post-quantum. Always 1.",
		}, []string{"tls_version", "key_exchange", "post_quantum"})
		reg.MustRegister(r.info)
	}
	return r
}

// Last returns the latest recorded TLS, or nil before the first https
// response (and always for plain http:// in dev).
func (r *Recorder) Last() *Transport {
	if r == nil {
		return nil
	}
	return r.last.Load()
}

func (r *Recorder) record(t Transport) {
	if prev := r.last.Swap(&t); prev != nil && *prev == t {
		return
	}
	if r.info != nil {
		r.info.Reset()
		r.info.WithLabelValues(t.TLSVersion, t.KeyExchange, fmt.Sprint(t.PostQuantum())).Set(1)
	}
}

// Hybrid group code points from the IANA TLS Supported Groups registry,
// spelled out so this doesn't depend on which of them the Go release
// names.
const (
	groupSecP256r1MLKEM768  tls.CurveID = 0x11EB
	groupX25519MLKEM768     tls.CurveID = 0x11EC
	groupSecP384r1MLKEM1024 tls.CurveID = 0x11ED
)

func transportOf(cs *tls.ConnectionState) Transport {
	t := Transport{TLSVersion: "unknown", KeyExchange: "unknown"}
	switch cs.Version {
	case tls.VersionTLS12:
		t.TLSVersion = "1.2"
	case tls.VersionTLS13:
		t.TLSVersion = "1.3"
	}
	switch cs.CurveID {
	case groupX25519MLKEM768:
		t.KeyExchange = "X25519MLKEM768"
	case groupSecP256r1MLKEM768:
		t.KeyExchange = "SecP256r1MLKEM768"
	case groupSecP384r1MLKEM1024:
		t.KeyExchange = "SecP384r1MLKEM1024"
	case tls.X25519:
		t.KeyExchange = "x25519"
	case tls.CurveP256:
		t.KeyExchange = "secp256r1"
	case tls.CurveP384:
		t.KeyExchange = "secp384r1"
	case tls.CurveP521:
		t.KeyExchange = "secp521r1"
	}
	return t
}

// HTTPOption adjusts NewHTTPClient.
type HTTPOption func(*observingTransport)

// WithPostQuantum records every response's TLS in rec (may be nil) and,
// when require is set, refuses a response that did not arrive over
// X25519MLKEM768. The TLS config must already offer only that group in
// strict mode; this is the second wall.
func WithPostQuantum(require bool, rec *Recorder) HTTPOption {
	return func(t *observingTransport) {
		t.requirePQ = require
		t.recorder = rec
	}
}

type observingTransport struct {
	next      http.RoundTripper
	requirePQ bool
	recorder  *Recorder
}

func (t *observingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		if t.requirePQ && strings.Contains(err.Error(), "tls:") {
			return nil, fmt.Errorf("%w: %w", ErrNotPostQuantum, err)
		}
		return nil, err
	}
	if resp.TLS == nil {
		return resp, nil
	}
	tr := transportOf(resp.TLS)
	if t.requirePQ && tr.KeyExchange != "X25519MLKEM768" {
		_ = resp.Body.Close()
		return nil, ErrNotPostQuantum
	}
	if t.recorder != nil {
		t.recorder.record(tr)
	}
	return resp, nil
}
