package main

import "testing"

// skills#125: strict post-quantum TLS is off by default and refused with
// insecure transport.
func TestBuildHTTPClient_StrictPQRefusesInsecureTransport(t *testing.T) {
	if _, err := buildHTTPClient(Config{CPEndpoint: "http://cp.example.com", InsecureTransport: true, RequirePQTLS: true}, nil); err == nil {
		t.Fatal("strict post-quantum TLS with insecure transport was accepted")
	}
}

func TestBuildTLSConfig_PostQuantumPreferences(t *testing.T) {
	cfg, err := buildTLSConfig(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != 0x0303 || len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != 0x11EC {
		t.Fatalf("default = min %x curves %v; want TLS 1.2 and X25519MLKEM768 first", cfg.MinVersion, cfg.CurvePreferences)
	}
	cfg, _ = buildTLSConfig(Config{RequirePQTLS: true})
	if cfg.MinVersion != 0x0304 || len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != 0x11EC {
		t.Fatalf("strict = min %x curves %v; want TLS 1.3 and X25519MLKEM768 only", cfg.MinVersion, cfg.CurvePreferences)
	}
}
