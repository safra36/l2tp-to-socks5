package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidConfig(t *testing.T) {
	content := `
[VPN]
Server = 10.0.0.1
PSK = testpsk
Username = user
Password = pass
AuthMethod = chap
MTU = 1400

[Socks5]
BindAddress = 127.0.0.1:1080

[HTTP]
BindAddress = 127.0.0.1:8080
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.VPN.Server != "10.0.0.1" {
		t.Errorf("Server = %q, want %q", cfg.VPN.Server, "10.0.0.1")
	}
	if cfg.VPN.AuthMethod != "chap" {
		t.Errorf("AuthMethod = %q, want %q", cfg.VPN.AuthMethod, "chap")
	}
	if cfg.VPN.MTU != 1400 {
		t.Errorf("MTU = %d, want %d", cfg.VPN.MTU, 1400)
	}
	if cfg.Proxy.Socks5Bind != "127.0.0.1:1080" {
		t.Errorf("Socks5Bind = %q, want %q", cfg.Proxy.Socks5Bind, "127.0.0.1:1080")
	}
}

func TestLoadMissingServer(t *testing.T) {
	content := `
[VPN]
PSK = testpsk
Username = user
Password = pass
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing Server")
	}
}

func TestLoadInvalidAuthMethod(t *testing.T) {
	content := `
[VPN]
Server = 10.0.0.1
PSK = testpsk
Username = user
Password = pass
AuthMethod = invalid
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid AuthMethod")
	}
}

func TestLoadDefaults(t *testing.T) {
	content := `
[VPN]
Server = 10.0.0.1
PSK = testpsk
Username = user
Password = pass
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.VPN.IKELifetime != 28800 {
		t.Errorf("IKELifetime = %d, want 28800", cfg.VPN.IKELifetime)
	}
	if cfg.VPN.IPSecLifetime != 3600 {
		t.Errorf("IPSecLifetime = %d, want 3600", cfg.VPN.IPSecLifetime)
	}
	if !cfg.VPN.AutoReconnect {
		t.Error("AutoReconnect should default to true")
	}
	if cfg.VPN.ReconnectDelay != 5 {
		t.Errorf("ReconnectDelay = %d, want 5", cfg.VPN.ReconnectDelay)
	}
}
