package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/ini.v1"
)

type VPNConfig struct {
	Server         string
	SourcePort     int
	PSK            string
	Username       string
	Password       string
	AuthMethod     string // "chap" or "pap"
	IKEProposals   string
	ESPProposals   string
	IKELifetime    int
	IPSecLifetime  int
	MTU            int
	AutoReconnect  bool
	ReconnectDelay int
	DNS            string // comma-separated override
	PcapPath       string // path to pcap file for packet capture (empty = disabled)
}

type ProxyConfig struct {
	Socks5Bind string
	Socks5User string
	Socks5Pass string
	HTTPBind   string
	HTTPUser   string
	HTTPPass   string
}

type HealthConfig struct {
	BindAddress        string
	CheckAlive         string
	CheckAliveInterval int
}

type Config struct {
	VPN    VPNConfig
	Proxy  ProxyConfig
	Health HealthConfig
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	// IgnoreInlineComment: a value like Password = "p@ss##word" must keep its
	// '#'; without this ini treats the rest of the line as a comment. Full-line
	// comments still work.
	f, err := ini.LoadSources(ini.LoadOptions{IgnoreInlineComment: true}, data)
	if err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	cfg := &Config{
		VPN: VPNConfig{
			SourcePort:     500,
			AuthMethod:     "chap",
			IKEProposals:   "aes128-sha1-2, 3des-sha1-2",
			ESPProposals:   "aes128-sha1, 3des-sha1",
			IKELifetime:    28800,
			IPSecLifetime:  3600,
			MTU:            1400,
			AutoReconnect:  true,
			ReconnectDelay: 5,
		},
		Health: HealthConfig{
			CheckAlive:         "8.8.8.8",
			CheckAliveInterval: 5,
		},
	}

	vpnSec := f.Section("VPN")
	cfg.VPN.Server = vpnSec.Key("Server").String()
	if v, err := vpnSec.Key("SourcePort").Int(); err == nil {
		cfg.VPN.SourcePort = v
	}
	cfg.VPN.PSK = vpnSec.Key("PSK").String()
	cfg.VPN.Username = vpnSec.Key("Username").String()
	cfg.VPN.Password = vpnSec.Key("Password").String()

	if v := vpnSec.Key("AuthMethod").String(); v != "" {
		cfg.VPN.AuthMethod = strings.ToLower(v)
	}
	if v := vpnSec.Key("IKEProposals").String(); v != "" {
		cfg.VPN.IKEProposals = v
	}
	if v := vpnSec.Key("ESPProposals").String(); v != "" {
		cfg.VPN.ESPProposals = v
	}
	if v, err := vpnSec.Key("IKELifetime").Int(); err == nil {
		cfg.VPN.IKELifetime = v
	}
	if v, err := vpnSec.Key("IPSecLifetime").Int(); err == nil {
		cfg.VPN.IPSecLifetime = v
	}
	if v, err := vpnSec.Key("MTU").Int(); err == nil {
		cfg.VPN.MTU = v
	}
	if v, err := vpnSec.Key("AutoReconnect").Bool(); err == nil {
		cfg.VPN.AutoReconnect = v
	}
	if v, err := vpnSec.Key("ReconnectDelay").Int(); err == nil {
		cfg.VPN.ReconnectDelay = v
	}
	cfg.VPN.DNS = vpnSec.Key("DNS").String()
	cfg.VPN.PcapPath = vpnSec.Key("PcapPath").String()

	socksSec := f.Section("Socks5")
	cfg.Proxy.Socks5Bind = socksSec.Key("BindAddress").MustString("127.0.0.1:1080")
	cfg.Proxy.Socks5User = socksSec.Key("Username").String()
	cfg.Proxy.Socks5Pass = socksSec.Key("Password").String()

	httpSec := f.Section("HTTP")
	cfg.Proxy.HTTPBind = httpSec.Key("BindAddress").MustString("127.0.0.1:8080")
	cfg.Proxy.HTTPUser = httpSec.Key("Username").String()
	cfg.Proxy.HTTPPass = httpSec.Key("Password").String()

	healthSec := f.Section("Health")
	cfg.Health.BindAddress = healthSec.Key("BindAddress").String()
	cfg.Health.CheckAlive = healthSec.Key("CheckAlive").MustString("8.8.8.8")
	cfg.Health.CheckAliveInterval = healthSec.Key("CheckAliveInterval").MustInt(5)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func (c *Config) Validate() error {
	if c.VPN.Server == "" {
		return fmt.Errorf("VPN.Server is required")
	}
	if c.VPN.PSK == "" {
		return fmt.Errorf("VPN.PSK is required")
	}
	if c.VPN.Username == "" {
		return fmt.Errorf("VPN.Username is required")
	}
	if c.VPN.Password == "" {
		return fmt.Errorf("VPN.Password is required")
	}
	switch c.VPN.AuthMethod {
	case "chap", "pap":
	default:
		return fmt.Errorf("VPN.AuthMethod must be 'chap' or 'pap', got %q", c.VPN.AuthMethod)
	}
	if c.VPN.MTU < 576 || c.VPN.MTU > 1500 {
		return fmt.Errorf("VPN.MTU must be between 576 and 1500, got %d", c.VPN.MTU)
	}
	return nil
}
