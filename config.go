package yggnet

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"regexp"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
)

// Config is the on-disk configuration for a userspace yggdrasil node.
// It is loaded from HJSON (JSON with relaxed syntax and comments).
type Config struct {
	// PrivateKey holds the node's ed25519 private key, base64 (or hex)
	// encoded. Either the full 64-byte private key or just the 32-byte
	// seed may be given.
	PrivateKey string `json:",omitempty"`
	// PrivateKeyPath, if set, is a PEM file (PKCS#8) containing the
	// ed25519 private key; it takes precedence over PrivateKey.
	PrivateKeyPath string `json:",omitempty"`

	// Peers are outbound peer URIs, e.g. "tls://host:port",
	// "tcp://host:port", "quic://...", "ws://...", "socks://...".
	Peers []string `json:",omitempty"`
	// Listen are peer listener URIs for accepting inbound peering
	// connections, e.g. "tcp://0.0.0.0:18001".
	Listen []string `json:",omitempty"`

	// GroupPassword, if set, makes the node only exchange user traffic
	// with nodes configured with the same password (private subnet).
	// It does not affect peering or routing, and it changes nothing
	// about your address.
	GroupPassword string `json:",omitempty"`
	// AllowedPublicKeys is an optional list of hex-encoded peer public
	// keys; when set, only these peers may establish inbound peering
	// connections with this node.
	AllowedPublicKeys []string `json:",omitempty"`
	// NodeInfo is optional metadata published about this node.
	NodeInfo map[string]any `json:",omitempty"`

	// DNS is an optional list of yggdrasil DNS server addresses
	// (port 53 implied). When set, hostname lookup in Dial/SOCKS
	// happens over the yggdrasil network.
	DNS []string `json:",omitempty"`

	// Multicast enables LAN multicast peer discovery on interfaces
	// matching the given regexes.
	Multicast []MulticastConfig `json:",omitempty"`

	// Forward maps ports on the yggdrasil address to local TCP
	// services, e.g. {Listen: "22", Target: "127.0.0.1:22"}.
	Forward []ForwardRule `json:",omitempty"`

	// Socks, if non-nil, runs a local SOCKS5 proxy that dials out
	// through the yggdrasil network.
	Socks *SocksConfig `json:",omitempty"`
}

// MulticastConfig configures LAN multicast peer discovery for one set
// of interfaces.
type MulticastConfig struct {
	Regex    string
	Beacon   bool
	Listen   bool
	Port     uint16 `json:",omitempty"`
	Priority uint8  `json:",omitempty"`
	Password string `json:",omitempty"`
}

func (m MulticastConfig) multicastInterface() (multicast.MulticastInterface, error) {
	re, err := regexp.Compile(m.Regex)
	if err != nil {
		return multicast.MulticastInterface{}, fmt.Errorf("bad multicast regex %q: %w", m.Regex, err)
	}
	return multicast.MulticastInterface{
		Regex:    re,
		Beacon:   m.Beacon,
		Listen:   m.Listen,
		Port:     m.Port,
		Priority: m.Priority,
		Password: m.Password,
	}, nil
}

// ForwardRule maps a port on the node's yggdrasil address to a local
// TCP service. Listen may be a bare port ("22") or any addr:port form
// whose host is empty, unspecified, or the node's own ygg address.
type ForwardRule struct {
	Listen string
	Target string
}

// SocksConfig configures the local SOCKS5 proxy.
type SocksConfig struct {
	// Listen defaults to "127.0.0.1:1080".
	Listen string `json:",omitempty"`
	// Optional username/password authentication for the proxy.
	Username string `json:",omitempty"`
	Password string `json:",omitempty"`
}

// LoadConfig reads and parses an HJSON config file.
func LoadConfig(path string) (*Config, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	return ParseConfig(bs)
}

// ParseConfig parses HJSON (or JSON) config bytes.
func ParseConfig(bs []byte) (*Config, error) {
	cfg := &Config{}
	if err := hjson.Unmarshal(bs, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// NewConfig generates a fresh configuration with a new private key.
func NewConfig() (*Config, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}
	return cfg, cfg.normalize()
}

// normalize validates and canonicalizes a config.
func (c *Config) normalize() error {
	if _, err := c.PrivateKeyBytes(); err != nil {
		return err
	}
	for i, rule := range c.Forward {
		if _, _, err := parseListenPort(rule.Listen); err != nil {
			return fmt.Errorf("forward rule %d (%s): %w", i, rule.Listen, err)
		}
		if _, _, err := splitHostPort(rule.Target); err != nil {
			return fmt.Errorf("forward rule %d target %q: %w", i, rule.Target, err)
		}
	}
	for _, allowed := range c.AllowedPublicKeys {
		if _, err := hex.DecodeString(allowed); err != nil {
			return fmt.Errorf("AllowedPublicKeys entry %q is not valid hex", allowed)
		}
	}
	if c.Socks != nil && c.Socks.Listen == "" {
		c.Socks.Listen = "127.0.0.1:1080"
	}
	return nil
}

// PrivateKeyBytes resolves the node identity from PrivateKeyPath (PEM)
// or PrivateKey (base64/hex; full key or seed).
func (c *Config) PrivateKeyBytes() (ed25519.PrivateKey, error) {
	if c.PrivateKeyPath != "" {
		bs, err := os.ReadFile(c.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("reading PrivateKeyPath: %w", err)
		}
		block, _ := pem.Decode(bs)
		if block == nil {
			return nil, fmt.Errorf("PrivateKeyPath %q is not a PEM file", c.PrivateKeyPath)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing PrivateKeyPath: %w", err)
		}
		ed, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PrivateKeyPath does not contain an ed25519 key")
		}
		return ed, nil
	}
	if c.PrivateKey == "" {
		return nil, fmt.Errorf("no private key configured (set PrivateKey or PrivateKeyPath)")
	}
	raw, err := base64.StdEncoding.DecodeString(c.PrivateKey)
	if err != nil {
		if raw, err = hex.DecodeString(c.PrivateKey); err != nil {
			return nil, fmt.Errorf("PrivateKey is neither valid base64 nor hex")
		}
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("PrivateKey has invalid length %d (want %d bytes key or %d byte seed)",
			len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// MarshalHJSON renders the config as HJSON text.
func (c *Config) MarshalHJSON() ([]byte, error) {
	return hjson.Marshal(c)
}
