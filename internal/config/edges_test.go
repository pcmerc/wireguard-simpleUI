package config

import (
	"testing"
	"time"
)

// What Validate refuses: a provider whose issuer nobody vouches for or that
// lets everybody in, a server that sends passwords in the clear, sessions
// that never end or at once, and names that end up in commands.
func TestValidateRefuses(t *testing.T) {
	provider := func(change func(*ProviderConfig)) func(*Config) {
		return func(c *Config) {
			p := ProviderConfig{ID: "corp", Type: "oidc", IssuerURL: "https://id.example.test", ClientID: "id", ClientSecret: "secret", AllowedDomains: []string{"example.test"}}
			change(&p)
			c.BaseURL, c.Auth.Providers = "https://vpn.example.test", []ProviderConfig{p}
		}
	}
	smtp := func(change func(*Config)) func(*Config) {
		return func(c *Config) { c.SMTP.Host, c.SMTP.From = "localhost", "vpn@example.test"; change(c) }
	}
	good := map[string]func(*Config){
		"default": func(*Config) {}, "provider": provider(func(*ProviderConfig) {}), "groups": provider(func(p *ProviderConfig) {
			p.AllowedDomains, p.GroupMappings = nil, []ClaimMapping{{}}
		}),
		"smtp": smtp(func(c *Config) { c.SMTP.Security = "none" }), "only sso": func(c *Config) { provider(func(*ProviderConfig) {})(c); c.Auth.LocalLogin = false },
	}
	for what, change := range good {
		c := Default()
		if change(c); c.Validate() != nil {
			t.Errorf("%s: %v", what, c.Validate())
		}
	}
	for what, change := range map[string]func(*Config){
		"base_url without a host": func(c *Config) { c.BaseURL = "https:///x" }, "base_url ftp": func(c *Config) { c.BaseURL = "ftp://vpn.example.test" },
		"certificate without key": func(c *Config) { c.TLS.Mode, c.TLS.CertFile = "file", "x" },
		"idle":                    func(c *Config) { c.Session.IdleTimeout = time.Second }, "never idle": func(c *Config) { c.Session.IdleTimeout = 1000 * time.Hour },
		"wan": func(c *Config) { c.Firewall.WANInterface = "eth0 -j ACCEPT" }, "interface": func(c *Config) { c.WireGuard.Interface = ".." },
		"provider id": provider(func(p *ProviderConfig) { p.ID = "../x" }), "no issuer": provider(func(p *ProviderConfig) { p.IssuerURL = "" }),
		"issuer http": provider(func(p *ProviderConfig) { p.IssuerURL = "http://id.example.test" }), "no client id": provider(func(p *ProviderConfig) { p.ClientID = "" }),
		"no client secret": provider(func(p *ProviderConfig) { p.ClientSecret = "" }), "everybody": provider(func(p *ProviderConfig) { p.AllowedDomains = nil }),
		"two of one id": func(c *Config) {
			provider(func(*ProviderConfig) {})(c)
			c.Auth.Providers = append(c.Auth.Providers, c.Auth.Providers[0])
		},
		"provider no base_url": func(c *Config) { provider(func(*ProviderConfig) {})(c); c.BaseURL = "" },
		"nobody signs in":      func(c *Config) { c.Auth.LocalLogin = false },
		"smtp host":            smtp(func(c *Config) { c.SMTP.Host = "a b" }), "smtp from": smtp(func(c *Config) { c.SMTP.From = "A <a@example.test>" }),
		"smtp in the clear": smtp(func(c *Config) { c.SMTP.Host, c.SMTP.Security = "mail.example.test", "none" }),
		"smtp port":         smtp(func(c *Config) { c.SMTP.Port = -1 }), "smtp port 65536": smtp(func(c *Config) { c.SMTP.Port = 65536 }),
		"smtp name": smtp(func(c *Config) { c.SMTP.FromName = "a\nBcc: b" }), "smtp password": smtp(func(c *Config) { c.SMTP.Password = "a\r\nb" }),
		"keep": func(c *Config) { c.Backup.Keep = 1001 }, "open metrics": func(c *Config) { c.Metrics.Enabled = true },
		"ca without tls": func(c *Config) { c.Audit.Forward, c.Audit.CAFile = "tcp://127.0.0.1:514", "x" },
	} {
		c := Default()
		if change(c); c.Validate() == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

// Cookies are only for https when the server is reached that way.
func TestSecureCookiesByScheme(t *testing.T) {
	for _, c := range []struct {
		mode, base string
		want       bool
	}{{"none", "", false}, {"none", "http://vpn.example.test", false}, {"none", "https://vpn.example.test", true}, {"file", "", true}, {"acme", "http://vpn.example.test", true}} {
		cfg := Default()
		cfg.TLS.Mode, cfg.BaseURL = c.mode, c.base
		if cfg.SecureCookies() != c.want {
			t.Errorf("%+v", c)
		}
	}
}
