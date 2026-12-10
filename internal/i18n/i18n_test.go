package i18n_test

import (
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

var expected = []string{"en", "de", "es", "fr", "it", "ja", "nl", "pt", "ru", "zh"}

var verbRe = regexp.MustCompile(`%[-+# 0]*[0-9]*(?:\.[0-9]+)?[a-zA-Z%]`)

func TestCatalogsComplete(t *testing.T) {
	b, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, l := range b.Languages() {
		codes = append(codes, l.Code)
		if l.Name == "" {
			t.Errorf("%s: missing _name", l.Code)
		}
	}
	for _, c := range expected {
		if !slices.Contains(codes, c) {
			t.Errorf("missing catalog %s", c)
		}
	}
	for _, c := range codes {
		if m := b.Missing(c); len(m) > 0 {
			t.Errorf("%s: %d missing keys: %v", c, len(m), m)
		}
	}
}

func TestCatalogsConsistent(t *testing.T) {
	b, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	en := catalog(t, "en")
	for _, l := range b.Languages() {
		m := catalog(t, l.Code)
		for k, v := range m {
			ref, ok := en[k]
			if !ok {
				t.Errorf("%s: unknown key %q", l.Code, k)
				continue
			}
			if got, want := verbRe.FindAllString(v, -1), verbRe.FindAllString(ref, -1); !slices.Equal(got, want) {
				t.Errorf("%s: %q format verbs %v, want %v", l.Code, k, got, want)
			}
			if strings.ContainsAny(v, "<>") && !strings.ContainsAny(ref, "<>") {
				t.Errorf("%s: %q contains markup", l.Code, k)
			}
		}
	}
}

// Every key referenced from a template must exist in the English catalog.
func TestTemplateKeysExist(t *testing.T) {
	en := catalog(t, "en")
	re := regexp.MustCompile(`\.T "([a-z0-9_.]+)"|T "([a-z0-9_.]+)"|"((?:flash|error|login|mfa|status|role|time|password)\.[a-z0-9_]+)"`)
	err := fs.WalkDir(assets.FS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := fs.ReadFile(assets.FS, p)
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			key := m[1] + m[2] + m[3]
			if _, ok := en[key]; !ok {
				t.Errorf("%s: unknown translation key %q", p, key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestResolve(t *testing.T) {
	b, _ := i18n.Load(assets.FS, "locales")
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Language", "de-CH,de;q=0.9,en;q=0.5")
	if got := b.Resolve("", r); got != "de" {
		t.Errorf("Accept-Language: %s", got)
	}
	if got := b.Resolve("fr", r); got != "fr" {
		t.Errorf("preference: %s", got)
	}
	r.Header.Set("Accept-Language", "xx")
	if got := b.Resolve("bogus", r); got != "en" {
		t.Errorf("fallback: %s", got)
	}
	if got := b.T("de", "audit.total", 3); got != "3 Einträge" {
		t.Errorf("T: %s", got)
	}
	if got := b.T("de", "no.such.key"); got != "no.such.key" {
		t.Errorf("missing key: %s", got)
	}
}

func catalog(t *testing.T, code string) map[string]string {
	t.Helper()
	data, err := fs.ReadFile(assets.FS, "locales/"+code+".json")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
