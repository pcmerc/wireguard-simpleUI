// Package i18n loads translation catalogs and resolves the language for a
// request.
package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"

	"golang.org/x/text/language"
)

// Fallback is the language used for missing keys.
const Fallback = "en"

// Language describes an available UI language.
type Language struct {
	Code string
	Name string // native name
}

// Bundle holds all catalogs.
type Bundle struct {
	catalogs map[string]map[string]string
	langs    []Language
	matcher  language.Matcher
	tags     []string
}

// Load reads every <code>.json file from dir in fsys. Each file is a flat
// object of key -> message, plus the special key "_name" (native name).
func Load(fsys fs.FS, dir string) (*Bundle, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	b := &Bundle{catalogs: map[string]map[string]string{}}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(e.Name(), ".json")
		data, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("i18n: %s: %w", e.Name(), err)
		}
		b.catalogs[code] = m
		b.langs = append(b.langs, Language{Code: code, Name: m["_name"]})
	}
	if _, ok := b.catalogs[Fallback]; !ok {
		return nil, fmt.Errorf("i18n: missing %s catalog", Fallback)
	}
	sort.Slice(b.langs, func(i, j int) bool {
		if b.langs[i].Code == Fallback {
			return true
		}
		if b.langs[j].Code == Fallback {
			return false
		}
		return b.langs[i].Code < b.langs[j].Code
	})
	var tags []language.Tag
	for _, l := range b.langs {
		tags = append(tags, language.Make(l.Code))
		b.tags = append(b.tags, l.Code)
	}
	b.matcher = language.NewMatcher(tags)
	return b, nil
}

// Languages returns the available languages (fallback first).
func (b *Bundle) Languages() []Language { return b.langs }

// Has reports whether code is available.
func (b *Bundle) Has(code string) bool { _, ok := b.catalogs[code]; return ok }

// Missing returns keys present in the fallback but absent from code.
func (b *Bundle) Missing(code string) []string {
	var out []string
	for k := range b.catalogs[Fallback] {
		if _, ok := b.catalogs[code][k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Resolve picks the language: explicit preference, then cookie, then the
// Accept-Language header.
func (b *Bundle) Resolve(pref string, r *http.Request) string {
	if b.Has(pref) {
		return pref
	}
	if c, err := r.Cookie("wgsui_lang"); err == nil && b.Has(c.Value) {
		return c.Value
	}
	accept := r.Header.Get("Accept-Language")
	if len(accept) > 512 {
		accept = accept[:512]
	}
	tags, _, _ := language.ParseAcceptLanguage(accept)
	if len(tags) == 0 {
		return Fallback
	}
	_, idx, conf := b.matcher.Match(tags...)
	if conf == language.No {
		return Fallback
	}
	return b.tags[idx]
}

// T translates key into lang, formatting args with fmt when present.
func (b *Bundle) T(lang, key string, args ...any) string {
	msg, ok := b.catalogs[lang][key]
	if !ok {
		msg, ok = b.catalogs[Fallback][key]
	}
	if !ok {
		return key
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}
