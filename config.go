package main

// Layered settings (docs/specs/cli.md § Configuration layers):
// built-in < config file < env (NETCHECK_<KEY>) < flag. Every layer can turn a
// setting on or off; an empty env var counts as unset.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// setting is one configurable key. The table drives every layer, validation
// and `netcheck config`, so a key cannot exist in one place and not another.
type setting struct {
	Key, Default, Help string
	Kind               string   // bool | enum | duration | count | list | text
	Values             []string // for enum
}

var settingTable = []setting{
	{"profile", "quick", "quick, all, or a profile from this file", "text", nil},
	{"timeout", "2s", "cap for each probe", "duration", nil},
	{"family", "any", "any, v4 or v6 (flags -4, -6)", "enum", []string{"any", "v4", "v6"}},
	{"name", "example.com", "names to resolve", "list", nil},
	{"server", "", "extra DNS servers to query", "list", nil},
	{"tcp", "off", "also query DNS over TCP/53", "bool", nil},
	{"escalate", "off", "on failure, also run the earlier phases", "bool", nil},
	{"where", "auto", "ask the Location helper: auto, new, always or never", "enum", []string{"auto", "new", "always", "never"}},
	{"log", "on", "record runs in the history", "bool", nil},
	{"order", "phase", "phase, or arrival (as probes return)", "enum", []string{"phase", "arrival"}},
	{"verbose", "0", "0 to 3, like -v -vv -vvv", "count", nil},
	{"hints", "on", "show the # command hints", "bool", nil},
	{"explain", "off", "print each hint on its own line", "bool", nil},
	{"quiet", "off", "hide the hints", "bool", nil},
	{"color", "auto", "auto, on or off", "enum", []string{"auto", "on", "off"}},
	{"focus", "", "phases to highlight", "text", nil},
	{"iface", "", "interfaces to show (globs)", "list", nil},
}

var builtinSettings = func() map[string]string {
	m := map[string]string{}
	for _, x := range settingTable {
		m[x.Key] = x.Default
	}
	return m
}()

func settingFor(key string) (setting, bool) {
	for _, x := range settingTable {
		if x.Key == key {
			return x, true
		}
	}
	return setting{}, false
}

// canon checks a value and returns its canonical spelling. On/off words are
// accepted where they have an obvious meaning: where=off is never.
func (x setting) canon(v string) (string, error) {
	v = strings.TrimSpace(v)
	on, isBool := parseBool(v)
	onOff := map[bool]string{true: "on", false: "off"}[on]
	bad := func(want string) (string, error) { return "", fmt.Errorf("%s=%q: want %s", x.Key, v, want) }
	switch x.Kind {
	case "bool":
		if !isBool {
			return bad("on or off")
		}
		return onOff, nil
	case "enum":
		lv := strings.ToLower(v)
		switch {
		case x.Key == "where" && isBool:
			return map[bool]string{true: "always", false: "never"}[on], nil
		case x.Key == "color" && isBool:
			return onOff, nil
		case x.Key == "family" && (lv == "4" || lv == "6"):
			return "v" + lv, nil
		case slices.Contains(x.Values, lv):
			return lv, nil
		}
		return bad(strings.Join(x.Values, ", "))
	case "text":
		if x.Key == "focus" && v != "" {
			if _, ok, err := parsePhases(v); !ok || err != nil {
				return bad("phases such as dns or reach,dns")
			}
		}
	case "duration":
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			return bad("a duration such as 2s or 500ms")
		}
	case "count":
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 3 {
			return bad("0 to 3")
		}
	}
	return v, nil
}

type Settings struct {
	layers   [4]map[string]string // built-in, config, env, flag
	Profiles map[string]json.RawMessage
	Path     string
	Unknown  []string // keys in the config file that mean nothing
}

var layerNames = [4]string{"built-in", "config", "env", "flag"}

func configPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		h, _ := os.UserHomeDir()
		base = filepath.Join(h, ".config")
	}
	return filepath.Join(base, "netcheck", "config.json")
}

func loadSettings(path string, getenv func(string) string) (*Settings, error) {
	s := &Settings{Path: path}
	s.layers[0] = builtinSettings
	s.layers[1], s.layers[2], s.layers[3] = map[string]string{}, map[string]string{}, map[string]string{}

	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return s, err
	default:
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		for k, v := range raw {
			if k == "profiles" {
				if err := json.Unmarshal(v, &s.Profiles); err != nil {
					return s, fmt.Errorf("%s: profiles: %w", path, err)
				}
				continue
			}
			var x any
			_ = json.Unmarshal(v, &x)
			switch t := x.(type) {
			case bool:
				s.layers[1][k] = map[bool]string{true: "on", false: "off"}[t]
			case nil: // null: no opinion, the layer below decides
				continue
			case []any:
				var parts []string
				for _, e := range t {
					parts = append(parts, fmt.Sprint(e))
				}
				s.layers[1][k] = strings.Join(parts, ",")
			default:
				s.layers[1][k] = fmt.Sprint(t)
			}
			if _, ok := settingFor(k); !ok {
				s.Unknown = append(s.Unknown, k)
			}
		}
	}
	sort.Strings(s.Unknown)
	for _, x := range settingTable {
		if v := getenv(envKey(x.Key)); v != "" {
			s.layers[2][x.Key] = v
		}
	}
	return s, nil
}

func envKey(key string) string { return "NETCHECK_" + strings.ToUpper(key) }

// check canonicalises every layer's values. A value nobody can read is an
// error naming its layer, never a silent default.
func (s *Settings) check() error {
	for i := 1; i < len(s.layers); i++ {
		for _, x := range settingTable {
			v, ok := s.layers[i][x.Key]
			if !ok {
				continue
			}
			c, err := x.canon(v)
			if err != nil {
				return fmt.Errorf("%w (from %s)", err, s.origin(i, x.Key))
			}
			s.layers[i][x.Key] = c
		}
	}
	return nil
}

func (s *Settings) origin(layer int, key string) string {
	switch layer {
	case 1:
		return s.Path
	case 2:
		return envKey(key)
	case 3:
		return "the command line"
	}
	return layerNames[layer]
}

// List splits a comma list; "" is none.
func (s *Settings) List(key string) []string {
	var out []string
	v, _ := s.Str(key)
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *Settings) SetFlag(key, val string) { s.layers[3][key] = val }

// Str returns the effective value and the layer that set it.
func (s *Settings) Str(key string) (string, string) {
	for i := len(s.layers) - 1; i >= 0; i-- {
		if v, ok := s.layers[i][key]; ok {
			return v, layerNames[i]
		}
	}
	return "", "unset"
}

func (s *Settings) Bool(key string) (bool, string) {
	v, src := s.Str(key)
	b, _ := parseBool(v)
	return b, src
}

// Sources lists key=value (layer) for -vv.
func (s *Settings) Sources() []string {
	var out []string
	for _, x := range settingTable {
		v, src := s.Str(x.Key)
		out = append(out, fmt.Sprintf("%s=%s (%s)", x.Key, orDash(v), src))
	}
	return out
}

// effectiveHints: quiet hides hints as a personal default, but an explicit
// hints setting at the same or a higher layer wins (-q --hints shows them).
func effectiveHints(s *Settings) bool {
	hints, hsrc := s.Bool("hints")
	quiet, qsrc := s.Bool("quiet")
	if quiet && layerRank(qsrc) > layerRank(hsrc) {
		return false
	}
	if quiet && hsrc == "built-in" {
		return false
	}
	return hints
}

func layerRank(src string) int {
	for i, n := range layerNames {
		if n == src {
			return i
		}
	}
	return -1
}

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "on", "yes", "true", "y", "t":
		return true, true
	case "0", "off", "no", "false", "n", "f":
		return false, true
	}
	return false, false
}
