package app

// netcheck config: what is set, by which layer, and changing the file
// (docs/specs/cli.md § config).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mcint/netcheck/internal/termsafe"
)

const configUsage = `usage: netcheck config                  every setting, its value, and the layer that set it
       netcheck config get KEY          just the value
       netcheck config set KEY VALUE    write it to the config file
       netcheck config unset KEY        drop it from the file, so the layer below decides
       netcheck config path
Each KEY is also NETCHECK_<KEY> in the environment and --KEY on the command line.
`

func runConfig(args []string) int { return configCmd(os.Stdout, args, configPath(), os.Getenv) }

func configCmd(w io.Writer, args []string, path string, getenv func(string) string) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	want, ok := map[string]int{"": 0, "get": 1, "set": 2, "unset": 1, "path": 0}[sub]
	if !ok || len(args) != want {
		fmt.Fprint(w, configUsage)
		if sub == "-h" || sub == "--help" || sub == "help" {
			return 0
		}
		return 3
	}
	fail := func(code int, err error) int {
		fmt.Fprintln(w, "netcheck config:", termsafe.Line(err.Error()))
		return code
	}
	var x setting
	if want > 0 {
		if x, ok = settingFor(strings.ToLower(args[0])); !ok {
			var keys []string
			for _, k := range settingTable {
				keys = append(keys, k.Key)
			}
			return fail(3, fmt.Errorf("no setting %q (known: %s)", args[0], strings.Join(keys, " ")))
		}
	}
	switch sub {
	case "path":
		fmt.Fprintln(w, path)
		return 0
	case "set", "unset":
		val := ""
		if sub == "set" {
			var err error
			if val, err = x.canon(args[1]); err != nil {
				return fail(3, err)
			}
			if x.Key == "profile" { // a typo here would fail every later run
				s, err := loadSettings(path, func(string) string { return "" })
				if err == nil {
					_, err = resolveProfile(val, s.Profiles, false)
				}
				if err != nil {
					return fail(3, err)
				}
			}
		}
		if err := editConfig(path, x, val, sub == "unset"); err != nil {
			return fail(1, err)
		}
	}
	s, err := loadSettings(path, getenv)
	if err == nil {
		err = s.check()
	}
	if err != nil {
		return fail(3, err)
	}
	v, src := s.Str(x.Key)
	switch sub {
	case "get":
		fmt.Fprintln(w, termsafe.Line(v))
	case "set", "unset":
		fmt.Fprintf(w, "%s = %s (%s)\n", x.Key, orDash(v), src)
		if sub == "set" && src == "env" {
			fmt.Fprintf(w, "note: %s overrides the file here\n", envKey(x.Key))
		}
	default:
		_, statErr := os.Stat(path)
		state := ""
		if statErr != nil {
			state = "  (not there yet)"
		}
		fmt.Fprintf(w, "# %s%s\n", path, state)
		for _, x := range settingTable {
			v, src := s.Str(x.Key)
			fmt.Fprintf(w, "%-9s %-12s %-9s %s\n", x.Key, orDash(termsafe.Line(v)), src, x.Help)
		}
		if len(s.Profiles) > 0 {
			var ps []string
			for p := range s.Profiles {
				ps = append(ps, p)
			}
			sort.Strings(ps)
			fmt.Fprintf(w, "%-9s %s\n", "profiles", termsafe.Line(strings.Join(ps, " ")))
		}
		if len(s.Unknown) > 0 {
			fmt.Fprintf(w, "! unknown in the file, ignored: %s\n", termsafe.Line(strings.Join(s.Unknown, " ")))
		}
	}
	return 0
}

// editConfig changes one key and leaves everything else in the file alone.
func editConfig(path string, x setting, val string, unset bool) error {
	raw := map[string]json.RawMessage{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(b, &raw); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	delete(raw, x.Key)
	if !unset {
		var v any = val
		switch x.Kind {
		case "bool":
			v = val == "on"
		case "count":
			v = int(val[0] - '0')
		case "list":
			v = strings.Split(val, ",")
		}
		raw[x.Key], _ = json.Marshal(v)
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // keep a dotfiles symlink a symlink
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(out, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
