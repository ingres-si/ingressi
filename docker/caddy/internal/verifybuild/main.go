// verifybuild checks the effective security dependencies of xcaddy's output
// against the selected versions in the build manifest's module graph.
package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
)

type module struct {
	Path, Version string
	Replace       *module
}

func securityModule(path string) bool {
	return path == "github.com/klauspost/compress" || strings.HasPrefix(path, "go.opentelemetry.io/")
}

func selectedModules(input io.Reader) (map[string]module, error) {
	selected := make(map[string]module)
	decoder := json.NewDecoder(input)
	for {
		var m module
		if err := decoder.Decode(&m); err != nil {
			if err == io.EOF {
				return selected, nil
			}
			return nil, err
		}
		if securityModule(m.Path) {
			if m.Replace != nil {
				selected[m.Path] = *m.Replace
			} else {
				selected[m.Path] = m
			}
		}
	}
}

func verify(info *debug.BuildInfo, selected map[string]module) error {
	checked := 0
	for _, dep := range info.Deps {
		if !securityModule(dep.Path) {
			continue
		}
		want, ok := selected[dep.Path]
		actual := dep
		if dep.Replace != nil {
			actual = dep.Replace
		}
		if !ok || want.Version == "" || actual.Path != want.Path || actual.Version != want.Version {
			return fmt.Errorf("security pin mismatch for %s: binary %s@%s, manifest %s@%s", dep.Path, actual.Path, actual.Version, want.Path, want.Version)
		}
		checked++
	}
	if checked == 0 {
		return fmt.Errorf("binary has no security dependency build information")
	}
	return nil
}

func run(binary string) error {
	graph, err := exec.Command("go", "list", "-m", "-json", "all").Output()
	if err != nil {
		return fmt.Errorf("read selected module graph: %w", err)
	}
	selected, err := selectedModules(bytes.NewReader(graph))
	if err != nil {
		return err
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		return err
	}
	return verify(info, selected)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verifybuild <caddy-binary>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
