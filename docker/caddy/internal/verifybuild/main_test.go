package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestVerifyEffectiveVersions(t *testing.T) {
	for _, path := range []string{
		"go.opentelemetry.io/otel", // Baggage allocation advisory.
		"go.opentelemetry.io/otel/sdk",
		"go.opentelemetry.io/otel/sdk/log",
		"go.opentelemetry.io/otel/trace", // Attribute truncation advisory.
		"github.com/klauspost/compress",
	} {
		t.Run(path, func(t *testing.T) {
			selected := map[string]module{path: {Path: path, Version: "v1.47.0"}}
			cases := []struct {
				name    string
				dep     *debug.Module
				wantErr bool
			}{
				{"stale direct version", &debug.Module{Path: path, Version: "v1.46.0"}, true},
				{"selected direct version", &debug.Module{Path: path, Version: "v1.47.0"}, false},
				{"selected replacement", &debug.Module{Path: path, Version: "v1.46.0", Replace: &debug.Module{Path: path, Version: "v1.47.0"}}, false},
				{"stale replacement overrides label", &debug.Module{Path: path, Version: "v1.47.0", Replace: &debug.Module{Path: path, Version: "v1.46.0"}}, true},
				{"unreviewed replacement path", &debug.Module{Path: path, Version: "v1.47.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.47.0"}}, true},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					err := verify(&debug.BuildInfo{Deps: []*debug.Module{tc.dep}}, selected)
					if (err != nil) != tc.wantErr {
						t.Fatalf("verify error = %v; want error %v", err, tc.wantErr)
					}
				})
			}
		})
	}
}

func TestRejectMissingMetadataOrManifestPin(t *testing.T) {
	for _, info := range []*debug.BuildInfo{
		{},
		{Deps: []*debug.Module{{Path: "go.opentelemetry.io/otel", Version: "v1.47.0"}}},
	} {
		if err := verify(info, map[string]module{}); err == nil {
			t.Fatal("accepted missing metadata or unreviewed security dependency")
		}
	}
}

func TestSelectedGraph(t *testing.T) {
	input := `{"Path":"example.com/unrelated","Version":"v1.0.0"}
{"Path":"go.opentelemetry.io/otel","Version":"v1.47.0"}
{"Path":"github.com/klauspost/compress","Version":"v1.20.1","Replace":{"Path":"github.com/klauspost/compress","Version":"v1.20.5"}}`
	got, err := selectedModules(strings.NewReader(input))
	if err != nil || len(got) != 2 || got["github.com/klauspost/compress"].Version != "v1.20.5" {
		t.Fatalf("unexpected selected modules: %v, %v", got, err)
	}
	if _, err := selectedModules(strings.NewReader("not JSON")); err == nil {
		t.Fatal("accepted corrupt module metadata")
	}
}
