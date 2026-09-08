package main

import (
	"runtime/debug"
	"testing"
)

func TestDisplayVersion(t *testing.T) {
	for _, tc := range []struct{ injected, revision, modified, want string }{
		{"v0.3.0", "abcdef", "true", "v0.3.0"},
		{"custom-build", "", "", "custom-build"},
		{"dev", "ABCDEF0123456789", "false", "dev-abcdef012345"},
		{"", "abc", "true", "dev-abc-dirty"},
		{"dev", "not-a-revision", "true", "unknown-dirty"},
		{"dev", "", "false", "unknown"},
		{"", "abc xyz", "false", "unknown"},
	} {
		info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: tc.revision}, {Key: "vcs.modified", Value: tc.modified}}}
		if got := displayVersion(tc.injected, info); got != tc.want {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
	if got := displayVersion("dev", nil); got != "unknown" {
		t.Fatal(got)
	}
}
