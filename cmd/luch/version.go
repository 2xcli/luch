package main

import (
	"runtime/debug"
	"strings"
)

func displayVersion(injected string, info *debug.BuildInfo) string {
	if injected != "" && injected != "dev" {
		return injected
	}
	revision, dirty := "", false
	if info != nil {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				revision = strings.ToLower(setting.Value)
			case "vcs.modified":
				dirty = setting.Value == "true"
			}
		}
	}
	valid := revision != ""
	for _, r := range revision {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			valid = false
			break
		}
	}
	result := "unknown"
	if valid {
		if len(revision) > 12 {
			revision = revision[:12]
		}
		result = "dev-" + revision
	}
	if dirty {
		result += "-dirty"
	}
	return result
}

func buildVersion() string {
	info, _ := debug.ReadBuildInfo()
	return displayVersion(version, info)
}
