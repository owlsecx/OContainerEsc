// OContainerEsc — Container Escape Auditor
// Defensive auditing of your own containers for escape risk. Scans a
// docker/podman `inspect` JSON or a Kubernetes pod spec against a catalog
// of escape vectors, self-audits the current environment, and explains
// each vector. Authorized testing / hardening only. Standard library only.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+

package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OContainerEsc"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Container Escape Auditor"
	appModules = "Scan │ Self-Audit │ Catalog │ Explain │ Demo"
	bannerWord = "OCONTAIN"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 100, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() { c.Rows = max(10, min(c.Rows, 5000)) }

func toolSettings() []setting {
	return []setting{
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
	}
}

func allVectors() []escVector { return append(append([]escVector{}, escVectors...), escExtra...) }
