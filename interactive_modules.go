package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
)

func moduleScan(ctx context.Context) {
	printHeader("Scan a Container Config")
	hintMsg("Feed a `docker inspect <ctr>` JSON, a `podman inspect`, or a Kubernetes pod spec (YAML/JSON).")
	section("Input")
	var text, src string
	if menuChoice([][2]string{{"1", "A config / inspect file"}, {"2", "Paste the config"}}, "Source") == "1" {
		p := askFile("Config path")
		b, err := os.ReadFile(p)
		if !handleErr(err) {
			return
		}
		text, src = string(b), p
	} else {
		text, src = askMultiline("Paste the inspect JSON / pod spec"), "pasted config"
	}
	finishReport(scanConfig(text, src))
}

func moduleManifest(ctx context.Context) {
	printHeader("Audit a Deployment Manifest")
	hintMsg("Feed a docker-compose.yml, a Kubernetes pod/deployment spec, or a Dockerfile.")
	section("Input")
	var text, src string
	switch menuChoice([][2]string{{"1", "A manifest file"}, {"2", "Paste the manifest"}, {"3", "Built-in risky demo"}}, "Source") {
	case "1":
		p := askFile("Manifest path")
		b, err := os.ReadFile(p)
		if !handleErr(err) {
			return
		}
		text, src = string(b), p
	case "3":
		text, src = string(demoManifest()), "demo-manifest"
	default:
		text, src = askMultiline("Paste the manifest"), "pasted manifest"
	}
	finishReport(scanManifest(text, src))
}

func moduleSelf(ctx context.Context) {
	printHeader("Self-Audit — the current environment")
	finishReport(runSelfAudit())
}

func moduleCatalog(ctx context.Context) {
	printHeader("Escape-Vector Catalog")
	var rows [][]string
	vs := allVectors()
	sort.SliceStable(vs, func(i, j int) bool { return sevRank(vs[i].Severity) > sevRank(vs[j].Severity) })
	for _, v := range vs {
		rows = append(rows, []string{v.ID, color(v.Severity, sevColor(v.Severity)), trunc(v.Name, 34), strings.Join(v.Mitre, ",")})
	}
	table([]string{"ID", "Severity", "Vector", "ATT&CK"}, rows, nil)
	hintMsg("Use Explain <ID> for the full detail, escape path and remediation.")
}

func moduleExplain(ctx context.Context) {
	printHeader("Explain an Escape Vector")
	section("Input")
	q := strings.ToUpper(askRequired("Vector ID or keyword (e.g. ESC-PRIVILEGED, sock, seccomp)"))
	var match *escVector
	for _, v := range allVectors() {
		vv := v
		if v.ID == q || strings.Contains(strings.ToUpper(v.Name), q) || strings.Contains(strings.ToUpper(v.ID), q) {
			match = &vv
			break
		}
	}
	if match == nil {
		handleErr(fmt.Errorf("no vector matches %q", q))
		return
	}
	r := newReport("Vector "+match.ID, match.ID)
	r.AddHL("Name", match.Name)
	r.Add("Severity", match.Severity)
	r.Add("Detail", match.Detail)
	r.Add("Escape path", match.Escape)
	r.Add("Remediation", match.Remediate)
	r.Add("ATT&CK", strings.Join(match.Mitre, ", "))
	r.Add("Indicators", strings.Join(match.Indicators, "  ·  "))
	finishReport(r)
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Config")
	hintMsg("A deliberately vulnerable docker inspect JSON — for training and testing the scanner.")
	data := demoConfig()
	p := saveToLocation(data, "vulnerable_inspect.json")
	if p == "" {
		return
	}
	logResult("Generate Demo", p, fmt.Sprintf("%d bytes", len(data)))
	if askYN("Scan it now?", true) {
		finishReport(scanConfig(string(data), p))
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Scan Config", "Audit a docker/k8s inspect config", moduleScan},
		{"2", cGreen, "Scan Manifest", "Audit a compose/k8s/Dockerfile (shift-left)", moduleManifest},
		{"3", cGreen, "Self-Audit", "Check the current container environment", moduleSelf},
		{"4", cCyan, "Catalog", "All escape vectors by severity", moduleCatalog},
		{"5", cCyan, "Explain", "Detail for one vector", moduleExplain},
		{"6", cMagenta, "Generate Demo", "Vulnerable config for testing", moduleDemo},
		{"S", cYellow, "Settings", "Rows", moduleSettings},
		{"H", cYellow, "History", "View & search past audits", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("DEFENSIVE container-escape auditor. It reads a config or the current",
		"environment and reports which escape vectors apply — it never escapes.",
		"Audit your own containers:  docker inspect <ctr> > c.json ; OContainerEsc --scan c.json")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OContainerEsc --help",
		"OContainerEsc --scan docker-inspect.json --json   (exit 3 on CRIT/HIGH)",
		"docker inspect web | OContainerEsc --scan -",
		"OContainerEsc --manifest pod.yaml --json   (shift-left manifest audit)",
		"OContainerEsc --self                 (audit the current environment)",
		"OContainerEsc --catalog              OContainerEsc --explain ESC-PRIVILEGED",
		"OContainerEsc --demo vuln.json")
	h.End()
}
