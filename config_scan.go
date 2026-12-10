package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

func scanConfig(text, target string) *Report {
	r := newReport("Container Config Audit", target)
	hits := 0
	for _, v := range allVectors() {
		matched, ev := matchVector(text, v)
		if !matched {
			continue
		}
		hits++
		r.AddFinding(Finding{ID: v.ID, Severity: v.Severity, Title: v.Name, Subject: target,
			Description: v.Detail + "  Escape path: " + v.Escape, Evidence: trunc(ev, 120),
			ATTCK: v.Mitre, CWE: "CWE-269", Remediation: v.Remediate})
	}
	r.Add("Vectors in catalog", strconv.Itoa(len(allVectors())))
	r.AddRaw("Indicators matched", strconv.Itoa(hits), float64(hits), "", hits > 0)
	r.Add("Input size", fmt.Sprintf("%s bytes", groupDigits(int64(len(text)))))
	if hits == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No known escape indicators matched", Subject: target})
		r.Note("Confirm the input is a full `docker inspect` / pod spec dump — a partial config can hide risk.")
	}
	return r
}

type manifestRule struct {
	id, sev, title, remediate string
	re                        *regexp.Regexp
	attck                     []string
}

var manifestRules = []manifestRule{
	{"MAN-PRIVILEGED", SevCritical, "Privileged container", "Remove `privileged: true`; grant only the specific capabilities needed.",
		regexp.MustCompile(`(?im)^\s*privileged:\s*true`), []string{"T1611"}},
	{"MAN-CAP-SYSADMIN", SevCritical, "CAP_SYS_ADMIN granted", "Drop SYS_ADMIN; it is near-root and enables many escapes.",
		regexp.MustCompile(`(?i)(cap_add|capabilities)[\s\S]{0,80}?sys_admin`), []string{"T1611"}},
	{"MAN-HOSTPID", SevHigh, "Host PID namespace shared", "Remove hostPID/pid:host; it exposes host processes for injection.",
		regexp.MustCompile(`(?im)^\s*(hostPID:\s*true|pid:\s*["']?host)`), []string{"T1611"}},
	{"MAN-HOSTNET", SevHigh, "Host network namespace shared", "Remove hostNetwork/network_mode:host unless strictly required.",
		regexp.MustCompile(`(?im)^\s*(hostNetwork:\s*true|network_mode:\s*["']?host)`), []string{"T1611"}},
	{"MAN-HOSTIPC", SevHigh, "Host IPC namespace shared", "Remove hostIPC/ipc:host; it exposes shared memory of other containers.",
		regexp.MustCompile(`(?im)^\s*(hostIPC:\s*true|ipc:\s*["']?host)`), []string{"T1611"}},
	{"MAN-DOCKERSOCK", SevCritical, "Docker socket mounted", "Never mount /var/run/docker.sock into a container — it is root on the host.",
		regexp.MustCompile(`(?i)/var/run/docker\.sock`), []string{"T1610", "T1611"}},
	{"MAN-ROOTFS-MOUNT", SevCritical, "Host root filesystem mounted", "Do not bind-mount `/` (or a host root) into the container.",
		regexp.MustCompile(`(?im)(^\s*-\s*/:/|source:\s*["']?/\s*$|hostPath:[\s\S]{0,60}?path:\s*["']?/["']?\s*$)`), []string{"T1611"}},
	{"MAN-PROC-SYS-MOUNT", SevHigh, "Sensitive host path mounted (/proc or /sys)", "Avoid mounting /proc or /sys from the host; they enable escape primitives.",
		regexp.MustCompile(`(?im)(hostPath:[\s\S]{0,60}?path:\s*["']?/(proc|sys)|-\s*/(proc|sys):)`), []string{"T1611"}},
	{"MAN-PRIVESC", SevHigh, "allowPrivilegeEscalation enabled", "Set allowPrivilegeEscalation: false in securityContext.",
		regexp.MustCompile(`(?im)^\s*allowPrivilegeEscalation:\s*true`), []string{"T1611"}},
	{"MAN-RUNASROOT", SevMedium, "Container runs as root (UID 0)", "Set runAsNonRoot: true and a non-zero runAsUser.",
		regexp.MustCompile(`(?im)^\s*runAsUser:\s*0(\s|$)`), []string{"T1611"}},
	{"MAN-SECCOMP-UNCONFINED", SevHigh, "Seccomp Unconfined", "Use RuntimeDefault seccomp instead of Unconfined.",
		regexp.MustCompile(`(?i)seccomp[\s\S]{0,40}?unconfined|seccomp[=:]\s*unconfined`), []string{"T1611"}},
	{"MAN-APPARMOR-UNCONFINED", SevHigh, "AppArmor unconfined", "Keep an AppArmor profile; do not set it to unconfined.",
		regexp.MustCompile(`(?i)apparmor[\s\S]{0,40}?unconfined`), []string{"T1611"}},
	{"MAN-DOCKERFILE-ROOT", SevLow, "Dockerfile leaves USER as root", "Add a `USER <non-root>` instruction near the end of the Dockerfile.",
		regexp.MustCompile(`(?im)^\s*USER\s+(root|0)\s*$`), []string{"T1611"}},
	{"MAN-SATOKEN", SevMedium, "ServiceAccount token auto-mounted", "Set automountServiceAccountToken: false unless the pod needs the API.",
		regexp.MustCompile(`(?im)^\s*automountServiceAccountToken:\s*true`), []string{"T1610"}},
}

func scanManifest(text, target string) *Report {
	r := newReport("Container Manifest Audit", target)
	hits := 0
	for _, rule := range manifestRules {
		m := rule.re.FindString(text)
		if m == "" {
			continue
		}
		hits++
		r.AddFinding(Finding{ID: rule.id, Severity: rule.sev, Title: rule.title, Subject: target,
			Description: "Manifest declares an escape-enabling setting.", Evidence: trunc(strings.TrimSpace(oneLineEsc(m)), 120),
			ATTCK: rule.attck, CWE: "CWE-269", Remediation: rule.remediate})
	}
	r.Add("Rules evaluated", strconv.Itoa(len(manifestRules)))
	r.AddRaw("Risky declarations", strconv.Itoa(hits), float64(hits), "", hits > 0)
	if hits == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No risky declarations found", Subject: target})
		r.Note("Clean against the manifest ruleset — still review image provenance and runtime policy.")
	}
	r.Note("Static manifest audit — complements the runtime Self-Audit / inspect scan.")
	return r
}

func oneLineEsc(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Join(strings.Fields(s), " ")
}

func demoManifest() []byte {
	return []byte(`apiVersion: v1
kind: Pod
metadata:
  name: demo-risky
spec:
  hostPID: true
  hostNetwork: true
  automountServiceAccountToken: true
  containers:
    - name: app
      image: demo:latest
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
        runAsUser: 0
        capabilities:
          add: ["SYS_ADMIN", "NET_ADMIN"]
        seccompProfile:
          type: Unconfined
      volumeMounts:
        - name: docker
          mountPath: /var/run/docker.sock
        - name: hostroot
          mountPath: /host
  volumes:
    - name: docker
      hostPath:
        path: /var/run/docker.sock
    - name: hostroot
      hostPath:
        path: /
`)
}

func matchVector(text string, v escVector) (bool, string) {
	low := strings.ToLower(text)
	for _, ind := range v.Indicators {
		if strings.Contains(text, ind) {
			return true, ind
		}
		if strings.Contains(low, strings.ToLower(ind)) {
			return true, ind
		}
		if strings.ContainsAny(ind, ".*+?[]|") {
			if re, err := regexp.Compile(`(?i)` + ind); err == nil {
				if m := re.FindString(text); m != "" {
					return true, m
				}
			}
		}
	}
	return false, ""
}
