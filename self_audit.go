package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

func fileContains(path, needle string) (bool, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, ""
	}
	if strings.Contains(string(b), needle) {
		return true, path
	}
	return false, ""
}

func inContainer() (bool, string) {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true, "/.dockerenv present"
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(b)
		for _, m := range []string{"docker", "kubepods", "containerd", "lxc", "podman"} {
			if strings.Contains(s, m) {
				return true, "cgroup mentions " + m
			}
		}
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil && strings.Contains(string(b), "container=") {
		return true, "PID 1 has container= env"
	}
	return false, ""
}

func capHex() string {
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "CapEff:") {
				return strings.TrimSpace(strings.TrimPrefix(ln, "CapEff:"))
			}
		}
	}
	return ""
}

// capHas checks the effective-capability hex mask for a bit (sys_admin=21, sys_ptrace=19, etc.).
func capHas(hexMask string, bit uint) bool {
	v := new(big_Int)
	if !v.setHex(hexMask) {
		return false
	}
	return v.bit(bit)
}

func runSelfAudit() *Report {
	r := newReport("Container Self-Audit", hostname())
	inC, why := inContainer()
	if inC {
		r.AddHL("Environment", "inside a container ("+why+")")
	} else {
		r.AddHL("Environment", "does not look like a container (host?)")
		r.Note("No container markers found — this may be the host, or an unusual runtime.")
	}
	// docker socket mounted inside
	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		r.AddFinding(Finding{ID: "ESC-DOCKERSOCK", Severity: SevCritical, Title: "Docker socket is accessible (/var/run/docker.sock)",
			Subject: "mount", ATTCK: []string{"T1610", "T1611"}, CWE: "CWE-269",
			Description: "Access to the Docker socket is root on the host — start a privileged container that mounts /.",
			Remediation: "Never mount docker.sock into a container; use a brokered API with authz."})
	}
	// capabilities
	ch := capHex()
	if ch != "" {
		r.Add("CapEff", ch)
		for _, c := range []struct {
			bit  uint
			id   string
			name string
			sev  string
			desc string
		}{
			{21, "ESC-SYSADMIN", "CAP_SYS_ADMIN", SevCritical, "mounts, namespaces, many escape primitives"},
			{19, "ESC-SYSPTRACE", "CAP_SYS_PTRACE", SevHigh, "trace/inject into host processes (if host PID shared)"},
			{12, "ESC-NETADMIN", "CAP_NET_ADMIN", SevMedium, "reconfigure networking"},
			{1, "ESC-DAC", "CAP_DAC_OVERRIDE", SevHigh, "bypass file permission checks"},
			{16, "ESC-SYSMODULE", "CAP_SYS_MODULE", SevCritical, "load kernel modules → full host compromise"},
		} {
			if capHas(ch, c.bit) {
				r.AddFinding(Finding{ID: c.id, Severity: c.sev, Title: c.name + " is held", Subject: "capabilities",
					Description: c.desc, ATTCK: []string{"T1611"}, Remediation: "Drop " + c.name + " unless strictly required."})
			}
		}
	}
	// mounts: host filesystem, /proc, docker.sock
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		mi := string(b)
		if regexp.MustCompile(`(?m) / / `).MatchString(mi) || strings.Contains(mi, " /host ") {
			r.AddFinding(Finding{ID: "ESC-HOSTFS", Severity: SevHigh, Title: "Host filesystem appears mounted in the container",
				Subject: "mount", ATTCK: []string{"T1611"}, Remediation: "Do not bind-mount host / into containers."})
		}
		if strings.Contains(mi, "/sys/fs/cgroup") && strings.Contains(mi, "rw,") {
			// writable cgroup can be used for the release_agent escape with sys_admin
			if capHas(ch, 21) {
				r.AddFinding(Finding{ID: "ESC-CGROUPRW", Severity: SevCritical, Title: "Writable cgroupfs + CAP_SYS_ADMIN (release_agent escape)",
					Subject: "mount", ATTCK: []string{"T1611"}, Description: "The classic notify_on_release / release_agent container escape is possible.",
					Remediation: "Mount cgroupfs read-only and drop CAP_SYS_ADMIN."})
			}
		}
	}
	// no-new-privileges?
	if ok, _ := fileContains("/proc/self/status", "NoNewPrivs:\t1"); !ok {
		r.AddFinding(Finding{ID: "ESC-NONNP", Severity: SevLow, Title: "no_new_privs is not set",
			Subject: "process", Description: "Without no_new_privs, setuid binaries can still raise privileges.",
			Remediation: "Run with --security-opt=no-new-privileges (or securityContext.allowPrivilegeEscalation: false)."})
	}
	// seccomp mode (2 = filter active)
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		if m := regexp.MustCompile(`Seccomp:\s*(\d)`).FindStringSubmatch(string(b)); m != nil {
			r.Add("Seccomp", map[string]string{"0": "disabled", "1": "strict", "2": "filter"}[m[1]])
			if m[1] == "0" {
				r.AddFinding(Finding{ID: "ESC-NOSECCOMP", Severity: SevMedium, Title: "Seccomp is disabled",
					Subject: "process", ATTCK: []string{"T1611"}, Description: "No syscall filter — a wider kernel attack surface.",
					Remediation: "Use the runtime default seccomp profile (do not pass --security-opt seccomp=unconfined)."})
			}
		}
	}
	r.Finalize()
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No escape risks detected in the current environment", Subject: hostname()})
	}
	r.Note("Self-audit reads /proc and well-known paths only; it never attempts an escape.")
	if os.Geteuid() != 0 {
		r.Note("Run as root inside the container for a complete capability/mount view.")
	}
	return r
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return h
}

// ── tiny big-int for 64-bit+ cap masks ──────────────────────────
type big_Int struct{ lo, hi uint64 }

func (b *big_Int) setHex(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return false
	}
	if strings.Trim(s, "0123456789abcdef") != "" {
		return false
	}
	if len(s) > 16 {
		hiPart := s[:len(s)-16]
		h, err := strconv.ParseUint(hiPart, 16, 64)
		if err != nil {
			return false
		}
		b.hi = h
		s = s[len(s)-16:]
	}
	l, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return false
	}
	b.lo = l
	return true
}

func (b *big_Int) bit(n uint) bool {
	if n < 64 {
		return b.lo&(1<<n) != 0
	}
	return b.hi&(1<<(n-64)) != 0
}

func demoConfig() []byte {
	return []byte(`{
  "Id": "demo",
  "Name": "/vulnerable-demo",
  "HostConfig": {
    "Privileged": true,
    "CapAdd": ["SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN"],
    "PidMode": "host",
    "NetworkMode": "host",
    "IpcMode": "host",
    "SecurityOpt": ["seccomp=unconfined", "apparmor=unconfined"],
    "Binds": [
      "/var/run/docker.sock:/var/run/docker.sock",
      "/:/host",
      "/dev:/dev"
    ],
    "Devices": [{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda"}]
  },
  "Config": {
    "Image": "demo:latest"
  }
}
`)
}
