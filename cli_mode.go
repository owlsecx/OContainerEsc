package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OContainerEsc [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.P("DEFENSIVE: audits configs / the local environment; it performs no escape.")
	u.H("Actions")
	u.F("--scan FILE|-", "Audit a docker/k8s inspect config (- for stdin)")
	u.F("--manifest FILE|-", "Audit a compose/k8s/Dockerfile manifest")
	u.F("--self", "Audit the current container environment")
	u.F("--catalog", "List every escape vector")
	u.F("--explain ID", "Describe one vector")
	u.F("--demo FILE", "Write a vulnerable demo config")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --scan/--self: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		scan, manifest, explain, demo, saveFile  string
		self, catalog, jsonOut, noCol, ver, help bool
	)
	fs.StringVar(&scan, "scan", "", "")
	fs.StringVar(&manifest, "manifest", "", "")
	fs.BoolVar(&self, "self", false, "")
	fs.BoolVar(&catalog, "catalog", false, "")
	fs.StringVar(&explain, "explain", "", "")
	fs.StringVar(&demo, "demo", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case catalog:
		var rows [][]string
		for _, v := range allVectors() {
			rows = append(rows, []string{v.ID, v.Severity, v.Name, strings.Join(v.Mitre, ",")})
		}
		table([]string{"ID", "Severity", "Vector", "ATT&CK"}, rows, nil)
		return 0
	case explain != "":
		q := strings.ToUpper(explain)
		for _, v := range allVectors() {
			if v.ID == q || strings.Contains(strings.ToUpper(v.Name), q) {
				r := newReport("Vector "+v.ID, v.ID)
				r.AddHL("Name", v.Name)
				r.Add("Severity", v.Severity)
				r.Add("Detail", v.Detail)
				r.Add("Escape path", v.Escape)
				r.Add("Remediation", v.Remediate)
				r.Add("ATT&CK", strings.Join(v.Mitre, ", "))
				return cliFinish(r, nil, jsonOut, saveFile)
			}
		}
		return cliFail("no vector matches " + explain)
	case demo != "":
		if err := os.WriteFile(cleanPath(demo), demoConfig(), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", demo)
		return cliFinish(r, nil, jsonOut, saveFile)
	case self:
		return strong(runSelfAudit())
	case manifest != "":
		var text string
		if manifest == "-" {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
			text = string(b)
		} else {
			b, err := os.ReadFile(cleanPath(manifest))
			if err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
			text = string(b)
		}
		return strong(scanManifest(text, manifest))
	case scan != "":
		var text string
		if scan == "-" {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
			text = string(b)
		} else {
			b, err := os.ReadFile(cleanPath(scan))
			if err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
			text = string(b)
		}
		return strong(scanConfig(text, scan))
	default:
		if len(pos) > 0 {
			b, err := os.ReadFile(cleanPath(pos[0]))
			if err != nil {
				return cliFail("no action selected (try --scan, --self, --catalog)")
			}
			return strong(scanConfig(string(b), pos[0]))
		}
		return cliFail("no action selected (try --scan, --self, --catalog, --explain)")
	}
}

// ═══ Container escape-vector catalog (17 vectors) ═══
type escVector struct {
	ID         string
	Name       string
	Severity   string
	Indicators []string // substrings / regexes (simple contains)
	Detail     string
	Escape     string
	Remediate  string
	Mitre      []string
}

var escVectors = []escVector{
	{"ESC-PRIVILEGED", "Privileged container", SevCritical,
		[]string{`"Privileged": true`, `"privileged": true`, "privileged: true", "--privileged"},
		"Container runs in privileged mode with nearly all host capabilities.",
		"From privileged: mount host disk, chroot, or write host pivot_root / nsenter into PID 1.",
		"Never run privileged in production; drop to minimal caps + seccomp.",
		[]string{"T1611"}},
	{"ESC-SYSADMIN", "CAP_SYS_ADMIN granted", SevCritical,
		[]string{"SYS_ADMIN", "cap_sys_admin"},
		"SYS_ADMIN allows mounts, namespaces, and many escape primitives.",
		"mount host filesystem into the container and chroot/pivot.",
		"Drop CAP_SYS_ADMIN; use fine-grained caps only.",
		[]string{"T1611", "T1068"}},
	{"ESC-SYSPTRACE", "CAP_SYS_PTRACE granted", SevHigh,
		[]string{"SYS_PTRACE", "cap_sys_ptrace"},
		"PTRACE lets the container debug host processes when hostPID is set.",
		"With hostPID: ptrace attach to a host process and inject shellcode.",
		"Drop SYS_PTRACE; avoid hostPID.",
		[]string{"T1611"}},
	{"ESC-NETADMIN", "CAP_NET_ADMIN granted", SevHigh,
		[]string{"NET_ADMIN", "cap_net_admin"},
		"NET_ADMIN can reconfigure networking, create interfaces, sniff.",
		"Manipulate host networking when combined with hostNetwork.",
		"Drop NET_ADMIN unless the workload truly needs it.",
		[]string{"T1611"}},
	{"ESC-DAC", "CAP_DAC_READ_SEARCH / OVERRIDE", SevHigh,
		[]string{"DAC_READ_SEARCH", "DAC_OVERRIDE"},
		"DAC caps bypass file permission checks — read host secrets via mounts.",
		"Read /etc/shadow or service account tokens from a mounted host path.",
		"Drop DAC_* caps.",
		[]string{"T1611"}},
	{"ESC-DOCKERSOCK", "docker.sock mounted", SevCritical,
		[]string{"docker.sock", "/var/run/docker.sock"},
		"Access to docker.sock is equivalent to root on the host.",
		"docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt sh",
		"Never mount docker.sock into application containers; use a tightly scoped proxy if unavoidable.",
		[]string{"T1611", "T1610"}},
	{"ESC-HOSTPATH-ROOT", "hostPath / volume mounts host root", SevCritical,
		[]string{"hostPath:\n", `"/:/`, "- /:/", `"Source": "/"`, "bind /:/"},
		"Mounting the host root filesystem lets the container rewrite host files.",
		"Write an SSH key / cron / sudoers on the host mount; break out.",
		"Avoid hostPath; use scoped volumes; make mounts readOnly when possible.",
		[]string{"T1611"}},
	{"ESC-HOSTPID", "hostPID enabled", SevHigh,
		[]string{"hostPID: true", `"PidMode": "host"`, "--pid=host", `"HostConfig".*"PidMode": "host"`},
		"Container shares the host PID namespace.",
		"Combined with SYS_PTRACE: attach to host PIDs; or nsenter into target.",
		"Disable hostPID.",
		[]string{"T1611"}},
	{"ESC-HOSTNET", "hostNetwork enabled", SevHigh,
		[]string{"hostNetwork: true", `"NetworkMode": "host"`, "--network=host"},
		"Container shares host network stack — sees host services / can bind privileged ports.",
		"Attack host-local services (kubelet, docker API) bound to localhost.",
		"Disable hostNetwork; use NetworkPolicies.",
		[]string{"T1611"}},
	{"ESC-HOSTIPC", "hostIPC enabled", SevMedium,
		[]string{"hostIPC: true", `"IpcMode": "host"`, "--ipc=host"},
		"Shares host IPC namespace — can interact with host shared memory.",
		"Abuse host IPC objects for data leak / influence.",
		"Disable hostIPC.",
		[]string{"T1611"}},
	{"ESC-NOSECCOMP", "seccomp disabled / unconfined", SevHigh,
		[]string{`"seccomp:unconfined"`, "seccompProfile:\n  type: Unconfined", "--security-opt seccomp=unconfined", `"SecurityOpt".*seccomp:unconfined`},
		"No seccomp filter — many syscalls usable for escape / kernel exploit.",
		"Use kernel exploits or mount-based escapes freely.",
		"Use RuntimeDefault or a custom seccomp profile.",
		[]string{"T1611"}},
	{"ESC-NOAPPARMOR", "AppArmor unconfined", SevMedium,
		[]string{"apparmor=unconfined", "apparmorProfile: unconfined", `"SecurityOpt".*apparmor:unconfined`},
		"AppArmor profile disabled for the container.",
		"Fewer LSM barriers to filesystem / capability abuse.",
		"Apply a confining AppArmor/SELinux profile.",
		[]string{"T1611"}},
	{"ESC-PRIVESC-UNCONFINED", "allowPrivilegeEscalation true / missing", SevMedium,
		[]string{"allowPrivilegeEscalation: true"},
		"Process can gain more privileges than its parent (setuid binaries).",
		"Exploit setuid inside the container as a stepping stone.",
		"Set allowPrivilegeEscalation: false.",
		[]string{"T1611", "T1548"}},
	{"ESC-ROOT-USER", "Container runs as UID 0", SevMedium,
		[]string{`"User": ""`, `"User": "0"`, `"User": "root"`, "runAsUser: 0", "runAsNonRoot: false"},
		"Running as root inside the container amplifies every other finding.",
		"Any breakout lands as host root more easily.",
		"Set runAsNonRoot / USER non-root.",
		[]string{"T1611"}},
	{"ESC-SYSFS", "Writable /sys or /proc mount", SevHigh,
		[]string{"/sys:rw", "/proc:rw", `"/sys"`, "proc:rw"},
		"Writable sysfs/procfs enables cgroup escapes and device abuse.",
		"cgroup notify_on_release escape; device manipulation.",
		"Mount /sys and /proc read-only; drop CAP_SYS_ADMIN.",
		[]string{"T1611"}},
	{"ESC-CGROUP-REL", "cgroup release_agent escape surface", SevHigh,
		[]string{"cgroup", "release_agent", "notify_on_release"},
		"Historic privileged-container escape via cgroup notify_on_release.",
		"Write release_agent to run host command as root.",
		"Block by not granting privileged/SYS_ADMIN; use cgroup v2 where possible.",
		[]string{"T1611"}},
	{"ESC-KUBELET", "Kubelet / node creds exposure", SevHigh,
		[]string{"/var/lib/kubelet", "kubelet.sock", "hostPath: /etc/kubernetes"},
		"Mounting kubelet state or /etc/kubernetes leaks node credentials.",
		"Steal node cert / service account and pivot across the cluster.",
		"Never mount kubelet dirs into pods.",
		[]string{"T1611", "T1552"}},
	{"ESC-SA-TOKEN", "Service-account token mounted", SevMedium,
		[]string{"/var/run/secrets/kubernetes.io/serviceaccount", "serviceAccountName:", "automountServiceAccountToken: true"},
		"Default SA tokens let pods call the API server.",
		"If the SA is over-privileged, escalate via the Kubernetes API.",
		"automountServiceAccountToken: false; bind least-privilege Roles.",
		[]string{"T1611", "T1078"}},
	{"ESC-DEVICE", "Host device exposed", SevHigh,
		[]string{`/dev/sda`, `/dev/mem`, `/dev/kmsg`, `"Devices"`, "devices:"},
		"Direct host device access can yield raw disk or memory access.",
		"Read/write host disk via the device node.",
		"Do not pass host devices unless absolutely required.",
		[]string{"T1611"}},
	{"ESC-SYSMODULE", "CAP_SYS_MODULE", SevCritical,
		[]string{"SYS_MODULE", "cap_sys_module"},
		"Load arbitrary kernel modules from the container.",
		"insmod evil.ko → full host compromise.",
		"Drop CAP_SYS_MODULE always.",
		[]string{"T1611", "T1068"}},
}

var escExtra = []escVector{
	{"ESC-CAP-ALL", "CapAdd ALL", SevCritical,
		[]string{`"CapAdd": ["ALL"]`, "capabilities: { add: [\"ALL\"] }", "--cap-add=ALL"},
		"ALL capabilities is equivalent to privileged for most escapes.",
		"Same as privileged: mount + chroot host.",
		"Never CapAdd ALL; drop then add minimal.",
		[]string{"T1611"}},
	{"ESC-RW-ROOTFS", "Writable container rootfs + privileged combo", SevMedium,
		[]string{`"ReadonlyRootfs": false`, "readOnlyRootFilesystem: false"},
		"Writable rootfs helps persistence after a breakout foothold.",
		"Plant binaries/cron inside the container then escape.",
		"readOnlyRootFilesystem: true.",
		[]string{"T1611"}},
	{"ESC-PROCMOUNT", "Unmasked procMount", SevHigh,
		[]string{"procMount: Unmasked", `"ProcMount": "Unmasked"`},
		"Unmasked /proc exposes host pci/sys details useful for escapes.",
		"Read host /proc to locate targets for ptrace/nsenter.",
		"Keep Default procMount.",
		[]string{"T1611"}},
	{"ESC-SELINUX-SPC", "SELinux spc_t / unconfined_t", SevMedium,
		[]string{"spc_t", "unconfined_t", "seLinuxOptions:", `type: spc_t`},
		"Unconfined SELinux types remove LSM barriers.",
		"Operate without SELinux denial on host resources.",
		"Use container_t / confined types.",
		[]string{"T1611"}},
	{"ESC-VOLUMEDEVICES", "volumeDevices / raw block", SevHigh,
		[]string{"volumeDevices:", "BlockVolume", "volumeMode: Block"},
		"Raw block volume can expose host disks.",
		"Direct block read/write of host data.",
		"Avoid raw block unless storage CSI requires it; scope tightly.",
		[]string{"T1611"}},
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
