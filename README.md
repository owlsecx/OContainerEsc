<h1 align="center">🦉 OContainerEsc</h1>

<p align="center"><b>Container Escape Auditor</b><br/>
docker / podman inspect · Kubernetes pod specs · self-audit · escape-vector catalogue</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OContainerEsc/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only containers and clusters you own or are authorised to assess. OContainerEsc is defensive: it reads configuration and performs no escape. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OContainerEsc is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OContainerEsc is a **defensive** container-escape auditor. It scans a docker/podman
`inspect` JSON or a Kubernetes pod spec against a catalog of escape vectors, can
self-audit the current container environment, and explains each vector with its
remediation. It **never performs an escape** — it reads configuration and the local
environment and tells you where a container is dangerously privileged. One static Go
binary, **standard library only**.

---

## 💭 Why I built this

The scary container escapes almost always come down to configuration the owner didn't
realise they'd set: `--privileged`, a mounted docker socket, `CAP_SYS_ADMIN`, host PID
namespace. I wanted to check a container the way I'd check a firewall — against a known
list of bad settings — without running anything offensive on a production host. So
OContainerEsc is strictly read-only and defensive: feed it a `docker inspect` or a pod
spec and it grades the escape surface and points at the exact setting to fix. The `--self`
mode is for when I'm already inside a container and want to know how bad my position is,
and the catalog/explain pair means the output teaches rather than just scolds. One static
binary so it runs in a scratch container with nothing else installed.

---

## ✨ Features

- **Config scan** — audit a docker/podman `inspect` JSON (or `-` for stdin) against a
  catalog of escape vectors.
- **Manifest audit** — compose / Kubernetes / Dockerfile manifests.
- **Self-audit** — assess the current container environment.
- **Vector catalog** — list every escape vector; **explain** any one by ID.
- **Demo** — write a deliberately vulnerable config for training / self-test.
- **ATT&CK / CWE mapping** and severity grading.
- **Reports** — TXT, JSON, Markdown, CSV, SARIF.
- **CI-friendly** — `--scan` / `--self` exit `3` on HIGH/CRITICAL findings.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no dependencies
- From source: Go 1.21 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OContainerEsc` from the
[v1.0 release](https://github.com/owlsecx/OContainerEsc/releases/tag/v1.0):

```bash
chmod +x OContainerEsc
./OContainerEsc --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OContainerEsc.git
cd OContainerEsc
go build -o OContainerEsc .
./OContainerEsc --help
```

---

## 🚀 Usage

```bash
OContainerEsc                                    # interactive menu
docker inspect mycontainer | OContainerEsc --scan -
OContainerEsc --manifest pod.yaml                # compose / k8s / Dockerfile manifest
OContainerEsc --self                             # audit the current environment
OContainerEsc --catalog                          # list every escape vector
OContainerEsc --explain ESC-PRIVILEGED
OContainerEsc --scan config.json --save report.sarif  # .txt .json .md .csv .sarif
OContainerEsc --demo vulnerable.json             # write a vulnerable demo config
OContainerEsc --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
LICENSE
README.md
go.mod
.gitignore
OContainerEsc.desktop
app.go
banner.go
cli_mode.go
config_history.go
config_scan.go
formatting_stats.go
help_box.go
input_cancellation.go
interactive_modules.go
main.go
self_audit.go
settings.go
ui_primitives.go
```

---

## 🔍 Transparency

OContainerEsc is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Go standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OContainerEsc/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OContainerEsc is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
