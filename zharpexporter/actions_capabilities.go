package zharpexporter

// Which built-ins can run where this agent runs. An agent installed on the server (install.sh)
// has sudo, the root helper and systemd; an agent in a container (Docker, Swarm, ECS, a
// Kubernetes DaemonSet) has none of them, only the APIs it was given: the Docker socket, or the
// cluster's API with its service account. A Windows agent runs as LocalSystem and has the
// Service Control Manager, Windows Firewall and Docker's named pipe when Docker runs; a macOS agent
// runs as root and has launchd, pf and Docker's socket when Docker runs. Built-ins
// that can't work here aren't advertised, so Zharp never shows a Reboot or a Restart service
// that would only fail (and a Windows agent has no Isolate server to show: builtinsFor).

import (
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// inContainer: the agent itself runs in a container (the markers Docker, Podman and Kubernetes
// leave). A variable so tests can say either.
var inContainer = func() bool {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

// rootActionsAvailable: the root helper can run (services, firewall, reboot, custom actions as
// another user). It goes through sudo on the server, which a container doesn't have. On Windows
// and macOS the agent does these itself, so it needs to run elevated (as LocalSystem or root, as
// their services do).
var rootActionsAvailable = func() bool {
	if inContainer() {
		return false
	}
	if onWindows || onMac {
		return processElevated()
	}
	_, err := exec.LookPath("sudo")
	return err == nil
}

// serviceManagerAvailable: there is something to restart services with: systemd, Windows'
// Service Control Manager, or launchd.
func serviceManagerAvailable() bool { return onWindows || onMac || hasSystemd() }

// dockerAvailable: there is a Docker Engine to talk to (the socket or, on Windows, the named pipe
// exists, or DOCKER_HOST names a plain TCP endpoint).
var dockerAvailable = func() bool {
	d := newDockerAPI()
	if d.err != nil {
		return false
	}
	host := strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	if host == "" {
		host = defaultDockerHost()
	}
	u, err := url.Parse(host)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "unix":
		_, err = os.Stat(u.Path)
	case "npipe":
		return pipeExists(dockerPipePath(u))
	}
	return err == nil
}

// runnableHere keeps the built-ins this agent can run; custom actions stay (their own errors
// show if one can't run). kube says whether the agent reached Kubernetes.
func runnableHere(list []actionDef, kube bool) []actionDef {
	root, docker := rootActionsAvailable(), dockerAvailable()
	out := make([]actionDef, 0, len(list))
	for _, d := range list {
		if d.Builtin {
			switch d.Target {
			case targetContainer:
				if !docker {
					continue
				}
			case targetDeployment, targetPod:
				if !kube {
					continue
				}
			case targetService:
				if !root || !serviceManagerAvailable() {
					continue
				}
			case targetServer:
				if !root {
					continue
				}
			}
		}
		out = append(out, d)
	}
	return out
}

// ownContainer: the container an action names is the one this agent runs in. Stopping or
// killing it would cut Zharp off from the server before the result could be sent.
func ownContainer(in *dockerInspect) bool {
	if in == nil || in.ID == "" || !inContainer() {
		return false
	}
	if id := selfContainerID(); id != "" {
		return in.ID == id
	}
	// No id found: Docker names a container's host after the first 12 characters of its id,
	// unless it shares the host's network or was given a hostname (then this can't tell).
	host, err := os.Hostname()
	return err == nil && len(host) == 12 && strings.HasPrefix(in.ID, host)
}

// mountinfoPath is read for this container's id; tests point it at a file of their own.
var mountinfoPath = "/proc/self/mountinfo"

var containerIDRe = regexp.MustCompile(`/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)`)

// selfContainerID is this container's Docker id: Docker mounts /etc/hostname, /etc/hosts and
// /etc/resolv.conf from /var/lib/docker/containers/<id>/, whatever the network or hostname.
func selfContainerID() string {
	data, err := os.ReadFile(mountinfoPath)
	if err != nil {
		return ""
	}
	if m := containerIDRe.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}
