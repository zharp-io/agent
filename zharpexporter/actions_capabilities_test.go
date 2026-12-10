package zharpexporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withCapabilities(t *testing.T, container, root, docker bool) {
	t.Helper()
	ic, ra, da := inContainer, rootActionsAvailable, dockerAvailable
	inContainer = func() bool { return container }
	rootActionsAvailable = func() bool { return root }
	dockerAvailable = func() bool { return docker }
	t.Cleanup(func() { inContainer, rootActionsAvailable, dockerAvailable = ic, ra, da })
}

func ids(list []actionDef) map[string]bool {
	out := map[string]bool{}
	for _, d := range list {
		out[d.ID] = true
	}
	return out
}

func TestRunnableHereInADockerContainer(t *testing.T) {
	withCapabilities(t, true, false, true)
	custom := actionDef{ID: "flush-cache", Target: targetServer}
	got := ids(runnableHere(append(append([]actionDef{}, builtinActions...), custom), false))
	for _, want := range []string{"restart-container", "stop-container", "start-container", "kill-container", "flush-cache"} {
		if !got[want] {
			t.Errorf("%s should be offered in a Docker container", want)
		}
	}
	for _, not := range []string{"reboot-server", "isolate-server", "block-ips", "restart-service", "restart-deployment", "delete-pod"} {
		if got[not] {
			t.Errorf("%s can't run in a Docker container and shouldn't be offered", not)
		}
	}
}

func TestRunnableHereInKubernetes(t *testing.T) {
	withCapabilities(t, true, false, false)
	got := ids(runnableHere(builtinActions, true))
	if !got["restart-deployment"] || !got["scale-to-zero"] || !got["delete-pod"] {
		t.Errorf("Kubernetes built-ins should be offered when the agent reached the cluster: %v", got)
	}
	if got["restart-container"] || got["reboot-server"] {
		t.Errorf("no Docker and no root helper in a pod: %v", got)
	}
	if len(runnableHere(builtinActions, false)) != 0 {
		t.Error("nothing can run in a pod that can't reach the cluster")
	}
}

func TestRunnableHereOnAServer(t *testing.T) {
	withCapabilities(t, false, true, false)
	got := ids(runnableHere(builtinActions, false))
	if !got["reboot-server"] || !got["block-ips"] {
		t.Errorf("server built-ins should be offered on a server install: %v", got)
	}
	if got["restart-container"] {
		t.Error("no Docker on this server: container built-ins shouldn't be offered")
	}
}

func TestOwnContainer(t *testing.T) {
	withCapabilities(t, true, false, true)
	self := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	file := filepath.Join(t.TempDir(), "mountinfo")
	line := "612 590 259:2 /var/lib/docker/containers/" + self + "/hostname /etc/hostname rw,relatime - ext4 /dev/root rw\n"
	if err := os.WriteFile(file, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	old := mountinfoPath
	mountinfoPath = file
	t.Cleanup(func() { mountinfoPath = old })

	if !ownContainer(&dockerInspect{ID: self}) {
		t.Error("the container whose files are mounted here is the agent's own")
	}
	// Host networking: every container has the host's name, so the name proves nothing.
	host, _ := os.Hostname()
	in := &dockerInspect{ID: other}
	in.Config.Hostname = host
	if ownContainer(in) {
		t.Error("another container with the same hostname isn't the agent's own")
	}
	if ownContainer(nil) {
		t.Error("no inspect, no match")
	}
	withCapabilities(t, false, true, true)
	if ownContainer(&dockerInspect{ID: self}) {
		t.Error("an agent on the server isn't in any container")
	}
}

func TestDeploymentsOnThisNode(t *testing.T) {
	pods := []byte(`{"items":[
		{"metadata":{"namespace":"shop","labels":{"pod-template-hash":"7d9f8c"},"ownerReferences":[{"kind":"ReplicaSet","name":"checkout-api-7d9f8c"}]}},
		{"metadata":{"namespace":"","labels":{"pod-template-hash":"abc12"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-abc12"}]}},
		{"metadata":{"namespace":"kube-system","labels":{},"ownerReferences":[{"kind":"DaemonSet","name":"zharp-agent"}]}}
	]}`)
	got := deploymentsOfPods(pods)
	if !got["shop/checkout-api"] || !got["default/web"] || len(got) != 2 {
		t.Fatalf("deployments from pods: %v", got)
	}
	list := []workloadInfo{{Namespace: "shop", Name: "checkout-api"}, {Namespace: "shop", Name: "cart"}, {Namespace: "default", Name: "web"}}
	kept := onNode(list, got)
	if len(kept) != 2 || kept[0].Name != "checkout-api" || kept[1].Name != "web" {
		t.Fatalf("only this node's deployments: %v", kept)
	}
}
