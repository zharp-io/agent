package zharpexporter

// The checks on a signed request after its signature, freshness and identity: the target is in
// scope, the parameters are exactly the ones the action takes, and the approval level is met.

import (
	"bufio"
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
)

// ActionsTargetsFile optionally narrows which targets actions may touch. One pattern per line
// (# comments): "server", "container:<glob>", "service:<glob>", "k8s-deployment:<namespace>/<glob>",
// "k8s-pod:<namespace>/<glob>" (globs as in path.Match: *, ?, [a-z]). No file: every target the
// agent reports. A file with no patterns: no targets at all.
const ActionsTargetsFile = ActionsDir + "/actions-targets"

// parseTargetsFile reads the patterns, skipping comments and blank lines. Malformed patterns are
// returned as errors and left out (they would match nothing anyway).
func parseTargetsFile(data []byte) ([]string, []string) {
	var out, errs []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		kind, pat, _ := strings.Cut(line, ":")
		valid := false
		switch kind {
		case targetServer:
			valid = pat == ""
		case targetContainer, targetService, targetDeployment, targetPod:
			if _, err := path.Match(pat, "x"); err == nil && pat != "" {
				valid = kind == targetContainer || kind == targetService || strings.Contains(pat, "/")
			}
		}
		if !valid {
			errs = append(errs, fmt.Sprintf("actions-targets line %d: %q is not server, container:<name>, service:<unit>, k8s-deployment:<ns>/<name> or k8s-pod:<ns>/<name>", n, line))
			continue
		}
		out = append(out, line)
	}
	return out, errs
}

// targetString is how a target is matched against actions-targets.
func targetString(t signedTarget) string {
	switch t.Kind {
	case targetServer:
		return targetServer
	case targetService:
		if u, err := normalizeUnit(t.Name); err == nil {
			return targetService + ":" + u
		}
	case targetDeployment, targetPod:
		ns := t.Namespace
		if ns == "" {
			ns = "default"
		}
		return t.Kind + ":" + ns + "/" + t.Name
	}
	return t.Kind + ":" + t.Name
}

func targetInScope(scope []string, t signedTarget) bool {
	s := targetString(t)
	for _, p := range scope {
		if p == s {
			return true
		}
		kind, pat, _ := strings.Cut(p, ":")
		skind, sname, _ := strings.Cut(s, ":")
		if kind == skind && pat != "" {
			if ok, _ := path.Match(pat, sname); ok {
				return true
			}
			// "service:nginx" also means nginx.service.
			if kind == targetService {
				if ok, _ := path.Match(pat, strings.TrimSuffix(sname, ".service")); ok {
					return true
				}
			}
		}
	}
	return false
}

// checkTarget: the signed target is what the action works on and what its parameters name, and
// it is in scope.
// It runs before the parameters are validated, so it compares their raw values.
func checkTarget(def actionDef, params map[string]any, t signedTarget, scope []string, scoped bool) error {
	name, _ := params["name"].(string)
	switch {
	case def.Builtin && def.Target == targetContainer:
		if t.Kind != targetContainer || t.Name == "" || t.Name != name {
			return fmt.Errorf("the target is not the container %q the action names", name)
		}
	case def.Builtin && def.Target == targetService:
		unit, err := normalizeUnit(name)
		if err != nil {
			return err
		}
		if t.Kind != targetService || t.Name == "" {
			return fmt.Errorf("the target is not the service %q the action names", name)
		}
		if tu, err := normalizeUnit(t.Name); err != nil || tu != unit {
			return fmt.Errorf("the target is not the service %q the action names", name)
		}
	case def.Builtin && (def.Target == targetDeployment || def.Target == targetPod):
		ns, pns := t.Namespace, ""
		if ns == "" {
			ns = "default"
		}
		if v, ok := params["namespace"].(string); ok && v != "" {
			pns = v
		} else {
			pns = "default"
		}
		if t.Kind != def.Target || t.Name == "" || t.Name != name || ns != pns {
			return fmt.Errorf("the target is not the %s %s/%s the action names", def.Target, pns, name)
		}
	case def.Target == targetServer:
		if t.Kind != targetServer {
			return fmt.Errorf("%s acts on the server, not a %s", def.ID, t.Kind)
		}
	case strings.HasPrefix(def.Target, "container:"):
		if want := strings.TrimPrefix(def.Target, "container:"); t.Kind != targetContainer || t.Name != want {
			return fmt.Errorf("%s acts on the container %q only", def.ID, want)
		}
	default:
		return fmt.Errorf("%s has an unknown target kind", def.ID)
	}
	if scoped && !targetInScope(scope, t) {
		return fmt.Errorf("%s is not in this server's actions-targets list (%s)", targetString(t), ActionsTargetsFile)
	}
	return nil
}

// allowedParams are the parameter names each action takes. Anything else is refused.
func allowedParams(def actionDef) map[string]bool {
	if !def.Builtin {
		// Custom actions take their declared params; one bound to a container is told its name.
		out := map[string]bool{}
		for _, p := range def.Params {
			out[p.Name] = true
		}
		if strings.HasPrefix(def.Target, "container:") {
			out["name"] = true
		}
		return out
	}
	switch def.ID {
	case "restart-container", "stop-container":
		return map[string]bool{"name": true, "grace": true}
	case "start-container", "kill-container", "restart-service", "stop-service", "start-service":
		return map[string]bool{"name": true}
	case "restart-deployment", "delete-pod", "scale-to-zero":
		return map[string]bool{"name": true, "namespace": true}
	case "block-ips":
		return map[string]bool{"ips": true, "hours": true}
	case "unblock-ips":
		return map[string]bool{"ips": true}
	}
	return map[string]bool{}
}

func checkParamNames(def actionDef, params map[string]any) error {
	allowed := allowedParams(def)
	var unknown []string
	for k := range params {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	for i, k := range unknown {
		if len(k) > 40 {
			unknown[i] = k[:40] + "…"
		}
	}
	return fmt.Errorf("%s doesn't take %s", def.ID, strings.Join(unknown, ", "))
}

var approvalRank = map[string]int{"none": 0, "admins": 1, "second-person": 2}

func isAdminRole(p *signedPerson) bool { return p != nil && (p.Role == "owner" || p.Role == "admin") }

// approvalFloor is the least approval this agent accepts for an action. A custom action's own
// `approval` always holds. A built-in's second-person default can be lowered to admins in the
// workspace's settings (never below), so that is its floor.
func approvalFloor(def actionDef) string {
	if def.Builtin && def.Approval == "second-person" {
		return "admins"
	}
	if _, ok := approvalRank[def.Approval]; !ok {
		return "admins"
	}
	return def.Approval
}

// checkApproval re-checks the approval rule on the agent's side.
func checkApproval(def actionDef, s signedRun) error {
	level, ok := approvalRank[s.Approval]
	if !ok {
		return fmt.Errorf("the request has an unknown approval level %q", s.Approval)
	}
	floor := approvalFloor(def)
	if level < approvalRank[floor] {
		return fmt.Errorf("this server needs %s approval for %s; the request had %s", floor, def.ID, s.Approval)
	}
	if s.ApprovedBy != nil && s.RequestedBy != nil && s.ApprovedBy.ID == s.RequestedBy.ID {
		return fmt.Errorf("the person who asked can't approve their own request")
	}
	// Zharp AI asking on its own (the workspace's "Let Zharp run them"): never without a person.
	if s.RequestedBy != nil && s.RequestedBy.Role == "ai" {
		if s.Approval == "none" || s.ApprovedBy == nil || s.ApprovedBy.ID <= 0 || !isAdminRole(s.ApprovedBy) {
			return fmt.Errorf("Zharp AI asked for %s, and only an Owner or Admin's approval lets it run", def.ID)
		}
	}
	switch s.Approval {
	case "admins":
		if !isAdminRole(s.RequestedBy) && !(s.ApprovedBy != nil && isAdminRole(s.ApprovedBy)) {
			return fmt.Errorf("%s needs an Owner or Admin", def.ID)
		}
	case "second-person":
		if s.ApprovedBy == nil || s.ApprovedBy.ID <= 0 {
			return fmt.Errorf("%s needs a second person's approval, and the request has none", def.ID)
		}
		if s.RequestedBy == nil {
			return fmt.Errorf("%s needs a second person's approval, and the request doesn't say who asked", def.ID)
		}
		if !isAdminRole(s.ApprovedBy) {
			return fmt.Errorf("%s must be approved by an Owner or Admin", def.ID)
		}
	}
	return nil
}
