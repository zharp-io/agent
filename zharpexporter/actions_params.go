package zharpexporter

// Parameter validation and argv building for actions. Nothing here runs anything: every action
// becomes an argv (never a shell string) from an id the agent knows and parameters checked
// against the patterns in the spec.

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	containerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	// Kubernetes object names (DNS-1123 subdomain) and namespaces (DNS-1123 label).
	k8sNameRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	k8sNamespaceRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

const (
	maxGrace   = 600
	maxBlockIP = 256
	// DefaultBlockHours is how long a block lasts when the run doesn't say; MaxBlockHours is 30 days.
	// 0 means until someone removes it.
	DefaultBlockHours = 24
	MaxBlockHours     = 720
)

// actionParams are the validated parameters of one run.
type actionParams struct {
	Name      string
	Namespace string
	Grace     int
	HasGrace  bool
	IPs       []string
	// BlockHours is how long block-ips keeps the addresses (0 = until removed).
	BlockHours int
	// Custom are a custom action's declared params, checked and as text, ready to fill in.
	Custom map[string]string
}

// paramDef is one declared param of a custom action (actions.yaml `params:`).
type paramDef struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // enum | string | int
	Label   string   `json:"label,omitempty"`
	Values  []string `json:"values,omitempty"`
	Min     *int     `json:"min,omitempty"`
	Max     *int     `json:"max,omitempty"`
	Pattern string   `json:"pattern,omitempty"`

	re *regexp.Regexp
}

const (
	maxParams      = 10
	maxEnumValues  = 50
	maxParamValue  = 256
	defaultPattern = `[A-Za-z0-9_.:@][A-Za-z0-9_.:@/+=,-]{0,127}`
)

var (
	paramNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	placeholderRe = regexp.MustCompile(`\{([a-z][a-z0-9_]{0,31})\}`)
	defaultParamRe = regexp.MustCompile(`^(?:` + defaultPattern + `)$`)
)

// parseParamDecls reads `params:` in the order written:
//
//	params:
//	  instance: { type: enum, values: ["1", "2", "3"] }
//	  queue:    { type: string, pattern: "[a-z]+" }      # whole value must match
//	  count:    { type: int, min: 1, max: 10 }
//
// Missing is no params.
func parseParamDecls(n yaml.Node) ([]paramDef, error) {
	if n.Kind == 0 || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("params must be a map of name: { type: ... }")
	}
	if len(n.Content)/2 > maxParams {
		return nil, fmt.Errorf("at most %d params", maxParams)
	}
	var out []paramDef
	for i := 0; i+1 < len(n.Content); i += 2 {
		name := n.Content[i].Value
		if !paramNameRe.MatchString(name) {
			return nil, fmt.Errorf("param name %q must match ^[a-z][a-z0-9_]{0,31}$", name)
		}
		if name == "name" {
			return nil, errors.New("param name \"name\" is taken (it is the container's name)")
		}
		var y struct {
			Type    string   `yaml:"type"`
			Label   string   `yaml:"label"`
			Values  []string `yaml:"values"`
			Min     *int     `yaml:"min"`
			Max     *int     `yaml:"max"`
			Pattern string   `yaml:"pattern"`
		}
		if err := n.Content[i+1].Decode(&y); err != nil {
			return nil, fmt.Errorf("param %s: %v", name, err)
		}
		p := paramDef{Name: name, Type: strings.TrimSpace(y.Type), Label: strings.TrimSpace(y.Label)}
		if len(p.Label) > 60 {
			return nil, fmt.Errorf("param %s: label is longer than 60 characters", name)
		}
		switch p.Type {
		case "enum":
			if len(y.Values) == 0 || len(y.Values) > maxEnumValues {
				return nil, fmt.Errorf("param %s: an enum needs 1 to %d values", name, maxEnumValues)
			}
			seen := map[string]bool{}
			for _, v := range y.Values {
				if v == "" || len(v) > maxParamValue || strings.ContainsAny(v, "\x00\n\r") {
					return nil, fmt.Errorf("param %s: enum value %q is empty, too long or has a line break", name, v)
				}
				if seen[v] {
					return nil, fmt.Errorf("param %s: enum value %q is listed twice", name, v)
				}
				seen[v] = true
			}
			p.Values = y.Values
		case "string":
			p.Pattern = strings.TrimSpace(y.Pattern)
			if p.Pattern == "" {
				p.re = defaultParamRe
			} else {
				re, err := regexp.Compile(`^(?:` + p.Pattern + `)$`)
				if err != nil {
					return nil, fmt.Errorf("param %s: pattern is not a valid regular expression", name)
				}
				p.re = re
			}
		case "int":
			if y.Min != nil && y.Max != nil && *y.Min > *y.Max {
				return nil, fmt.Errorf("param %s: min is above max", name)
			}
			p.Min, p.Max = y.Min, y.Max
		default:
			return nil, fmt.Errorf("param %s: type must be enum, string or int, not %q", name, y.Type)
		}
		out = append(out, p)
	}
	return out, nil
}

// checkValue validates one value against its declaration and returns it as text. A string
// value never starts with "-", so it can't be read as an option by the program it is given to.
func (p paramDef) checkValue(v any) (string, error) {
	switch p.Type {
	case "enum":
		s, ok := v.(string)
		if !ok {
			if f, isNum := v.(float64); isNum && f == math.Trunc(f) {
				s, ok = strconv.FormatInt(int64(f), 10), true
			}
		}
		if ok {
			for _, x := range p.Values {
				if s == x {
					return s, nil
				}
			}
		}
		return "", fmt.Errorf("%s must be one of %s", p.Name, strings.Join(p.Values, ", "))
	case "int":
		n, err := paramInt(map[string]any{p.Name: v}, p.Name)
		if err != nil {
			return "", err
		}
		if p.Min != nil && n < *p.Min {
			return "", fmt.Errorf("%s must be at least %d", p.Name, *p.Min)
		}
		if p.Max != nil && n > *p.Max {
			return "", fmt.Errorf("%s must be at most %d", p.Name, *p.Max)
		}
		return strconv.Itoa(n), nil
	case "string":
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("%s must be text", p.Name)
		}
		if s == "" || len(s) > maxParamValue || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "\x00\n\r") {
			return "", fmt.Errorf("%s is empty, too long, starts with - or has a line break", p.Name)
		}
		re := p.re
		if re == nil {
			re = defaultParamRe
			if p.Pattern != "" {
				var err error
				if re, err = regexp.Compile(`^(?:` + p.Pattern + `)$`); err != nil {
					return "", fmt.Errorf("%s has an invalid pattern", p.Name)
				}
			}
		}
		if !re.MatchString(s) {
			return "", fmt.Errorf("%s %q doesn't match the pattern this server allows", p.Name, s)
		}
		return s, nil
	}
	return "", fmt.Errorf("%s has an unknown type", p.Name)
}

// validateCustomParams checks a custom action's params: every declared one present and valid.
// (Unknown names were refused before, by checkParamNames.)
func validateCustomParams(def actionDef, p map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for _, d := range def.Params {
		v, ok := p[d.Name]
		if !ok || v == nil {
			return nil, fmt.Errorf("%s is missing", d.Name)
		}
		s, err := d.checkValue(v)
		if err != nil {
			return nil, err
		}
		out[d.Name] = s
	}
	return out, nil
}

// fillArgv puts checked values into whole {param} placeholders. Each argument stays one
// argument whatever the value holds: nothing is split or interpreted.
func fillArgv(argv []string, values map[string]string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = placeholderRe.ReplaceAllStringFunc(a, func(m string) string {
			return values[m[1:len(m)-1]]
		})
	}
	return out
}

// rootRunArgs are a custom action's values as name=value arguments for the root helper, sorted.
func rootRunArgs(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+values[k])
	}
	return out
}

// validateParams checks the parameters an action takes. Keys an action doesn't use are ignored:
// nothing but the placeholders the agent defines ever reaches a command.
func validateParams(def actionDef, p map[string]any) (actionParams, error) {
	var out actionParams
	if !def.Builtin {
		values, err := validateCustomParams(def, p)
		if err != nil {
			return out, err
		}
		out.Custom = values
		return out, nil
	}
	switch def.Target {
	case targetService:
		name, err := paramString(p, "name")
		if err != nil {
			return out, err
		}
		unit, err := normalizeUnit(name)
		if err != nil {
			return out, err
		}
		out.Name = unit
	case targetContainer:
		name, err := paramString(p, "name")
		if err != nil {
			return out, err
		}
		if !containerNameRe.MatchString(name) {
			return out, fmt.Errorf("container name %q is not valid", name)
		}
		out.Name = name
		if def.ID == "restart-container" || def.ID == "stop-container" {
			if _, ok := p["grace"]; ok && p["grace"] != nil {
				g, err := paramInt(p, "grace")
				if err != nil {
					return out, err
				}
				if g < 0 || g > maxGrace {
					return out, fmt.Errorf("grace must be 0 to %d seconds, not %d", maxGrace, g)
				}
				out.Grace, out.HasGrace = g, true
			}
		}
	case targetDeployment, targetPod:
		name, err := paramString(p, "name")
		if err != nil {
			return out, err
		}
		if len(name) > 253 || !k8sNameRe.MatchString(name) {
			return out, fmt.Errorf("name %q is not a valid Kubernetes name", name)
		}
		out.Name = name
		out.Namespace = "default"
		if v, ok := p["namespace"]; ok && v != nil && v != "" {
			ns, err := paramString(p, "namespace")
			if err != nil {
				return out, err
			}
			if !k8sNamespaceRe.MatchString(ns) {
				return out, fmt.Errorf("namespace %q is not a valid Kubernetes namespace", ns)
			}
			out.Namespace = ns
		}
	case targetServer:
		if def.ID == "block-ips" || def.ID == "unblock-ips" {
			ips, err := ValidateBlockIPs(paramList(p["ips"]))
			if err != nil {
				return out, err
			}
			out.IPs = ips
		}
		if def.ID == "block-ips" {
			out.BlockHours = DefaultBlockHours
			if v, ok := p["hours"]; ok && v != nil && v != "" {
				h, err := paramInt(p, "hours")
				if err != nil {
					return out, err
				}
				if h < 0 || h > MaxBlockHours {
					return out, fmt.Errorf("hours must be 0 (until removed) to %d, not %d", MaxBlockHours, h)
				}
				out.BlockHours = h
			}
		}
	}
	return out, nil
}

func paramString(p map[string]any, key string) (string, error) {
	v, ok := p[key]
	if !ok || v == nil {
		return "", fmt.Errorf("%s is missing", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be text", key)
	}
	return s, nil
}

// paramInt reads a whole number, sent as a JSON number or as digits.
func paramInt(p map[string]any, key string) (int, error) {
	switch v := p[key].(type) {
	case float64:
		if v != math.Trunc(v) || math.IsInf(v, 0) || math.Abs(v) > 1e9 {
			return 0, fmt.Errorf("%s must be a whole number", key)
		}
		return int(v), nil
	case int:
		return v, nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("%s must be a whole number", key)
		}
		return n, nil
	}
	return 0, fmt.Errorf("%s must be a whole number", key)
}

// paramList reads a list of strings, sent as a JSON array or as one comma/space separated text.
func paramList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return []string{fmt.Sprint(x)} // fails validation below
			}
			out = append(out, s)
		}
		return out
	case []string:
		return t
	case string:
		return strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	}
	return nil
}

// ValidateBlockIPs parses addresses and CIDR ranges with net.ParseIP / net.ParseCIDR and
// returns them in canonical form. Ranges wider than a /8 (IPv4) or /32 (IPv6) are refused:
// blocking that much is isolating the server, which is its own action.
func ValidateBlockIPs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("ips is missing")
	}
	if len(in) > maxBlockIP {
		return nil, fmt.Errorf("at most %d addresses at a time", maxBlockIP)
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if ip := net.ParseIP(s); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			if ip.IsUnspecified() || ip.IsLoopback() {
				return nil, fmt.Errorf("%s can't be blocked", s)
			}
			out = append(out, ip.String())
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or range", s)
		}
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < 8) || (bits == 128 && ones < 32) {
			return nil, fmt.Errorf("%s is too wide to block", s)
		}
		out = append(out, n.String())
	}
	return out, nil
}

// SplitIPFamilies separates validated addresses into IPv4 and IPv6 (nft sets hold one family).
func SplitIPFamilies(ips []string) (v4, v6 []string) {
	for _, s := range ips {
		host := s
		if i := strings.IndexByte(s, '/'); i >= 0 {
			host = s[:i]
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	return v4, v6
}

// buildArgv is the exact argv an exec'd action runs as: custom actions, systemd services and the
// firewall. Containers and Kubernetes don't exec anything (they go through their APIs). Root
// and other-user actions go through `sudo -n` and this binary's own root helper
// (`zharp-collector actions root-block|root-run|root-service`), which validates again as root;
// the fixed nft commands go as they are. Only those commands are in the sudoers file
// `actions enable` writes.
func buildArgv(def actionDef, p actionParams, self, nft string) ([]string, error) {
	if onWindows {
		return buildWindowsArgv(def, p)
	}
	if onMac {
		return buildMacArgv(def, p)
	}
	if !def.Builtin {
		if len(def.argv) == 0 {
			return nil, errors.New("no command")
		}
		if def.RunAs != AgentRunAs {
			// root, zharp-actions or another account: the helper reads the root-owned file again,
			// checks the values again and switches user itself.
			return append([]string{"sudo", "-n", self, "actions", "root-run", def.ID}, rootRunArgs(p.Custom)...), nil
		}
		return fillArgv(def.argv, p.Custom), nil
	}
	switch def.ID {
	case "restart-service", "stop-service", "start-service":
		return []string{"sudo", "-n", self, "actions", "root-service", strings.TrimSuffix(def.ID, "-service"), p.Name}, nil
	case "block-ips":
		return append([]string{"sudo", "-n", self, "actions", "root-block", "--hours=" + strconv.Itoa(p.BlockHours)}, p.IPs...), nil
	case "unblock-ips":
		return append([]string{"sudo", "-n", self, "actions", "root-block", "--remove"}, p.IPs...), nil
	case "isolate-server":
		return []string{"sudo", "-n", nft, "-f", IsolateFile}, nil
	case "release-isolation":
		return []string{"sudo", "-n", nft, "delete", "table", "inet", IsolateTable}, nil
	case "reboot-server":
		return []string{"sudo", "-n", self, "actions", "root-reboot"}, nil
	}
	return nil, fmt.Errorf("no command for %q", def.ID)
}

// buildMacArgv is the argv of the macOS actions that run a program: custom actions (the runner
// runs them as their run_as user itself, runArgvAs) and reboot-server. The agent is root, so
// nothing goes through sudo. Services go through launchctl (actions_launchd.go) and Block IPs
// through pfctl (actions_pf.go).
func buildMacArgv(def actionDef, p actionParams) ([]string, error) {
	if !def.Builtin {
		if len(def.argv) == 0 {
			return nil, errors.New("no command")
		}
		return fillArgv(def.argv, p.Custom), nil
	}
	if def.ID == "reboot-server" {
		// shutdown's smallest delay is a minute; the result reaches Zharp well before.
		return []string{"/sbin/shutdown", "-r", "+1", "Reboot asked for from Zharp"}, nil
	}
	return nil, fmt.Errorf("no command for %q on macOS", def.ID)
}

// NftPath is where nft lives. sudoers needs the full path, and the runner uses the same one.
func NftPath() string {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	return "/usr/sbin/nft"
}

// SelfPath is this binary's real path, for the root helper in sudoers.
func SelfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "/usr/local/bin/zharp-collector"
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
