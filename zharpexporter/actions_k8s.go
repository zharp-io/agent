package zharpexporter

// Kubernetes actions through the Kubernetes API (no kubectl, no client-go): plain HTTPS with the
// credentials of the in-cluster service account, or of the agent user's kubeconfig.
//
//   restart-deployment  PATCH the deployment's pod template annotation
//                       kubectl.kubernetes.io/restartedAt (what `kubectl rollout restart` does:
//                       pods are replaced one by one, each gets SIGTERM and its grace period)
//   delete-pod          DELETE the pod (its controller starts a fresh one; the pod's own grace
//                       period applies)
//   scale-to-zero       PATCH the deployment's scale subresource to 0 replicas
//
// Credentials: in-cluster (KUBERNETES_SERVICE_HOST and the service account token) first, else
// $KUBECONFIG (first file) or ~/.kube/config: its current context's cluster (server, CA or
// insecure-skip-tls-verify, tls-server-name) and user (token, tokenFile, client certificate and
// key, basic auth, or an exec credential plugin, run without a shell the way kubectl runs it).

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	inClusterTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// k8sAPI is one cluster's API with credentials.
type k8sAPI struct {
	base string
	hc   *http.Client
	// token gives the bearer token for each request ("" for none: client certificates).
	token func(ctx context.Context) (string, error)
	basic [2]string
}

// k8sLoader finds credentials on first use; tests replace it.
type k8sLoader func() (*k8sAPI, error)

func loadK8s() (*k8sAPI, error) {
	if host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"); host != "" && port != "" {
		if _, err := os.Stat(inClusterTokenFile); err == nil {
			return inClusterK8s(host, port)
		}
	}
	path := ""
	if kc := os.Getenv("KUBECONFIG"); kc != "" {
		path = filepath.SplitList(kc)[0]
	} else if home, err := os.UserHomeDir(); err == nil {
		path = filepath.Join(home, ".kube", "config")
	}
	if path == "" {
		return nil, errors.New("no Kubernetes credentials: not in a cluster, and no kubeconfig for the agent's user")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no Kubernetes credentials: can't read %s (%v)", path, err)
	}
	return k8sFromKubeconfig(data, filepath.Dir(path))
}

func inClusterK8s(host, port string) (*k8sAPI, error) {
	ca, err := os.ReadFile(inClusterCAFile)
	if err != nil {
		return nil, fmt.Errorf("in-cluster CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("in-cluster CA is not a PEM certificate")
	}
	hostPort := host + ":" + port
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]:" + port
	}
	return &k8sAPI{
		base: "https://" + hostPort,
		hc:   &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		// Re-read each time: projected tokens rotate.
		token: func(context.Context) (string, error) {
			b, err := os.ReadFile(inClusterTokenFile)
			return strings.TrimSpace(string(b)), err
		},
	}, nil
}

type kubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Contexts       []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Clusters []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server        string `yaml:"server"`
			CAData        string `yaml:"certificate-authority-data"`
			CA            string `yaml:"certificate-authority"`
			Insecure      bool   `yaml:"insecure-skip-tls-verify"`
			TLSServerName string `yaml:"tls-server-name"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token          string          `yaml:"token"`
			TokenFile      string          `yaml:"tokenFile"`
			ClientCertData string          `yaml:"client-certificate-data"`
			ClientCert     string          `yaml:"client-certificate"`
			ClientKeyData  string          `yaml:"client-key-data"`
			ClientKey      string          `yaml:"client-key"`
			Username       string          `yaml:"username"`
			Password       string          `yaml:"password"`
			Exec           *kubeExecConfig `yaml:"exec"`
			AuthProvider   any             `yaml:"auth-provider"`
		} `yaml:"user"`
	} `yaml:"users"`
}

type kubeExecConfig struct {
	APIVersion string   `yaml:"apiVersion"`
	Command    string   `yaml:"command"`
	Args       []string `yaml:"args"`
	Env        []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
}

// k8sFromKubeconfig builds a client from a kubeconfig's current context. dir resolves relative
// file paths, as kubectl does.
func k8sFromKubeconfig(data []byte, dir string) (*k8sAPI, error) {
	var kc kubeconfig
	if err := yaml.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig: %v", err)
	}
	ctxName := kc.CurrentContext
	if ctxName == "" && len(kc.Contexts) == 1 {
		ctxName = kc.Contexts[0].Name
	}
	var clusterName, userName string
	found := false
	for _, c := range kc.Contexts {
		if c.Name == ctxName {
			clusterName, userName, found = c.Context.Cluster, c.Context.User, true
		}
	}
	if !found {
		return nil, errors.New("kubeconfig has no current context")
	}
	abs := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	api := &k8sAPI{}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	clusterFound := false
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		clusterFound = true
		api.base = strings.TrimRight(c.Cluster.Server, "/")
		tlsCfg.ServerName = c.Cluster.TLSServerName
		var ca []byte
		switch {
		case c.Cluster.CAData != "":
			b, err := base64.StdEncoding.DecodeString(c.Cluster.CAData)
			if err != nil {
				return nil, errors.New("kubeconfig: certificate-authority-data is not base64")
			}
			ca = b
		case c.Cluster.CA != "":
			b, err := os.ReadFile(abs(c.Cluster.CA))
			if err != nil {
				return nil, fmt.Errorf("kubeconfig: certificate-authority: %v", err)
			}
			ca = b
		}
		if len(ca) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(ca) {
				return nil, errors.New("kubeconfig: the cluster's CA is not a PEM certificate")
			}
			tlsCfg.RootCAs = pool
		}
		tlsCfg.InsecureSkipVerify = c.Cluster.Insecure //nolint:gosec // as the kubeconfig says, like kubectl
	}
	if !clusterFound || api.base == "" {
		return nil, fmt.Errorf("kubeconfig: no cluster %q with a server", clusterName)
	}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		usr := u.User
		certPEM, keyPEM := []byte(nil), []byte(nil)
		if usr.ClientCertData != "" {
			certPEM, _ = base64.StdEncoding.DecodeString(usr.ClientCertData)
		} else if usr.ClientCert != "" {
			certPEM, _ = os.ReadFile(abs(usr.ClientCert))
		}
		if usr.ClientKeyData != "" {
			keyPEM, _ = base64.StdEncoding.DecodeString(usr.ClientKeyData)
		} else if usr.ClientKey != "" {
			keyPEM, _ = os.ReadFile(abs(usr.ClientKey))
		}
		if len(certPEM) > 0 && len(keyPEM) > 0 {
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, errors.New("kubeconfig: the client certificate and key don't load")
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		switch {
		case usr.Token != "":
			tok := usr.Token
			api.token = func(context.Context) (string, error) { return tok, nil }
		case usr.TokenFile != "":
			file := abs(usr.TokenFile)
			api.token = func(context.Context) (string, error) {
				b, err := os.ReadFile(file)
				return strings.TrimSpace(string(b)), err
			}
		case usr.Exec != nil:
			api.token = execCredential(*usr.Exec)
		case usr.AuthProvider != nil:
			return nil, errors.New("kubeconfig: auth-provider is not supported; use an exec credential plugin or a token")
		case usr.Username != "":
			api.basic = [2]string{usr.Username, usr.Password}
		}
	}
	api.hc = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	return api, nil
}

// execCredential runs a kubeconfig's exec plugin (aws, gke-gcloud-auth-plugin, kubelogin...)
// directly, without a shell, and caches its token until it expires.
func execCredential(cfg kubeExecConfig) func(ctx context.Context) (string, error) {
	var mu sync.Mutex
	var token string
	var expires time.Time
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if token != "" && (expires.IsZero() || time.Now().Add(30*time.Second).Before(expires)) {
			return token, nil
		}
		if cfg.Command == "" {
			return "", errors.New("kubeconfig: exec has no command")
		}
		ectx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ectx, cfg.Command, cfg.Args...)
		cmd.Env = os.Environ()
		for _, e := range cfg.Env {
			cmd.Env = append(cmd.Env, e.Name+"="+e.Value)
		}
		apiVersion := cfg.APIVersion
		if apiVersion == "" {
			apiVersion = "client.authentication.k8s.io/v1beta1"
		}
		cmd.Env = append(cmd.Env, `KUBERNETES_EXEC_INFO={"apiVersion":"`+apiVersion+`","kind":"ExecCredential","spec":{"interactive":false}}`)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("kubeconfig exec plugin %s failed: %s", filepath.Base(cfg.Command), lastOutputLine(stderr.String()+" "+err.Error()))
		}
		var cred struct {
			Status struct {
				Token               string `json:"token"`
				ExpirationTimestamp string `json:"expirationTimestamp"`
			} `json:"status"`
		}
		if json.Unmarshal(out, &cred) != nil || cred.Status.Token == "" {
			return "", fmt.Errorf("kubeconfig exec plugin %s gave no token (client certificates from plugins are not supported)", filepath.Base(cfg.Command))
		}
		token = cred.Status.Token
		expires = time.Time{}
		if t, err := time.Parse(time.RFC3339, cred.Status.ExpirationTimestamp); err == nil {
			expires = t
		}
		return token, nil
	}
}

func (k *k8sAPI) call(ctx context.Context, method, path, contentType string, body []byte) error {
	_, err := k.do(ctx, method, path, contentType, body)
	return err
}

// do is one request; the answer's body (up to 1 MB) when it succeeded.
func (k *k8sAPI) do(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if k.token != nil {
		tok, err := k.token(ctx)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	} else if k.basic[0] != "" {
		req.SetBasicAuth(k.basic[0], k.basic[1])
	}
	resp, err := k.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("can't reach the Kubernetes API (%v)", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 300 {
		return data, nil
	}
	var st struct {
		Message string `json:"message"`
	}
	msg := resp.Status
	if json.Unmarshal(data, &st) == nil && st.Message != "" {
		msg = st.Message
	}
	return nil, fmt.Errorf("Kubernetes said %d: %s", resp.StatusCode, msg)
}

// k8sOp runs one Kubernetes built-in. Names and namespaces were validated (DNS-1123).
func (k *k8sAPI) k8sOp(ctx context.Context, id, ns, name string, now time.Time) error {
	nsp, np := url.PathEscape(ns), url.PathEscape(name)
	switch id {
	case "restart-deployment":
		patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
			"annotations": map[string]string{"kubectl.kubernetes.io/restartedAt": now.UTC().Format(time.RFC3339)},
		}}}})
		return k.call(ctx, http.MethodPatch, "/apis/apps/v1/namespaces/"+nsp+"/deployments/"+np, "application/strategic-merge-patch+json", patch)
	case "delete-pod":
		return k.call(ctx, http.MethodDelete, "/api/v1/namespaces/"+nsp+"/pods/"+np, "", nil)
	case "scale-to-zero":
		return k.call(ctx, http.MethodPatch, "/apis/apps/v1/namespaces/"+nsp+"/deployments/"+np+"/scale", "application/merge-patch+json", []byte(`{"spec":{"replicas":0}}`))
	}
	return fmt.Errorf("no Kubernetes operation %q", id)
}
