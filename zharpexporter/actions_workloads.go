package zharpexporter

// Kubernetes workloads the Kubernetes built-ins can act on: the cluster's deployments, read
// through the Kubernetes API with the same credentials the actions use, and advertised with the
// actions block (Zharp shows them on the server's Actions tab, each with a ⋯ menu: Restart
// deployment, Scale to 0). Listed in the background once a minute, so the poll never waits on
// the cluster. Only while actions are on, and only where the agent finds Kubernetes credentials.

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"
)

const (
	maxWorkloads    = 300
	workloadsEvery  = time.Minute
	workloadsListTO = 15 * time.Second
)

// workloadInfo is one deployment as advertised.
type workloadInfo struct {
	Kind      string `json:"kind"` // k8s-deployment
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Replicas  int    `json:"replicas"`
	Ready     int    `json:"ready"`
}

// parseDeployments reads GET /apis/apps/v1/deployments: valid names only, sorted, at most maxWorkloads.
func parseDeployments(body []byte) []workloadInfo {
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Replicas *int `json:"replicas"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &list) != nil {
		return nil
	}
	out := []workloadInfo{}
	for _, it := range list.Items {
		n, ns := it.Metadata.Name, it.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		if len(n) > 253 || !k8sNameRe.MatchString(n) || !k8sNameRe.MatchString(ns) {
			continue
		}
		replicas := 1
		if it.Spec.Replicas != nil {
			replicas = *it.Spec.Replicas
		}
		out = append(out, workloadInfo{Kind: targetDeployment, Namespace: ns, Name: n, Replicas: replicas, Ready: it.Status.ReadyReplicas})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > maxWorkloads {
		out = out[:maxWorkloads]
	}
	return out
}

// currentWorkloads is the last list read; a fresh one is asked for in the background when it is
// a minute old. nil until the first list arrives, and on hosts without Kubernetes credentials.
func (a *actionRunner) currentWorkloads(now time.Time) []workloadInfo {
	a.mu.Lock()
	list := a.workloads
	stale := !a.workloadsBusy && (a.workloadsAt.IsZero() || now.Sub(a.workloadsAt) >= workloadsEvery)
	if stale {
		a.workloadsBusy, a.workloadsAt = true, now
	}
	a.mu.Unlock()
	if stale {
		go a.refreshWorkloads()
	}
	return list
}

func (a *actionRunner) refreshWorkloads() {
	defer func() {
		a.mu.Lock()
		a.workloadsBusy = false
		a.mu.Unlock()
	}()
	a.k8sOnce.Do(func() { a.k8s, a.k8sErr = a.k8sLoad() })
	if a.k8sErr != nil || a.k8s == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), workloadsListTO)
	defer cancel()
	body, err := a.k8s.do(ctx, http.MethodGet, "/apis/apps/v1/deployments?limit=500", "", nil)
	if err != nil {
		a.logger.Debug("couldn't list Kubernetes deployments for actions")
		return
	}
	list := parseDeployments(body)
	a.mu.Lock()
	a.workloads = list
	a.mu.Unlock()
}
