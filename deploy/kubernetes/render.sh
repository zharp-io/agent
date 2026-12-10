#!/bin/sh
# Regenerates the plain manifests from the Helm chart, so they and the chart stay the same:
# zharp-agent.yaml, and actions/zharp-agent.yaml with actions from Zharp on (actions.enabled=true).
# Run from the repository root after changing deploy/helm/zharp-agent.
set -eu
render() {
  out=$1; shift
  {
    echo "# Generated from deploy/helm/zharp-agent by deploy/kubernetes/render.sh — don't edit by hand."
    echo "# The API key comes from a Secret you create first:"
    echo "#   kubectl create namespace zharp-system"
    echo "#   kubectl -n zharp-system create secret generic zharp-agent --from-literal=api-key=YOUR_API_KEY"
    helm template zharp-agent deploy/helm/zharp-agent --namespace zharp-system \
      --set existingSecret=zharp-agent "$@"
  } > "$out"
  echo "wrote $out"
}
render deploy/kubernetes/zharp-agent.yaml "$@"
render deploy/kubernetes/actions/zharp-agent.yaml --set actions.enabled=true "$@"
