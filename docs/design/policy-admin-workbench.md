# Read-only policy workbench

The workbench shows the policies published for a workload and its bound Sandboxes, simulates HTTP requests against that snapshot, and displays current policy specs, controller conditions and JSON Schemas. The interface opens in English. The language selector offers English and 简体中文 and remembers the selection in the browser.

## Deploy the shared workbench

Use an agentiod image built from this revision or a release that includes `agentiod admin`. The chart runs this subcommand in the dedicated `agentio-admin` Deployment with its own ServiceAccount. This process serves the workbench while the control-plane Pods run `agentiod` and publish policy snapshots. The username is `admin`.

For an existing Helm release named `agentio` in `agentio-system`, enable the workbench and read the generated password.

```sh
helm upgrade agentio ./manifests/charts/agentio -n agentio-system --reuse-values \
  --set admin.enabled=true
kubectl -n agentio-system get secret agentio-admin-password -o jsonpath='{.data.password}' | base64 --decode
kubectl -n agentio-system rollout status deployment/agentio-admin
kubectl -n agentio-system port-forward service/agentio-admin 8080:8080
```

Open `http://localhost:8080` and sign in. The Service is a ClusterIP. For shared browser access, terminate HTTPS at your ingress and forward the original scheme with `X-Forwarded-Proto: https`.

Helm generates `<release-name>-admin-password` on first use. Upgrades and re-enabling the workbench reuse the live password. Helm retains the Secret on uninstall. The rendered Secret, including its password, is part of the Helm release history.

To manage the password separately, create a Secret in the workbench namespace with a `password` key and set `admin.passwordSecret` to its name. Helm then stores only the reference. Use this option for repeated offline `helm template` runs, which generate a fresh password on each render.

The Pod mounts the password directory read-only. One trailing line ending in the file is optional. Login creates an eight-hour, HTTP-only session. Signing out revokes that browser's session. Updating the password in the Secret invalidates earlier sessions once kubelet projects the new value. Sessions are kept in memory in the single replica and expire on Pod restart. [Kubernetes Secret volumes](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod)

The dedicated ServiceAccount can list Pod and namespace metadata, get and list Sandboxes and shared policy CRDs across namespaces and read their OpenAPI v3 schemas. Kubernetes reads use this account. The workbench contacts the agentiod monitoring Service using a separate projected token with the audience configured by `agentiod.tokenAudience`. Sandbox discovery requires `sandbox.enabled=true` and the Kruise Sandbox CRD. Diagnostics require `agentiod.enableDebugOnHTTP=true`.

## Inspect policies and traffic

1. In **Policy diagnosis**, search for a namespace and Pod. The workbench reads the workload's shared policy references and bound Sandboxes from the same xDS publication. A plain Pod can be inspected with Sandbox mode disabled. A single bound Sandbox is preselected. With several bindings, the initial scope is **Workload only**. Select a Sandbox to include its inline rules after the shared HTTP profiles. **Find a Sandbox** also locates a host by Sandbox name or shows the publication state of an unbound Sandbox.
2. Enter the method, URL and optional headers to simulate an HTTP request after TLS termination. The trace shows matched, skipped and conditional actions. The admin Pod prepares the production request matcher once when an inspection opens. Changing request inputs reuses that publication. **Refresh** reads the latest publication. The simulator sends no traffic to the destination or external callout providers.
3. Select a trace step to see its published rule. Switch to the current source to compare it by rule name. **Policies** shows the stored spec and reconciled conditions for TrafficPolicy, SecurityProfile and their global variants. **JSON Schema** loads the installed resource's spec schema. **AgentioConfig** shows the sources observed by the selected control-plane replica. Configuration previews open in YAML. Use the format selector to view the same data as JSON.

## Preview a policy draft

Open **Policy preview** to paste a single policy manifest, or use **Copy to preview** in the policy browser. Click **Analyze impact** to validate the YAML against the installed CRD spec schema and Agentio’s static policy rules. Selecting a validation issue highlights its source line. External resource references are outside the static check.

The preview uses the draft’s kind, namespace and name to look up the existing policy. A new identity shows matching Pods. For an existing identity, the preview compares the stored selector and draft selector against the same Pod metadata list and reports added, removed and retained Pods. Coverage is a label-based estimate at analysis time. Drafts stay in the browser and the analysis request; the workbench only reads Kubernetes.

The report workload example includes sample manifests and a script that checks ten HTTP traces and three draft previews. [Run the workbench examples](../../manifests/examples/policy-workbench/README.md)

## Run locally

```sh
go run ./cmd/agentioctl admin --context my-cluster --namespace demo
```

The local command opens a loopback UI and reads Kubernetes using the selected kubeconfig. Use `--open=false` to print the URL or `--port=0` for a free port. The command opens a port-forward to a ready agentiod Pod in `agentio-system` for diagnostics. Use `--system-namespace` for another installation or `--agentiod-url` for an existing loopback forward. Ctrl+C stops the command.

### Query an open inspection

The workbench API returns the reporting replica, publication version and an opaque inspection ID. The admin backend retains its 32 most recently used inspections in memory. After eviction or a Pod restart, open the inspection again. A simulation with an unavailable ID returns HTTP 410.

With the local workbench running on port 18765, open a Pod and simulate any number of requests with its ID. For the shared Pod, use an authenticated workbench session.

```sh
endpoint='http://127.0.0.1:18765/api/diagnosis?namespace=demo&name=checkout-worker&target=workload'
inspection_id=$(curl -fsS "$endpoint" | jq -r .data.inspectionID)
jq -n --arg id "$inspection_id" \
  '{inspectionID: $id, method: "POST", url: "https://api.example.com/upload"}' | \
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$endpoint"
```

For a Pod inspection, the GET response includes the bound Sandbox identities in `data.sandboxes`. Omit `sandboxUID` in the POST body for workload-only evaluation or send one of those UIDs to include its inline rules. Both scopes use the same inspection ID. Omitting `target=workload` on the GET and POST preserves direct Sandbox inspection by name.

The admin backend fetches the scoped publication from the agentiod monitoring endpoint `GET /debug/sandboxz/snapshot`. This internal response contains the original xDS resources needed for matching. Remote requests require the workbench ServiceAccount in the control-plane namespace. The local CLI uses the trusted loopback port-forward. The workbench sends a redacted publication report to the browser and returns the trace and its publication identifiers for each simulation. Use the same agentiod image version for both Deployments.

## Extending the workbench

Register additional policy kinds in `pkg/admin/schema.go`. The policy browser uses the resource registry and the installed CRD schema. Add translations under `pkg/admin/ui/locales` and register the language in `common.js`. Resource names, field paths, and error messages from the cluster retain their original spelling.
