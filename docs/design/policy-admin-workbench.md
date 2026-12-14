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

## Browse workloads and Sandboxes

Open **Resources** and choose **Workloads** or **Sandboxes**. Select a namespace, then filter by name, IP, readiness or publication state. Sandbox search also matches the bound Pod name. Select the name column to reverse the sort order. The counters describe the entire namespace and the result count reflects the filters.

**Details** reads the current object and its agentiod publication on demand. Follow a binding in either direction or open **Policy diagnosis** for the Pod alone or the selected Sandbox. A Pod can have no Sandbox. An unbound Sandbox has a publication without a workload binding. A failed publication lookup leaves the Kubernetes data visible and marks missing states as unknown. Inline counts include published HTTP, TCP and SNI rules.

With request logs enabled, **Load sample** counts records and EPE blocks for the exact source Pod across all its Sandboxes. The HTTP 5xx percentage uses only records with a response code. **View request logs** opens the same filtered sample. **System checks** scans the namespace.

The read-only endpoints are `GET /api/resources/workloads?namespace=demo` and `GET /api/resources/sandboxes?namespace=demo`. Append `/{name}` before the query for details. Each list page contains up to 20 entries. On a cache miss, the admin process scans Kubernetes in pages and batches up to 500 names per agentiod summary request. It caches up to eight namespace and resource type combinations for 30 seconds. **Refresh** bypasses this cache. Use the same revision of agentiod and the workbench for batch publication queries.

## Inspect policies and traffic

1. In **Policy diagnosis**, search for a namespace and Pod. The workbench reads the workload's shared policy references and bound Sandboxes from the same xDS publication. A plain Pod can be inspected with Sandbox mode disabled. A single bound Sandbox is preselected. With several bindings, the initial scope is **Workload only**. Select a Sandbox to include its inline rules after the shared HTTP profiles. **Find a Sandbox** also locates a host by Sandbox name or shows the publication state of an unbound Sandbox.
2. Enter a method, URL and optional headers, or choose **Import cURL**. Import reads one HTTP(S) URL, the method (`-X`) and headers (`-H`) without executing the command. It replaces the request fields and clears any destination override. **Trace request** simulates the request after TLS termination. The simulator sends no traffic to the destination or external callout providers.
3. Use **Compare with** to run the same request with or without a bound Sandbox. The workbench shows both outcomes and the first step where the traces differ. The admin Pod builds matching input directly from the method, URL, headers and optional destination. It uses the same HTTP rule matcher as EPE. It validates the published policy with the control-plane checks and compiles matches once per inspection. Filter-specific validation and execution stay in EPE. The trace marks actions that need runtime data as **Runtime**. Changing inputs or scope reuses the same publication. **Refresh** loads a new publication and clears the comparison.
4. Select a trace step and choose **Compare** to inspect the published HTTP rule alongside its current source. The workbench identifies changed fields and marks redacted values as incomparable. For a TCP checkpoint it shows the rules available to the runtime. The HTTP simulation cannot identify which TCP rule will match.

In **Policies**, **List view** groups policies by reconciliation status. Filter by name or status, then use **Count Pods** to estimate coverage for one policy. Select a policy to inspect the stored spec, conditions and installed **JSON Schema**.

In **AgentioConfig**, search the observed configuration or follow a route to its gateway. After refreshing, **Changes** compares the two most recent successful reads in this tab. Check the sync status before interpreting differences.

## System checks

Open **System checks** and choose a namespace. The first visit and each namespace change start a read-only scan. **Run again** refreshes the report. You can inspect configuration, policies, Services and Pods with both observation backends off.

- **Configuration** reads the effective AgentioConfig and control-plane compiler failures from agentiod. It checks sync status, egress rule validation and order, duplicate gateway declarations and external processor settings. No DNS or active connection probes run.
- **Components** checks waiting containers, failed Pods, scheduling and readiness in the installation namespace. It ignores terminating Pods. A missing agentiod Pod is a warning because the control plane can be external. Optional components have no expected replica count.
- **Services** checks gateway Services referenced by GATEWAY rules and external processors with an explicit Kubernetes serviceRef. It looks for a ready, non-terminating EndpointSlice address. ExternalName Services get an existence check only. The chart grants `get` on Services and `list` on EndpointSlices only in the installation namespace. A cross-namespace reference without equivalent permissions produces an incomplete check. The CLI uses the caller's Kubernetes permissions.
- **Policies** checks TrafficPolicy and SecurityProfile in the selected namespace and both global kinds. It reports the first current failure in Accepted, ResolvedRefs and Programmed order. Missing, unknown or stale conditions produce a warning. Programmed indicates readiness for distribution. Use **Open policy** to inspect the current object.
- **Selector and rule analysis** runs alongside policy status. A selector with zero matching non-terminating Pods generates a warning, including during scale-to-zero. Global selectors and empty TrafficPolicy selectors in the system namespace use cluster-wide Pod metadata. Within each rule list, the first unreachable rule is reported when an earlier terminal rule has an identical match or an earlier traffic rule matches everything. Opposing actions get a conflict warning. Arbitrary pattern intersections and cross-policy conflicts are outside this check.
- **Runtime signals** uses the optional metrics backend. It reports disconnected xDS clients, zero observed control-plane connections, stale or unenforced EPE profiles and unavailable inputs. It checks for new NACKs, push failures, processor timeouts, processor stream failures and EPE plugin errors between two recent samples of the same container. A first sample or counter reset establishes a baseline. Gateway timeout and gRPC failure checks depend on [Envoy external processing statistics](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter#statistics). The gateway bootstrap includes these counters. EPE gauges identify affected replicas and counts. They cannot identify the exact installed revision of every policy.

The endpoint is `GET /api/analyze?namespace=demo`. Eight groups run concurrently with an eight-second budget. A failed read keeps previously scanned pages and marks that group incomplete. A disabled or inapplicable source is shown as skipped. Counts cover scanned objects. The runtime row counts evaluated samples separately so the total does not count Pods twice. Search and severity filters apply to the first 20 errors and 20 warnings per group. Evidence is limited to 512 characters per finding.

## Observe traffic and requests

Both data sources are off by default and can be enabled independently. For a shared workbench, include the following values in the Agentio release.

```yaml
admin:
  enabled: true
  metrics:
    backend: direct
    interval: 30s
    retention: 15m
  logs:
    backend: podLogs
    tailLines: 500
    maxPods: 8
    maxBytes: 4194304
```

For a local workbench, use the same options on the command line.

```sh
go run ./cmd/agentioctl admin --system-namespace agentio-system \
  --metrics-backend=direct --metrics-interval=30s --metrics-retention=15m \
  --logs-backend=podLogs --logs-tail-lines=500
```

**Overview** shows ready and discovered Pod counts for agentiod, Gateway, EPE, Admin, CNI and ztunnel. `GET /api/readiness` only reads system Pods. It works independently of metrics and policy scans. Recognition uses chart labels and container names. Custom CNI or ztunnel names can fall outside this check. Select **System checks** to inspect unhealthy Pods.

Direct metrics use running Agentio Gateway, EPE and agentiod Pods in the installation namespace. The shared workbench needs network access to their named monitoring ports. It requests the traffic and external processing statistics from Gateway `/stats/prometheus` with an Envoy name filter and EPE and agentiod `/metrics` directly. The local CLI uses Kubernetes port forwarding to one ready replica per component, so its metrics describe a sample. Set `--epe-name` to the EPE `app.kubernetes.io/name` label when overriding the chart name.

Visible overview tabs share one in-memory history per workbench process. The minimum interval is one second. Retention covers 1–3600 intervals. Closing or hiding the last overview stops polling. A restart clears history. Two consecutive samples are needed for request rates. Missing series, counter resets, long gaps and failed reads do not count as zero traffic. The dashboard shows how many gateways contributed. P99 is an estimate from merged interval histogram buckets and is unavailable without usable buckets or observations.

**Request logs** with `podLogs` reads up to 15 minutes of Gateway and EPE container logs on demand, including at most 512 KiB per Pod and 2000 records in the merged view. Set `tailLines` between 1 and 2000. The chart grants the admin ServiceAccount `get` on `pods/log` in the installation namespace only when this backend is enabled. Kubernetes grants that permission for all Pods in the namespace. The workbench reads only the matched Gateway and EPE containers. Local users need equivalent permission.

The workbench shares a maximum of four concurrent metric and log reads per process. The metrics budget is 12 seconds per collection and 16 MiB per response. Log requests have a 15-second budget. Concurrent readers share a successful log sample for 10 seconds per selection, with up to four selections cached. By default, automatic selection rotates through at most eight Pods, alternating between Gateway and EPE. The total log budget is divided among selected Pods. Adjust `maxPods` (1–32) and `maxBytes` (64 KiB–16 MiB) using Helm or `--logs-max-pods` and `--logs-max-bytes` on the CLI. Use the replica selector to read one specific running Pod. Single-Pod reads cannot correlate across components. The page shows the sample time, decoded bytes, duration and coverage.

Select a response code in **Overview** to filter the log sample by interval and code. Sampling limits, custom log formats and differing timestamp sources can produce fewer records than the counter delta. Expand the replica summary to see skipped lines, failures and truncation. The parser expects the default Gateway JSON and EPE JSON audit records. A pair is linked only when its request ID is unique on each side, timestamps are within a minute and known workloads agree. HTTP status alone does not establish an EPE block.

The top five source Pods or destination hosts are ranked by record count in the filtered sample. Select a row to narrow the list. The 4xx and 5xx columns count HTTP responses. The EPE blocks column counts explicit blocked outcomes, which can overlap with HTTP errors.

Only selected request fields are returned. Paths, hosts, request IDs and rule names can still contain sensitive information. **Open in policy diagnosis** copies the method and URL without the query string, clears headers and destination overrides, and loads the current policy snapshot. Review the fields before running a simulation. The simulation cannot reconstruct a historical policy snapshot.

### Use external data sources

If Prometheus and Alibaba Cloud Simple Log Service (SLS) already collect the data, the workbench can query them independently. The following example assumes a dedicated Logstore and a Prometheus cluster label. Replace the endpoints, label and Secret names with values from your installation.

```yaml
admin:
  enabled: true
  metrics:
    backend: prometheus
    prometheus:
      url: https://prometheus.example.com
      selector: 'cluster="prod"'
      tokenSecret: admin-prometheus
  logs:
    backend: sls
    sls:
      endpoint: https://my-project.cn-hangzhou.log.aliyuncs.com
      region: cn-hangzhou
      logstore: agentio-access
      query: "*"
      credentialsSecret: admin-sls
```

These settings direct all workbench metric and log reads to the selected providers. Provider errors appear in the UI. There is no automatic fallback to Pod reads. Readiness and Kubernetes resource checks still query the cluster. The chart installs no collector or storage service. The default Admin resource requests are 100m CPU and 128 MiB memory, with limits of one CPU and 512 MiB. Adjust `admin.resources` for the size of your deployment.

**Prometheus** uses the [instant query API](https://prometheus.io/docs/prometheus/latest/querying/api/) under the configured base URL. Scrape the same component endpoints as direct mode. Keep the `namespace` and `pod` target labels, `response_code` on `istio_requests_total`, `le` on classic `istio_request_duration_milliseconds_bucket` histograms and `outcome` on EPE plugin counters. The query selects the installation namespace. Use extra comma-separated label matchers to isolate one cluster and one scrape per target. Duplicate scrapes inflate totals. Only reporting replicas appear in the sample. Choose an interval at least as long as the scrape interval. The query requests a range vector spanning three collection intervals (minimum one minute, maximum five minutes). The workbench uses the latest raw counter sample from each series. It divides each Gateway's counter delta by the time between its actual samples, then sums those rates. A repeated sample does not contribute a new zero rate. The interval selector uses the most recent Gateway timestamp, so log boundaries are approximate when replicas scrape at different times. The workbench builds its own history from successive queries and does not backfill older points. A query returning warnings or more than 16 MiB fails.

**SLS** uses the [GetLogs API](https://www.alibabacloud.com/help/en/sls/developer-reference/api-sls-2020-12-30-getlogs) with V4 signing. Use a project-specific HTTPS endpoint and a read-only identity scoped to the Logstore. Configure a search expression that matches only these Gateway and EPE records if the Logstore is shared. SQL pipelines are unsupported. The query returns up to the latest 100 lines across the Logstore or fewer if `tailLines` is lower. A full page or incomplete search is marked as truncated. A response exceeding `maxBytes` fails. Preserve the original JSON in `content` or extract its fields as strings. The parser uses `__time__` for the timestamp and recognizes `_pod_name_`, `__tag__:_pod_name_` or `pod_name` for the emitting Pod.

Create the referenced Secrets in the release namespace. For a Prometheus bearer token set `admin.metrics.prometheus.tokenSecret` to the name of a Secret with a `token` key. The SLS Secret contains a `credentials.json` key with JSON string fields `accessKeyId`, `accessKeySecret` and, for STS credentials, `securityToken`. Credentials are reread on uncached queries. Arrange renewal before temporary credentials expire.

For local use, supply the same settings as flags and point to local credential files.

```sh
go run ./cmd/agentioctl admin --system-namespace agentio-system \
  --metrics-backend=prometheus --prometheus-url=https://prometheus.example.com \
  --prometheus-selector='cluster="prod"' --prometheus-token-file=/path/to/token \
  --logs-backend=sls --sls-endpoint=https://my-project.cn-hangzhou.log.aliyuncs.com \
  --sls-region=cn-hangzhou --sls-logstore=agentio-access --sls-query='*' \
  --sls-credentials-file=/path/to/credentials.json
```

#### Alibaba Cloud ARMS Prometheus V2

Use the instance's HTTPS [HTTP API base URL](https://help.aliyun.com/zh/arms/prometheus-monitoring/http-api-urls) with its full instance path. The client appends `/api/v1/query`. Use the following values for Basic Auth. Replace the example URL with the HTTPS endpoint for your region and instance.

```yaml
admin:
  enabled: true
  metrics:
    backend: prometheus
    prometheus:
      url: "https://cn-hongkong.arms.aliyuncs.com:9443/api/v1/prometheus/<instance-path>"
      credentialsSecret: admin-arms-reader
```

The Secret must contain `credentials.json` in the same format as the SLS Secret. Grant the reader access to query metrics. The client uses the access key ID as the Basic Auth username and the access key secret as the password. For temporary credentials, it appends a literal `$` and the STS token to the password. Supply the token as its own JSON field and rotate the mounted file before expiration. The workbench does not assume a RAM role.

For the CLI, pass `--prometheus-credentials-file=/path/to/credentials.json` with the HTTPS URL. Bearer and Basic authentication both require HTTPS. Configure only one of `tokenSecret` and `credentialsSecret` or the equivalent CLI options.

## Preview a policy draft

Open **Policy preview** to paste a single policy manifest, or use **Copy to preview** in the policy browser. Click **Analyze impact** to validate the YAML against the installed CRD spec schema and Agentio’s static policy rules. Selecting a validation issue highlights its source line. External resource references are outside the static check.

The preview uses the draft’s kind, namespace and name to look up the existing policy. A new identity shows matching Pods. For an existing identity, the preview compares both selectors against the same Pod metadata list. Filter by added, removed or retained Pods, search by namespace or Pod name, and select a Pod to open its diagnosis. Coverage is a label-based estimate at analysis time. The workbench only reads Kubernetes.

Return to **Policy preview** in the same tab to keep editing. If the session expires during analysis, sign in at the prompt to resume with the draft intact. Reloading or closing the tab discards the draft.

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

### Adding a diagnostic

The design follows [Istio's analyzer composition](https://github.com/istio/istio/blob/fe1d6ad98611/pkg/config/analysis/analyzer.go). The workbench binds typed inputs to functions at registration time. Each scan owns its data, deadline and results. Policies are processed one page at a time so the server can discard each page after the registered rules run.

1. Pick the existing input in `pkg/admin/analyze.go`. Register a new group with `input.bind("Kind", inspect)`. A new data source can use `sharedInput` to share one lazy read and its error across consumers. Return read errors to mark the group incomplete. Set `Skipped` with a localized reason when the check does not apply.
2. For a per-policy check, append a function to the rule list in `checkPolicies`. For a metric check, add the Prometheus family to `replicaFields` and register the field, evaluation mode and diagnostic in `runtimeRules`. Use `increased` for lifetime counters. The shared collector handles matching samples across restarts.
3. Emit a stable code with `c.add(warning("RuleShadowed"), name, evidence)` or `problem` for errors. Limit evidence to the relevant object and fields. Add `finding_<code>` and `hint_<code>` to both UI locales. The renderer handles filtering, evidence and summary counts for all groups.
4. Exercise the analyzer with a positive and negative fixture. See `analyze_inputs_test.go` for input sharing, missing data, rule order and counter resets. The Node tests check diagnostic localization.

### Adding policy kinds and languages

Register additional policy kinds in `pkg/admin/schema.go`. The policy browser uses the resource registry and the installed CRD schema. Add translations under `pkg/admin/ui/locales` and register the language in `common.js`. Resource names, field paths, and error messages from the cluster retain their original spelling.

Run `go test ./pkg/admin/...` for the server and `node --test pkg/admin/ui.test.mjs` for the client helpers. The client tests use the built-in Node.js test runner with no package installation.
