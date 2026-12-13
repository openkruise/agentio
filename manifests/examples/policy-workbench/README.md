# Policy workbench examples

Compare the HTTP rules published for a regular Pod and for a Pod with Sandbox inline rules, then preview how a selector change affects both workloads. All traffic simulations run against a published snapshot.

## Set up the example workloads

Use a test cluster with the [shared workbench](../../../docs/design/policy-admin-workbench.md), the Sandbox CRD and `sandbox.enabled=true`. This fixture supplies the binding normally managed by the Sandbox controller. Use it in a cluster where that controller is not reconciling the example Sandbox.

From this directory, create the namespaces, policies and Pods.

```sh
kubectl create namespace policy-lab
kubectl create namespace policy-lab-west
kubectl apply -f published-policies.yaml
kubectl apply -f workloads.yaml
```

Bind `policy-lab/report-runner` to `report-review`. The owner reference identifies the Sandbox and its status identifies the backing Pod. The other Pods stay in workload-only scope.

```sh
sandbox_uid=$(kubectl -n policy-lab get sandbox report-review -o jsonpath='{.metadata.uid}')
pod_uid=$(kubectl -n policy-lab get pod report-runner -o jsonpath='{.metadata.uid}')
kubectl -n policy-lab patch pod report-runner --type=merge \
  -p "{\"metadata\":{\"ownerReferences\":[{\"apiVersion\":\"agents.kruise.io/v1alpha1\",\"kind\":\"Sandbox\",\"name\":\"report-review\",\"uid\":\"$sandbox_uid\",\"controller\":true}]}}"
kubectl -n policy-lab patch sandbox report-review --subresource=status --type=merge \
  -p "{\"status\":{\"podInfo\":{\"podUID\":\"$pod_uid\"}}}"
kubectl wait --for=condition=Ready pod -A -l suite=report-lab --timeout=120s
```

## Try the workbench

Port-forward the workbench Service from its installation namespace. For example, use `kubectl -n agentio-system port-forward svc/agentio-admin 18765:8080`. Open [the report-runner inspection](http://127.0.0.1:18765/?page=diagnosis&namespace=policy-lab&workload=report-runner) and sign in as `admin`.

- Simulate `GET https://reports.example.test/reports/42?view=detail` with **report-review** selected. The Sandbox rule `stamp-report` matches, then `lock-detail` returns HTTP 423. Select **Workload only** and simulate the same URL again. The trace continues to destination authorization.
- Simulate `GET https://reports.example.test:8443/reports/42?view=summary` with the header `X-Report-Client: console`. The second match clause of the shared rule `allow-summary` bypasses the remaining HTTP rules. Remove the header and the Sandbox rule `summary-precondition` returns HTTP 412.
- Simulate `DELETE https://reports.example.test/exports/2026-12` in either example namespace. The global rule `deny-export-delete` returns HTTP 403.

In **Policy preview**, paste one draft and choose **Analyze impact**.

| Draft | Expected result |
| --- | --- |
| [draft-selector.yaml](draft-selector.yaml) | Adds `report-canary`, retains `report-runner` and removes `archive-worker` from the scope of the existing TrafficPolicy. |
| [draft-global.yaml](draft-global.yaml) | A new global profile selects three Pods, including both Pods named `report-runner`. |
| [draft-invalid-cidr.yaml](draft-invalid-cidr.yaml) | Validation identifies `spec.egress.rules[0].to[0].cidr` and highlights the YAML line containing `/33`. |

## Replay the examples

With the port-forward running, enter the workbench password when prompted. Python 3 checks the outcome, rule order and matching clause for the ten [HTTP cases](http-cases.json), then verifies coverage and validation for the three drafts.

```sh
python3 replay.py
```

Use `--url` for a different workbench address or `--password-file` to read the password from a file.
