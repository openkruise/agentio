# OpenKruise Agents chart integration

Agentio generates two integration bundles for the OpenKruise charts repository:

- `sandbox-manager`: an optional Agentio control plane, static or Gateway API egress gateway, and managed or external EPE.
- `sandbox-controller`: the `traffic-proxy` entry in `ConfigMap/sandbox-injection-config`.

The source is the master Agentio chart. The reviewed generated files live in `agentio/integrations/openkruise/` and are included in the packaged Agentio chart. Edit the standalone chart or generator, then regenerate the bundle; do not edit the generated manager templates or controller values directly.

## Generate and verify

Run from the Agentio repository root with Go and Helm installed:

```bash
go run ./tools/agentio-chart-sync build --chart manifests/charts/agentio
go run ./tools/agentio-chart-sync verify \
  --bundle manifests/charts/agentio/integrations/openkruise
go test ./manifests/charts ./tools/agentio-chart-sync
```

The tests verify that the checked-in bundle matches the chart, render all gateway and EPE mode combinations, and check the bootstrap contract and immutable images in a packaged release. `build --output <directory>` writes to another directory.

## Apply to OpenKruise charts

In a local checkout of `openkruise/charts`, the destination charts are `versions/kruise-agents-sandbox-manager/next` and `versions/kruise-agents-sandbox-controller/next`. Set `CHARTS_REPO` to that checkout:

```bash
export CHARTS_REPO=/path/to/charts
helm pull oci://docker.io/openkruise/agentio --version 0.5.0 \
  --untar --untardir /tmp/agentio-release

go run ./tools/agentio-chart-sync apply \
  --bundle /tmp/agentio-release/agentio/integrations/openkruise \
  --manager-chart "$CHARTS_REPO/versions/kruise-agents-sandbox-manager/next" \
  --controller-chart "$CHARTS_REPO/versions/kruise-agents-sandbox-controller/next"

helm lint "$CHARTS_REPO/versions/kruise-agents-sandbox-manager/next" \
  --set e2b.adminApiKey=test --set ingress.className=test
helm lint "$CHARTS_REPO/versions/kruise-agents-sandbox-controller/next"
```

`apply` replaces the marked Agentio values and the manager's `templates/agentio/` and `files/agentio/` directories. In the controller, it updates only the `traffic-proxy` entry, its marked values, and an Agentio image helper; other runtime entries are preserved. Image configuration is adapted to the parent charts' registry contract, including when applying an older published bundle. Repeated application of the same bundle is idempotent. Unmarked existing `agentio` values are rejected so they can be reconciled before synchronization.

Applied images use `registry`, `repository`, `tag`, and `digest` fields. Docker Hub defaults inherit the parent chart's `image.registry`; a per-image `registry` takes precedence. The manager also supports `agentio.global.registry` between those two levels. A repository that already includes a registry hostname keeps that host. Each image defaults to the bundle's fixed release version, such as `0.2.0`, with an empty `digest`. `apply` rejects bundles with a missing or moving global tag such as `latest`. Mirrors must contain these version tags. A user-supplied `digest` still takes precedence over `tag`.

## Upgrade from the embedded 0.2.0 chart

Use the updated sync tool with the released bundle. It retains both static gateway selector labels so Helm can update the Deployment in place. The tool also updates the parent EPE Certificate template and the Agentio entries in both chart READMEs. Review those files with the generated templates.

Upgrade with `--reset-values -f values.yaml` and your explicit overrides so the chart supplies the new component defaults. Remove legacy `agentio.egressGateway.mode` when setting `agentio.egressGateway.enabled`. While present, `disabled` and `static` take precedence over the new switch. For `gatewayAPI`, export the Gateway before upgrading and arrange for its separate management before removing the old mode. The manager no longer creates Gateway API objects.

For credential-provider mTLS, legacy `source: files` now watches the previous Secret directly, including a custom `secretName`. For new configurations set `agentio.epe.credentialProvider.mtls.source: secret` and specify `secret.namespace` and `secret.name` under that same `mtls` key. With `enableTLS=true` and `tls.epe.enabled=true` use the Agentio namespace so cert-manager issues the credential into the Secret watched by EPE.

## Configure the installation

Enable Agentio in the sandbox-manager release values:

```yaml
agentio:
  enabled: true
  global:
    namespace: sandbox-system
    createNamespace: true
  egressGateway:
    enabled: true
  epe:
    mode: managed
    credentialProvider:
      url: https://credentials.example.com
```

When Agentio is enabled, the Helm-managed gateway is enabled by default and EPE defaults to `managed`. Sandbox discovery (`agentio.sandbox.enabled`) also defaults to true in both integration charts, because Sandboxes are their only workload source; the standalone chart defaults it to false. A catch-all egress policy routes outbound traffic to the integrated gateway. Explicit `agentio.agentiod.config.values.egressPolicies` replace that default (including an empty list); custom gateway names, namespaces, and cluster domains are reflected in the generated Service address. Setting `agentio.egressGateway.enabled: false` suppresses the generated gateway route. Existing `agentio-config-primary` routing overrides still take precedence. The Agentio namespace defaults to `sandbox-system`, independently of the manager's Helm release namespace. The chart creates and retains that namespace unless `agentio.global.createNamespace` is false or it is already the release namespace. The four policy CRDs always render, even when `agentio.enabled` is false, and carry `helm.sh/resource-policy: keep` to preserve policies on uninstall.

The manager bundle omits the standalone `profile`, CNI, node ztunnel, admission webhook, and application client-trust injection settings. Sandbox injection is owned by sandbox-controller. The manager does not provide an injector ConfigMap, injector values, or gateway injection template files. Admission injection, application client-trust injection, and the gateway deployer are disabled by default. The Kruise integration does not include agentgateway templates or settings. Keep manager deployment and routing settings in its values file under `agentio.*`; use the manager release for upgrades. The standalone tasks' `helm upgrade agentio -n agentio-system` commands target a different installation.

Static gateway mode works without injector configuration. Setting `agentio.agentiod.gatewayDeployer.enabled: true` enables Agentiod's gateway deployer and requires an externally managed gateway template ConfigMap; this bundle does not install one. Its default name is `agentio-sidecar-injector`; an existing ConfigMap with another name can be selected through `agentio.agentiod.env.AGENTIO_INJECTOR_CONFIGMAP_NAME`.

When Agentio is enabled, the chart also installs a `ValidatingWebhookConfiguration` for the four policy kinds with `failurePolicy: Fail` and an empty `caBundle`. Agentiod patches the CA bundle from its workload root at startup and on CA rotation. Until that first patch lands, and whenever agentiod is unavailable, CREATE/UPDATE of these policy resources is rejected. This fail-closed window is expected during installation and control-plane rollouts: apply policy changes after `kubectl rollout status deployment/agentiod -n sandbox-system` succeeds, and run agentiod with multiple replicas to avoid blocking policy writes during downtime.

Set `agentio.admin.enabled: true` to enable the policy workbench. Helm creates `<manager-release>-admin-password` in the Agentio namespace on first use. To supply an existing Secret from that namespace, set `agentio.admin.passwordSecret`. For a release named `sandbox-manager` using the default Agentio namespace, read the generated password for `admin` with the following command.

```sh
kubectl -n sandbox-system get secret sandbox-manager-admin-password -o jsonpath='{.data.password}' | base64 --decode
```

Configure the sandbox-controller release separately when changing bootstrap settings in the manager:

`agentio.sandbox.enabled` defaults to `true` in both bundles, because Sandboxes
are the integration's only workload source. The manager enables Kruise Sandbox
discovery and managed EPE's Sandbox rules; the controller enables the traffic
proxy's Sandbox Manager and registration volume. Keep the switch consistent
across the two releases: they are separate Helm releases, so a manager upgrade
cannot update the controller's values. Recreate existing Sandbox Pods to pick up
changed injection settings.

| sandbox-manager value | sandbox-controller value |
| --- | --- |
| `agentio.sandbox.enabled` | `agentio.sandbox.enabled` |
| `agentio.global.namespace` | `agentio.trafficProxy.controlPlaneNamespace` |
| `agentio.agentiod.fullnameOverride` | `agentio.trafficProxy.controlPlaneService` |
| `agentio.global.clusterDomain` | `agentio.trafficProxy.clusterDomain` |
| `agentio.global.clusterId` | `agentio.trafficProxy.clusterId` |
| `agentio.agentiod.tokenAudience` | `agentio.trafficProxy.tokenAudience` |
| `agentio.agentiod.ca.trustBundleConfigMapName` | `agentio.trafficProxy.caCertConfigMap` |

The defaults use `agentiod.sandbox-system.svc.cluster.local:15012`, token audience `agentio-ca`, and the namespace-local `agentio-ca-root-cert` trust bundle. `xdsAddress` and `caAddress` can override the derived addresses. The runtime adds an `agentio-init` container and a native `traffic-proxy` sidecar. Its `agentio.kruise.io/dataplane-mode: none` label prevents a second injection by the standalone Agentio webhook or CNI.

See [Integrate OpenKruise Agents](../../docs/integrations/openkruise-agents.md) for the Sandbox runtime declaration and workload verification.

## Migrate release-0.1 values

The generated manager configuration follows master's values API. Update existing release-0.1 overrides before upgrading:

| release-0.1 | master |
| --- | --- |
| `agentio.agentiod.replicas` | `agentio.agentiod.replicaCount` |
| `agentio.epe.enabled: true` | `agentio.epe.mode: managed` |
| `agentio.epe.replicas` | `agentio.epe.replicaCount` |
| `agentio.egressGateway.gateways: [{name: my-egress}]` | `agentio.egressGateway.enabled: true` and `fullnameOverride: my-egress` |
| `agentio.egressGateway.replicas` | `agentio.egressGateway.replicaCount` |
| Component `image.hub` and `image.name` | `image.repository`, with `image.tag` or `image.digest` |
| `agentio.global.meshInternalTrafficPolicy` | `agentio.agentiod.meshInternalTrafficPolicy` |
| `agentio.agentioConfig` | `agentio.agentiod.config.values` |
| `agentio.sniTrafficPolicy.enabled` | `agentio.agentiod.enableSNITrafficPolicy` |

Master renders one static gateway per release. For multiple controller-managed gateways, enable `agentio.agentiod.gatewayDeployer.enabled` and manage the Gateway resources separately. The mesh-internal traffic policy now defaults to `PEER_AWARE`; set `agentio.agentiod.meshInternalTrafficPolicy: PASSTHROUGH` explicitly if the installation still needs the release-0.1 default.

The control-plane image is `agentiod` and its configuration uses `AGENTIO_*` environment variables. Legacy pilot environment overrides and `meshConfig` settings require migration to master's supported Agentio configuration; they are not translated automatically. Use the generated values and [chart guide](README.md) for the complete available configuration.

The workload trust bundle is now `agentio-ca-root-cert`, separate from the control-plane CA ConfigMap `agentio-ca-certs`. Update controller overrides for the CA ConfigMap and token audience together with the manager upgrade. Kubernetes Pods need recreation to receive an updated runtime injection template.

## Release and downstream synchronization

`tools/prepare-release-chart.sh` pins the standalone chart's images first, then rebuilds and verifies the embedded integrations. Both controller images retain the exact ztunnel and proxy-init digests used by the standalone sidecar injector. The release workflow packages this prepared chart without rebuilding it and publishes matching version tags for all seven images, including external dependencies. The standalone chart remains digest-pinned; downstream `apply` converts its image defaults to the fixed release tag. For older releases, run `agentio-dependency-tags` first if dependency version tags are missing.

The `sync-sandbox-manager-agentio-chart` workflow can be dispatched with a published chart version. It pulls the OCI chart, checks that all version tags match the published BOM digests, verifies and applies its bundled integration, lints and renders the downstream charts, and opens a pull request in `openkruise/charts`. It requires the existing release environment's `AGENTIO_SYNC_APP_CLIENT_ID` variable and `AGENTIO_SYNC_APP_PRIVATE_KEY` secret. The corresponding GitHub App must be installed for `openkruise/charts` with Contents and Pull requests write access. A 404 while looking up the repository installation means this access is missing or the configured App is incorrect; rerunning the workflow alone cannot resolve it.
