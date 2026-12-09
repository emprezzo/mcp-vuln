# Deploying to a company Kubernetes cluster

This guide runs mcp-vuln as a shared service on a Kubernetes cluster that a platform
team owns. Users then connect with the configs in
"Connect your AI assistant" in the [README](../README.md).

The flow:

```
merge to main ──► publish.yml: CI passes, image built, SBOM + provenance attached,
                  signed, pushed as ghcr.io/emprezzo/mcp-vuln:sha-<short sha>
              ──► PR to the deploy repo sets the dev image tag ──► Argo CD/Flux syncs dev
promote       ──► reviewed PR sets the prod image tag ──► Argo CD/Flux syncs prod
rollback      ──► revert that PR
```

## 1. Publish the image

[`publish.yml`](../.github/workflows/publish.yml) runs on every push to `main`, on
version tags (`v1.2.3`) and on manual dispatch. It reruns the full CI suite first,
and publishes nothing if CI fails.

| Trigger | Tags |
|---|---|
| Push to `main` | `sha-<short sha>`, `main` |
| Tag `v1.2.3` | `sha-<short sha>`, `1.2.3`, `1.2` |

Deploy by the `sha-` tag or by digest, never by `main`. A moving tag makes it
impossible to tell which code a pod runs, and a restarted pod could pull a different
version than its neighbor.

The job summary prints the digest and a `cosign verify` command. To check a
signature yourself:

```bash
cosign verify ghcr.io/emprezzo/mcp-vuln@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/emprezzo/mcp-vuln/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**If the company requires its own registry,** most clusters only pull from an
approved internal registry. Either change `IMAGE` in `publish.yml` to that registry
and add its login, or have the registry mirror the GHCR image. Images from a private
repository are private in GHCR, so the cluster also needs an image pull secret.

**Not in this workflow yet:** a vulnerability scan of the image. Use the company's
scanner (registry scanning, Trivy, Grype or Defender) as a gate before deployment.
For stricter supply-chain rules, pin each action to a full commit SHA instead of a
major version.

## 2. Platform onboarding checklist

Ask the platform team for these before writing manifests:

- [ ] Namespaces, for example `vuln-mcp-dev` and `vuln-mcp-prod`
- [ ] Registry access (push, or a mirror), and the cluster's image pull secret if needed
- [ ] A DNS name, for example `vuln-mcp.internal.company.com`, and the internal ingress class
- [ ] A TLS certificate, usually a cert-manager `ClusterIssuer` name
- [ ] A secrets path in Vault or Key Vault, and the `ClusterSecretStore` name
- [ ] Outbound access to `api.github.com`: direct, or through a proxy (get its URL)
- [ ] Whether the proxy inspects TLS, and if so, the company CA bundle
- [ ] The deploy method (Argo CD or Flux) and the deploy repo to commit to
- [ ] Policy rules enforced by admission control (Kyverno, Gatekeeper, Pod Security)

## 3. Image requirements the cluster will check

| Rule | How mcp-vuln meets it |
|---|---|
| Runs as non-root | The Dockerfile creates user 10001 and switches to it |
| Read-only root filesystem | Writable `emptyDir` volumes at `/data` (SQLite) and `/tmp` |
| Health probes | Liveness and readiness on `/health` (Kubernetes ignores the Dockerfile `HEALTHCHECK`) |
| Resource requests and limits | Set in the Deployment below |
| Immutable image reference | `sha-` tag or digest |
| Signed image | Cosign signature from `publish.yml` |

**Proxy and CA bundle:** if outbound traffic goes through a proxy, set `HTTPS_PROXY`
and `NO_PROXY`; httpx reads them. If the proxy inspects TLS, mount the company CA
bundle and set `SSL_CERT_FILE`. A missing CA bundle shows up as TLS errors on every
lookup while `/health` still passes, so check a real lookup after every deploy.

## 4. Manifests

These are examples to adapt to the platform team's conventions. Replace the
hostname, image digest, issuer, secret store and proxy values.

### Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vuln-mcp
  labels: { app: vuln-mcp }
spec:
  replicas: 2
  selector:
    matchLabels: { app: vuln-mcp }
  strategy:
    type: RollingUpdate
    rollingUpdate: { maxUnavailable: 0, maxSurge: 1 }
  template:
    metadata:
      labels: { app: vuln-mcp }
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: vuln-mcp
          image: ghcr.io/emprezzo/mcp-vuln@sha256:REPLACE_WITH_DIGEST
          ports:
            - { name: http, containerPort: 8000 }
          env:
            - { name: VULN_MCP_ALLOWED_HOSTS, value: "vuln-mcp.internal.company.com" }
            - { name: VULN_MCP_DB, value: /data/vuln_cache.db }
            - { name: VULN_MCP_CACHE_TTL_HOURS, value: "6" }
            - { name: HTTPS_PROXY, value: "http://proxy.company.com:8080" }
            - { name: NO_PROXY, value: ".svc,.cluster.local,localhost,127.0.0.1" }
            - name: VULN_MCP_API_KEY
              valueFrom: { secretKeyRef: { name: vuln-mcp, key: api-key } }
            - name: GITHUB_TOKEN
              valueFrom: { secretKeyRef: { name: vuln-mcp, key: github-token } }
          readinessProbe:
            httpGet: { path: /health, port: http }
            periodSeconds: 10
          livenessProbe:
            httpGet: { path: /health, port: http }
            periodSeconds: 20
            failureThreshold: 3
          resources:
            requests: { cpu: 100m, memory: 128Mi }
            limits: { memory: 256Mi }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: tmp, mountPath: /tmp }
      volumes:
        - { name: data, emptyDir: { sizeLimit: 512Mi } }
        - { name: tmp, emptyDir: { sizeLimit: 64Mi } }
```

### Service, Ingress and PodDisruptionBudget

```yaml
apiVersion: v1
kind: Service
metadata:
  name: vuln-mcp
spec:
  selector: { app: vuln-mcp }
  ports:
    - { name: http, port: 80, targetPort: http }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: vuln-mcp
  annotations:
    cert-manager.io/cluster-issuer: internal-ca
spec:
  ingressClassName: internal
  tls:
    - hosts: [vuln-mcp.internal.company.com]
      secretName: vuln-mcp-tls
  rules:
    - host: vuln-mcp.internal.company.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: vuln-mcp, port: { name: http } }
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: vuln-mcp
spec:
  minAvailable: 1
  selector:
    matchLabels: { app: vuln-mcp }
```

Use the internal ingress class so the service is reachable only from the corporate
network. The API key is a second layer, not the only one.

### NetworkPolicy

Allows inbound traffic only from the ingress controller, and outbound only to DNS
and the proxy. Adjust the namespace label and proxy CIDR to the cluster.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: vuln-mcp
spec:
  podSelector:
    matchLabels: { app: vuln-mcp }
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: ingress-internal }
      ports:
        - { port: 8000, protocol: TCP }
  egress:
    - to:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: kube-system }
      ports:
        - { port: 53, protocol: UDP }
        - { port: 53, protocol: TCP }
    - to:
        - ipBlock: { cidr: 10.0.0.10/32 } # the proxy
      ports:
        - { port: 8080, protocol: TCP }
```

### ExternalSecret

Requires the External Secrets Operator. Secret values live in Vault or Key Vault,
never in Git.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: vuln-mcp
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: company-vault }
  target: { name: vuln-mcp }
  data:
    - secretKey: api-key
      remoteRef: { key: vuln-mcp/prod, property: api-key }
    - secretKey: github-token
      remoteRef: { key: vuln-mcp/prod, property: github-token }
```

The GitHub token needs no permissions. A token from a GitHub App owned by the
team is better than a personal token, because it doesn't depend on one employee's account.

## 5. Promotion and rollback

1. A merge to `main` publishes `sha-<short sha>`.
2. Update the dev overlay in the deploy repo to the new digest. This can be automated
   with a CI step or with Argo CD Image Updater.
3. Run the verification below in dev.
4. Open a PR changing the prod digest. Review and merge it; Argo CD or Flux syncs it.
5. To roll back, revert that PR. The previous image is still in the registry.

With `maxUnavailable: 0`, each new pod must pass its readiness probe before an old
one stops, so a release causes no downtime.

## 6. Verify after every deploy

```bash
kubectl -n vuln-mcp-dev rollout status deploy/vuln-mcp
kubectl -n vuln-mcp-dev get pods -l app=vuln-mcp        # 2/2 Ready
curl https://vuln-mcp.internal.company.com/health
curl -H "Authorization: Bearer $VULN_MCP_API_KEY" \
  "https://vuln-mcp.internal.company.com/v1/check?ecosystem=pip&package=requests&version=2.19.0"
```

The last call must return `"vulnerable": true` with findings. That proves the proxy,
CA bundle and GitHub token work, which `/health` does not check. Then connect one
client with the configs in the [README](../README.md) and ask:
*"Is requests 2.19.0 vulnerable?"*

## 7. Operating it

- **Patching:** the image includes Python and OS packages that get CVEs. Rebuild
  regularly (for example a weekly `workflow_dispatch` or schedule) and redeploy.
- **Secrets:** rotate the API key and GitHub token on the company schedule. The
  ExternalSecret refreshes hourly; restart the Deployment to pick up a new value
  (`kubectl rollout restart deploy/vuln-mcp`).
- **Alerts:** pod restarts, HTTP 5xx rate, HTTP 503 rate (GitHub rate limit), and
  failed certificate renewals.
- **Logs:** container output goes to the cluster's log pipeline.

## Known limits of this setup

- **Cache and audit log are per pod and temporary.** Each replica has its own SQLite
  file in `emptyDir`, which is fine for a cache. The `tool_calls` audit log is lost
  when a pod restarts. For a durable audit trail, add Postgres, or log each tool
  call to stdout so the cluster's log pipeline keeps it.
- **Every cache miss calls the live GitHub API.** At company scale, load the
  [advisory-database](https://github.com/github/advisory-database) repository into a
  database on a schedule instead.
- **Authentication is a shared API key.** Company sign-in (OIDC through the MCP
  authorization spec) is not implemented yet.
- `/health` only shows that the process is running. It does not check the database
  or GitHub access.
