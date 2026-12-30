# Docker Deployment

> Status: **Definitive** (image contract: paths, env vars, ports, healthcheck). The image is built in M14 (ADR-030); files live in `packaging/docker/`.

## 1. Image contract
| Item | Value |
|---|---|
| Image | `rustegon/rustegon:<version>` (+ `:<major>.<minor>`, `:latest`), `linux/amd64` for 1.0 (`linux/arm64` after 1.0, DEC-055 (4)); signed with cosign, SBOM attached (identities: PD-782) |
| Base | `gcr.io/distroless/cc-debian12:nonroot` |
| User | uid/gid `10001` (non-root); read-only root FS compatible |
| Binaries | `/usr/bin/rustegond`, `/usr/bin/rustegon` |
| Data volume | `/var/lib/rustegon` |
| Config | `/etc/rustegon/rustegon.toml` (optional; env vars suffice) |
| Certs | `/etc/rustegon/certs` (only with TLS on, `RUSTEGON__SECURITY__TLS=true`: generated into the data volume if absent and `RUSTEGON_AUTO_TLS=true`) |
| Secrets | `/run/secrets/*` |
| Ports | 7700 (client gRPC), 7710 (peer, cluster only), 7780 (HTTP, HTTPS with TLS on: REST, GUI `/ui`, metrics) |
| Healthcheck | `rustegon health --ready` (calls `http://127.0.0.1:7780/api/v1/health/ready`; with `RUSTEGON__SECURITY__TLS=true` `https://…` verified with the local CA, ADR-034) interval 10 s, timeout 3 s, retries 6, start period 30 s |
| Stop | `SIGTERM` → graceful drain (default 60 s), so set `stop_grace_period: 90s` |
| Exit codes | 0 stopped on request; 2 failed start or fatal condition; 3 a critical disk write failed (ADR-053): set `restart: on-failure`, the restart recovers every acknowledged write |

## 2. Environment variables
| Variable | Meaning | Default |
|---|---|---|
| `RUSTEGON_MODE` | `single-node` \| `cluster` (cluster mode: `cluster.enabled = true`, `cluster.listen = 0.0.0.0:7710` and `security.tls = true` as image defaults; `RUSTEGON_AUTO_TLS` generates nothing, the nodes need certificates of one CA) | `single-node` |
| `RUSTEGON_NODE__LOCALITY` | locality tags (not implemented yet) | empty |
| `RUSTEGON__CLUSTER__NODE_ID` | this node's id (cluster mode) | `1` |
| `RUSTEGON__CLUSTER__PEERS` | the other members, comma-separated `ID=NAME@IP:PORT[/SERVER_NAME]` (cluster-deployment.md §3) | empty |
| `RUSTEGON_ADVERTISE_ADDR` | address clients reach this node at, `host` or `host:port`: the `node.advertise` setting (the drivers are told it, DEC-067), and a name of the generated certificate | none announced; the certificate names the container hostname |
| `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE` | path to admin password secret (first start only) | — (random generated and stored in `/var/lib/rustegon/initial-admin-password`, owner-only; only the file path is printed, never the password — PD-054) |
| `RUSTEGON_AUTO_INIT` | single-node: initialize automatically on first start | `true` |
| `RUSTEGON__SECURITY__TLS` | TLS on the client listeners (single node; mandatory in cluster mode, ADR-034); the healthcheck reads it too | `false` (plain text, startup warning) |
| `RUSTEGON_AUTO_TLS` | when TLS is on and no certificate is mounted: generate CA + certs on first start | `true` |
| `RUSTEGON__STORAGE__ENCRYPTION` + `RUSTEGON__STORAGE__ENCRYPTION_KEY_FILE` | encryption at rest: `aes-256-gcm` and the KEK file, preferably a mounted secret (`/run/secrets/kek`, 64 hex digits, owner-only) | — (EAR off; security.md §6, PD-057) |
| `RUSTEGON_KEK` | KEK as base64 when `RUSTEGON__STORAGE__ENCRYPTION_KEY_PROVIDER=env` (variable name configurable with `storage.encryption_key_env`); stays visible in the container's process environment, so a mounted key file is preferred | — |
| `RUSTEGON__<SECTION>__<KEY>` | any config key | — |

## 3. Dockerfile (reference)
```dockerfile
# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
ARG TARGETPLATFORM
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    ./packaging/docker/build.sh "$TARGETPLATFORM" && \
    cp target/release/rustegond target/release/rustegon /out/

FROM node:22-bookworm AS gui
WORKDIR /gui
COPY gui/ .
RUN npm ci && npm run build -- --configuration production
# GUI assets are embedded into rustegond at build time; this stage is used by build.sh via BuildKit mount

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/rustegond /out/rustegon /usr/bin/
USER 10001:10001
VOLUME ["/var/lib/rustegon"]
EXPOSE 7700 7710 7780
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=6 CMD ["/usr/bin/rustegon","health","--ready"]
ENTRYPOINT ["/usr/bin/rustegond"]
CMD ["--config-from-env"]
```
(The final Dockerfile is `packaging/docker/Dockerfile` (PD-150): the GUI stage (`node:24` — the GUI needs Node ≥ 24) runs before the Rust stage so the embedded assets exist; `packaging/docker/build.sh` cross-compiles arm64 on the build platform; all base images are pinned by digest; the build context is the repository root, filtered by the root `.dockerignore`. Build: `docker buildx build --platform linux/amd64 -f packaging/docker/Dockerfile -t rustegon/rustegon:1 --load .`.)

## 4. Single node — step by step
1. Create a secret file: `openssl rand -base64 24 > admin_password.txt` (or write your own ≥ 12 chars).
2. `docker-compose.yml` (shipped as `packaging/docker/compose.yaml`, kept identical by the TC-INS-008 script):
```yaml
services:
  rustegon:
    image: rustegon/rustegon:1
    ports: ["7700:7700", "7780:7780"]
    volumes: ["rustegon-data:/var/lib/rustegon"]
    environment:
      RUSTEGON_MODE: single-node
      RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE: /run/secrets/admin_password
    secrets: [admin_password]
    # A failed disk write ends the process with code 3; a restart recovers (docker.md).
    restart: on-failure
    stop_grace_period: 90s
    read_only: true
    tmpfs: ["/tmp"]
secrets:
  admin_password: { file: ./admin_password.txt }
volumes:
  rustegon-data: {}
```
3. `docker compose up -d` → wait for `healthy` (`docker compose ps`).
4. Open `http://localhost:7780/ui/`, log in as `admin` with the secret.
5. Connection string for drivers: `rustegon://admin:<password>@localhost:7700/<database>`.

The listeners speak plain text by default (ADR-034): fine on a trusted network, not across one you do not control.

### Enable TLS
Add `RUSTEGON__SECURITY__TLS: "true"` to `environment`. On the first start the node generates a CA and a node certificate into the data volume (`RUSTEGON_AUTO_TLS`, unless certificates are mounted at `/etc/rustegon/certs`); the healthcheck follows the same variable. Then:
1. Download the CA: `docker compose exec rustegon rustegon cert export-ca > ca.crt`.
2. GUI at `https://localhost:7780/ui/` (trust `ca.crt`, or accept the browser warning once for local testing).
3. Drivers: `rustegon://admin:<password>@localhost:7700/<database>?tls=true&tlsCaFile=ca.crt`.

## 5. Three-node cluster (one host, for testing)
Three nodes on one machine: a way to try the cluster and its day-2 commands, **not** a production layout (one host is one failure domain; production: cluster-deployment.md). TLS is mandatory in cluster mode (ADR-034) and every node needs a certificate from one cluster CA, so the file carries four one-shot services (profile `init`) that issue them with the image's own `rustegon cert` into named volumes: no tool and no file on the host but the secret.

1. `openssl rand -base64 24 > admin_password.txt`.
2. `docker-compose.yml` (shipped as `packaging/docker/compose-cluster.yaml`, kept identical by the TC-INS-008 script):
```yaml
x-node: &node
  image: rustegon/rustegon:1
  # A failed disk write ends the process with code 3; a restart recovers (docker.md).
  restart: on-failure
  stop_grace_period: 90s
  read_only: true
  tmpfs: ["/tmp"]
  secrets: [admin_password]
x-env: &env
  RUSTEGON_MODE: cluster
  RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE: /run/secrets/admin_password
x-cert: &cert
  image: rustegon/rustegon:1
  profiles: ["init"]
  entrypoint: ["/usr/bin/rustegon", "cert"]
services:
  ca:
    <<: *cert
    volumes: ["pki:/var/lib/rustegon"]
    command: ["create-ca", "--out", "/var/lib/rustegon/ca"]
  cert1:
    <<: *cert
    volumes: ["pki:/pki:ro", "d1:/var/lib/rustegon"]
    command: ["create-node", "--ca", "/pki/ca", "--out", "/var/lib/rustegon/certs", "--name", "node1", "--host", "172.28.0.11", "--host", "localhost", "--host", "127.0.0.1"]
  cert2:
    <<: *cert
    volumes: ["pki:/pki:ro", "d2:/var/lib/rustegon"]
    command: ["create-node", "--ca", "/pki/ca", "--out", "/var/lib/rustegon/certs", "--name", "node2", "--host", "172.28.0.12", "--host", "localhost", "--host", "127.0.0.1"]
  cert3:
    <<: *cert
    volumes: ["pki:/pki:ro", "d3:/var/lib/rustegon"]
    command: ["create-node", "--ca", "/pki/ca", "--out", "/var/lib/rustegon/certs", "--name", "node3", "--host", "172.28.0.13", "--host", "localhost", "--host", "127.0.0.1"]
  n1:
    <<: *node
    ports: ["7700:7700", "7780:7780"]
    volumes: ["d1:/var/lib/rustegon"]
    networks: { db: { ipv4_address: 172.28.0.11 } }
    environment:
      <<: *env
      RUSTEGON__CLUSTER__NODE_ID: "1"
      RUSTEGON__CLUSTER__PEERS: "2=node2@172.28.0.12:7710,3=node3@172.28.0.13:7710"
  n2:
    <<: *node
    volumes: ["d2:/var/lib/rustegon"]
    networks: { db: { ipv4_address: 172.28.0.12 } }
    environment:
      <<: *env
      RUSTEGON__CLUSTER__NODE_ID: "2"
      RUSTEGON__CLUSTER__PEERS: "1=node1@172.28.0.11:7710,3=node3@172.28.0.13:7710"
  n3:
    <<: *node
    volumes: ["d3:/var/lib/rustegon"]
    networks: { db: { ipv4_address: 172.28.0.13 } }
    environment:
      <<: *env
      RUSTEGON__CLUSTER__NODE_ID: "3"
      RUSTEGON__CLUSTER__PEERS: "1=node1@172.28.0.11:7710,2=node2@172.28.0.12:7710"
networks:
  db: { ipam: { config: [{ subnet: 172.28.0.0/16 }] } }
secrets:
  admin_password: { file: ./admin_password.txt }
volumes: { pki: {}, d1: {}, d2: {}, d3: {} }
```
3. Certificates, once: `docker compose --profile init run --rm ca`, then the same for `cert1`, `cert2`, `cert3`. Each node's certificate and key go into its own data volume (`/var/lib/rustegon/certs`, where a node without mounted certificates looks); the CA key stays in the `pki` volume, which no node mounts. Run again they refuse to overwrite.
4. `docker compose up -d` and wait for three `healthy` (`docker compose ps`): the nodes elect a leaseholder, which creates the administrator from the secret.
5. `docker compose exec n1 rustegon cert export-ca > ca.crt`; console at `https://localhost:7780/ui/` (trust `ca.crt`); drivers: `rustegon://admin:<password>@localhost:7700/<database>?tls=true&tlsCaFile=ca.crt`. Only node 1 publishes its ports; every node serves clients inside the network.
6. Cluster commands from any node, e.g. `docker compose exec -e RUSTEGON_PASSWORD n1 rustegon cluster --ca /var/lib/rustegon/certs/ca.crt --host 127.0.0.1 --user admin status` (the connection options come before the subcommand; `wait-healthy`, `finalize-upgrade` and `rustegon node … drain <id>` likewise).

The image's health check (`rustegon health --ready`) speaks TLS by itself in cluster mode (`RUSTEGON_MODE=cluster`) and verifies the node against the CA in its volume. Peers are addresses, hence the fixed subnet (`cluster.peers` takes `ID=NAME@IP:PORT`; `NAME` is the common name of that node's certificate). Stopping one node leaves the cluster serving; `docker compose down -v` deletes the data and the CA.

## 6. Networking
Use a user-defined bridge network (Compose default). Expose only 7700/7780 to clients; never publish 7710. For multi-host clusters use host networking or overlay networks with `RUSTEGON_ADVERTISE_ADDR` set to the routable address; see cluster-deployment.md.

## 7. Upgrade, backup, restore
- Upgrade: one minor version at a time. Single node: change the image tag and `docker compose up -d`. Cluster (§5), node by node: `rustegon node drain <id>`, `docker compose up -d --no-deps n<id>` with the new tag, then `rustegon cluster wait-healthy` before the next node; each container drains on SIGTERM. After the last node the upgrade is finalized automatically after 24 h (`upgrade.auto_finalize_after_secs`) or at once with `rustegon cluster finalize-upgrade`; until then any node can go back to the previous tag (database-engine.md §8.1). A node whose image the cluster has left behind exits with code 2 (`RGN-5007`).
- Backup: `docker compose exec n1 rustegon backup start --dest s3://bucket/prefix --credentials-file /run/secrets/s3` (see backup-restore.md). Volume snapshots of `/var/lib/rustegon` are **not** a supported backup method for running nodes (use `rustegon snapshot create` for local snapshots).
- Restore: start a fresh deployment, then `rustegon restore --from s3://…`.

## 8. Tests
TC-INS-007 image smoke with `RUSTEGON__SECURITY__TLS=true` (non-root, read-only FS, healthcheck over HTTPS, generated key files 0600), TC-INS-008 compose single (plain http, the §4 file in the default mode) + cluster examples (CI runs them verbatim from this document via extraction script). Implemented by `scripts/docker-tests.sh` (step of `scripts/ci-local.sh`, PD-150); the cluster example (§5) since M14 (PD-784): the §5 block extracted verbatim and compared with `packaging/docker/compose-cluster.yaml`, the certificate steps, three nodes healthy, a write through each node read back through another, `cluster status` and `wait-healthy`, one node stopped and the cluster still serving, then every node restarted in turn with `wait-healthy` in between (the procedure of §7 on one image; **TC-INS-010**'s container variant, PD-780). `rustegond --config-from-env` layering and first-start steps: PD-148; `rustegon health` / `cert export-ca`: PD-149.
