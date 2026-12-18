# Rustegon

**Rustegon** is a distributed ACID NoSQL document database written in Rust — "the PostgreSQL of NoSQL": serializable transactions, big workloads, easy backup. The image ships the server (`rustegond`), the CLI (`rustegon`) and the embedded web GUI.

- Source, docs and drivers: https://github.com/pegostar/rustegon
- License: Apache-2.0

## Tags

| Tag | Meaning |
|---|---|
| `0.1.0` | exact release |
| `0.1` | latest patch of 0.1 |
| `latest` | latest release |

Platforms: `linux/amd64`, `linux/arm64`.

## Quick start (single node)

```bash
# 1. choose the admin password (min. 12 characters)
openssl rand -base64 24 > admin_password.txt
chmod 644 admin_password.txt   # the server runs as uid 10001 and must read it

# 2. run
docker run -d --name rustegon \
  -p 7700:7700 -p 7780:7780 \
  -v rustegon-data:/var/lib/rustegon \
  -v "$PWD/admin_password.txt:/run/secrets/admin_password:ro" \
  -e RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE=/run/secrets/admin_password \
  --stop-timeout 90 \
  pegostar/rustegon:latest

# 3. wait until it is healthy
docker ps --filter name=rustegon
```

Then:

- **GUI**: http://localhost:7780/ui/ — log in as `admin` with the password from `admin_password.txt`
- **Drivers** (gRPC): `rustegon://admin:<password>@localhost:7700/<database>`
- **REST API**: http://localhost:7780/api/v1/

If you do not pass a password file, a random one is generated on first start and stored in the volume at `/var/lib/rustegon/initial-admin-password`.

## Docker Compose

```yaml
services:
  rustegon:
    image: pegostar/rustegon:latest
    ports: ["7700:7700", "7780:7780"]
    volumes: ["rustegon-data:/var/lib/rustegon"]
    environment:
      RUSTEGON_MODE: single-node
      RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE: /run/secrets/admin_password
    secrets: [admin_password]
    stop_grace_period: 90s
    read_only: true
    tmpfs: ["/tmp"]
secrets:
  admin_password: { file: ./admin_password.txt }
volumes:
  rustegon-data: {}
```

`docker compose up -d`, then wait for `healthy` in `docker compose ps`.

## Enable TLS

Single-node listeners are plain text by default (fine on a trusted network). To enable TLS add `RUSTEGON__SECURITY__TLS=true`: on first start the node generates a CA and a certificate into the data volume.

```bash
docker exec rustegon rustegon cert export-ca > ca.crt
```

- GUI: https://localhost:7780/ui/ (trust `ca.crt`)
- Drivers: `rustegon://admin:<password>@localhost:7700/<database>?tls=true&tlsCaFile=ca.crt`

## Ports

| Port | Use |
|---|---|
| 7700 | client gRPC (drivers) |
| 7780 | HTTP(S): REST API, GUI `/ui`, metrics |
| 7710 | peer traffic, cluster mode only — never publish it |

## Environment variables

| Variable | Meaning | Default |
|---|---|---|
| `RUSTEGON_MODE` | `single-node` \| `cluster` | `single-node` |
| `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE` | admin password file (first start only) | random, saved in the volume |
| `RUSTEGON__SECURITY__TLS` | TLS on client listeners (mandatory in cluster mode) | `false` |
| `RUSTEGON_AUTO_TLS` | generate CA + certs if none are mounted at `/etc/rustegon/certs` | `true` |
| `RUSTEGON_CLUSTER__JOIN` | comma-separated peers (`n1:7710,n2:7710,…`) | empty |
| `RUSTEGON_ADVERTISE_ADDR` | address other nodes/clients use | container hostname |
| `RUSTEGON__<SECTION>__<KEY>` | any configuration key | — |

## Image details

- Base `gcr.io/distroless/cc-debian12:nonroot`, runs as uid/gid `10001`, read-only root FS compatible
- Data volume: `/var/lib/rustegon` — back it up with `rustegon backup` / `rustegon snapshot create`, not by copying the volume of a running node
- Healthcheck built in (`rustegon health --ready`)
- `SIGTERM` drains gracefully (up to 60 s): use a stop timeout of 90 s

Cluster setup, backup/restore and upgrades: see `docs/deployment/docker.md` in the GitHub repository.
