# Cluster Deployment

> Status: **Definitive**. Architecture: [distributed-architecture.md](../architecture/distributed-architecture.md).

## 1. Sizing guidelines (starting points, to be refined with measured benchmarks)
| Item | Recommendation |
|---|---|
| Nodes | ≥ 3 (RF=3), odd number of failure domains |
| CPU | ≥ 8 vCPU per node (16 recommended) |
| RAM | ≥ 4 GiB per vCPU; block cache 25 % |
| Disk | NVMe SSD, separate from OS; ≤ 10 TiB per node; keep < 80 % used |
| Network | ≥ 10 Gbit/s; RTT < 2 ms within a region |
| Time | chrony/NTP on all nodes; offset ≪ 500 ms |

## 2. Topology recipes
```mermaid
flowchart TB
  subgraph R1[Region eu-south]
    A1[n1 zone a] --- A2[n2 zone b] --- A3[n3 zone c]
  end
  subgraph R2[Region eu-west]
    B1[n4 zone a] --- B2[n5 zone b]
  end
  subgraph R3[Region eu-central]
    C1[n6 zone a] --- C2[n7 zone b]
  end
  R1 <-->|WAN| R2 <-->|WAN| R3 <-->|WAN| R1
```
| Recipe | Config |
|---|---|
| A. 3 nodes, 1 zone (dev/test) | RF=3, survival `zone` degenerates to node survival |
| B. 3+ nodes, 3 zones in one region (standard production) | `locality=region=R,zone=Z`, RF=3, survival `zone` |
| C. 3 regions, region survival | ≥ 2 nodes per region recommended, `ALTER DATABASE app SET (survival = 'region')` → RF=5 (2/2/1), `lease_preferences` optional |
| D. Home region per database | `ALTER DATABASE eu_app SET (home_region = 'eu-south')` |
| E. DR cluster (XDC active-passive) | Two independent clusters; `rustegon xdc create --source … --target … --collections …` |
| F. Active-active sites | XDC active-active with conflict policy per collection |

## 3. Step-by-step: production cluster (recipe B, 3 nodes)
1. Provision 3 hosts (one per zone), install packages (linux.md) or Docker (docker.md); open 7700/7780 to clients, 7710 between nodes only.
2. On an admin workstation create certificates:
   ```bash
   rustegon cert create-ca --out ./certs/ca                       # keep ca.key offline/secure
   for n in n1 n2 n3; do rustegon cert create-node --ca ./certs/ca --out ./certs/$n --host $n.db.internal --host $(dig +short $n.db.internal); done
   rustegon cert create-client --ca ./certs/ca --user root --out ./certs/client-root
   ```
3. Copy `ca.crt`, `node.crt`, `node.key` to `/etc/rustegon/certs/` on each node (0600 key).
4. Configure each node (`/etc/rustegon/rustegon.toml`):
   ```toml
   [node]
   data_dir = "/var/lib/rustegon"
   locality = "region=eu-south,zone=eu-south-1a"   # differs per node (not implemented yet)
   advertise = "n1.db.internal"                    # differs per node: what the drivers are told; clients must reach it, and the certificate name it
   [listen]
   grpc = "0.0.0.0:7700"
   http = "0.0.0.0:7780"
   [cluster]
   enabled = true
   node_id = 1                                     # differs per node
   listen = "0.0.0.0:7710"                         # peer port, mutual TLS
   # The other members: ID=NAME@IP:PORT[/SERVER_NAME], NAME = CN of that node's certificate.
   peers = ["2=n2@10.0.1.12:7710/n2.db.internal", "3=n3@10.0.1.13:7710/n3.db.internal"]
   [security]
   tls = true                                      # mandatory in cluster mode (ADR-034)
   certs_dir = "/etc/rustegon/certs"
   [storage]
   encryption = "aes-256-gcm"                      # per-node KEK (security.md §6)
   encryption_key_provider = "file"
   encryption_key_file = "/etc/rustegon/secrets/kek.key"
   ```
5. Start the service on all three nodes with the same `--admin-password-file` (or
   `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE`): the nodes elect a leader, which creates the first
   administrator once it applied an entry of its own term; the other nodes see it through the log
   (a node serves before that; logins fail until the administrator exists).
6. Writes go to the leader: another node answers RGN-3002 with `reason = not_run` (retryable on the leader) until routing
   arrives (M6). Reads on another node are served from its applied state.

**Implemented (M5 lane WR; FR-REP-001, FR-CON-004):** steps 1–6 above with the static `peers`
list.

**Init and join instead of a static set (M5 lane JM; PD-380…PD-382):** set
`cluster.bootstrap = "init"` on the first node and `"join"` on the others; every node's `peers`
lists all the others (and may list spare nodes that join later: a node cannot be added before
every member's list names it). Start the first node with `--admin-password-file`: it is the
only voter and creates the administrator. The joiners start and wait. Then, on the leader:
```bash
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -X PUT \
  https://n1.db.internal:7780/api/v1/cluster/members/2 -d '{"role":"voter"}'   # then node 3
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" https://n1.db.internal:7780/api/v1/cluster/members
```
Each call adds the node as a learner, waits until it caught up and promotes it (RGN-3002 after
30 s: call again). Once the cluster exists, set the first node to `"join"` too: a wiped
initializer restarted with `"init"` would start a new cluster under its old id. A static cluster
cannot be joined (the joiner refuses its log).

Not yet: DNS names for peers (an IP per peer until the join protocol,
T10, PD-299), `rustegon init --cluster`, `rustegon node status` / `cluster health`, locality,
several ranges (one Raft group holds the whole store; the store layer runs several since M5, the transaction layer not yet, PD-345), physical backups, point-in-time
recovery and restores in cluster mode (refused with RGN-2009 `reason = cluster_mode`;
`[backup.pitr]` and `security.turnkey_admin` refuse the start; cluster backup is M13b).
7. Verify: `rustegon node status` (3 live), `rustegon cluster health` (no under-replicated ranges), GUI S19.
8. Configure monitoring: scrape `https://nX:7780/metrics` with a `monitor` API key; import `deploy/grafana/dashboards`; load `deploy/prometheus/rules.yml`.
9. Configure scheduled backups (backup-restore.md §3).

## 4. Day-2 operations
| Operation | Command | Notes |
|---|---|---|
| Add node | start new node with same `join` and certs | Rebalancing automatic. M5: `cluster.bootstrap = "join"`, then `PUT /api/v1/cluster/members/{id}` on the leader (PD-380) |
| Replace a node that lost its disk (M5) | start a node with a **new** id (`join`), add it, then `DELETE /api/v1/cluster/members/{lost id}` on the leader | never restart a wiped node under its old id (replication.md §9, PD-351) |
| Move a range's lease (M6) | `POST /api/v1/cluster/ranges/{range_id}/lease` `{"targetNodeId": 2}` on the holder; `GET /api/v1/cluster/ranges` shows holders and lease counts | balancing (every node, every second) spreads leases by count and may move it again (PD-520, PD-521) |
| Drain for maintenance | `rustegon node drain n2` | then stop service |
| Decommission | `rustegon node decommission <id>` | Wait until replicas = 0 |
| Replace failed node | start replacement, decommission dead node id | data re-replicated |
| Rolling upgrade | per node: drain → stop → upgrade → start → `rustegon cluster wait-healthy` | finalize after all nodes |
| Change zone config | `ALTER DATABASE … SET (replicas = 5)` | Allocator converges |
| Certificate rotation | replace files → `systemctl reload rustegon` | hot reload |
| KEK rotation | `rustegon key rotate --node all` | online |
| Disaster-recovery copy (XDC active-passive, M10a; ADR-049) | on the **source**: an API key of a user with `xdc_manage` (`rustegon apikey create …`); on the **target**: `XdcService.CreateStream` (gRPC) with the source's gRPC addresses (`IP:port`), TLS server name, CA PEM, the API key, the source database and an empty target database | both clusters in cluster mode; the target database refuses writes (`RGN-2009 reason = xdc_target`) until failover; `rustegon xdc status` shows state, frontier and lag (`rustegon_xdc_lag_seconds{stream}`, typically the closed-timestamp lag, about 3 s, plus the 1 s poll); the source keeps the stream's history for 24 h without a pull, after which the stream fails and must be re-created into an empty database |
| Fail over to the DR copy | on the target: `rustegon xdc failover --stream <name>` | prints the cut as a causality token; the target database holds every source transaction committed at or below it, whole, and none above it, and takes writes; drop the stream afterwards to release the source's hold |
| Majority of the nodes lost for good | restore the last cluster backup into a new cluster | What was written after the backup is lost; a forced recovery from a surviving replica is not in 1.0 (DEC-069) |

## 5. Kubernetes (example manifests, not an operator)
`deploy/kubernetes/`: StatefulSet (3 replicas, `podAntiAffinity` across zones, `topologySpreadConstraints`), headless Service for peer discovery (`join = ["k8s://rustegon/rustegon-peers"]`), client Service, PodDisruptionBudget `maxUnavailable: 1`, `preStop` hook `rustegon node drain --self`, `terminationGracePeriodSeconds: 120`, PVCs with SSD storage class, cert-manager Certificates for node/client certs, init Job for `rustegon init --cluster`.

## 6. Failure handling runbook (summary)
| Symptom | Check | Action |
|---|---|---|
| Unavailable ranges > 0 | GUI S20 / `rustegon debug ranges --problems` | restore quorum (restart nodes); never wipe data dirs |
| Under-replicated ranges | node liveness, disk space | wait for re-replication or add capacity |
| Node self-terminated (clock) | logs `clock offset exceeded` (ERROR, `critical=true`, with each peer's offset ± error); exit code 2; `rustegon_clock_offset_seconds{peer}` | fix NTP, restart |
| Node exited with code 3 | log `rustegond failed`: `the store failed and must be opened again` with the cause (Raft log, MANIFEST or Raft pass, ADR-053) | the supervisor restarts it and nothing acknowledged is lost; if it happens again, replace the disk and the node |
| Node refuses to start, `storage corruption` / log corruption naming a file | the file holds the node's own keys, or is a sealed Raft log segment or the MANIFEST: no peer has them (ADR-053 point 6) | cluster: decommission the node and add a new one with an empty data directory; single node: restore a backup. Damage to user data only needs nothing: the ranges rebuild themselves (`rustegon_ranges_quarantined`) |
| High latency | hot ranges, L0 files, slow node metric | split/scale, investigate disk |
| A node holds no lease, log `slow disk: this node hands its leases over` | `rustegon_node_slow_disk` = 1: its log syncs stay above `cluster.slow_disk_ms` (ADR-055) | check or replace the disk; the leases return by themselves once it is well, not before 5 minutes. If the disks are slow by nature, raise the limit |
| Disk > 85 % | storage metrics | add nodes/disks; check GC TTL, protected timestamps |
| Writes refused with `RGN-5003` `min_free_space` | `rustegon_storage_free_space_bytes` against `rustegon_storage_min_free_space_bytes`, log `disk space below storage.min_free_space` | add space or drop collections (deletes are refused too: they write first); writes resume by themselves at 1.2 times the limit |
| XDC lag high | S21 | network, target capacity |

## 7. Tests
TC-INS-010 automated deployment of recipe B on VMs following this document; TC-MDC-* for recipes C–F.
