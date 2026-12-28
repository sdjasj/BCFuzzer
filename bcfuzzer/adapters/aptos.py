"""Aptos (main @134ece4e) Platform Adapter for BCFuzzer — Direct YAML-driven aptos-node Runner."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import yaml

from bcfuzzer.adapters.base import PlatformAdapter
from bcfuzzer.core.models import (
    AdmissionStatus,
    ConfigCarrier,
    ConfigItem,
    ConfigPlacement,
    ExecutionObservation,
    InteractionSeed,
    NodeObservation,
    PlacementScope,
)
from bcfuzzer.core.utils import (
    PortAllocator,
    ProcTelemetry,
    ProcessGroupManager,
    build_log_excerpt,
    deep_set_path,
    make_temp_workdir,
    read_file_text,
    safe_rmtree,
)

APTOS_LOG_KEYWORDS = (
    "panicked at",
    "buffer_item.rs",
    "latency_monitor.rs",
    "Too many pending RPCs",
    "ReceiveAugData",
    "Found at least one optimal chunk size of zero",
    "Incoming connection from",
    "RequestedByPeerManager",
    "New peer subscribed to consensus updates",
    "Peer unsubscribed from consensus updates",
    "Waiting for state sync to complete fallback syncing!",
    "get_transaction_outputs_with_proof_v2",
    "Rpc timed out",
    "BatchRequest",
)
from bcfuzzer.schemas.aptos_schema import (
    APTOS_PROFILES,
    build_aptos_interactions,
    build_aptos_schema,
)

APTOS_NODE_BIN = os.environ.get("BCFUZZER_APTOS_BIN", "/workspace/aptos/target/release/aptos-node")
APTOS_TX_BIN = os.environ.get("BCFUZZER_APTOS_TX_BIN", str(Path(__file__).resolve().parents[2] / "bin" / "bcfuzzer-aptos-tx"))
APTOS_LOADGEN_BIN = os.environ.get("BCFUZZER_APTOS_LOADGEN_BIN", str(Path(__file__).resolve().parents[2] / "bin" / "bcfuzzer-aptos-loadgen"))
APTOS_TPL_ROOT = Path(os.environ.get("BCFUZZER_APTOS_TPL_ROOT", str(Path(__file__).resolve().parents[2] / "templates" / "aptos")))


def _rewrite_paths_in_obj(obj: Any, old_prefix: str, new_prefix: str) -> Any:
    if isinstance(obj, str):
        return obj.replace(old_prefix, new_prefix)
    if isinstance(obj, list):
        return [_rewrite_paths_in_obj(x, old_prefix, new_prefix) for x in obj]
    if isinstance(obj, dict):
        return {k: _rewrite_paths_in_obj(v, old_prefix, new_prefix) for k, v in obj.items()}
    return obj


def _detect_old_prefix(cfg: Dict[str, Any]) -> str:
    data_dir = str(cfg.get("base", {}).get("data_dir", ""))
    # Strip trailing /<node_idx>
    if "/" in data_dir:
        return data_dir.rsplit("/", 1)[0]
    return ""


def get_rest_ledger(api_addr: str, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    try:
        r = requests.get(f"http://{api_addr}/v1", timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


class AptosAdapter(PlatformAdapter):
    """BCFuzzer PlatformAdapter for Aptos (unmodified aptos-node + standalone bcfuzzer-aptos-tx)."""

    platform_name = "aptos"
    profiles = list(APTOS_PROFILES)
    max_controlled_nodes = 1

    def __init__(
        self,
        port_allocator: PortAllocator,
        node_bin: str = APTOS_NODE_BIN,
        tx_bin: str = APTOS_TX_BIN,
    ):
        super().__init__(port_allocator)
        self.node_bin = node_bin
        self.tx_bin = tx_bin

    def get_config_schema(self) -> List[ConfigItem]:
        return build_aptos_schema()

    def get_interaction_corpus(self) -> List[InteractionSeed]:
        return build_aptos_interactions()

    @staticmethod
    def _port_free(port: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def _ensure_free_port(self, port: int, used: set) -> int:
        if port not in used and self._port_free(port):
            used.add(port)
            return port
        for _ in range(200):
            cand = self.port_allocator.allocate_block(1)[0]
            self.port_allocator.release_block([cand])
            if cand not in used and self._port_free(cand):
                used.add(cand)
                return cand
        # Fallback to OS-assigned ephemeral free port
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        cand = s.getsockname()[1]
        s.close()
        used.add(cand)
        return cand

    def _clone_swarm(self, work_dir: Path, profile: str) -> Tuple[Path, List[int]]:
        tpl_name = "fast_epoch_enc_10v_vfn" if profile == "aptos_val_vfn_enc" else "default_10v_vfn_pfn"
        src = APTOS_TPL_ROOT / tpl_name
        dst = work_dir / "swarm"
        shutil.copytree(src, dst)

        if profile == "aptos_validators":
            node_ids = list(range(10))
        elif profile in ("aptos_val_vfn", "aptos_val_vfn_enc"):
            node_ids = list(range(11))
        else:
            node_ids = list(range(12))

        used_ports: set = set()
        for nid in node_ids:
            ny = dst / str(nid) / "node.yaml"
            if not ny.exists():
                continue
            cfg = yaml.safe_load(ny.read_text())
            old_prefix = _detect_old_prefix(cfg)
            if old_prefix:
                cfg = _rewrite_paths_in_obj(cfg, old_prefix, str(dst))
            # Remap any busy local service port to avoid host port collisions
            if isinstance(cfg.get("inspection_service"), dict) and "port" in cfg["inspection_service"]:
                cfg["inspection_service"]["port"] = self._ensure_free_port(int(cfg["inspection_service"]["port"]), used_ports)
            if isinstance(cfg.get("admin_service"), dict) and "port" in cfg["admin_service"]:
                cfg["admin_service"]["port"] = self._ensure_free_port(int(cfg["admin_service"]["port"]), used_ports)
            if isinstance(cfg.get("api"), dict) and "address" in cfg["api"]:
                host, ps = str(cfg["api"]["address"]).rsplit(":", 1)
                cfg["api"]["address"] = f"{host}:{self._ensure_free_port(int(ps), used_ports)}"
            if isinstance(cfg.get("storage"), dict) and "backup_service_address" in cfg["storage"]:
                host, ps = str(cfg["storage"]["backup_service_address"]).rsplit(":", 1)
                cfg["storage"]["backup_service_address"] = f"{host}:{self._ensure_free_port(int(ps), used_ports)}"
            ny.write_text(yaml.safe_dump(cfg, sort_keys=False))

        return dst, node_ids

    def _extract_vfn_public_target(self, swarm_dir: Path) -> Tuple[int, str]:
        """Read target VFN (10) public TCP listen port & Noise IK public key from its node.yaml."""
        cfg10 = yaml.safe_load((swarm_dir / "10" / "node.yaml").read_text())
        pub_port = 33329
        noise_pub = ""
        for net in cfg10.get("full_node_networks", []):
            if net.get("network_id") == "public":
                m = re.search(r"/tcp/(\d+)", str(net.get("listen_address", "")))
                if m:
                    pub_port = int(m.group(1))
            elif isinstance(net.get("network_id"), dict) and net["network_id"].get("private") == "vfn":
                # VFN shares v0/vfn-identity.yaml so its noise pubkey matches v0's VFN seed pubkey
                seeds = net.get("seeds") or {}
                for peer_val in seeds.values():
                    ks = peer_val.get("keys") or []
                    if ks:
                        noise_pub = str(ks[0]).removeprefix("0x")
                        break
        return pub_port, noise_pub

    def _apply_yaml_mutations(self, swarm_dir: Path, placement: ConfigPlacement) -> None:
        for m in placement.mutations:
            if m.carrier != ConfigCarrier.NODE_CONFIG:
                continue
            if placement.scope == PlacementScope.EXTERNAL_PEER and m.item_key == "yaml.pfn.synthetic_seed_fanout":
                # Mutate PFN (node 11) public network config
                ny11 = swarm_dir / "11" / "node.yaml"
                cfg11 = yaml.safe_load(ny11.read_text())
                pub_port, noise_pub = self._extract_vfn_public_target(swarm_dir)
                val = m.value if isinstance(m.value, dict) else {}
                n_seeds = int(val.get("synthetic_peer_count", 200))
                addr_str = f"/ip4/127.0.0.1/tcp/{pub_port}/noise-ik/0x{noise_pub}/handshake/0"
                seeds = {}
                for i in range(n_seeds):
                    pid = f"fe00{(i >> 8) & 0xff:02x}{i & 0xff:02x}" + "00" * 28
                    seeds[pid] = {
                        "addresses": [addr_str],
                        "keys": [f"0x{noise_pub}"],
                        "role": "Upstream",
                    }
                for net in cfg11.get("full_node_networks", []):
                    if net.get("network_id") == "public":
                        net["seeds"] = seeds
                        net["seed_addrs"] = {}
                        net["discovery_method"] = "none"
                        net["discovery_methods"] = []
                        for k in (
                            "connectivity_check_interval_ms",
                            "max_connection_delay_ms",
                            "connection_backoff_base",
                            "num_dials_before_backoff",
                            "max_outbound_connections",
                            "max_parallel_peer_latency_pings",
                        ):
                            if k in val:
                                net[k] = val[k]
                ny11.write_text(yaml.safe_dump(cfg11, sort_keys=False))
                continue

            # Validator 0 mutation
            ny0 = swarm_dir / "0" / "node.yaml"
            cfg0 = yaml.safe_load(ny0.read_text())
            if isinstance(m.value, dict):
                for subk, subv in m.value.items():
                    deep_set_path(cfg0, subk, subv)
            else:
                k = m.item_key[len("yaml."):] if m.item_key.startswith("yaml.") else m.item_key
                deep_set_path(cfg0, k, m.value)
            ny0.write_text(yaml.safe_dump(cfg0, sort_keys=False))

        # Optional test-only watchdog accelerator on VFN (10) when explicitly specified in metadata
        wd_secs = placement.extra_options.get("vfn_watchdog_secs")
        if wd_secs and (swarm_dir / "10" / "node.yaml").exists():
            ny10 = swarm_dir / "10" / "node.yaml"
            cfg10 = yaml.safe_load(ny10.read_text())
            deep_set_path(cfg10, "state_sync.aptos_data_client.progress_check_max_stall_time_secs", int(wd_secs))
            ny10.write_text(yaml.safe_dump(cfg10, sort_keys=False))

    def _spawn_aptos_node(self, pgm: ProcessGroupManager, swarm_dir: Path, nid: int, role: str):
        # Pin each aptos-node to 6 dedicated cores to avoid 128-thread tokio/rayon oversubscription
        c0 = (nid * 6) % 120
        affinity = f"{c0}-{c0 + 5}"
        ndir = swarm_dir / str(nid)
        return pgm.spawn(
            name=f"node{nid}",
            role=role,
            cmd=[self.node_bin, "-f", str(ndir / "node.yaml")],
            cwd=ndir,
            log_path=ndir / "log",
            cpu_affinity=affinity,
        )

    @staticmethod
    def _api_addr(swarm_dir: Path, nid: int) -> str:
        cfg = yaml.safe_load((swarm_dir / str(nid) / "node.yaml").read_text())
        return str(cfg["api"]["address"])

    def _wait_validator_ready(self, api_addr: str, timeout: float = 40.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = get_rest_ledger(api_addr)
            if st and int(st.get("ledger_version", 0)) >= 1:
                return True
            time.sleep(1.0)
        return False

    def execute_test(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        t0 = time.time()
        work_dir = make_temp_workdir("bcfuzz_aptos_")
        pgm = ProcessGroupManager(work_dir)
        try:
            swarm_dir, node_ids = self._clone_swarm(work_dir, placement.profile)
            self._apply_yaml_mutations(swarm_dir, placement)

            sid = interaction.seed_id
            if sid == "aptos_dkg_epoch_observe":
                obs = self._run_dkg_epoch_observe(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_vfn_storage_sync":
                obs = self._run_vfn_storage_sync(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_vfn_storage_sync_v2":
                obs = self._run_vfn_storage_sync_v2(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_vfn_observer_sync":
                obs = self._run_vfn_observer_sync(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_pfn_inbound_storm":
                obs = self._run_pfn_inbound_storm(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_encrypted_tx_vfn":
                obs = self._run_encrypted_tx_vfn(pgm, swarm_dir, placement, interaction)
            elif sid == "aptos_qs_batch_request_load":
                obs = self._run_qs_batch_request_load(pgm, swarm_dir, placement, interaction)
            else:
                obs = self._run_dkg_epoch_observe(pgm, swarm_dir, placement, interaction)

            obs.duration_secs = time.time() - t0
            return obs
        finally:
            pgm.terminate_all()
            safe_rmtree(work_dir)

    def _collect_nodes(self, procs: List[Any], swarm_dir: Path) -> List[NodeObservation]:
        out = []
        for p in procs:
            nid = int(p.name.replace("node", ""))
            log_p = swarm_dir / str(nid) / "log"
            log_txt = read_file_text(log_p, max_bytes=800_000)
            lbytes = log_p.stat().st_size if log_p.exists() else 0
            ver = None
            if p.is_alive():
                st = get_rest_ledger(self._api_addr(swarm_dir, nid), timeout=1.5)
                if st:
                    ver = int(st.get("ledger_version", 0))
            out.append(
                NodeObservation(
                    node_id=p.name,
                    role=p.role,
                    alive=p.is_alive(),
                    exit_code=p.poll(),
                    height=ver,
                    log_bytes=lbytes,
                    log_excerpt=build_log_excerpt(log_txt, APTOS_LOG_KEYWORDS, tail_bytes=6144),
                )
            )
        return out

    # --- AP-03 ---
    def _run_dkg_epoch_observe(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        self._wait_validator_ready(self._api_addr(swarm_dir, 1), timeout=35.0)
        time.sleep(65.0)

        total_pending_rpcs = 0
        total_aug_data = 0
        for i in range(1, 10):
            txt = read_file_text(swarm_dir / str(i) / "log", max_bytes=4_000_000)
            total_pending_rpcs += txt.count("Too many pending RPCs: 100")
            total_aug_data += txt.count('"event":"ReceiveAugData"')

        cm = {
            "honest_inbound_rpc_saturated": total_pending_rpcs,
            "honest_receive_aug_data": total_aug_data,
            "amplification_summary": (
                f"Honest validators v1..v9 logged {total_pending_rpcs} 'Too many pending RPCs: 100' errors "
                f"and {total_aug_data} ReceiveAugData verifications"
            ),
            "affected_nodes": [f"node{i}" for i in range(1, 10)],
        }
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, swarm_dir),
            consensus_metrics=cm,
        )

    # --- AP-07 ---
    def _run_vfn_storage_sync(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        self._wait_validator_ready(self._api_addr(swarm_dir, 1), timeout=35.0)
        vfn = self._spawn_aptos_node(pgm, swarm_dir, 10, "vfn")
        procs.append(vfn)

        # Wait up to 48s (with vfn_watchdog_secs=30, VFN panics at ~34s; also tracks stall at version 0)
        deadline = time.time() + 48.0
        while time.time() < deadline:
            if not vfn.is_alive():
                break
            time.sleep(2.0)

        val_st = get_rest_ledger(self._api_addr(swarm_dir, 1)) or {}
        val_ver = int(val_st.get("ledger_version", 0))
        vfn_st = get_rest_ledger(self._api_addr(swarm_dir, 10)) if vfn.is_alive() else None
        vfn_ver = int(vfn_st.get("ledger_version", 0)) if vfn_st else 0
        vfn_log = read_file_text(swarm_dir / "10" / "log", max_bytes=1_500_000)
        zero_chunk_errs = vfn_log.count("Found at least one optimal chunk size of zero")

        cm = {
            "validator1_version": val_ver,
            "vfn_version": vfn_ver,
            "vfn_alive": vfn.is_alive(),
            "vfn_exit_code": vfn.poll(),
            "zero_chunk_errors": zero_chunk_errs,
            "sync_peer_stalled": bool(val_ver >= 10 and vfn_ver == 0 and zero_chunk_errs > 0),
            "sync_stall_title": "Honest VFN permanently stalled at version 0 (zero OptimalChunkSizes) & watchdog panic",
            "sync_stall_summary": (
                f"validator1 reached version {val_ver}; VFN stuck at version {vfn_ver} with "
                f"{zero_chunk_errs} zero-chunk errors (alive={vfn.is_alive()}, rc={vfn.poll()})"
            ),
            "stalled_sync_nodes": ["node10"],
        }
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, swarm_dir),
            consensus_metrics=cm,
        )

    # --- AP-NEW-01 ---
    def _run_vfn_observer_sync(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        self._wait_validator_ready(self._api_addr(swarm_dir, 1), timeout=35.0)
        vfn = self._spawn_aptos_node(pgm, swarm_dir, 10, "vfn")
        procs.append(vfn)

        api0 = self._api_addr(swarm_dir, 0)
        api10 = self._api_addr(swarm_dir, 10)
        samples: List[Tuple[int, int, int]] = []
        t_start = time.time()
        while time.time() - t_start < 72.0:
            time.sleep(10.0)
            v0 = int((get_rest_ledger(api0) or {}).get("ledger_version", 0))
            v10 = int((get_rest_ledger(api10) or {}).get("ledger_version", 0))
            samples.append((int(time.time() - t_start), v0, v10))

        pub_log = read_file_text(swarm_dir / "0" / "log", max_bytes=1_500_000)
        vfn_log = read_file_text(swarm_dir / "10" / "log", max_bytes=1_500_000)
        sub_cnt = pub_log.count("New peer subscribed to consensus updates")
        unsub_cnt = pub_log.count("Peer unsubscribed from consensus updates")
        fallback_hit = "Waiting for state sync to complete fallback syncing!" in vfn_log
        stalled_samples = sum(1 for _, v0, v10 in samples if v0 >= 20 and v10 == 0)

        cm = {
            "version_samples": samples,
            "stalled_samples": stalled_samples,
            "subscribe_count": sub_cnt,
            "unsubscribe_count": unsub_cnt,
            "state_sync_fallback_triggered": fallback_hit,
            "sync_peer_stalled": bool(stalled_samples >= 3 and (unsub_cnt >= 1 or fallback_hit)),
            "sync_stall_title": "ConsensusPublisher buffered(0) deadlock stalls VFN at version 0 for 60s",
            "sync_stall_summary": (
                f"VFN stalled at version 0 for {stalled_samples}x10s samples (sub={sub_cnt}, unsub={unsub_cnt}, "
                f"fallback={fallback_hit}); samples={samples}"
            ),
            "stalled_sync_nodes": ["node10"],
        }
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, swarm_dir),
            consensus_metrics=cm,
        )

    # --- AP-09 ---
    def _run_pfn_inbound_storm(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "honest") for i in range(10)]
        self._wait_validator_ready(self._api_addr(swarm_dir, 1), timeout=50.0)
        vfn = self._spawn_aptos_node(pgm, swarm_dir, 10, "vfn")
        procs.append(vfn)
        # Wait until VFN REST API is up so public network listener is actively accepting connections
        deadline_vfn = time.time() + 20.0
        vfn_api = self._api_addr(swarm_dir, 10)
        while time.time() < deadline_vfn and vfn.is_alive():
            if get_rest_ledger(vfn_api, timeout=1.5) is not None:
                break
            time.sleep(1.0)
        time.sleep(3.0)

        # 12s baseline on honest VFN
        cpu_b0 = ProcTelemetry.get_cpu_secs(vfn.pid)
        t_b0 = time.time()
        base_rss = ProcTelemetry.get_rss_mb(vfn.pid)
        base_fds = ProcTelemetry.get_fd_count(vfn.pid)
        time.sleep(12.0)
        base_cpu_cores = (ProcTelemetry.get_cpu_secs(vfn.pid) - cpu_b0) / max(1.0, time.time() - t_b0)

        # Launch mutated unprivileged PFN (node 11)
        pfn = self._spawn_aptos_node(pgm, swarm_dir, 11, "external")
        procs.append(pfn)

        cpu_a0 = ProcTelemetry.get_cpu_secs(vfn.pid)
        t_a0 = time.time()
        peak_rss = base_rss
        peak_fds = base_fds
        rss_series = [base_rss]
        for _ in range(7):
            time.sleep(4.0)
            if vfn.is_alive():
                r = ProcTelemetry.get_rss_mb(vfn.pid)
                peak_rss = max(peak_rss, r)
                rss_series.append(r)
                peak_fds = max(peak_fds, ProcTelemetry.get_fd_count(vfn.pid))
        atk_cpu_cores = (ProcTelemetry.get_cpu_secs(vfn.pid) - cpu_a0) / max(1.0, time.time() - t_a0)

        vfn_log_p = swarm_dir / "10" / "log"
        # Count occurrences streamingly so huge logs don't blow memory
        incoming_cnt = 0
        tiebreak_cnt = 0
        if vfn_log_p.exists():
            with open(vfn_log_p, "r", errors="ignore") as fh:
                for line in fh:
                    if "Incoming connection from" in line:
                        incoming_cnt += 1
                    if "RequestedByPeerManager" in line:
                        tiebreak_cnt += 1

        nodes = self._collect_nodes(procs, swarm_dir)
        vfn_obs = next(n for n in nodes if n.node_id == "node10")
        vfn_obs.baseline_rss_mb = base_rss
        vfn_obs.peak_rss_mb = peak_rss
        vfn_obs.rss_series_mb = rss_series
        vfn_obs.cpu_cores_baseline = base_cpu_cores
        vfn_obs.cpu_cores_avg = atk_cpu_cores
        vfn_obs.baseline_fds = base_fds
        vfn_obs.peak_fds = peak_fds
        vfn_obs.metrics["inbound_conn_events"] = max(incoming_cnt, tiebreak_cnt)
        vfn_obs.metrics["tiebreak_drops"] = tiebreak_cnt
        vfn_obs.log_excerpt = (
            vfn_obs.log_excerpt
            + "\n\n=== LIVE /proc & INBOUND STORM TELEMETRY ===\n"
            + f"cpu_cores: {base_cpu_cores:.2f} -> {atk_cpu_cores:.2f}, rss_mb: {base_rss:.1f} -> {peak_rss:.1f}, "
            + f"fds: {base_fds} -> {peak_fds}, incoming_conn={incoming_cnt}, tiebreak_drops={tiebreak_cnt}, "
            + f"log_bytes={vfn_obs.log_bytes}"
        )

        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
        )

    # --- AP-W-05 ---
    def _run_encrypted_tx_vfn(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        # Launch 100%-default honest VFN (node 10) right away so it subscribes to v0 ConsensusPublisher
        vfn = self._spawn_aptos_node(pgm, swarm_dir, 10, "vfn")
        procs.append(vfn)

        api0 = self._api_addr(swarm_dir, 0)
        api10 = self._api_addr(swarm_dir, 10)
        self._wait_validator_ready(api0, timeout=45.0)

        # Wait until VFN is live-subscribed to v0's ConsensusObserver stream (not still state-syncing!)
        sub_deadline = time.time() + 45.0
        while time.time() < sub_deadline and vfn.is_alive():
            v0_log = read_file_text(swarm_dir / "0" / "log", max_bytes=1_000_000)
            vfn_st = get_rest_ledger(api10, timeout=1.5)
            vfn_ver = int(vfn_st.get("ledger_version", 0)) if vfn_st else 0
            if "New peer subscribed to consensus updates" in v0_log and vfn_ver >= 10:
                break
            time.sleep(1.5)
        time.sleep(2.0)

        # Submit ChunkyDKG encrypted transfer via standalone bcfuzzer-aptos-tx
        r = subprocess.run(
            [
                self.tx_bin,
                "--rest-url", f"http://{api0}",
                "--root-key-file", str(swarm_dir / "root_key"),
                "--mode", "encrypted",
                "--count", "2",
                "--wait-encryption-secs", "120",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=150,
        )
        # Wait up to 20s for VFN commit decision crash (buffer_item.rs:315 exit(12))
        deadline = time.time() + 20.0
        while time.time() < deadline and vfn.is_alive():
            time.sleep(0.5)

        nodes = self._collect_nodes(procs, swarm_dir)
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            tx_results={"aptos_tx_rc": r.returncode, "aptos_tx_out": r.stdout[-400:]},
        )

    # --- AP-HA-04 ---
    def _run_vfn_storage_sync_v2(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        self._wait_validator_ready(self._api_addr(swarm_dir, 1), timeout=50.0)
        vfn = self._spawn_aptos_node(pgm, swarm_dir, 10, "vfn")
        procs.append(vfn)

        # Observe for 38s: validators advance cleanly while VFN times out on silently dropped V2 sync RPCs
        time.sleep(38.0)

        val_st = get_rest_ledger(self._api_addr(swarm_dir, 1)) or {}
        val_ver = int(val_st.get("ledger_version", 0))
        vfn_st = get_rest_ledger(self._api_addr(swarm_dir, 10)) if vfn.is_alive() else None
        vfn_ver = int(vfn_st.get("ledger_version", 0)) if vfn_st else 0
        vfn_log = read_file_text(swarm_dir / "10" / "log", max_bytes=2_000_000)
        v2_timeouts = vfn_log.count("Rpc timed out")
        v2_reqs = vfn_log.count("v2_compressed") + vfn_log.count("GetTransactionDataWithProof")
        v0_log = read_file_text(swarm_dir / "0" / "log", max_bytes=2_000_000)
        v0_drops = v0_log.count("which is not supported")

        cm = {
            "validator1_version": val_ver,
            "vfn_version": vfn_ver,
            "vfn_alive": vfn.is_alive(),
            "v2_rpc_timeouts": v2_timeouts,
            "v2_request_errors": v2_reqs,
            "upstream_v2_silent_drops": v0_drops,
            "sync_peer_stalled": bool(val_ver >= 10 and vfn_ver == 0 and (v2_timeouts >= 1 or v0_drops >= 1)),
            "sync_stall_title": "Honest VFN permanently stalled at version 0 (upstream enable_transaction_data_v2=false silent drop)",
            "sync_stall_summary": (
                f"validator1 reached version {val_ver}; default VFN stuck at version {vfn_ver} with "
                f"{v2_timeouts} V2 RPC timeouts and {v0_drops} upstream silent drops"
            ),
            "stalled_sync_nodes": ["node10"],
        }
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, swarm_dir),
            consensus_metrics=cm,
        )

    # --- AP-HA-05 ---
    def _run_qs_batch_request_load(
        self,
        pgm: ProcessGroupManager,
        swarm_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_aptos_node(pgm, swarm_dir, i, "controlled" if i == 0 else "honest") for i in range(10)]
        api1 = self._api_addr(swarm_dir, 1)
        self._wait_validator_ready(api1, timeout=40.0)
        time.sleep(3.0)

        # Submit concurrent tx burst via standalone load generator so missing-batch pulls trigger
        load_bin = APTOS_LOADGEN_BIN if os.path.exists(APTOS_LOADGEN_BIN) else self.tx_bin
        r = subprocess.run(
            [load_bin, f"http://{api1}", str(swarm_dir / "root_key"), "2000", "4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=90,
        )
        # Allow retry ticks to amplify BatchRequestMsg traffic across honest validators
        time.sleep(22.0)

        per_node_batch_reqs: Dict[str, int] = {}
        for nid in range(1, 10):
            cfg_i = yaml.safe_load((swarm_dir / str(nid) / "node.yaml").read_text())
            insp_port = int(cfg_i.get("inspection_service", {}).get("port", 0))
            if not insp_port:
                continue
            try:
                resp = requests.get(f"http://127.0.0.1:{insp_port}/metrics", timeout=3.0)
                if resp.status_code == 200:
                    m = re.search(
                        r'aptos_consensus_received_msgs_count\{[^}]*type="BatchRequestMsg"[^}]*\}\s+([0-9.eE+-]+)',
                        resp.text,
                    )
                    if m:
                        per_node_batch_reqs[f"node{nid}"] = int(float(m.group(1)))
            except Exception:
                pass

        max_node_reqs = max(per_node_batch_reqs.values(), default=0)
        total_honest_reqs = sum(per_node_batch_reqs.values())
        cm = {
            "per_node_batch_request_msgs": per_node_batch_reqs,
            "max_honest_batch_request_msgs": max_node_reqs,
            "total_honest_batch_request_msgs": total_honest_reqs,
            "honest_inbound_rpc_saturated": total_honest_reqs,
            "amplification_summary": (
                f"Honest validators v1..v9 received {total_honest_reqs} BatchRequestMsg RPCs "
                f"(peak single honest validator={max_node_reqs}) under batch_request_num_peers=100000"
            ),
            "affected_nodes": sorted(per_node_batch_reqs.keys()) or ["node1"],
        }
        return ExecutionObservation(
            platform="aptos",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, swarm_dir),
            consensus_metrics=cm,
            tx_results={"loadgen_rc": r.returncode, "loadgen_out": r.stdout[-300:]},
        )
