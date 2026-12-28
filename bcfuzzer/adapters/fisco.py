"""FISCO BCOS v3.17.1 Platform Adapter for BCFuzzer (line-safe INI & reliable Web3/SDK helpers)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

_PYLIBS = os.environ.get("BCFUZZER_PYLIBS", "")
if _PYLIBS not in sys.path and os.path.isdir(_PYLIBS):
    sys.path.insert(0, _PYLIBS)

try:
    import rlp  # noqa: E402
    from eth_account import Account  # noqa: E402
except ImportError:  # pragma: no cover - optional for offline schema listing
    rlp = None  # type: ignore[assignment]
    Account = None  # type: ignore[assignment]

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
    get_ini_key_safe,
    make_temp_workdir,
    read_file_text,
    safe_rmtree,
    set_ini_key_safe,
)

FISCO_LOG_KEYWORDS = (
    "free(): invalid pointer",
    "SIGFPE",
    "SIGABRT",
    "addViewChangeReq",
    "InvalidSignature",
    "code=2002",
    "generateTransactionForRotating",
    "checkRotateTransactionValid",
    "NotEnoughCashError",
    "Account table not exist",
    "deploy failed due to status failed,status=16",
    "loadLedgerConfig",
    "resetConfig",
    "consensusLeaderPeriod",
    "asyncNotifySealProposal",
    "reachNewView",
    "minRequiredWeight",
    "committedIndex",
    "routerTable",
    "syncingHighestNumber",
)
from bcfuzzer.schemas.fisco_schema import (
    FISCO_PROFILES,
    build_fisco_interactions,
    build_fisco_schema,
)

FISCO_BIN = os.environ.get("BCFUZZER_FISCO_BIN", "/workspace/fisco-bcos/build/fisco-bcos-air/fisco-bcos")
BUILD_CHAIN_SH = os.environ.get("BCFUZZER_BUILD_CHAIN_SH", "/workspace/fisco-bcos/tools/BcosAirBuilder/build_chain.sh")
SDK_CP = (
    os.environ.get("BCFUZZER_FISCO_JAVA_CP", "/workspace/fisco-sdk/classes:/workspace/fisco-sdk/libs/*")

)
FISCO_TEMPLATE_CACHE = Path("/tmp/bcfuzzer_fisco_template_10")
_TEMPLATE_LOCK = threading.Lock()

# Minimal EVM counter contract: SLOAD(0) + 1 -> SSTORE(0)
COUNTER_INITCODE = "0x600a600c600039600a6000f360005460010160005500"
WEB3_TEST_KEY = "0x" + "22" * 32
WEB3_TEST_ACCT = Account.from_key(WEB3_TEST_KEY) if Account is not None else None


def web3_rpc(port: int, method: str, params: List[Any], timeout: float = 10.0) -> Dict[str, Any]:
    r = requests.post(
        f"http://127.0.0.1:{port}",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        timeout=timeout,
    )
    return r.json()


def get_block_number(port: int) -> Optional[int]:
    try:
        r = web3_rpc(port, "eth_blockNumber", [], timeout=3.0)
        if "result" in r:
            return int(r["result"], 16)
    except Exception:
        pass
    return None


def wait_web3_ready(ports: List[int], procs: List[Any], timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(not p.is_alive() for p in procs):
            return False
        if all(get_block_number(wp) is not None for wp in ports):
            return True
        time.sleep(0.35)
    return False


def send_web3_tx(port: int, nonce: int, to: Optional[str] = "0x000000000000000000000000000000000000dEaD", data: str = "0x") -> Dict[str, Any]:
    tx: Dict[str, Any] = {
        "nonce": nonce,
        "gasPrice": 0,
        "gas": 3000000,
        "value": 0,
        "data": data,
        "chainId": 20200,
    }
    if to is not None:
        tx["to"] = to
    signed = WEB3_TEST_ACCT.sign_transaction(tx)
    raw_bytes = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    raw = "0x" + raw_bytes.hex()
    return web3_rpc(port, "eth_sendRawTransaction", [raw], timeout=8.0)


def advance_blocks_w3(port: int, target_height: int, max_txs: int = 80, per_block_wait: float = 4.0) -> int:
    """Deterministically advance chain height via 1-tx-per-block Web3 RPC."""
    try:
        nonce = int(web3_rpc(port, "eth_getTransactionCount", [WEB3_TEST_ACCT.address, "latest"])["result"], 16)
    except Exception:
        nonce = 0
    for _ in range(max_txs):
        h = get_block_number(port) or 0
        if h >= target_height:
            return h
        try:
            send_web3_tx(port, nonce)
        except Exception:
            pass
        nonce += 1
        t0 = time.time()
        while time.time() - t0 < per_block_wait:
            time.sleep(0.15)
            h_now = get_block_number(port) or 0
            if h_now > h:
                break
    return get_block_number(port) or 0


def write_sdk_toml(path: Path, rpc_port: int, cert_dir: Path, account_dir: Path) -> None:
    account_dir.mkdir(parents=True, exist_ok=True)
    content = (
        '[cryptoMaterial]\n'
        f'certPath = "{cert_dir}"\n'
        'useSMCrypto = "false"\n'
        '[network]\n'
        f'peers = ["127.0.0.1:{rpc_port}"]\n'
        '[account]\n'
        f'keyStoreDir = "{account_dir}"\n'
        'accountFileFormat = "pem"\n'
        'createAccount = "true"\n'
        '[threadPool]\n'
        'channelProcessorThreadSize = "4"\n'
        'receiptProcessorThreadSize = "4"\n'
        'maxBlockingQueueSize = "10240"\n'
    )
    path.write_text(content)


def read_node_logs(node_dir: Path, max_bytes: int = 1_500_000) -> str:
    log_dir = node_dir / "log"
    if not log_dir.exists():
        return ""
    parts = []
    for f in sorted(log_dir.glob("*.log")):
        parts.append(read_file_text(f, max_bytes=max_bytes))
    return "\n".join(parts)


class FiscoAdapter(PlatformAdapter):
    """BCFuzzer PlatformAdapter for FISCO BCOS v3.17.1."""

    platform_name = "fisco"
    profiles = list(FISCO_PROFILES)
    max_controlled_nodes = 1

    def __init__(self, port_allocator: PortAllocator, binary_path: str = FISCO_BIN):
        super().__init__(port_allocator)
        self.binary_path = binary_path

    def get_config_schema(self) -> List[ConfigItem]:
        return build_fisco_schema()

    def get_interaction_corpus(self) -> List[InteractionSeed]:
        return build_fisco_interactions()

    def _ensure_template(self) -> Path:
        with _TEMPLATE_LOCK:
            if (FISCO_TEMPLATE_CACHE / "nodes" / "127.0.0.1" / "node9" / "config.ini").exists():
                return FISCO_TEMPLATE_CACHE
            if FISCO_TEMPLATE_CACHE.exists():
                shutil.rmtree(FISCO_TEMPLATE_CACHE, ignore_errors=True)
            FISCO_TEMPLATE_CACHE.parent.mkdir(parents=True, exist_ok=True)
            r = subprocess.run(
                [
                    "bash",
                    BUILD_CHAIN_SH,
                    "-l", "127.0.0.1:10",
                    "-e", self.binary_path,
                    "-o", str(FISCO_TEMPLATE_CACHE / "nodes"),
                    "-p", "30300,20200",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=60,
            )
            if r.returncode != 0:
                raise RuntimeError(f"build_chain_3171.sh failed: {r.stdout[-500:]}")
            return FISCO_TEMPLATE_CACHE

    def _clone_cluster(
        self,
        work_dir: Path,
        p2p_base: int,
        rpc_base: int,
        web3_base: int,
        num_nodes: int = 10,
        profile: str = "fisco_pbft_evm",
    ) -> Tuple[Path, List[Path], List[int], List[int], List[int]]:
        tmpl = self._ensure_template()
        src_host = tmpl / "nodes" / "127.0.0.1"
        dst_host = work_dir / "127.0.0.1"
        dst_host.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_host / "sdk", dst_host / "sdk")

        p2p_ports = [p2p_base + i for i in range(num_nodes)]
        rpc_ports = [rpc_base + i for i in range(num_nodes)]
        web3_ports = [web3_base + i for i in range(num_nodes)]
        peers_json = {"nodes": [f"127.0.0.1:{p}" for p in p2p_ports]}

        node_dirs: List[Path] = []
        for i in range(num_nodes):
            ndst = dst_host / f"node{i}"
            shutil.copytree(
                src_host / f"node{i}",
                ndst,
                ignore=shutil.ignore_patterns("data", "log", "*.log"),
            )
            node_dirs.append(ndst)
            (ndst / "nodes.json").write_text(json.dumps(peers_json))

            ini_path = ndst / "config.ini"
            set_ini_key_safe(ini_path, "p2p", "listen_port", p2p_ports[i])
            set_ini_key_safe(ini_path, "rpc", "listen_port", rpc_ports[i])
            set_ini_key_safe(ini_path, "web3_rpc", "enable", True)
            set_ini_key_safe(ini_path, "web3_rpc", "listen_ip", "127.0.0.1")
            set_ini_key_safe(ini_path, "web3_rpc", "listen_port", web3_ports[i])
            set_ini_key_safe(ini_path, "web3_rpc", "thread_count", 2)

            gen_path = ndst / "config.genesis"
            if profile == "fisco_rpbft_evm":
                set_ini_key_safe(gen_path, "consensus", "consensus_type", "rpbft")
                set_ini_key_safe(gen_path, "consensus", "epoch_sealer_num", 4)
                set_ini_key_safe(gen_path, "consensus", "epoch_block_num", 10)
            elif profile == "fisco_pbft_wasm":
                set_ini_key_safe(gen_path, "executor", "is_wasm", True)

        return dst_host, node_dirs, p2p_ports, rpc_ports, web3_ports

    def _apply_genesis_mutations(self, node_dirs: List[Path], placement: ConfigPlacement) -> None:
        extra_gen = placement.extra_options.get("genesis_override", {})
        for k, v in extra_gen.items():
            sec, opt = k.split(".", 1)
            for nd in node_dirs:
                set_ini_key_safe(nd / "config.genesis", sec, opt, v)

        for m in placement.mutations:
            if m.carrier != ConfigCarrier.CHAIN_GENESIS:
                continue
            if m.item_key == "genesis.consensus.vote_weights" and isinstance(m.value, list):
                for nd in node_dirs:
                    gp = nd / "config.genesis"
                    for idx, w in enumerate(m.value):
                        old = get_ini_key_safe(gp, "consensus", f"node.{idx}")
                        if old:
                            nid = old.split(":")[0].strip()
                            set_ini_key_safe(gp, "consensus", f"node.{idx}", f"{nid}: {w}")
            elif m.item_key == "genesis.consensus.duplicate_node_ids" and isinstance(m.value, dict):
                dup_cnt = int(m.value.get("duplicate_count", 4))
                for nd in node_dirs:
                    gp = nd / "config.genesis"
                    node0_val = get_ini_key_safe(gp, "consensus", "node.0")
                    if node0_val:
                        for idx in range(len(node_dirs) - dup_cnt, len(node_dirs)):
                            set_ini_key_safe(gp, "consensus", f"node.{idx}", node0_val)
            elif isinstance(m.value, dict):
                for subk, subv in m.value.items():
                    sec, opt = subk.split(".", 1)
                    for nd in node_dirs:
                        set_ini_key_safe(nd / "config.genesis", sec, opt, subv)
            else:
                parts = m.item_key.split(".")
                if len(parts) >= 3 and parts[0] == "genesis":
                    sec, opt = parts[1], ".".join(parts[2:])
                    for nd in node_dirs:
                        set_ini_key_safe(nd / "config.genesis", sec, opt, m.value)

    def _apply_node_ini_mutations(
        self,
        node_dir: Path,
        placement: ConfigPlacement,
        resolved_peer1_id: Optional[str] = None,
    ) -> None:
        for m in placement.mutations:
            if m.carrier != ConfigCarrier.NODE_CONFIG:
                continue
            if isinstance(m.value, dict) and m.value.get("mode") == "rotating_large":
                continue
            parts = m.item_key.split(".")
            if len(parts) >= 3 and parts[0] == "ini":
                sec, opt = parts[1], ".".join(parts[2:])
                val = resolved_peer1_id if (m.value == "__PEER1_P2PID__" and resolved_peer1_id) else m.value
                set_ini_key_safe(node_dir / "config.ini", sec, opt, val)

    def _spawn_node(
        self,
        pgm: ProcessGroupManager,
        node_dir: Path,
        idx: int,
        role: str,
        memory_max: Optional[str] = None,
    ):
        # Pin each FISCO node to 4 cores so TBB creates 4 threads instead of 128 threads/node
        c0 = (idx * 4) % 120
        affinity = f"{c0}-{c0 + 3}"
        return pgm.spawn(
            name=f"node{idx}",
            role=role,
            cmd=[self.binary_path, "-c", "config.ini", "-g", "config.genesis"],
            cwd=node_dir,
            log_path=node_dir / "stdout.log",
            stderr_path=node_dir / "stderr.log",
            memory_max=memory_max,
            cpu_affinity=affinity,
        )

    def execute_test(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        t0 = time.time()
        work_dir = make_temp_workdir("bcfuzz_fisco_")
        ports = self.port_allocator.allocate_block(36)
        pgm = ProcessGroupManager(work_dir)
        try:
            p2p_base = ports[0]
            rpc_base = ports[12]
            web3_base = ports[24]
            dst_host, node_dirs, p2p_ports, rpc_ports, web3_ports = self._clone_cluster(
                work_dir, p2p_base, rpc_base, web3_base, num_nodes=10, profile=placement.profile
            )

            sid = interaction.seed_id
            if sid == "fisco_rotating_reconnect_oom":
                obs = self._run_rotating_reconnect_oom(pgm, node_dirs, placement, interaction)
            elif sid == "fisco_external_selfsigned_join":
                obs = self._run_external_rogue_join(pgm, dst_host, node_dirs, p2p_ports, rpc_ports, web3_ports, placement, interaction)
            elif sid == "fisco_advance_and_kill_mutant":
                obs = self._run_advance_and_kill(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_hot_reload_txs":
                obs = self._run_hot_reload_txs(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_expired_tx_replay":
                obs = self._run_expired_tx_replay(pgm, dst_host, node_dirs, rpc_ports, web3_ports, placement, interaction)
            elif sid == "fisco_invalid_sig_rotation":
                obs = self._run_invalid_sig_rotation(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_quorum_loss_isolation":
                obs = self._run_quorum_loss_isolation(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_sysconfig_period_advance":
                obs = self._run_sysconfig_period_advance(pgm, dst_host, node_dirs, rpc_ports, web3_ports, placement, interaction)
            elif sid == "fisco_fresh_eoa_zero_gas":
                obs = self._run_fresh_eoa_zero_gas(pgm, dst_host, node_dirs, rpc_ports, web3_ports, placement, interaction)
            elif sid == "fisco_syscontract_probe":
                obs = self._run_syscontract_probe(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_epoch_advance":
                obs = self._run_epoch_advance(pgm, node_dirs, web3_ports, placement, interaction)
            elif sid == "fisco_single_tx":
                obs = self._run_single_tx(pgm, node_dirs, web3_ports, placement, interaction)
            else:
                obs = self._run_startup_audit(pgm, node_dirs, web3_ports, placement, interaction)

            obs.duration_secs = time.time() - t0
            return obs
        finally:
            pgm.terminate_all()
            self.port_allocator.release_block(ports)
            safe_rmtree(work_dir)

    def _collect_node_obs(
        self,
        procs: List[Any],
        node_dirs: List[Path],
        web3_ports: List[int],
        extra_keywords: Tuple[str, ...] = (),
    ) -> List[NodeObservation]:
        out = []
        kws = FISCO_LOG_KEYWORDS + extra_keywords if extra_keywords else FISCO_LOG_KEYWORDS
        for idx, p in enumerate(procs):
            nd = node_dirs[idx] if idx < len(node_dirs) else None
            h = get_block_number(web3_ports[idx]) if (idx < len(web3_ports) and p.is_alive()) else None
            err_txt = read_file_text(p.stderr_path, 16384)
            stdout_txt = read_file_text(p.log_path, 8192)
            log_txt = read_node_logs(nd, max_bytes=400_000) if nd else ""
            out.append(
                NodeObservation(
                    node_id=p.name,
                    role=p.role,
                    alive=p.is_alive(),
                    exit_code=p.poll(),
                    height=h,
                    stderr_excerpt=(err_txt + "\n" + stdout_txt)[-16384:],
                    log_excerpt=build_log_excerpt(log_txt, kws, tail_bytes=6144),
                )
            )
        return out

    # ------------------------------------------------------------------
    # Startup Audit (FB-NEW-14, FB-NEW-15)
    # ------------------------------------------------------------------
    def _run_startup_audit(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        if placement.scope == PlacementScope.SINGLE_VALIDATOR:
            self._apply_node_ini_mutations(node_dirs[0], placement)
        else:
            for nd in node_dirs:
                self._apply_node_ini_mutations(nd, placement)

        procs = [
            self._spawn_node(
                pgm, node_dirs[i], i,
                "controlled" if (i == 0 and placement.scope == PlacementScope.SINGLE_VALIDATOR) else "honest",
            )
            for i in range(len(node_dirs))
        ]
        ready = wait_web3_ready(web3_ports, procs, timeout=25.0)
        time.sleep(2.0)
        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)

        if not ready or any(not n.alive for n in nodes):
            has_crash = any(
                (not n.alive and n.exit_code not in (None, 0))
                or "free(): invalid pointer" in n.stderr_excerpt
                for n in nodes
            )
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG if has_crash else AdmissionStatus.CLEAN_REJECTED,
                admission_detail="FISCO startup failure",
                nodes=nodes,
            )

        config_audit: Dict[str, Any] = {}
        log0 = read_node_logs(node_dirs[0], max_bytes=500_000)
        m_load = re.search(r"loadLedgerConfig[^\n]*leader_period=(\d+)", log0)
        m_rt = re.search(r"resetConfig[^\n]*leaderPeriod=(\d+)", log0)
        if m_load and m_rt:
            loaded_lp = int(m_load.group(1))
            runtime_lp = int(m_rt.group(1))
            config_audit = {
                "loaded_leader_period": loaded_lp,
                "runtime_leader_period": runtime_lp,
                "groupinfo_reports_loaded": f'"consensusLeaderPeriod":{loaded_lp}' in log0,
                "silent_mismatch": loaded_lp != runtime_lp,
                "title": f"Silent config drop: genesis leader_period={loaded_lp} overridden to runtime leaderPeriod={runtime_lp}",
                "summary": f"Node loaded & advertised leader_period={loaded_lp}, but PBFT runtime resetConfig applied leaderPeriod={runtime_lp}",
                "affected_nodes": [f"node{i}" for i in range(len(node_dirs))],
            }

        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            config_audit=config_audit,
        )

    # ------------------------------------------------------------------
    # Single Tx (FB-NEW-01 SIGFPE, FB-NEW-11 dup nodeIDs)
    # ------------------------------------------------------------------
    def _run_single_tx(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        self._apply_node_ini_mutations(node_dirs[0], placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )

        time.sleep(3.5)
        try:
            send_web3_tx(web3_ports[1], 0)
        except Exception:
            pass
        time.sleep(5.5)
        if all(p.is_alive() for p in procs) and (get_block_number(web3_ports[1]) or 0) == 0:
            try:
                send_web3_tx(web3_ports[1], 1)
            except Exception:
                pass
            time.sleep(6.0)

        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        alive_cnt = sum(1 for n in nodes if n.alive)
        heights = [n.height for n in nodes if n.height is not None]
        max_h = max(heights) if heights else 0

        cm: Dict[str, Any] = {"alive_count": alive_cnt, "heights": [n.height for n in nodes]}
        if alive_cnt == len(node_dirs) and max_h == 0:
            log0 = read_node_logs(node_dirs[0], max_bytes=300_000)
            vc_cnt = log0.count("addViewChangeReq")
            cm.update(
                {
                    "honest_stalled": True,
                    "view_change_reqs": vc_cnt,
                    "stall_title": "10/10 nodes permanently deadlocked at height 0 (cannot reach PBFT quorum)",
                    "stall_summary": f"All {alive_cnt} nodes alive at height 0 after tx submission (addViewChangeReq={vc_cnt})",
                    "stalled_nodes": [n.node_id for n in nodes],
                }
            )

        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # RPBFT Epoch Advance (FB-12)
    # ------------------------------------------------------------------
    def _run_epoch_advance(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)
        advance_blocks_w3(web3_ports[1], target_height=13, max_txs=16, per_block_wait=3.5)
        time.sleep(5.0)

        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        heights = [n.height or 0 for n in nodes]
        all_logs = read_node_logs(node_dirs[0], 400_000) + read_node_logs(node_dirs[1], 400_000) + read_node_logs(node_dirs[2], 400_000)
        rot_fail = all_logs.count("generateTransactionForRotating failed")
        rot_wrong = all_logs.count("checkRotateTransactionValid failed")

        cm: Dict[str, Any] = {"heights": heights, "rot_fail": rot_fail, "rot_wrong": rot_wrong}
        if max(heights) <= 9 and (rot_fail > 0 or rot_wrong > 0):
            cm.update(
                {
                    "honest_stalled": True,
                    "stall_title": f"RPBFT epoch-boundary permanent deadlock at height {max(heights)}",
                    "stall_summary": (
                        f"All 10 nodes stalled at height {max(heights)} across epoch boundary "
                        f"(rot_fail={rot_fail}, checkRotateValid={rot_wrong})"
                    ),
                    "stalled_nodes": [n.node_id for n in nodes],
                }
            )
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Hot Reload + Advance & Kill Mutant (FB-01)
    # ------------------------------------------------------------------
    def _run_advance_and_kill(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_node(pgm, node_dirs[i], i, "controlled" if i == 0 else "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.0)
        advance_blocks_w3(web3_ports[1], target_height=2, max_txs=6)
        time.sleep(1.5)

        pgm.terminate_proc(procs[0])
        self._apply_node_ini_mutations(node_dirs[0], placement)
        procs[0] = self._spawn_node(pgm, node_dirs[0], 0, "controlled")
        if not wait_web3_ready([web3_ports[0]], [procs[0]], timeout=15.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(3.5)

        # Advance node0 past DEFAULT_PIPELINE_SIZE (50) -> height >= 56
        h0_peak = advance_blocks_w3(web3_ports[0], target_height=56, max_txs=75, per_block_wait=2.5)
        time.sleep(2.5)
        honest_before_kill = [get_block_number(web3_ports[i]) or 0 for i in range(1, 10)]

        # Kill node0 and submit fresh txs to honest node1
        pgm.terminate_proc(procs[0])
        time.sleep(2.0)
        try:
            nonce = int(web3_rpc(web3_ports[1], "eth_getTransactionCount", [WEB3_TEST_ACCT.address, "latest"])["result"], 16)
        except Exception:
            nonce = 100
        for j in range(4):
            try:
                send_web3_tx(web3_ports[1], nonce + j)
            except Exception:
                pass
            time.sleep(0.8)
        time.sleep(10.0)
        honest_after = [get_block_number(web3_ports[i]) or 0 for i in range(1, 10)]

        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        nodes[0].metrics["intentionally_stopped"] = True
        stalled = h0_peak >= 54 and max(honest_after) == max(honest_before_kill) and max(honest_after) < 20
        cm = {
            "node0_peak_height": h0_peak,
            "honest_before_kill": honest_before_kill,
            "honest_after_kill": honest_after,
            "honest_stalled": stalled,
            "stall_severity": "critical",
            "stall_title": f"All 9 honest validators permanently frozen at height {max(honest_after)} after killing node0",
            "stall_summary": f"node0 reached height {h0_peak}; after killing node0 and sending fresh txs, honest node1..9 stayed frozen at {honest_after}",
            "stalled_nodes": [f"node{i}" for i in range(1, 10)],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Hot Reload + Normal Txs (FB-02: peer UUID hijack)
    # ------------------------------------------------------------------
    def _run_hot_reload_txs(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        procs = [self._spawn_node(pgm, node_dirs[i], i, "controlled" if i == 0 else "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)
        log1_init = read_node_logs(node_dirs[1], max_bytes=300_000)
        m_id = re.search(r"(?:p2pID|uuid)=([0-9a-fA-F]{120,})", log1_init)
        peer1_id = m_id.group(1) if m_id else None

        pgm.terminate_proc(procs[0])
        self._apply_node_ini_mutations(node_dirs[0], placement, resolved_peer1_id=peer1_id)
        procs[0] = self._spawn_node(pgm, node_dirs[0], 0, "controlled")
        if not wait_web3_ready([web3_ports[0]], [procs[0]], timeout=15.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(4.0)
        advance_blocks_w3(web3_ports[2], target_height=5, max_txs=8, per_block_wait=3.0)
        time.sleep(4.0)

        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        vc1 = read_node_logs(node_dirs[1], max_bytes=500_000).count("addViewChangeReq")
        vc2 = read_node_logs(node_dirs[2], max_bytes=500_000).count("addViewChangeReq")
        cm = {
            "heights": [n.height for n in nodes],
            "node1_view_changes": vc1,
            "node2_view_changes": vc2,
            "honest_view_changes": max(vc1, vc2),
            "view_change_summary": f"Honest peers recorded view-change storm (node1={vc1}, node2={vc2}); heights={[n.height for n in nodes]}",
            "affected_nodes": ["node1", "node2"],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Rotating Reconnect OOM (FB-RC-07)
    # ------------------------------------------------------------------
    def _run_rotating_reconnect_oom(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        for nd in node_dirs:
            set_ini_key_safe(nd / "config.ini", "log", "level", "warning")

        use_cgroup = pgm.systemd_scope_available()
        procs: List[Any] = [None] * len(node_dirs)
        for i in range(1, len(node_dirs)):
            mem_cap = "1G" if (i == 1 and use_cgroup) else None
            procs[i] = self._spawn_node(pgm, node_dirs[i], i, "honest", memory_max=mem_cap)
        time.sleep(5.0)

        base_rss1 = ProcTelemetry.get_rss_mb(procs[1].pid)
        rss_series: List[float] = [base_rss1]
        peak_rss1 = base_rss1

        size_bytes = 24 * 1024 * 1024
        max_cycles = 20
        for m in placement.mutations:
            if isinstance(m.value, dict) and m.value.get("mode") == "rotating_large":
                size_bytes = int(m.value.get("size_bytes", size_bytes))
                max_cycles = int(m.value.get("cycles", max_cycles))

        payload_prefix = "U" * size_bytes
        oom_cycle = None
        for cyc in range(1, max_cycles + 1):
            set_ini_key_safe(node_dirs[0] / "config.ini", "p2p", "uuid", f"{payload_prefix}{cyc:08d}")
            p0 = self._spawn_node(pgm, node_dirs[0], 0, "controlled")
            procs[0] = p0
            time.sleep(3.5)
            pgm.terminate_proc(p0)

            if not procs[1].is_alive():
                oom_cycle = cyc
                break
            cur_rss = ProcTelemetry.get_rss_mb(procs[1].pid)
            peak_rss1 = max(peak_rss1, cur_rss)
            rss_series.append(cur_rss)
            if not use_cgroup and (cur_rss - base_rss1) >= 400.0 and cyc >= 6:
                break

        nodes = []
        for idx, p in enumerate(procs):
            if p is None:
                continue
            nobs = NodeObservation(
                node_id=p.name,
                role=p.role,
                alive=p.is_alive(),
                exit_code=p.poll(),
            )
            if idx == 0:
                nobs.metrics["intentionally_stopped"] = True
            if idx == 1:
                nobs.baseline_rss_mb = base_rss1
                nobs.peak_rss_mb = peak_rss1
                nobs.rss_series_mb = rss_series
                nobs.stderr_excerpt = read_file_text(p.stderr_path, 8192)
                nobs.log_excerpt = (
                    read_node_logs(node_dirs[1], max_bytes=8192)
                    + f"\n\n=== LIVE /proc/pid/status VmRSS SERIES (MiB) ===\n"
                    + f"baseline={base_rss1:.1f} MiB, peak={peak_rss1:.1f} MiB, oom_cycle={oom_cycle}, exit_code={p.poll()}\n"
                    + "series=" + ", ".join(f"{r:.1f}" for r in rss_series)
                )
                if oom_cycle is not None or (not p.is_alive() and p.poll() in (-9, 137)):
                    nobs.metrics["oom_killed"] = True
                    nobs.metrics["oom_cycle"] = oom_cycle
            nodes.append(nobs)

        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
        )

    # ------------------------------------------------------------------
    # External Self-Signed Peer Join (FB-05)
    # ------------------------------------------------------------------
    def _run_external_rogue_join(
        self,
        pgm: ProcessGroupManager,
        dst_host: Path,
        node_dirs: List[Path],
        p2p_ports: List[int],
        rpc_ports: List[int],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_ini_mutations(node_dirs[0], placement)
        for idx in (1, 5, 9):
            set_ini_key_safe(node_dirs[idx] / "config.ini", "log", "level", "trace")

        rogue_dir = dst_host / "rogue"
        shutil.copytree(node_dirs[0], rogue_dir, ignore=shutil.ignore_patterns("data", "log"))
        conf = rogue_dir / "conf"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(conf / "ssl.key")],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509", "-key", str(conf / "ssl.key"),
                "-out", str(conf / "ssl.crt"), "-days", "1", "-subj", "/CN=rogue-untrusted",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "ecparam", "-name", "secp256k1", "-genkey", "-noout", "-out", str(conf / "node.pem")],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        set_ini_key_safe(rogue_dir / "config.ini", "p2p", "listen_port", p2p_ports[-1] + 1)
        set_ini_key_safe(rogue_dir / "config.ini", "p2p", "enable_ssl_verify", False)
        set_ini_key_safe(rogue_dir / "config.ini", "rpc", "listen_port", rpc_ports[-1] + 1)
        set_ini_key_safe(rogue_dir / "config.ini", "web3_rpc", "listen_port", web3_ports[-1] + 1)
        (rogue_dir / "nodes.json").write_text(json.dumps({"nodes": [f"127.0.0.1:{p2p_ports[0]}"]}))

        procs = [self._spawn_node(pgm, node_dirs[i], i, "controlled" if i == 0 else "honest") for i in range(len(node_dirs))]
        rogue_p = pgm.spawn(
            name="rogue",
            role="external",
            cmd=[self.binary_path, "-c", "config.ini", "-g", "config.genesis"],
            cwd=rogue_dir,
            log_path=rogue_dir / "stdout.log",
            stderr_path=rogue_dir / "stderr.log",
        )
        procs.append(rogue_p)
        wait_web3_ready(web3_ports, procs[:10], timeout=25.0)
        time.sleep(8.0)

        rogue_log = read_node_logs(rogue_dir, max_bytes=300_000)
        m_rid = re.search(r"p2pID=([0-9a-fA-F]{8})", rogue_log)
        rogue_short = m_rid.group(1) if m_rid else ""
        if not rogue_short:
            m_rid2 = re.search(r"start P2PService[^\n]*id=([0-9a-fA-F]{8})", rogue_log)
            rogue_short = m_rid2.group(1) if m_rid2 else ""

        router_hits: Dict[str, int] = {}
        if rogue_short:
            for idx in (1, 5, 9):
                hl = read_node_logs(node_dirs[idx], max_bytes=800_000)
                cnt = len(re.findall(rf"routerTable[^\n]*dst={re.escape(rogue_short)}", hl))
                if cnt == 0:
                    cnt = hl.count(rogue_short)
                if cnt > 0:
                    router_hits[f"node{idx}"] = cnt

        net_metrics = {
            "rogue_short_id": rogue_short,
            "honest_router_hits": router_hits,
            "untrusted_peer_in_honest_router": len(router_hits),
            "affected_nodes": list(router_hits.keys()),
            "router_penetration_summary": (
                f"Self-signed rogue peer ({rogue_short}) penetrated {len(router_hits)} honest mTLS router tables: {router_hits}"
            ),
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_node_obs(
                procs[:10],
                node_dirs,
                web3_ports,
                extra_keywords=(rogue_short,) if rogue_short else (),
            ),
            network_metrics=net_metrics,
        )

    # ------------------------------------------------------------------
    # Expired Tx Replay (FB-03)
    # ------------------------------------------------------------------
    def _run_expired_tx_replay(
        self,
        pgm: ProcessGroupManager,
        dst_host: Path,
        node_dirs: List[Path],
        rpc_ports: List[int],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        self._apply_node_ini_mutations(node_dirs[0], placement)

        procs = [self._spawn_node(pgm, node_dirs[i], i, "controlled" if i == 0 else "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)

        acc_dir = dst_host / "sdk_account"
        toml0 = dst_host / "sdk0.toml"
        toml1 = dst_host / "sdk1.toml"
        write_sdk_toml(toml0, rpc_ports[0], dst_host / "sdk", acc_dir)
        write_sdk_toml(toml1, rpc_ports[1], dst_host / "sdk", acc_dir)

        r_dep = send_web3_tx(web3_ports[1], 0, to=None, data=COUNTER_INITCODE)
        dep_hash = r_dep.get("result")
        caddr = None
        for _ in range(30):
            time.sleep(0.5)
            rcpt = web3_rpc(web3_ports[1], "eth_getTransactionReceipt", [dep_hash]).get("result")
            if rcpt and rcpt.get("contractAddress"):
                caddr = rcpt["contractAddress"]
                break
        if not caddr:
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.ADMITTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )

        b_out = subprocess.run(
            ["java", "-cp", SDK_CP, "BuildTx2", caddr, "", "6"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25,
        ).stdout
        m_sig = re.search(r"SIGNED=(0x[0-9a-fA-F]+|[0-9a-fA-F]+)", b_out)
        m_hash = re.search(r"HASH=(0x[0-9a-fA-F]+)", b_out)
        if not m_sig or not m_hash:
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.ADMITTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
                tx_results={"build_err": b_out[-300:]},
            )
        signed_tx = m_sig.group(1)
        tx_hash = m_hash.group(1)

        subprocess.run(
            ["java", "-cp", SDK_CP, "FiscoTool", "sendraw", str(toml1), signed_tx],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25,
        )
        time.sleep(1.5)
        slot0_before = int(web3_rpc(web3_ports[1], "eth_getStorageAt", [caddr, "0x0", "latest"])["result"], 16)
        rcpt1 = web3_rpc(web3_ports[1], "eth_getTransactionReceipt", [tx_hash]).get("result") or {}
        blk_before = int(rcpt1.get("blockNumber", "0x0"), 16)

        # Advance chain to height 12 (past blockLimit(6) + block_limit(5) = 11)
        advance_blocks_w3(web3_ports[1], target_height=12, max_txs=15)

        # Replay exact expired tx via node0 while advancing through leader rotation
        replay_proc = subprocess.Popen(
            ["java", "-cp", SDK_CP, "FiscoTool", "sendraw", str(toml0), signed_tx],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        time.sleep(1.5)
        try:
            nonce = int(web3_rpc(web3_ports[1], "eth_getTransactionCount", [WEB3_TEST_ACCT.address, "latest"])["result"], 16)
        except Exception:
            nonce = 20
        for _ in range(18):
            h = get_block_number(web3_ports[1]) or 0
            try:
                send_web3_tx(web3_ports[1], nonce)
            except Exception:
                pass
            nonce += 1
            t0 = time.time()
            while time.time() - t0 < 3.0:
                time.sleep(0.2)
                if (get_block_number(web3_ports[1]) or 0) > h:
                    break
            s_now = int(web3_rpc(web3_ports[1], "eth_getStorageAt", [caddr, "0x0", "latest"])["result"], 16)
            if s_now >= 2:
                break
        try:
            replay_proc.wait(timeout=5)
        except Exception:
            replay_proc.kill()

        slots_after = [
            int(web3_rpc(wp, "eth_getStorageAt", [caddr, "0x0", "latest"])["result"], 16)
            for wp in web3_ports
        ]
        rcpt2 = web3_rpc(web3_ports[1], "eth_getTransactionReceipt", [tx_hash]).get("result") or {}
        blk_after = int(rcpt2.get("blockNumber", "0x0"), 16)

        replayed = slot0_before == 1 and all(s == 2 for s in slots_after) and blk_after > blk_before
        tx_res = {
            "contract": caddr,
            "tx_hash": tx_hash,
            "slot0_before": slot0_before,
            "slots_after": slots_after,
            "receipt_block_before": blk_before,
            "receipt_block_after": blk_after,
            "expired_tx_replayed": replayed,
            "affected_nodes": [f"node{i}" for i in range(10)],
            "replay_summary": (
                f"Expired tx {tx_hash[:14]}.. replayed across all 10 nodes: counter {slot0_before}->{slots_after[1]}, "
                f"honest receipt block overwritten {blk_before}->{blk_after}"
            ),
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            tx_results=tx_res,
        )

    # ------------------------------------------------------------------
    # Invalid Signature Rotation (FB-10)
    # ------------------------------------------------------------------
    def _run_invalid_sig_rotation(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_ini_mutations(node_dirs[0], placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "controlled" if i == 0 else "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.CLEAN_REJECTED,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)

        bad_raw = "0x" + rlp.encode([0, 0, 21000, bytes.fromhex("00" * 18 + "dead"), 0, b"", 27, 0, 0]).hex()
        web3_rpc(web3_ports[1], "eth_sendRawTransaction", [bad_raw])
        web3_rpc(web3_ports[0], "eth_sendRawTransaction", [bad_raw])

        advance_blocks_w3(web3_ports[1], target_height=16, max_txs=22, per_block_wait=3.5)
        time.sleep(3.5)

        log1 = read_node_logs(node_dirs[1], max_bytes=600_000)
        inv_sig = log1.count("InvalidSignature")
        code_2002 = log1.count("code=2002")
        vc1 = log1.count("addViewChangeReq")
        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)

        cm = {
            "heights": [n.height for n in nodes],
            "invalid_sig_hits": inv_sig,
            "code_2002_hits": code_2002,
            "honest_view_changes": vc1 if (inv_sig > 0 or code_2002 > 0) else 0,
            "view_change_summary": (
                f"Poisoned proposal with invalid sig caused InvalidSignature={inv_sig}, code=2002={code_2002}, "
                f"addViewChangeReq={vc1} on honest node1"
            ),
            "affected_nodes": [f"node{i}" for i in range(1, 10)],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Quorum Loss Isolation (FB-NEW-02)
    # ------------------------------------------------------------------
    def _run_quorum_loss_isolation(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)
        h_before = advance_blocks_w3(web3_ports[0], target_height=1, max_txs=4)

        # Stop all 10 nodes, then restart ONLY isolated node0 (9/10 offline, fresh view=0)
        for i in range(len(procs)):
            pgm.terminate_proc(procs[i])
        time.sleep(1.5)
        procs[0] = self._spawn_node(pgm, node_dirs[0], 0, "honest")
        wait_web3_ready([web3_ports[0]], [procs[0]], timeout=15.0)
        time.sleep(1.5)

        h_after = advance_blocks_w3(web3_ports[0], target_height=h_before + 1, max_txs=4, per_block_wait=12.0)
        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        for i in range(1, len(nodes)):
            nodes[i].metrics["intentionally_stopped"] = True

        cm = {
            "height_before_isolation": h_before,
            "height_after_isolation": h_after,
            "quorum_safety_violated": h_after > h_before,
            "quorum_nodes": ["node0"],
            "quorum_summary": (
                f"After stopping 9/10 validators, isolated solo node0 committed block {h_before}->{h_after}, "
                "violating 3f+1 BFT quorum safety"
            ),
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # SystemConfig leader_period=4 + Advance past block 8 (FB-NEW-03)
    # ------------------------------------------------------------------
    def _run_sysconfig_period_advance(
        self,
        pgm: ProcessGroupManager,
        dst_host: Path,
        node_dirs: List[Path],
        rpc_ports: List[int],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)

        # Invoke SystemConfig precompile (0x...1000) setValueByKey("consensus_leader_period", "4") directly via Web3
        from eth_hash.auto import keccak
        selector = keccak(b"setValueByKey(string,string)")[:4]
        def _abi_str(s: str) -> bytes:
            b = s.encode("utf-8")
            pad = ((len(b) + 31) // 32) * 32
            return len(b).to_bytes(32, "big") + b.ljust(pad, b"\x00")
        enc_k = _abi_str("consensus_leader_period")
        enc_v = _abi_str("4")
        off1 = (64).to_bytes(32, "big")
        off2 = (64 + len(enc_k)).to_bytes(32, "big")
        calldata = "0x" + (selector + off1 + off2 + enc_k + enc_v).hex()
        sp_resp = send_web3_tx(
            web3_ports[0], 0, to="0x0000000000000000000000000000000000001000", data=calldata
        )
        time.sleep(2.0)
        sp_out = json.dumps(sp_resp)

        advance_blocks_w3(web3_ports[1], target_height=12, max_txs=15, per_block_wait=2.5)
        h_mid = get_block_number(web3_ports[1]) or 0
        # Send 3 more fresh txs to prove permanent stall below target height 12
        advance_blocks_w3(web3_ports[1], target_height=h_mid + 2, max_txs=3, per_block_wait=2.5)
        nodes = self._collect_node_obs(procs, node_dirs, web3_ports)
        heights = [n.height or 0 for n in nodes]
        h_final = max(heights) if heights else 0

        cm = {
            "set_period_out": sp_out[-200:],
            "height_mid": h_mid,
            "heights": heights,
            "honest_stalled": bool(h_final == h_mid and h_final < 12),
            "stall_title": f"Permanent chain stall at height {h_final} due to sealing window size_t overflow",
            "stall_summary": f"All 10 nodes alive but permanently stuck at height {h_final} after SetPeriod=4 (heights={heights})",
            "stalled_nodes": [n.node_id for n in nodes],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Fresh EOA Zero-Gas Tx via SDK (FB-NEW-05)
    # ------------------------------------------------------------------
    def _run_fresh_eoa_zero_gas(
        self,
        pgm: ProcessGroupManager,
        dst_host: Path,
        node_dirs: List[Path],
        rpc_ports: List[int],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)

        toml0 = dst_host / "sdk0.toml"
        write_sdk_toml(toml0, rpc_ports[0], dst_host / "sdk", dst_host / "sdk_account")
        out = subprocess.run(
            ["java", "-cp", SDK_CP, "SendTx", str(toml0), "0x0000000000000000000000000000000000000001", ""],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
        ).stdout
        time.sleep(1.5)

        log0 = read_node_logs(node_dirs[0], max_bytes=300_000)
        has_not_enough = "NotEnoughCashError" in log0 or "Account table not exist, subBalance failed" in log0
        has_status_7 = "status=7" in out or "status='7'" in out or "status: 7" in out or "status\":7" in out or has_not_enough

        tx_res = {
            "sdk_out": out[-400:],
            "not_enough_cash_log": has_not_enough,
            "systematic_tx_failure": bool(has_not_enough and has_status_7),
            "tx_fail_title": "Fresh EOA zero-gas tx unconditionally reverts with NotEnoughCashError (status=7)",
            "tx_fail_summary": "feature_balance_policy1=1 + serial execution reverts valid gas_price=0 tx for uninitialized EOA",
            "affected_nodes": [f"node{i}" for i in range(10)],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            tx_results=tx_res,
        )

    # ------------------------------------------------------------------
    # WASM Block 0 Genesis SysContract Probe (FB-NEW-06)
    # ------------------------------------------------------------------
    def _run_syscontract_probe(
        self,
        pgm: ProcessGroupManager,
        node_dirs: List[Path],
        web3_ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_genesis_mutations(node_dirs, placement)
        procs = [self._spawn_node(pgm, node_dirs[i], i, "honest") for i in range(len(node_dirs))]
        if not wait_web3_ready(web3_ports, procs, timeout=25.0):
            return ExecutionObservation(
                platform="fisco",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG,
                nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            )
        time.sleep(2.5)

        auth_addr = "0x0000000000000000000000000000000000010001"
        code_res = web3_rpc(web3_ports[0], "eth_getCode", [auth_addr, "latest"]).get("result", "")
        log0 = read_node_logs(node_dirs[0], max_bytes=400_000)
        revert_16 = "deploy failed due to status failed,status=16" in log0
        empty_code = code_res in ("0x", "", None)

        tx_res = {
            "auth_committee_code": code_res,
            "block0_status_16_revert": revert_16,
            "genesis_syscontract_broken": bool(revert_16 and empty_code),
            "syscontract_summary": (
                f"WASM Block 0 silently swallowed AuthInitializer deploy failure (status=16); "
                f"eth_getCode({auth_addr})='{code_res}'"
            ),
            "affected_nodes": [f"node{i}" for i in range(10)],
        }
        return ExecutionObservation(
            platform="fisco",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_node_obs(procs, node_dirs, web3_ports),
            tx_results=tx_res,
        )
