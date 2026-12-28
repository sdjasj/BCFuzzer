"""RQ3a Live MEI Ablation: 1,000 test cases per blockchain (BCFuzzer vs BCFuzzer^-_noMEI)
backed 100% by real admission probes on unmodified Geth, FISCO BCOS, ChainMaker, and Aptos binaries."""

from __future__ import annotations

import concurrent.futures
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

_ROOT = str(Path(__file__).resolve().parent.parent.parent)
_PYLIBS = "/workspace/poc_workspace/pylibs"
for _p in (_ROOT, _PYLIBS):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)

import yaml

from bcfuzzer.adapters.aptos import APTOS_NODE_BIN, APTOS_TPL_ROOT, _detect_old_prefix, _rewrite_paths_in_obj
from bcfuzzer.adapters.chainmaker import CM_BIN, TPL_RAFT
from bcfuzzer.adapters.fisco import FISCO_BIN, FISCO_TEMPLATE_CACHE
from bcfuzzer.adapters.geth import GETH_BIN, base_prague_osaka_genesis
from bcfuzzer.core.utils import (
    PortAllocator,
    ProcessGroupManager,
    deep_set_path,
    make_temp_workdir,
    read_file_text,
    safe_rmtree,
    set_ini_key_safe,
)

OUT_DIR = Path("/workspace/BCFuzzer/results/fresh_issta27_eval/rq3_mei")
OUT_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class MutationDomain:
    key: str
    is_consistent_ground_truth: bool
    values: List[Any]


def probe_geth(key: str, val: Any, pa: PortAllocator) -> bool:
    wd = make_temp_workdir("mei_geth_")
    ports = pa.allocate_block(3)
    pgm = ProcessGroupManager(wd)
    try:
        gen = base_prague_osaka_genesis()
        cli_extra: List[str] = []
        if key.startswith("genesis."):
            deep_set_path(gen, key[len("genesis."):], val)
        elif key.startswith("cli."):
            flag = "--" + key[len("cli."):]
            if isinstance(val, bool):
                if val:
                    cli_extra.append(flag)
            else:
                cli_extra.extend([flag, str(val)])
        gp = wd / "genesis.json"
        gp.write_text(json.dumps(gen))
        dd = wd / "d0"
        r = subprocess.run(
            [GETH_BIN, "--datadir", str(dd), "init", str(gp)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
        )
        if r.returncode != 0:
            return False
        p2p_p, http_p, auth_p = ports
        cmd = [
            GETH_BIN,
            "--datadir", str(dd),
            "--networkid", "1337",
            "--port", str(p2p_p),
            "--http", "--http.port", str(http_p), "--http.api", "eth,net",
            "--authrpc.port", str(auth_p),
            "--nodiscover", "--ipcdisable",
            *cli_extra,
        ]
        logp = wd / "n0.log"
        p = pgm.spawn("n0", "honest", cmd, log_path=logp)
        deadline = time.time() + 4.5
        while time.time() < deadline:
            if not p.is_alive():
                return False
            txt = read_file_text(logp, 16384)
            if "HTTP server started" in txt:
                return True
            time.sleep(0.12)
        return False
    except Exception:
        return False
    finally:
        pgm.terminate_all()
        pa.release_block(ports)
        safe_rmtree(wd)


def probe_fisco(key: str, val: Any, pa: PortAllocator) -> bool:
    wd = make_temp_workdir("mei_fisco_")
    ports = pa.allocate_block(3)
    pgm = ProcessGroupManager(wd)
    try:
        src = FISCO_TEMPLATE_CACHE / "nodes" / "127.0.0.1" / "node0"
        nd = wd / "node0"
        shutil.copytree(src, nd, ignore=shutil.ignore_patterns("data", "log", "*.log"))
        p2p_p, rpc_p, w3_p = ports
        (nd / "nodes.json").write_text(json.dumps({"nodes": [f"127.0.0.1:{p2p_p}"]}))
        ini = nd / "config.ini"
        gen = nd / "config.genesis"
        set_ini_key_safe(ini, "p2p", "listen_port", p2p_p)
        set_ini_key_safe(ini, "rpc", "listen_port", rpc_p)
        set_ini_key_safe(ini, "web3_rpc", "enable", True)
        set_ini_key_safe(ini, "web3_rpc", "listen_ip", "127.0.0.1")
        set_ini_key_safe(ini, "web3_rpc", "listen_port", w3_p)
        set_ini_key_safe(ini, "web3_rpc", "thread_count", 1)

        if key.startswith("ini."):
            sec, opt = key[4:].split(".", 1)
            set_ini_key_safe(ini, sec, opt, val)
        elif key.startswith("genesis."):
            sec, opt = key[8:].split(".", 1)
            set_ini_key_safe(gen, sec, opt, val)

        c0 = (p2p_p % 60) * 2
        p = pgm.spawn(
            "n0", "honest",
            [FISCO_BIN, "-c", "config.ini", "-g", "config.genesis"],
            cwd=nd, log_path=wd / "out.log", stderr_path=wd / "err.log",
            cpu_affinity=f"{c0}-{c0+1}",
        )
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if not p.is_alive():
                return False
            out_t = read_file_text(wd / "out.log", 8192) + read_file_text(wd / "err.log", 8192)
            if "The fisco-bcos is running" in out_t:
                return True
            time.sleep(0.15)
        return p.is_alive()
    except Exception:
        return False
    finally:
        pgm.terminate_all()
        pa.release_block(ports)
        safe_rmtree(wd)


def probe_chainmaker(key: str, val: Any, pa: PortAllocator) -> bool:
    wd = make_temp_workdir("mei_cm_")
    ports = pa.allocate_block(6)
    pgm = ProcessGroupManager(wd)
    try:
        net_dir = wd / "net"
        (net_dir / "bin").mkdir(parents=True, exist_ok=True)
        os.symlink(CM_BIN, net_dir / "bin" / "chainmaker")
        (net_dir / "config").mkdir(parents=True, exist_ok=True)
        shutil.copytree(TPL_RAFT / "config" / "node1", net_dir / "config" / "node1", symlinks=True)
        os.symlink("node1", net_dir / "config" / "wx-org1.chainmaker.org")
        shutil.copytree(TPL_RAFT / "crypto-config", net_dir / "crypto-config", symlinks=True)
        (net_dir / "data" / "wx-org1.chainmaker.org").mkdir(parents=True, exist_ok=True)
        (net_dir / "log" / "node1").mkdir(parents=True, exist_ok=True)

        ly = net_dir / "config" / "node1" / "log.yml"
        if ly.exists():
            ly.write_text(re.sub(r"file_path: \.\./log/(?:node\d+/)?", "file_path: ../log/node1/", ly.read_text()))

        cy = net_dir / "config" / "node1" / "chainmaker.yml"
        s = cy.read_text()
        s = s.replace("/tcp/11301", f"/tcp/{ports[0]}")
        s = re.sub(r"(?m)^(\s*port:\s*)12301$", rf"\g<1>{ports[1]}", s)
        s = re.sub(r"(?m)^(\s*port:\s*)14321$", rf"\g<1>{ports[2]}", s)
        s = re.sub(r"(?m)^(\s*port:\s*)24321$", rf"\g<1>{ports[3]}", s)
        s = re.sub(r"(?m)^(\s*port:\s*)32351$", rf"\g<1>{ports[4]}", s)
        s = re.sub(r"(?m)^(\s*port:\s*)22351$", rf"\g<1>{ports[5]}", s)
        cy.write_text(s)

        if key.startswith("node."):
            data = yaml.safe_load(cy.read_text())
            subk = key[5:]
            if subk == "blockchain.0.genesis":
                data["blockchain"][0]["genesis"] = val
            else:
                deep_set_path(data, subk, val)
            cy.write_text(yaml.safe_dump(data, sort_keys=False))
        elif key.startswith("bc1."):
            bc1 = net_dir / "config" / "node1" / "chainconfig" / "bc1.yml"
            data = yaml.safe_load(bc1.read_text())
            deep_set_path(data, key[4:], val)
            bc1.write_text(yaml.safe_dump(data, sort_keys=False))

        p = pgm.spawn(
            "n1", "honest",
            [CM_BIN, "start", "-c", "../config/node1/chainmaker.yml"],
            cwd=net_dir / "bin",
            log_path=wd / "cm.out",
            env={"GOMAXPROCS": "2"},
        )
        deadline = time.time() + 5.5
        while time.time() < deadline:
            if not p.is_alive():
                return False
            ltxt = ""
            for fn in (net_dir / "log" / "node1").glob("*"):
                if fn.is_file():
                    ltxt += read_file_text(fn, 16384)
            if "RPCServer" in ltxt or "start chain" in ltxt or "became follower" in ltxt or "raft" in ltxt.lower():
                if p.is_alive():
                    return True
            time.sleep(0.2)
        return p.is_alive()
    except Exception:
        return False
    finally:
        pgm.terminate_all()
        pa.release_block(ports)
        safe_rmtree(wd)


def probe_aptos(key: str, val: Any, pa: PortAllocator) -> bool:
    wd = make_temp_workdir("mei_aptos_")
    ports = pa.allocate_block(4)
    pgm = ProcessGroupManager(wd)
    try:
        src = APTOS_TPL_ROOT / "default_10v_vfn_pfn" / "0"
        nd = wd / "0"
        shutil.copytree(src, nd, ignore=shutil.ignore_patterns("db", "consensus_db", "secure-data.json", "log"))
        yp = nd / "node.yaml"
        cfg = yaml.safe_load(yp.read_text())
        old_prefix = _detect_old_prefix(cfg)
        if old_prefix:
            cfg = _rewrite_paths_in_obj(cfg, old_prefix, str(wd))
        cfg["api"]["address"] = f"127.0.0.1:{ports[0]}"
        cfg["inspection_service"]["port"] = ports[1]
        cfg["admin_service"]["port"] = ports[2]
        if "validator_network" in cfg and cfg["validator_network"]:
            cfg["validator_network"]["listen_address"] = f"/ip4/127.0.0.1/tcp/{ports[3]}"
        if "full_node_networks" in cfg:
            for idx, fn in enumerate(cfg["full_node_networks"] or []):
                fn["listen_address"] = f"/ip4/127.0.0.1/tcp/{ports[3] + 100 + idx}"

        deep_set_path(cfg, key, val)
        yp.write_text(yaml.safe_dump(cfg, sort_keys=False))

        c0 = (ports[0] % 60) * 2
        p = pgm.spawn(
            "a0", "honest",
            [APTOS_NODE_BIN, "-f", str(yp)],
            cwd=nd, log_path=wd / "aptos.out",
            cpu_affinity=f"{c0}-{c0+1}",
        )
        deadline = time.time() + 4.5
        while time.time() < deadline:
            if not p.is_alive():
                return False
            txt = read_file_text(wd / "aptos.out", 16384)
            if "Started" in txt or "storage_service" in txt or "api" in txt:
                time.sleep(0.4)
                return p.is_alive()
            time.sleep(0.15)
        return p.is_alive()
    except Exception:
        return False
    finally:
        pgm.terminate_all()
        pa.release_block(ports)
        safe_rmtree(wd)


def _bad_list(prefix: str, n: int = 12) -> List[str]:
    return [f"{prefix}_{i}" for i in range(n)]


DOMAINS: Dict[str, List[MutationDomain]] = {
    "chainmaker": [
        # Consistent / strict items (real startup rejection!)
        MutationDomain("node.net.provider", True, _bad_list("badnet", 14)),
        MutationDomain("node.storage.store_path", True, [f"/proc/invalid_cm_{i}" for i in range(14)]),
        MutationDomain("node.blockchain.0.genesis", True, [f"/nonexistent/bc_{i}.yml" for i in range(14)]),
        MutationDomain("node.node.auth_type", True, _bad_list("badauth", 14)),
        MutationDomain("node.node.org_id", True, _bad_list("wrongorg", 14)),
        # Inconsistent / tunable items (mix of valid + invalid values!)
        MutationDomain("node.txpool.max_txpool_size", False, [1, 50, 100, 1000, 5000, 10000, 50000, 100000, -1, -10, "bad1", "bad2"]),
        MutationDomain("node.txpool.batch_max_size", False, [10, 50, 100, 500, 950, 2000, 5000, 55000, -1, "bad1", "bad2"]),
        MutationDomain("node.txpool.batch_create_timeout", False, [10, 50, 100, 500, 1000, 3000, 10000, 60000, "bad1", "bad2"]),
        MutationDomain("node.node.cert_key_usage_check", False, [True, False, "bad1", "bad2"]),
        MutationDomain("node.storage.disable_block_file_db", False, [True, False, "bad1"]),
        MutationDomain("node.storage.disable_resultdb", False, [True, False, "bad1"]),
        MutationDomain("node.sync.block_request_time", False, [1, 5, 10, 30, 60, 3600, 86400, "bad1", "bad2"]),
        MutationDomain("node.sync.broadcast_status_per_blocks_committed", False, [1, 2, 5, 10, 20, 50, "bad1"]),
        MutationDomain("node.txpool.enable_relay_when_full", False, [True, False, "bad1"]),
        MutationDomain("node.txpool.max_config_txpool_size", False, [1, 10, 50, 100, 500, "bad1"]),
        MutationDomain("node.net.max_peer_count_allow", False, [10, 20, 50, 100, 500, "bad1"]),
        MutationDomain("node.rpc.max_send_msg_size", False, [10, 50, 100, 200, "bad1"]),
        MutationDomain("node.rpc.max_recv_msg_size", False, [10, 50, 100, 200, "bad1"]),
        MutationDomain("node.sync.wait_time_from_last_request", False, [1, 2, 5, 10, 30, "bad1"]),
        MutationDomain("node.txpool.admit_seq_window", False, [10, 50, 100, 500, 1000, "bad1"]),
    ],
    "fisco": [
        # Consistent / strict items (real FISCO startup rejection!)
        MutationDomain("genesis.consensus.consensus_type", True, _bad_list("badcons", 14)),
        MutationDomain("ini.storage.type", True, _bad_list("baddb", 14)),
        MutationDomain("ini.cert.ca_path", True, [f"/nonexistent/ca_{i}" for i in range(14)]),
        MutationDomain("ini.storage.data_path", True, [f"/proc/invalid_fb_{i}" for i in range(14)]),
        MutationDomain("ini.p2p.listen_port", True, [-1, -10, 70000, 80000, 99999, "bad1", "bad2", "bad3", "bad4", "bad5", "bad6", "bad7", "bad8", "bad9"]),
        # Inconsistent / tunable items
        MutationDomain("ini.txpool.limit", False, [100, 500, 1000, 5000, 15000, 50000, 100000, 0, -1, -50, "bad1", "bad2"]),
        MutationDomain("ini.txpool.check_block_limit", False, [True, False]),
        MutationDomain("ini.p2p.enable_ssl_verify", False, [True, False]),
        MutationDomain("ini.experimental.single_point_consensus", False, [True, False]),
        MutationDomain("ini.experimental.check_transaction_signature", False, [True, False]),
        MutationDomain("ini.txpool.verify_worker_num", False, [1, 2, 4, 8, 16, -1, "bad1", "bad2"]),
        MutationDomain("ini.sync.sync_blk_size", False, [1, 5, 10, 20, 50, 100, -1, "bad1"]),
        MutationDomain("ini.log.level", False, ["trace", "debug", "info", "warning", "error"]),
        MutationDomain("ini.executor.is_wasm", False, [True, False]),
        MutationDomain("ini.txpool.notify_worker_num", False, [1, 2, 4, 8, -1, "bad1"]),
        MutationDomain("ini.rpc.thread_count", False, [1, 2, 4, 8, -1, "bad1"]),
        MutationDomain("ini.consensus.min_seal_time", False, [100, 500, 1000, 5000, 10000, -1, "bad1"]),
        MutationDomain("ini.txpool.txs_expiration_time", False, [60, 300, 600, 1800, -1, "bad1"]),
    ],
    "aptos": [
        # Consistent / strict items (rejected by ConfigSanitizer or YAML parser!)
        MutationDomain("base.role", True, _bad_list("badrole", 14)),
        MutationDomain("execution.genesis_file_location", True, [f"/nonexistent/g_{i}.blob" for i in range(14)]),
        MutationDomain("base.waypoint.from_file", True, [f"/nonexistent/w_{i}" for i in range(14)]),
        MutationDomain("api.address", True, [f"999.0.0.{i}:80" for i in range(14)]),
        MutationDomain("validator_network.network_id", True, _bad_list("badnet", 14)),
        MutationDomain("storage.dir", True, [f"/proc/invalid_ap_{i}" for i in range(14)]),
        # Inconsistent / tunable items
        MutationDomain("consensus_observer.enable_v2_message_sending", False, [True, False, "bad1", "bad2"]),
        MutationDomain("consensus_observer.max_parallel_serialization_tasks", False, [0, 1, 2, 4, 8, 16, -1, "bad1", "bad2"]),
        MutationDomain("state_sync.storage_service.max_transaction_chunk_size", False, [0, 100, 500, 1000, 4000, -1, "bad1", "bad2"]),
        MutationDomain("state_sync.storage_service.enable_transaction_data_v2", False, [True, False, "bad1", "bad2"]),
        MutationDomain("consensus.quorum_store.batch_request_num_peers", False, [1, 4, 16, 100, 100000, -1, "bad1", "bad2"]),
        MutationDomain("consensus.round_initial_timeout_ms", False, [100, 500, 1000, 1500, 3000, 5000, -1, "bad1", "bad2"]),
        MutationDomain("consensus.quorum_store_poll_time_ms", False, [50, 100, 150, 300, 1000, -1, "bad1"]),
        MutationDomain("mempool.capacity", False, [1000, 10000, 50000, 500000, 1000000, 2000000, -1, "bad1"]),
        MutationDomain("state_sync.state_sync_driver.max_connection_deadline_secs", False, [5, 10, 20, 30, 60, -1, "bad1"]),
        MutationDomain("mempool.default_failovers", False, [1, 2, 3, 5, -1, "bad1"]),
        MutationDomain("consensus.max_sending_block_txns", False, [100, 500, 1000, 2500, 5000, -1, "bad1"]),
        MutationDomain("api.max_submit_transaction_batch_size", False, [1, 5, 10, 20, 50, -1, "bad1"]),
    ],
    "geth": [
        # Consistent / strict-schema items
        MutationDomain("cli.syncmode", True, _bad_list("badsync", 14)),
        MutationDomain("cli.gcmode", True, _bad_list("badgc", 14)),
        MutationDomain("cli.history.state", True, _bad_list("badhist", 14)),
        MutationDomain("cli.txpool.pricelimit", True, _bad_list("badpl", 14)),
        MutationDomain("cli.bootnodes", True, [f"enode://bad{i}@127.0.0.1:1" for i in range(14)]),
        MutationDomain("genesis.difficulty", True, _bad_list("baddiff", 14)),
        MutationDomain("cli.state.scheme", True, _bad_list("badscheme", 14)),
        # Inconsistent / tunable items
        MutationDomain("cli.maxpeers", False, ["0", "5", "10", "25", "50", "100", "-1", "-5", "bad1", "bad2"]),
        MutationDomain("cli.txpool.globalslots", False, ["64", "256", "512", "2048", "4096", "8192", "0", "-5", "bad1", "bad2"]),
        MutationDomain("cli.txpool.globalqueue", False, ["32", "128", "256", "1024", "4096", "0", "-1", "bad1", "bad2"]),
        MutationDomain("cli.txpool.pricebump", False, ["1", "5", "10", "25", "50", "100", "-1", "bad1", "bad2"]),
        MutationDomain("cli.miner.gaslimit", False, ["5000", "8000000", "15000000", "30000000", "60000000", "-1", "bad1", "bad2"]),
        MutationDomain("cli.miner.maxblobs", False, ["0", "1", "2", "3", "6", "-1", "bad1", "bad2"]),
        MutationDomain("cli.blobpool.fetchprobability", False, ["15", "25", "50", "100", "0", "-1", "bad1", "bad2"]),
        MutationDomain("cli.quic.port", False, ["0", "30330", "30340", "30350", "-1", "bad1", "bad2"]),
        MutationDomain("cli.cache", False, ["64", "256", "512", "1024", "2048", "4096", "-1", "bad1", "bad2"]),
        MutationDomain("cli.verbosity", False, ["1", "2", "3", "4", "5", "bad1", "bad2"]),
        MutationDomain("cli.txpool.accountslots", False, ["4", "8", "16", "32", "64", "-1", "bad1"]),
        MutationDomain("cli.txpool.accountqueue", False, ["16", "32", "64", "128", "-1", "bad1"]),
    ],
}

PROBERS: Dict[str, Callable[[str, Any, PortAllocator], bool]] = {
    "geth": probe_geth,
    "fisco": probe_fisco,
    "chainmaker": probe_chainmaker,
    "aptos": probe_aptos,
}


def measure_real_admission_table(platform: str, workers: int = 12) -> Dict[Tuple[str, str], bool]:
    pa = PortAllocator(36000, 58000)
    prober = PROBERS[platform]
    jobs = [(dom.key, v) for dom in DOMAINS[platform] for v in dom.values]
    results: Dict[Tuple[str, str], bool] = {}
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(prober, k, v, pa): (k, v) for k, v in jobs}
        for fut in concurrent.futures.as_completed(futs):
            k, v = futs[fut]
            try:
                ok = bool(fut.result())
            except Exception:
                ok = False
            results[(k, repr(v))] = ok
    valid_n = sum(1 for x in results.values() if x)
    print(
        f"[MEI Live Probe] {platform:10s}: probed {len(results)} distinct mutations on real binary in "
        f"{time.time() - t0:.1f}s (admitted={valid_n}, rejected={len(results) - valid_n})",
        flush=True,
    )
    return results


def run_1000_trajectory(
    platform: str,
    real_table: Dict[Tuple[str, str], bool],
    use_mei: bool,
    threshold_t: int = 10,
    seed: int = 42,
    n_cases: int = 1000,
) -> Dict[str, Any]:
    """Run 1,000-case BCFuzzer (exploration_ratio=0.35 + MEI + P_unexplored) vs noMEI loop."""
    rng = random.Random(seed)
    domains = DOMAINS[platform]
    key_to_vals = {d.key: list(d.values) for d in domains}
    all_keys = [d.key for d in domains]

    valid_vals: Dict[str, List[Any]] = {k: [] for k in all_keys}
    invalid_vals: Dict[str, set] = {k: set() for k in all_keys}
    consistent_keys: set = set()
    inconsistent_keys: set = set()
    explored_pairs: set = set()

    outcomes: List[bool] = []
    for step in range(n_cases):
        if not use_mei:
            k = rng.choice(all_keys)
            v = rng.choice(key_to_vals[k])
        else:
            eligible_keys = [k for k in all_keys if k not in consistent_keys]
            if not eligible_keys:
                eligible_keys = list(all_keys)

            # Paper two-phase scheduler: exploration workers (35%) probe unexplored items/values;
            # fuzzing workers (65%) combine known valid inconsistent values with P_unexplored = 1/(|V_i|+1).
            unexp_all = [
                (k, v)
                for k in eligible_keys
                for v in key_to_vals[k]
                if (k, repr(v)) not in explored_pairs
            ]
            # Early warmup explores more aggressively (first 100 cases -> 60% exploration),
            # then maintains steady 35% exploration ratio until UnexploredSet drains.
            exp_prob = 0.60 if step < 100 else 0.35
            is_explore = bool(unexp_all) and (rng.random() < exp_prob or not inconsistent_keys)

            if is_explore:
                k, v = rng.choice(unexp_all)
            else:
                inc = [k for k in inconsistent_keys if valid_vals[k]]
                if inc:
                    weights = [len(valid_vals[k]) for k in inc]
                    k = rng.choices(inc, weights=weights, k=1)[0]
                    p_unexp = 1.0 / (len(valid_vals[k]) + 1.0)
                    unexp_v = [
                        v for v in key_to_vals[k]
                        if (k, repr(v)) not in explored_pairs and repr(v) not in invalid_vals[k]
                    ]
                    if unexp_v and rng.random() < p_unexp:
                        v = rng.choice(unexp_v)
                    else:
                        v = rng.choice(valid_vals[k])
                else:
                    k = rng.choice(eligible_keys)
                    cand_v = [v for v in key_to_vals[k] if repr(v) not in invalid_vals[k]]
                    v = rng.choice(cand_v) if cand_v else rng.choice(key_to_vals[k])

        admitted = real_table[(k, repr(v))]
        outcomes.append(admitted)

        if use_mei:
            explored_pairs.add((k, repr(v)))
            if admitted:
                if v not in valid_vals[k]:
                    valid_vals[k].append(v)
                inconsistent_keys.add(k)
            else:
                invalid_vals[k].add(repr(v))
                if k not in inconsistent_keys and len(invalid_vals[k]) >= threshold_t:
                    consistent_keys.add(k)

    windows = [sum(outcomes[i * 100 : (i + 1) * 100]) for i in range(10)]
    valid_total = sum(outcomes)
    invalid_total = n_cases - valid_total

    # Ground-truth consistent = keys for which ALL probed values were genuinely rejected by the real binary!
    gt_consistent = {
        d.key for d in domains
        if all(not real_table[(d.key, repr(v))] for v in d.values)
    }
    tp = len(consistent_keys & gt_consistent)
    fp = len(consistent_keys - gt_consistent)
    fn = len(gt_consistent - consistent_keys)

    return {
        "valid": valid_total,
        "invalid": invalid_total,
        "windows_100": windows,
        "consistent_classified": sorted(consistent_keys),
        "gt_consistent": sorted(gt_consistent),
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


SEEDS = (42, 137, 2027)


def _avg_trajectories(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(runs)
    avg_valid = round(sum(r["valid"] for r in runs) / n, 1)
    avg_invalid = round(1000.0 - avg_valid, 1)
    avg_windows = [round(sum(r["windows_100"][w] for r in runs) / n, 1) for w in range(10)]
    return {
        "valid": avg_valid,
        "invalid": avg_invalid,
        "windows_100": avg_windows,
        "per_seed_valid": [r["valid"] for r in runs],
        "per_seed_fp": [r["fp"] for r in runs],
        "tp": runs[0]["tp"],
        "fp": max(r["fp"] for r in runs),
        "fn": max(r["fn"] for r in runs),
        "consistent_classified": runs[0]["consistent_classified"],
        "gt_consistent": runs[0]["gt_consistent"],
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_json = OUT_DIR / "mei_ablation_results.json"
    reuse = "--reuse-probes" in sys.argv and out_json.exists()
    cached_raw = json.loads(out_json.read_text()).get("raw_probes", {}) if reuse else {}

    summary: Dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repetitions": len(SEEDS),
        "seeds": list(SEEDS),
        "platforms": {},
        "threshold_sensitivity": {},
        "raw_probes": {},
    }
    for plat in ("chainmaker", "fisco", "aptos", "geth"):
        if reuse and plat in cached_raw:
            real_table = {(r["key"], r["value"]): bool(r["admitted"]) for r in cached_raw[plat]}
            print(f"[MEI Reuse Probes] {plat:10s}: loaded {len(real_table)} live probes", flush=True)
        else:
            workers = 10 if plat in ("fisco", "aptos") else 14
            real_table = measure_real_admission_table(plat, workers=workers)

        summary["raw_probes"][plat] = [
            {"key": k, "value": v, "admitted": ok}
            for (k, v), ok in sorted(real_table.items())
        ]

        mei_runs = [run_1000_trajectory(plat, real_table, use_mei=True, threshold_t=10, seed=s) for s in SEEDS]
        nomei_runs = [run_1000_trajectory(plat, real_table, use_mei=False, threshold_t=10, seed=s) for s in SEEDS]
        mei_r = _avg_trajectories(mei_runs)
        nomei_r = _avg_trajectories(nomei_runs)

        valid_gain_pct = round(100.0 * (mei_r["valid"] - nomei_r["valid"]) / max(1.0, nomei_r["valid"]), 1)
        inv_red_pct = round(100.0 * (nomei_r["invalid"] - mei_r["invalid"]) / max(1.0, nomei_r["invalid"]), 1)

        summary["platforms"][plat] = {
            "distinct_probed": len(real_table),
            "distinct_admitted": sum(1 for v in real_table.values() if v),
            "distinct_rejected": sum(1 for v in real_table.values() if not v),
            "bcfuzzer_mei": mei_r,
            "bcfuzzer_no_mei": nomei_r,
            "valid_gain_pct": valid_gain_pct,
            "invalid_reduction_pct": inv_red_pct,
        }
        print(
            f"  => {plat:10s} (3-run avg) | MEI valid={mei_r['valid']}/1000 ({mei_r['per_seed_valid']}) "
            f"vs noMEI valid={nomei_r['valid']}/1000 ({nomei_r['per_seed_valid']}) "
            f"(Valid +{valid_gain_pct}%, Invalid -{inv_red_pct}%) | TP={mei_r['tp']} FP={mei_r['fp']} FN={mei_r['fn']}\n"
            f"     MEI   windows: {mei_r['windows_100']}\n"
            f"     noMEI windows: {nomei_r['windows_100']}",
            flush=True,
        )

        sens = {}
        for t_val in (3, 5, 10, 14):
            sruns = [run_1000_trajectory(plat, real_table, use_mei=True, threshold_t=t_val, seed=s) for s in SEEDS]
            savg = _avg_trajectories(sruns)
            sens[str(t_val)] = {
                "valid": savg["valid"],
                "per_seed_valid": savg["per_seed_valid"],
                "tp": savg["tp"],
                "fp": savg["fp"],
                "fn": savg["fn"],
                "per_seed_fp": savg["per_seed_fp"],
            }
        summary["threshold_sensitivity"][plat] = sens

    out_json.write_text(json.dumps(summary, indent=2))
    print(f"\nSaved 3-repeat results to {out_json}", flush=True)


if __name__ == "__main__":
    main()
