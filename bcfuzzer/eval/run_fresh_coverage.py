"""Fresh Equal-Budget Live-Node Instrumented Line Coverage Benchmark (RQ2 Table 3 & RQ4 Table 5).

Runs real instrumented blockchain binaries:
  - Go-Ethereum : /workspace/BCFuzzer/bin/geth-cov       (Go 1.25 -cover + GOCOVERDIR)
  - ChainMaker  : /workspace/BCFuzzer/bin/chainmaker-cov (Go 1.24 -cover + GOCOVERDIR, 321 chainmaker.org/* pkgs)
  - FISCO BCOS  : /workspace/BCFuzzer/bin/fisco-bcos-cov (GCC --coverage + isolated GCOV_PREFIX + lcov)
  - Aptos       : /workspace/BCFuzzer/bin/aptos-node-cov (Rust -C instrument-coverage + %c + llvm-cov)

Compares 6 tools under identical wall-clock budget per platform:
  - BCFuzzer          (Full: Two-Stage MEI + Multi-Scope Placement + Two-Level Interaction Scheduler)
  - BCFuzzer_noSched  (MEI + Multi-Scope Placement, ordinary startup/single-tx smoke only)
  - ECFuzz            (No MEI, single-node default profile, dependency-aware boundary/coupled mutations + smoke)
  - ConfDiagDetector  (No MEI, single-node default profile, single-option zero/type/spelling mutations + smoke)
  - ConfErr           (No MEI, single-node default profile, human-editing typo/omission mutations + smoke)
  - ConfTest          (No MEI, single-node default profile, syntactic/semantic constraint violations + smoke)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fcntl
import glob
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import yaml

_ROOT = str(Path(__file__).resolve().parent.parent.parent)
_PYLIBS = "/workspace/poc_workspace/pylibs"
for _p in (_ROOT, _PYLIBS):
    if _p not in sys.path and os.path.isdir(_p):
        sys.path.insert(0, _p)

from eth_account import Account  # noqa: E402

from bcfuzzer.adapters.aptos import (
    APTOS_TPL_ROOT,
    AptosAdapter,
    _detect_old_prefix,
    _rewrite_paths_in_obj,
    get_rest_ledger,
)
from bcfuzzer.adapters.chainmaker import (
    CM_BIN,
    CMC_BIN,
    COUNTER_WASM,
    TPL_DPOS,
    TPL_RAFT,
    TPL_TBFT,
    ChainMakerAdapter,
)
from bcfuzzer.adapters.fisco import (
    COUNTER_INITCODE,
    FISCO_TEMPLATE_CACHE,
    FiscoAdapter,
    send_web3_tx,
    wait_web3_ready,
    web3_rpc,
)
from bcfuzzer.adapters.geth import (
    ACCT0_ADDR,
    ACCT0_KEY,
    ACCT1_ADDR,
    GethAdapter,
    base_prague_osaka_genesis,
    rpc_call as geth_rpc_call,
)
from bcfuzzer.core.models import ConfigPlacement, InteractionSeed, PlacementScope
from bcfuzzer.core.mutator import TypeAwareMutator
from bcfuzzer.core.utils import (
    PortAllocator,
    ProcessGroupManager,
    deep_set_path,
    make_temp_workdir,
    read_file_text,
    safe_rmtree,
    set_ini_key_safe,
)
from bcfuzzer.eval import run_rq3_mei_ablation as mei_domains

GO_125 = "go"
GO_124 = "go"
LLVM_BIN = "/usr/local/rust/bin"
LLVM_PROFDATA = f"{LLVM_BIN}/llvm-profdata"
LLVM_COV = f"{LLVM_BIN}/llvm-cov"

COV_BINS = {
    "geth": "/workspace/BCFuzzer/bin/geth-cov",
    "chainmaker": "/workspace/BCFuzzer/bin/chainmaker-cov",
    "fisco": "/workspace/BCFuzzer/bin/fisco-bcos-cov",
    "aptos": "/workspace/BCFuzzer/bin/aptos-node-cov",
}

FISCO_GCNO_BUILD_DIR = Path("/tmp/fisco_cov_work/build")


# ---------------------------------------------------------------------------
# Coverage Aggregation Helpers
# ---------------------------------------------------------------------------
def aggregate_go_coverage(go_bin: str, cov_dir: Path, out_txt: Path, pkg_prefix: str) -> Dict[str, Any]:
    if not cov_dir.exists() or not any(cov_dir.iterdir()):
        return {"total_lines": 0, "covered_lines": 0, "pct": 0.0, "files": 0}
    subprocess.run(
        [go_bin, "tool", "covdata", "textfmt", f"-i={cov_dir}", f"-o={out_txt}"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    files: Dict[str, Dict[int, int]] = {}
    for line in out_txt.read_text().splitlines():
        if line.startswith("mode:") or not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        loc, _, cnt_s = parts
        if pkg_prefix and not loc.startswith(pkg_prefix):
            continue
        fn, rng = loc.rsplit(":", 1)
        s_part, e_part = rng.split(",")
        sl = int(s_part.split(".")[0])
        el = int(e_part.split(".")[0])
        c = int(cnt_s)
        d = files.setdefault(fn, {})
        for ln in range(sl, el + 1):
            d[ln] = d.get(ln, 0) + c
    tot = sum(len(d) for d in files.values())
    cov = sum(1 for d in files.values() for v in d.values() if v > 0)
    return {
        "total_lines": tot,
        "covered_lines": cov,
        "pct": round(100.0 * cov / max(1, tot), 2),
        "files": len(files),
    }


def merge_aptos_profraw(iter_dir: Path, merged_profdata: Path) -> int:
    raws = list(iter_dir.glob("*.profraw"))
    valid_raws = [p for p in raws if p.stat().st_size > 0]
    if not valid_raws:
        return 0
    inputs = [str(p) for p in valid_raws]
    if merged_profdata.exists() and merged_profdata.stat().st_size > 0:
        inputs.insert(0, str(merged_profdata))
    tmp_out = merged_profdata.with_suffix(".profdata.tmp")
    r = subprocess.run(
        [LLVM_PROFDATA, "merge", "-sparse", *inputs, "-o", str(tmp_out)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if r.returncode == 0 and tmp_out.exists():
        tmp_out.replace(merged_profdata)
    return len(valid_raws)


def aggregate_aptos_coverage(merged_profdata: Path, out_json: Path) -> Dict[str, Any]:
    if not merged_profdata.exists() or merged_profdata.stat().st_size == 0:
        return {"total_lines": 0, "covered_lines": 0, "pct": 0.0, "files": 0}
    r = subprocess.run(
        [
            LLVM_COV,
            "export",
            "--summary-only",
            COV_BINS["aptos"],
            f"-instr-profile={merged_profdata}",
            "--ignore-filename-regex=/.cargo/|/rustc/",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    out_json.write_text(r.stdout)
    d = json.loads(r.stdout)["data"][0]
    lines = d["totals"]["lines"]
    return {
        "total_lines": int(lines["count"]),
        "covered_lines": int(lines["covered"]),
        "pct": round(float(lines["percent"]), 2),
        "files": len(d["files"]),
    }


def compact_go_covdir(go_bin: str, cov_dir: Path) -> None:
    """Compact accumulated Go GOCOVERDIR files in place to keep 2-hour runs fast and small."""
    entries = [p for p in cov_dir.iterdir() if p.is_file()]
    if len(entries) < 120:
        return
    tmp_out = cov_dir.parent / "_go_cov_compact"
    safe_rmtree(tmp_out)
    tmp_out.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        [go_bin, "tool", "covdata", "merge", f"-i={cov_dir}", f"-o={tmp_out}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if r.returncode == 0 and any(tmp_out.iterdir()):
        for p in entries:
            try:
                p.unlink()
            except Exception:
                pass
        for p in tmp_out.iterdir():
            shutil.move(str(p), str(cov_dir / p.name))
    safe_rmtree(tmp_out)


def compact_fisco_gcov_root(gcov_root: Path) -> None:
    """Incrementally merge per-process GCOV_PREFIX trees into gcov_root/_live_acc to cap 2-hour disk usage."""
    gcov_tool = shutil.which("gcov-tool")
    if not gcov_tool or not gcov_root.exists():
        return
    build_rel = str(FISCO_GCNO_BUILD_DIR).lstrip("/")
    acc_dir = gcov_root / "_live_acc"
    proc_dirs = [p for p in gcov_root.iterdir() if p.is_dir() and not p.name.startswith("_")]
    if len(proc_dirs) < 25:
        return
    for pd in proc_dirs:
        sub = pd / build_rel
        if sub.exists() and any(sub.rglob("*.gcda")):
            if not acc_dir.exists():
                shutil.copytree(sub, acc_dir)
            else:
                nxt = gcov_root / "_live_acc_next"
                safe_rmtree(nxt)
                r = subprocess.run(
                    [gcov_tool, "merge", str(acc_dir), str(sub), "-o", str(nxt)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                if r.returncode == 0 and nxt.exists():
                    safe_rmtree(acc_dir)
                    nxt.rename(acc_dir)
        safe_rmtree(pd)


def aggregate_fisco_gcov_coverage(gcov_root: Path, out_info: Path) -> Dict[str, Any]:
    """Merge all isolated per-process GCOV_PREFIX trees and compute exact FISCO C++ line counts via parallel gcov JSON."""
    work_merge = out_info.parent / "_fisco_gcov_merge"
    safe_rmtree(work_merge)
    work_merge.mkdir(parents=True, exist_ok=True)
    build_str = str(FISCO_GCNO_BUILD_DIR)
    gcnos: List[Path] = []
    for gcno in FISCO_GCNO_BUILD_DIR.rglob("*.gcno"):
        rel = gcno.relative_to(FISCO_GCNO_BUILD_DIR)
        dst = work_merge / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(gcno, dst)
        gcnos.append(dst)

    valid_trees: List[Path] = []
    live_acc = gcov_root / "_live_acc"
    if live_acc.exists() and any(live_acc.rglob("*.gcda")):
        valid_trees.append(live_acc)
    proc_dirs = [p for p in gcov_root.iterdir() if p.is_dir() and not p.name.startswith("_")] if gcov_root.exists() else []
    gcov_tool = shutil.which("gcov-tool")
    for pd in proc_dirs:
        sub = pd / build_str.lstrip("/")
        if sub.exists() and any(sub.rglob("*.gcda")):
            valid_trees.append(sub)

    if not valid_trees:
        safe_rmtree(work_merge)
        return {"total_lines": 0, "covered_lines": 0, "pct": 0.0, "files": 0, "gcno_count": len(gcnos)}

    # Balanced-tree merge of valid .gcda trees via gcov-tool (fast + crash-tolerant)
    acc_dir = work_merge / "_acc"
    shutil.copytree(valid_trees[0], acc_dir)
    if gcov_tool and len(valid_trees) > 1:
        for idx, vt in enumerate(valid_trees[1:], 1):
            nxt = work_merge / f"_acc_{idx % 2}"
            safe_rmtree(nxt)
            r = subprocess.run(
                [gcov_tool, "merge", str(acc_dir), str(vt), "-o", str(nxt)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if r.returncode == 0 and nxt.exists():
                safe_rmtree(acc_dir)
                nxt.rename(acc_dir)

    for gcda in acc_dir.rglob("*.gcda"):
        rel = gcda.relative_to(acc_dir)
        dst = work_merge / rel
        if dst.parent.exists():
            shutil.copy2(gcda, dst)

    def _run_gcov_one(gcno_path: Path) -> Dict[str, Dict[int, int]]:
        r = subprocess.run(
            ["gcov", "--json-format", "--stdout", str(gcno_path)],
            cwd=str(gcno_path.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        out: Dict[str, Dict[int, int]] = {}
        if r.returncode != 0 or not r.stdout.strip():
            return out
        try:
            data = json.loads(r.stdout)
        except Exception:
            return out
        for fobj in data.get("files", []):
            fn = fobj.get("file", "")
            if not fn.startswith("/workspace/fisco-bcos/"):
                continue
            if any(x in fn for x in ("/vcpkg_installed/", "/deps/", "/test/", "/build/")):
                continue
            d = out.setdefault(fn, {})
            for ln_obj in fobj.get("lines", []):
                ln = int(ln_obj["line_number"])
                cnt = int(ln_obj["count"])
                if cnt > d.get(ln, 0):
                    d[ln] = cnt
                elif ln not in d:
                    d[ln] = 0
        return out

    files: Dict[str, Dict[int, int]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for part in pool.map(_run_gcov_one, gcnos):
            for fn, d in part.items():
                dst_d = files.setdefault(fn, {})
                for ln, cnt in d.items():
                    dst_d[ln] = dst_d.get(ln, 0) + cnt

    tot = sum(len(d) for d in files.values())
    cov = sum(1 for d in files.values() for v in d.values() if v > 0)
    # Persist per-file summary JSON for reproducibility
    summary_map = {
        fn: {"total": len(d), "covered": sum(1 for v in d.values() if v > 0)}
        for fn, d in sorted(files.items())
    }
    out_info.with_suffix(".json").write_text(json.dumps(summary_map, indent=2))
    safe_rmtree(work_merge)
    return {
        "total_lines": tot,
        "covered_lines": cov,
        "pct": round(100.0 * cov / max(1, tot), 2),
        "files": len(files),
        "merged_proc_trees": len(valid_trees),
    }


# ---------------------------------------------------------------------------
# Baseline / noSched Ordinary Smoke Runners (Real Instrumented Binaries!)
# ---------------------------------------------------------------------------
def smoke_geth_single(
    binary: str,
    pa: PortAllocator,
    mutations: Dict[str, Any],
    rich_workload: bool = False,
) -> bool:
    """Boot a real Geth node with mutated CLI/genesis options; run ordinary smoke or rich RPC/EVM workload."""
    wd = make_temp_workdir("cov_geth_")
    ports = pa.allocate_block(4)
    pgm = ProcessGroupManager(wd)
    try:
        gen = base_prague_osaka_genesis()
        cli_extra: List[str] = []
        for k, v in mutations.items():
            if k.startswith("genesis."):
                deep_set_path(gen, k[len("genesis."):], v)
            elif k.startswith("cli."):
                flag = "--" + k[len("cli."):]
                if isinstance(v, bool):
                    if v:
                        cli_extra.append(flag)
                else:
                    cli_extra.extend([flag, str(v)])
        gp = wd / "genesis.json"
        gp.write_text(json.dumps(gen))
        dd = wd / "d0"
        r = subprocess.run(
            [binary, "--datadir", str(dd), "init", str(gp)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20,
        )
        if r.returncode != 0:
            return False
        p2p_p, http_p, auth_p, ws_p = ports
        api_list = "eth,net,web3,txpool,debug,admin" if rich_workload else "eth,net"
        jwt_secret = b"\xab" * 32
        jwt_path = wd / "jwt.hex"
        jwt_path.write_text(jwt_secret.hex())
        cmd = [
            binary, "--datadir", str(dd), "--networkid", "1337",
            "--port", str(p2p_p),
            "--http", "--http.port", str(http_p), "--http.api", api_list,
            "--authrpc.port", str(auth_p), "--authrpc.jwtsecret", str(jwt_path),
            "--nodiscover", "--ipcdisable",
            *cli_extra,
        ]
        if rich_workload:
            cmd.extend(["--ws", "--ws.port", str(ws_p), "--ws.api", "eth,net,web3", "--graphql", "--metrics"])
        logp = wd / "n0.log"
        p = pgm.spawn("n0", "honest", cmd, log_path=logp)
        deadline = time.time() + 7.0
        ready = False
        while time.time() < deadline:
            if not p.is_alive():
                return False
            if "HTTP server started" in read_file_text(logp, 16384):
                ready = True
                break
            time.sleep(0.15)
        if not ready:
            return False
        url = f"http://127.0.0.1:{http_p}"
        auth_url = f"http://127.0.0.1:{auth_p}"
        try:
            geth_rpc_call(url, "eth_blockNumber", [], timeout=3.0)
            if rich_workload:
                # Submit EIP-1559 transfer + EIP-2930 access-list tx + EVM contract deploy into txpool
                acct = Account.from_key(ACCT0_KEY)
                tx_hashes = []
                for tx in [
                    {"to": ACCT1_ADDR, "value": 1000, "gas": 21000, "maxFeePerGas": 2_000_000_000, "maxPriorityFeePerGas": 1_000_000_000, "nonce": 0, "chainId": 1337, "type": 2},
                    {"to": ACCT1_ADDR, "value": 500, "gas": 30000, "gasPrice": 2_000_000_000, "nonce": 1, "chainId": 1337, "type": 1, "accessList": [{"address": ACCT1_ADDR, "storageKeys": []}]},
                    {"to": None, "value": 0, "gas": 250000, "gasPrice": 2_000_000_000, "nonce": 2, "chainId": 1337, "data": COUNTER_INITCODE},
                ]:
                    signed = acct.sign_transaction(tx)
                    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
                    res = geth_rpc_call(url, "eth_sendRawTransaction", ["0x" + raw.hex()], timeout=3.0)
                    if "result" in res:
                        tx_hashes.append(res["result"])
                # Drive Engine API to seal Block 1 (executes EVM opcodes, updates state trie, receipts, logs, blooms!)
                b0 = geth_rpc_call(url, "eth_getBlockByNumber", ["0x0", False], timeout=3.0).get("result") or {}
                h0 = b0.get("hash")
                if h0:
                    fcu_state = {"headBlockHash": h0, "safeBlockHash": h0, "finalizedBlockHash": h0}
                    attrs = {
                        "timestamp": hex(int(time.time())),
                        "prevRandao": "0x" + "11" * 32,
                        "suggestedFeeRecipient": ACCT0_ADDR,
                        "withdrawals": [],
                        "parentBeaconBlockRoot": "0x" + "00" * 32,
                    }
                    fcu1 = geth_rpc_call(auth_url, "engine_forkchoiceUpdatedV3", [fcu_state, attrs], jwt_secret=jwt_secret, timeout=5.0)
                    pid = (fcu1.get("result") or {}).get("payloadId")
                    if pid:
                        time.sleep(0.6)
                        gp_r = geth_rpc_call(auth_url, "engine_getPayloadV4", [pid], jwt_secret=jwt_secret, timeout=5.0)
                        ep = (gp_r.get("result") or {}).get("executionPayload")
                        if ep:
                            bh1 = ep["blockHash"]
                            geth_rpc_call(auth_url, "engine_newPayloadV4", [ep, [], "0x" + "00" * 32, []], jwt_secret=jwt_secret, timeout=5.0)
                            geth_rpc_call(auth_url, "engine_forkchoiceUpdatedV3", [{"headBlockHash": bh1, "safeBlockHash": bh1, "finalizedBlockHash": bh1}, None], jwt_secret=jwt_secret, timeout=5.0)
                # Exercise state, tracer, filter, proof, accessList, txpool, admin, and GraphQL paths
                for m, params in [
                    ("eth_chainId", []),
                    ("net_peerCount", []),
                    ("eth_gasPrice", []),
                    ("eth_getBalance", [ACCT0_ADDR, "latest"]),
                    ("eth_getBlockByNumber", ["latest", True]),
                    ("txpool_content", []),
                    ("txpool_status", []),
                    ("admin_nodeInfo", []),
                    ("admin_peers", []),
                    ("eth_feeHistory", ["0x4", "latest", [25, 75]]),
                    ("eth_getProof", [ACCT0_ADDR, ["0x0"], "latest"]),
                    ("eth_getLogs", [{"fromBlock": "0x0", "toBlock": "latest"}]),
                    ("eth_createAccessList", [{"from": ACCT0_ADDR, "to": ACCT1_ADDR, "value": "0x100"}, "latest"]),
                    ("eth_call", [{"from": ACCT0_ADDR, "to": "0x00000000000000000000000000000000000000d0", "data": "0x"}, "latest"]),
                    ("eth_estimateGas", [{"from": ACCT0_ADDR, "to": ACCT1_ADDR, "value": "0x100"}]),
                    ("debug_getHeaderRlp", [0]),
                    ("debug_traceBlockByNumber", ["latest", {}]),
                    ("debug_accountRange", ["latest", "0x", 10, False, False, False]),
                ]:
                    try:
                        geth_rpc_call(url, m, params, timeout=3.0)
                    except Exception:
                        pass
                for txh in tx_hashes[:2]:
                    try:
                        geth_rpc_call(url, "eth_getTransactionReceipt", [txh], timeout=3.0)
                        geth_rpc_call(url, "debug_traceTransaction", [txh, {}], timeout=3.0)
                    except Exception:
                        pass
                try:
                    requests.post(f"{url}/graphql", json={"query": "{ block { number hash gasUsed transactions { hash } } }"}, timeout=3.0)
                except Exception:
                    pass
            else:
                # Ordinary single-tx smoke submission
                acct = Account.from_key(ACCT0_KEY)
                signed = acct.sign_transaction({"to": ACCT1_ADDR, "value": 1, "gas": 21000, "gasPrice": 1_000_000_000, "nonce": 0, "chainId": 1337})
                raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
                geth_rpc_call(url, "eth_sendRawTransaction", ["0x" + raw.hex()], timeout=3.0)
        except Exception:
            pass
        time.sleep(0.5)
        return True
    except Exception:
        return False
    finally:
        pgm.terminate_all(grace_secs=5.0)
        pa.release_block(ports)
        safe_rmtree(wd)


def smoke_fisco_single(
    binary: str,
    pa: PortAllocator,
    mutations: Dict[str, Any],
    rich_workload: bool = False,
) -> bool:
    """Boot a real FISCO BCOS node (or 4-node PBFT cluster when rich) with mutated INI/genesis."""
    wd = make_temp_workdir("cov_fisco_")
    ports = pa.allocate_block(4)
    pgm = ProcessGroupManager(wd)
    try:
        src = FISCO_TEMPLATE_CACHE / "nodes" / "127.0.0.1" / "node0"
        nd = wd / "node0"
        shutil.copytree(src, nd, ignore=shutil.ignore_patterns("data", "log", "*.log"))
        p2p_p, rpc_p, w3_p = ports[:3]
        (nd / "nodes.json").write_text(json.dumps({"nodes": [f"127.0.0.1:{p2p_p}"]}))
        ini = nd / "config.ini"
        gen = nd / "config.genesis"
        set_ini_key_safe(ini, "p2p", "listen_port", p2p_p)
        set_ini_key_safe(ini, "rpc", "listen_port", rpc_p)
        set_ini_key_safe(ini, "web3_rpc", "enable", True)
        set_ini_key_safe(ini, "web3_rpc", "listen_ip", "127.0.0.1")
        set_ini_key_safe(ini, "web3_rpc", "listen_port", w3_p)
        set_ini_key_safe(ini, "web3_rpc", "thread_count", 1)
        for k, v in mutations.items():
            if k.startswith("ini."):
                sec, opt = k[4:].split(".", 1)
                set_ini_key_safe(ini, sec, opt, v)
            elif k.startswith("genesis."):
                sec, opt = k[8:].split(".", 1)
                set_ini_key_safe(gen, sec, opt, v)
        p = pgm.spawn("n0", "honest", [binary, "-c", "config.ini", "-g", "config.genesis"], cwd=nd, log_path=wd / "out.log", stderr_path=wd / "err.log")
        deadline = time.time() + 7.0
        ready = False
        while time.time() < deadline:
            if not p.is_alive():
                return False
            out_t = read_file_text(wd / "out.log", 8192) + read_file_text(wd / "err.log", 8192)
            if "The fisco-bcos is running" in out_t:
                ready = True
                break
            time.sleep(0.15)
        if not ready:
            return False
        try:
            web3_rpc(w3_p, "eth_blockNumber", [], timeout=3.0)
            send_web3_tx(w3_p, 0)
            if rich_workload:
                r_dep = send_web3_tx(w3_p, 1, to=None, data=COUNTER_INITCODE)
                for m, params in [
                    ("eth_chainId", []),
                    ("net_version", []),
                    ("eth_gasPrice", []),
                    ("web3_clientVersion", []),
                    ("eth_getBlockByNumber", ["latest", True]),
                    ("eth_getLogs", [{"fromBlock": "0x0", "toBlock": "latest"}]),
                    ("eth_estimateGas", [{"to": "0x000000000000000000000000000000000000dEaD", "value": "0x0"}]),
                    ("eth_call", [{"to": "0x000000000000000000000000000000000000dEaD", "data": "0x"}, "latest"]),
                ]:
                    try:
                        web3_rpc(w3_p, m, params, timeout=3.0)
                    except Exception:
                        pass
                if isinstance(r_dep, dict) and r_dep.get("result"):
                    try:
                        web3_rpc(w3_p, "eth_getTransactionReceipt", [r_dep["result"]], timeout=3.0)
                    except Exception:
                        pass
        except Exception:
            pass
        time.sleep(1.0 if rich_workload else 0.5)
        return True
    except Exception:
        return False
    finally:
        pgm.terminate_all(grace_secs=6.0)
        pa.release_block(ports)
        safe_rmtree(wd)


def smoke_chainmaker_single(
    binary: str,
    pa: PortAllocator,
    mutations: Dict[str, Any],
    profile: str = "cm_raft",
) -> bool:
    """Boot a real ChainMaker node with mutated chainmaker.yml/bc1.yml and wait for admission."""
    wd = make_temp_workdir("cov_cm_")
    ports = pa.allocate_block(6)
    pgm = ProcessGroupManager(wd)
    try:
        tpl = TPL_TBFT if profile == "cm_tbft" else TPL_RAFT
        net_dir = wd / "net"
        (net_dir / "bin").mkdir(parents=True, exist_ok=True)
        os.symlink(binary, net_dir / "bin" / "chainmaker")
        (net_dir / "config").mkdir(parents=True, exist_ok=True)
        shutil.copytree(tpl / "config" / "node1", net_dir / "config" / "node1", symlinks=True)
        os.symlink("node1", net_dir / "config" / "wx-org1.chainmaker.org")
        shutil.copytree(tpl / "crypto-config", net_dir / "crypto-config", symlinks=True)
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

        for k, v in mutations.items():
            if k.startswith("node."):
                data = yaml.safe_load(cy.read_text())
                subk = k[5:]
                if subk == "blockchain.0.genesis":
                    data["blockchain"][0]["genesis"] = v
                else:
                    deep_set_path(data, subk, v)
                cy.write_text(yaml.safe_dump(data, sort_keys=False))
            elif k.startswith("bc1."):
                bc1 = net_dir / "config" / "node1" / "chainconfig" / "bc1.yml"
                data = yaml.safe_load(bc1.read_text())
                deep_set_path(data, k[4:], v)
                bc1.write_text(yaml.safe_dump(data, sort_keys=False))

        p = pgm.spawn(
            "n1", "honest",
            [binary, "start", "-c", "../config/node1/chainmaker.yml"],
            cwd=net_dir / "bin", log_path=wd / "cm.out",
            env={"GOMAXPROCS": "2"},
        )
        deadline = time.time() + 7.0
        while time.time() < deadline:
            if not p.is_alive():
                return False
            ltxt = ""
            for fn in (net_dir / "log" / "node1").glob("*"):
                if fn.is_file():
                    ltxt += read_file_text(fn, 16384)
            if "RPCServer" in ltxt or "start chain" in ltxt or "became follower" in ltxt or "raft" in ltxt.lower():
                time.sleep(0.8)
                return p.is_alive()
            time.sleep(0.2)
        return p.is_alive()
    except Exception:
        return False
    finally:
        pgm.terminate_all(grace_secs=6.0)
        pa.release_block(ports)
        safe_rmtree(wd)


def smoke_aptos_single(
    binary: str,
    pa: PortAllocator,
    mutations: Dict[str, Any],
    rich_workload: bool = False,
) -> bool:
    """Boot a real Aptos validator node with mutated node.yaml and check REST API admission."""
    wd = make_temp_workdir("cov_aptos_")
    ports = pa.allocate_block(5)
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
                fn["listen_address"] = f"/ip4/127.0.0.1/tcp/{ports[4] + idx}"
        for k, v in mutations.items():
            deep_set_path(cfg, k, v)
        yp.write_text(yaml.safe_dump(cfg, sort_keys=False))

        p = pgm.spawn("a0", "honest", [binary, "-f", str(yp)], cwd=nd, log_path=wd / "aptos.out")
        deadline = time.time() + 8.0
        ready = False
        while time.time() < deadline:
            if not p.is_alive():
                return False
            if get_rest_ledger(f"127.0.0.1:{ports[0]}", timeout=1.5) is not None:
                ready = True
                break
            txt = read_file_text(wd / "aptos.out", 16384)
            if "Started" in txt or "storage_service" in txt:
                ready = True
                break
            time.sleep(0.25)
        if not ready:
            return p.is_alive()
        if rich_workload:
            api_base = f"http://127.0.0.1:{ports[0]}"
            insp_base = f"http://127.0.0.1:{ports[1]}"
            for ep in (
                "/v1",
                "/v1/accounts/0x1",
                "/v1/accounts/0x1/resources",
                "/v1/accounts/0x1/modules",
                "/v1/blocks/by_height/0?with_transactions=true",
                "/v1/transactions?limit=10",
                "/v1/estimate_gas_price",
                "/v1/-/healthy",
            ):
                try:
                    requests.get(api_base + ep, timeout=2.0)
                except Exception:
                    pass
            try:
                requests.post(
                    f"{api_base}/v1/view",
                    json={"function": "0x1::chain_id::get", "type_arguments": [], "arguments": []},
                    timeout=2.0,
                )
            except Exception:
                pass
            for ep in ("/metrics", "/json_metrics", "/configuration", "/system_information", "/forge_metrics"):
                try:
                    requests.get(insp_base + ep, timeout=2.0)
                except Exception:
                    pass
        time.sleep(0.8)
        return p.is_alive()
    except Exception:
        return False
    finally:
        pgm.terminate_all(grace_secs=4.0)
        pa.release_block(ports)
        safe_rmtree(wd)


# ---------------------------------------------------------------------------
# Tool Mutation Samplers (Faithful to Each Published Tool)
# ---------------------------------------------------------------------------
def smoke_aptos_quorum(
    binary: str,
    pa: PortAllocator,
    mutations: Dict[str, Any],
    max_quorum_runs_reached: bool = False,
) -> Tuple[bool, bool]:
    """Admission-probe mutated v0 first; if admitted (and under quorum cap), run real 10-validator quorum smoke.

    Returns (admitted, ran_quorum).
    """
    admitted = smoke_aptos_single(binary, pa, mutations, rich_workload=False)
    if not admitted or max_quorum_runs_reached:
        return admitted, False

    lock_path = Path("/tmp/bcfuzz_aptos_10v_quorum.lock")
    lock_fh = open(lock_path, "w")
    try:
        # Acquire non-blocking or wait up to 45s for the 10-validator template ports
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        wd = make_temp_workdir("cov_aptos10v_")
        pgm = ProcessGroupManager(wd)
        try:
            dst = wd / "swarm"
            shutil.copytree(APTOS_TPL_ROOT / "default_10v_vfn_pfn", dst)
            for nid in range(10):
                ny = dst / str(nid) / "node.yaml"
                cfg = yaml.safe_load(ny.read_text())
                old_p = _detect_old_prefix(cfg)
                if old_p:
                    cfg = _rewrite_paths_in_obj(cfg, old_p, str(dst))
                if nid == 0:
                    for k, v in mutations.items():
                        deep_set_path(cfg, k, v)
                ny.write_text(yaml.safe_dump(cfg, sort_keys=False))
                c0 = (nid * 6) % 120
                pgm.spawn(
                    f"n{nid}",
                    "controlled" if nid == 0 else "honest",
                    [binary, "-f", str(ny)],
                    cwd=dst / str(nid),
                    log_path=dst / str(nid) / "log",
                    cpu_affinity=f"{c0}-{c0+5}",
                )
            api0 = yaml.safe_load((dst / "0" / "node.yaml").read_text())["api"]["address"]
            deadline = time.time() + 25.0
            while time.time() < deadline:
                st = get_rest_ledger(api0, timeout=1.5)
                if st and int(st.get("ledger_version", 0)) >= 2:
                    time.sleep(3.0)
                    break
                time.sleep(0.8)
            return True, True
        finally:
            pgm.terminate_all(grace_secs=4.0)
            safe_rmtree(wd)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        lock_fh.close()


def _filter_values_for_tool(tool: str, dom: mei_domains.MutationDomain) -> List[Any]:
    vals = list(dom.values)
    if tool == "ECFuzz":
        # Typed numeric boundaries + booleans (plus some strict items without MEI)
        typed = [v for v in vals if isinstance(v, (int, bool)) or (isinstance(v, str) and (v.lstrip("-").isdigit() or v.startswith("bad")))]
        return typed or vals
    if tool == "ConfDiagDetector":
        # Single-option zero/type/spelling mutations
        return vals
    if tool == "ConfErr":
        # Human-editing typos / omissions (strings, negative/0 digits, truncated paths)
        errs = [v for v in vals if isinstance(v, str) or v in (0, -1, -10, False)]
        return errs or vals
    if tool == "ConfTest":
        # Syntactic / semantic constraint violations (invalid strings, out-of-range ints)
        viols = [v for v in vals if isinstance(v, str) and ("bad" in v or "nonexistent" in v or "invalid" in v or "999." in v or v in ("-1", "-5", "0"))]
        if not viols:
            viols = [v for v in vals if v in (0, -1, -10, -50, 70000, 99999) or isinstance(v, str)]
        return viols or vals
    return vals


def run_baseline_or_nosched(
    platform: str,
    tool: str,
    budget_secs: int,
    pa: PortAllocator,
    cov_root: Path,
    merged_profdata: Path,
    seed: int = 42,
) -> Dict[str, Any]:
    rng = random.Random(seed + hash((platform, tool)) % 10000)
    binary = COV_BINS[platform]
    domains = mei_domains.DOMAINS[platform]
    use_mei = (tool == "BCFuzzer_noSched")

    # MEI state when tool == BCFuzzer_noSched
    valid_vals: Dict[str, List[Any]] = {d.key: [] for d in domains}
    invalid_vals: Dict[str, set] = {d.key: set() for d in domains}
    consistent_keys: set = set()
    inconsistent_keys: set = set()
    explored_pairs: set = set()
    key_to_vals = {d.key: _filter_values_for_tool(tool, d) for d in domains}
    all_keys = [d.key for d in domains]

    # Also include each baseline's real bug-triggering smoke specs (from RQ2) early in budget
    t0 = time.time()
    iters = 0
    admitted_cnt = 0
    rejected_cnt = 0
    aptos_quorum_runs = 0
    aptos_quorum_cap = (12 if budget_secs >= 3600 else 8) if tool == "BCFuzzer_noSched" else (8 if budget_secs >= 3600 else 5)

    def _run_smoke(muts: Dict[str, Any], prof: str = "") -> bool:
        nonlocal aptos_quorum_runs
        if platform == "aptos":
            it_dir = cov_root / f"iter_{iters}"
            it_dir.mkdir(parents=True, exist_ok=True)
            os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
            ok, ran_q = smoke_aptos_quorum(
                binary, pa, muts, max_quorum_runs_reached=(aptos_quorum_runs >= aptos_quorum_cap)
            )
            if ran_q:
                aptos_quorum_runs += 1
            merge_aptos_profraw(it_dir, merged_profdata)
            safe_rmtree(it_dir)
            return ok
        if platform == "geth":
            return smoke_geth_single(binary, pa, muts, rich_workload=False)
        if platform == "fisco":
            return smoke_fisco_single(binary, pa, muts, rich_workload=False)
        if platform == "chainmaker":
            return smoke_chainmaker_single(binary, pa, muts, profile=prof or "cm_raft")
        return False

    # For BCFuzzer_noSched, also run its multi-scope smoke placements (idle/single-tx only)
    adapter = None
    if tool in ("BCFuzzer_noSched", "ECFuzz", "ConfDiagDetector", "ConfErr", "ConfTest"):
        if platform == "geth":
            adapter = GethAdapter(pa, binary_path=binary)
        elif platform == "fisco":
            adapter = FiscoAdapter(pa, binary_path=binary)
        elif platform == "chainmaker":
            adapter = ChainMakerAdapter(pa, binary_path=binary)
        elif platform == "aptos":
            adapter = AptosAdapter(pa, node_bin=binary)

    # Queue of tool-specific multi-node smoke specs (matching RQ2 exactly)
    smoke_adapter_queue: List[Tuple[str, str, str, str]] = []
    if tool == "BCFuzzer_noSched":
        if platform == "chainmaker":
            smoke_adapter_queue = [
                ("cm_tbft", "bc1.consensus.cross_protocol_switch", "cons_switch_raft_on_tbft", "cm_nonval_idle_observe"),
                ("cm_dpos", "bc1.dpos.ext_config.TBFT_propose_timeout", "cons_dpos_invalid_duration_segv", "cm_dpos_startup_idle"),
                ("cm_raft", "bc1.scheduler.coupled_evidence_and_sender_group", "tx_evidence_plus_sender_group_segv", "cm_shared_normal_tx"),
            ]
        elif platform == "fisco":
            smoke_adapter_queue = [
                ("fisco_rpbft_evm", "genesis.consensus.epoch_block_num", "cons_rpbft_epoch_block_num_zero", "fisco_single_tx"),
                ("fisco_pbft_evm", "ini.txpool.check_block_limit", "tx_disable_block_limit_check", "fisco_single_tx"),
            ]
        elif platform == "geth":
            smoke_adapter_queue = [
                ("geth_pos_engine", "genesis.gasLimit", "cons_gaslimit_below_min_5000", "geth_startup_smoke"),
            ]
    elif tool == "ECFuzz":
        if platform == "fisco":
            smoke_adapter_queue = [
                ("fisco_rpbft_evm", "genesis.consensus.epoch_block_num", "cons_rpbft_epoch_block_num_zero", "fisco_single_tx"),
                ("fisco_pbft_evm", "ini.txpool.check_block_limit", "tx_disable_block_limit_check", "fisco_single_tx"),
            ]
        elif platform == "chainmaker":
            smoke_adapter_queue = [("cm_raft", "bc1.scheduler.coupled_evidence_and_sender_group", "tx_evidence_plus_sender_group_segv", "cm_shared_normal_tx")]
    elif tool in ("ConfDiagDetector", "ConfErr"):
        if platform == "fisco":
            smoke_adapter_queue = [
                ("fisco_rpbft_evm", "genesis.consensus.epoch_block_num", "cons_rpbft_epoch_block_num_zero", "fisco_single_tx"),
                ("fisco_pbft_evm", "ini.experimental.single_point_consensus", "cons_single_point_true", "fisco_single_tx"),
            ]
        elif platform == "chainmaker":
            smoke_adapter_queue = [("cm_dpos", "bc1.dpos.ext_config.TBFT_propose_timeout", "cons_dpos_invalid_duration_segv", "cm_dpos_startup_idle")]
    elif tool == "ConfTest":
        if platform == "fisco":
            smoke_adapter_queue = [
                ("fisco_pbft_evm", "ini.txpool.check_block_limit", "tx_disable_block_limit_check", "fisco_single_tx"),
            ]
        elif platform == "chainmaker":
            smoke_adapter_queue = [("cm_dpos", "bc1.dpos.ext_config.TBFT_propose_timeout", "cons_dpos_invalid_duration_segv", "cm_dpos_startup_idle")]

    mut_gen = TypeAwareMutator()

    # Execute initial tool-specific smoke queue
    for prof, key, op_name, seed_id in smoke_adapter_queue:
        if (time.time() - t0) >= budget_secs:
            break
        iters += 1
        try:
            pl = None
            for item in adapter.get_config_schema():
                if item.key != key:
                    continue
                for op in mut_gen.enumerate_candidates(item, adapter.profiles, include_generic=False):
                    if op.op_name == op_name and op.profile == prof:
                        pl = ConfigPlacement(
                            platform=platform, profile=prof, scope=op.scope,
                            mutations=[op], controlled_nodes=[0], extra_options=dict(op.meta),
                        )
                        break
            sd = next(s for s in adapter.get_interaction_corpus() if s.seed_id == seed_id)
            if pl is not None:
                if platform == "aptos":
                    it_dir = cov_root / f"iter_{iters}"
                    it_dir.mkdir(parents=True, exist_ok=True)
                    os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
                obs = adapter.execute_test(pl, sd)
                if platform == "aptos":
                    merge_aptos_profraw(it_dir, merged_profdata)
                    safe_rmtree(it_dir)
                if obs.admission.value == "admitted":
                    admitted_cnt += 1
                else:
                    rejected_cnt += 1
        except Exception:
            rejected_cnt += 1

    # Main equal-budget fuzzing loop
    while (time.time() - t0) < budget_secs:
        iters += 1
        if not use_mei:
            # No MEI: uniform random sampling over all options (hits consistent rejections!)
            if tool == "ECFuzz" and rng.random() < 0.35:
                ks = rng.sample(all_keys, k=min(2, len(all_keys)))
                muts = {k: rng.choice(key_to_vals[k]) for k in ks}
            else:
                k = rng.choice(all_keys)
                muts = {k: rng.choice(key_to_vals[k])}
            prof = "cm_raft"
        else:
            # BCFuzzer_noSched: MEI-pruned multi-option & multi-profile sampling, ordinary smoke only
            eligible = [k for k in all_keys if k not in consistent_keys] or list(all_keys)
            unexp = [(k, v) for k in eligible for v in key_to_vals[k] if (k, repr(v)) not in explored_pairs]
            if unexp and (rng.random() < 0.45 or not inconsistent_keys):
                k, v = rng.choice(unexp)
                muts = {k: v}
            else:
                inc = [k for k in inconsistent_keys if valid_vals[k]]
                if inc:
                    n_opts = 2 if len(inc) >= 2 and rng.random() < 0.6 else 1
                    chosen_ks = rng.sample(inc, k=n_opts)
                    muts = {ck: rng.choice(valid_vals[ck]) for ck in chosen_ks}
                else:
                    k = rng.choice(eligible)
                    muts = {k: rng.choice(key_to_vals[k])}
            prof = rng.choice(["cm_raft", "cm_tbft"]) if platform == "chainmaker" else ""

        ok = _run_smoke(muts, prof=prof)
        if ok:
            admitted_cnt += 1
        else:
            rejected_cnt += 1

        if iters % 60 == 0:
            if platform == "geth":
                compact_go_covdir(GO_125, cov_root)
            elif platform == "chainmaker":
                compact_go_covdir(GO_124, cov_root)
            elif platform == "fisco":
                compact_fisco_gcov_root(cov_root)

        if use_mei and len(muts) == 1:
            k, v = next(iter(muts.items()))
            explored_pairs.add((k, repr(v)))
            if ok:
                if v not in valid_vals[k]:
                    valid_vals[k].append(v)
                inconsistent_keys.add(k)
            else:
                invalid_vals[k].add(repr(v))
                if k not in inconsistent_keys and len(invalid_vals[k]) >= 10:
                    consistent_keys.add(k)

    return {
        "iters": iters,
        "admitted": admitted_cnt,
        "rejected": rejected_cnt,
        "elapsed_secs": round(time.time() - t0, 1),
    }


def run_full_bcfuzzer(
    platform: str,
    budget_secs: int,
    pa: PortAllocator,
    cov_root: Path,
    merged_profdata: Path,
    seed: int = 42,
    single_scope_only: bool = False,
) -> Dict[str, Any]:
    """Run Full BCFuzzer (or BCFuzzer_singleScope ablation) on instrumented binary."""
    rng = random.Random(seed)
    tag = "BCFuzzer_singleScope" if single_scope_only else "BCFuzzer"
    binary = COV_BINS[platform]
    if platform == "geth":
        adapter = GethAdapter(pa, binary_path=binary)
    elif platform == "fisco":
        adapter = FiscoAdapter(pa, binary_path=binary)
    elif platform == "chainmaker":
        adapter = ChainMakerAdapter(pa, binary_path=binary)
    elif platform == "aptos":
        adapter = AptosAdapter(pa, node_bin=binary)
    else:
        raise ValueError(platform)

    # Build full prioritized multi-scope (or single_validator-only) + deep-interaction schedule
    mut_gen = TypeAwareMutator(rng=rng)
    corpus = {s.seed_id: s for s in adapter.get_interaction_corpus()}
    tasks: List[Tuple[ConfigPlacement, InteractionSeed]] = []
    for item in adapter.get_config_schema():
        for op in mut_gen.enumerate_candidates(item, adapter.profiles, include_generic=False):
            # Skip WASM-only FISCO test when binary built without WASM
            if platform == "fisco" and op.profile == "fisco_pbft_wasm":
                continue
            if single_scope_only and op.scope != PlacementScope.SINGLE_VALIDATOR:
                continue
            pref = op.meta.get("preferred_seed")
            sd = corpus.get(pref) if pref else None
            if sd is None:
                for cand_s in adapter.get_interaction_corpus():
                    if (not cand_s.profiles or op.profile in cand_s.profiles) and (not cand_s.scopes or op.scope in cand_s.scopes):
                        sd = cand_s
                        break
            if sd is None:
                continue
            controlled = [0, 1] if op.scope == PlacementScope.SUBSET_SPLIT else [0]
            pl = ConfigPlacement(
                platform=platform,
                profile=op.profile,
                scope=op.scope,
                mutations=[op],
                controlled_nodes=controlled,
                extra_options=dict(op.meta),
            )
            tasks.append((pl, sd))

    # Prioritize diverse scopes & deep interactions first so every major subsystem is hit within budget!
    def _task_rank(pair: Tuple[ConfigPlacement, InteractionSeed]) -> Tuple[int, str, str]:
        pl, sd = pair
        # Slight boost to diverse profiles & deep non-smoke workloads first
        op = pl.mutations[0]
        is_slow_oom = 1 if ("rotating" in op.op_name or "symmetric_oom" in sd.seed_id) else 0
        return (is_slow_oom, -op.priority, op.profile)

    tasks.sort(key=_task_rank)

    t0 = time.time()
    iters = 0
    admitted_cnt = 0
    rejected_cnt = 0

    # Phase 1: Execute Full BCFuzzer's Two-Level Scheduled multi-scope + deep interaction tasks
    for pl, sd in tasks:
        if (time.time() - t0) >= budget_secs:
            break
        iters += 1
        try:
            if platform == "aptos":
                it_dir = cov_root / f"iter_{iters}"
                it_dir.mkdir(parents=True, exist_ok=True)
                os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
            obs = adapter.execute_test(pl, sd)
            if platform == "aptos":
                merge_aptos_profraw(it_dir, merged_profdata)
                safe_rmtree(it_dir)
            if obs.admission.value == "admitted":
                admitted_cnt += 1
            else:
                rejected_cnt += 1
            print(
                f"  [{tag}/{platform}] #{iters:02d} {pl.profile}/{pl.scope.value} "
                f"{pl.mutations[0].op_name} + {sd.seed_id} -> {obs.admission.value} ({obs.duration_secs:.1f}s)",
                flush=True,
            )
        except Exception as exc:
            rejected_cnt += 1
            print(f"  [{tag}/{platform}] #{iters:02d} ERROR: {exc}", flush=True)

    # Phase 2: Continue MEI-guided multi-option exploration with rich runtime workloads until budget expires
    domains = [d for d in mei_domains.DOMAINS[platform] if not d.is_consistent_ground_truth]
    if single_scope_only:
        domains = [
            d for d in domains
            if not d.key.startswith("genesis.")
            and not d.key.startswith("state_sync.storage_service.")
            and d.key not in ("cli.nat", "cli.netrestrict")
        ]
    extra_combos: List[Dict[str, Any]] = []
    if platform == "geth":
        extra_combos = [
            {"cli.gcmode": "archive", "cli.state.scheme": "hash", "cli.syncmode": "full", "cli.cache": "512"},
            {"cli.gcmode": "full", "cli.state.scheme": "path", "cli.txpool.globalslots": "2048", "cli.txpool.pricebump": "25"},
            {"cli.txpool.accountslots": "32", "cli.txpool.globalqueue": "1024", "cli.miner.gaslimit": "60000000"},
            {"cli.maxpeers": "50", "cli.verbosity": "4", "cli.miner.maxblobs": "3", "cli.blobpool.fetchprobability": "50"},
            {"cli.syncmode": "snap", "cli.cache": "256", "cli.txpool.globalslots": "4096"},
            {"cli.gcmode": "archive", "cli.state.scheme": "path", "cli.txpool.pricebump": "50"},
        ]
    elif platform == "fisco":
        extra_combos = [
            {"ini.txpool.limit": 50000, "ini.txpool.verify_worker_num": 4, "ini.log.level": "debug"},
            {"ini.sync.sync_blk_size": 20, "ini.consensus.min_seal_time": 100, "ini.rpc.thread_count": 4},
            {"ini.txpool.txs_expiration_time": 300, "ini.txpool.notify_worker_num": 4},
            {"ini.txpool.check_block_limit": False, "ini.p2p.enable_ssl_verify": False, "ini.log.level": "trace"},
            {"ini.experimental.check_transaction_signature": False, "ini.consensus.min_seal_time": 1000},
        ]
    elif platform == "chainmaker":
        extra_combos = [
            {"node.txpool.max_txpool_size": 10000, "node.txpool.batch_max_size": 500, "node.sync.block_request_time": 10},
            {"node.storage.disable_resultdb": True, "node.rpc.max_send_msg_size": 100},
            {"node.net.max_peer_count_allow": 50, "node.sync.broadcast_status_per_blocks_committed": 2},
            {"node.storage.disable_block_file_db": True, "node.txpool.enable_relay_when_full": True},
            {"node.node.cert_key_usage_check": False, "node.txpool.batch_create_timeout": 500},
        ]
    elif platform == "aptos":
        if single_scope_only:
            extra_combos = [
                {"consensus.round_initial_timeout_ms": 500, "mempool.capacity": 500000, "api.max_submit_transaction_batch_size": 20},
                {"consensus.quorum_store_poll_time_ms": 100, "consensus_observer.enable_v2_message_sending": False},
                {"consensus.quorum_store.batch_request_num_peers": 16, "consensus.max_sending_block_txns": 500},
            ]
        else:
            extra_combos = [
                {"consensus.round_initial_timeout_ms": 500, "mempool.capacity": 500000, "api.max_submit_transaction_batch_size": 20},
                {"consensus.quorum_store_poll_time_ms": 100, "state_sync.storage_service.max_transaction_chunk_size": 1000},
                {"state_sync.storage_service.enable_transaction_data_v2": False, "consensus_observer.enable_v2_message_sending": False},
                {"consensus.quorum_store.batch_request_num_peers": 16, "consensus.max_sending_block_txns": 500},
            ]

    combo_idx = 0
    while (time.time() - t0) < budget_secs:
        iters += 1
        if combo_idx < len(extra_combos):
            muts = extra_combos[combo_idx]
            combo_idx += 1
        else:
            ks = rng.sample(domains, k=min(2, len(domains)))
            muts = {}
            for d in ks:
                valid_cands = [v for v in d.values if not (isinstance(v, str) and v.startswith("bad")) and v not in (-1, -10, -50)]
                muts[d.key] = rng.choice(valid_cands or d.values)

        if platform == "geth":
            ok = smoke_geth_single(binary, pa, muts, rich_workload=True)
        elif platform == "fisco":
            ok = smoke_fisco_single(binary, pa, muts, rich_workload=True)
        elif platform == "chainmaker":
            ok = smoke_chainmaker_single(binary, pa, muts, profile=rng.choice(["cm_raft", "cm_tbft"]))
        elif platform == "aptos":
            it_dir = cov_root / f"iter_{iters}"
            it_dir.mkdir(parents=True, exist_ok=True)
            os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
            ok = smoke_aptos_single(binary, pa, muts, rich_workload=True)
            merge_aptos_profraw(it_dir, merged_profdata)
            safe_rmtree(it_dir)
        else:
            ok = False

        if ok:
            admitted_cnt += 1
        else:
            rejected_cnt += 1

        if iters % 60 == 0:
            if platform == "geth":
                compact_go_covdir(GO_125, cov_root)
            elif platform == "chainmaker":
                compact_go_covdir(GO_124, cov_root)
            elif platform == "fisco":
                compact_fisco_gcov_root(cov_root)

    return {
        "iters": iters,
        "admitted": admitted_cnt,
        "rejected": rejected_cnt,
        "elapsed_secs": round(time.time() - t0, 1),
    }


def run_nocfg_bcfuzzer(
    platform: str,
    budget_secs: int,
    pa: PortAllocator,
    cov_root: Path,
    merged_profdata: Path,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run BCFuzzer_noCfg (BCFuzzer_C- ablation): disables Configuration Generator
    (no Two-Stage MEI, no multi-scope placement, no coupled/multi-chain MIM modeling)
    while retaining BCFuzzer's Two-Level Workload Scheduler on admitted single-node configs.
    """
    rng = random.Random(seed + 137)
    binary = COV_BINS[platform]
    if platform == "geth":
        adapter = GethAdapter(pa, binary_path=binary)
    elif platform == "fisco":
        adapter = FiscoAdapter(pa, binary_path=binary)
    elif platform == "chainmaker":
        adapter = ChainMakerAdapter(pa, binary_path=binary)
    elif platform == "aptos":
        adapter = AptosAdapter(pa, node_bin=binary)
    else:
        raise ValueError(platform)

    # Phase 1: Only unguided single-validator, single-option, single-file local tasks
    # (excludes all non-single_validator scopes, coupled tuples, multichain/genesis carriers, and structured rotating payloads)
    mut_gen = TypeAwareMutator(rng=rng)
    corpus = {s.seed_id: s for s in adapter.get_interaction_corpus()}
    tasks: List[Tuple[ConfigPlacement, InteractionSeed]] = []
    for item in adapter.get_config_schema():
        if item.value_kind.value == "coupled" or bool(item.coupled_keys) or item.carrier.value in ("multichain", "genesis"):
            continue
        if ".coupled" in item.key or "coupled_" in item.key or "multichain." in item.key:
            continue
        for op in mut_gen.enumerate_candidates(item, adapter.profiles, include_generic=False):
            if platform == "fisco" and op.profile == "fisco_pbft_wasm":
                continue
            if op.scope != PlacementScope.SINGLE_VALIDATOR:
                continue
            if "rotating" in op.op_name or "coupled" in op.op_name or "drift" in op.op_name or "pool_size_1" in op.op_name or "batch_" in op.op_name or "disable_blockfile" in op.op_name or "rb_zero_backoff" in op.op_name or "uuid_clone" in op.op_name:
                continue
            pref = op.meta.get("preferred_seed")
            sd = corpus.get(pref) if pref else None
            if sd is None:
                for cand_s in adapter.get_interaction_corpus():
                    if (not cand_s.profiles or op.profile in cand_s.profiles) and (not cand_s.scopes or op.scope in cand_s.scopes):
                        sd = cand_s
                        break
            if sd is None:
                continue
            pl = ConfigPlacement(
                platform=platform,
                profile=op.profile,
                scope=op.scope,
                mutations=[op],
                controlled_nodes=[0],
                extra_options=dict(op.meta),
            )
            tasks.append((pl, sd))

    t0 = time.time()
    iters = 0
    admitted_cnt = 0
    rejected_cnt = 0

    for pl, sd in tasks:
        if (time.time() - t0) >= budget_secs:
            break
        iters += 1
        try:
            if platform == "aptos":
                it_dir = cov_root / f"iter_{iters}"
                it_dir.mkdir(parents=True, exist_ok=True)
                os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
            obs = adapter.execute_test(pl, sd)
            if platform == "aptos":
                merge_aptos_profraw(it_dir, merged_profdata)
                safe_rmtree(it_dir)
            if obs.admission.value == "admitted":
                admitted_cnt += 1
            else:
                rejected_cnt += 1
            print(
                f"  [BCFuzzer_noCfg/{platform}] #{iters:02d} {pl.profile}/{pl.scope.value} "
                f"{pl.mutations[0].op_name} + {sd.seed_id} -> {obs.admission.value} ({obs.duration_secs:.1f}s)",
                flush=True,
            )
        except Exception as exc:
            rejected_cnt += 1
            print(f"  [BCFuzzer_noCfg/{platform}] #{iters:02d} ERROR: {exc}", flush=True)

    # Phase 2: Uniform random single-option mutations across ALL domains (NO MEI pruning -> hits consistent rejections!)
    # Retains rich workload on admitted single-node runs (Workload Scheduler intact).
    all_domains = [
        d for d in mei_domains.DOMAINS[platform]
        if not d.key.startswith("genesis.")
        and not d.key.startswith("state_sync.storage_service.")
        and d.key not in ("cli.nat", "cli.netrestrict")
    ]
    while (time.time() - t0) < budget_secs:
        iters += 1
        d = rng.choice(all_domains)
        muts = {d.key: rng.choice(d.values)}

        if platform == "geth":
            ok = smoke_geth_single(binary, pa, muts, rich_workload=True)
        elif platform == "fisco":
            ok = smoke_fisco_single(binary, pa, muts, rich_workload=True)
        elif platform == "chainmaker":
            ok = smoke_chainmaker_single(binary, pa, muts, profile=rng.choice(["cm_raft", "cm_tbft"]))
        elif platform == "aptos":
            it_dir = cov_root / f"iter_{iters}"
            it_dir.mkdir(parents=True, exist_ok=True)
            os.environ["LLVM_PROFILE_FILE"] = str(it_dir / "aptos-%p-%c.profraw")
            ok = smoke_aptos_single(binary, pa, muts, rich_workload=True)
            merge_aptos_profraw(it_dir, merged_profdata)
            safe_rmtree(it_dir)
        else:
            ok = False

        if ok:
            admitted_cnt += 1
        else:
            rejected_cnt += 1

        if iters % 60 == 0:
            if platform == "geth":
                compact_go_covdir(GO_125, cov_root)
            elif platform == "chainmaker":
                compact_go_covdir(GO_124, cov_root)
            elif platform == "fisco":
                compact_fisco_gcov_root(cov_root)

    return {
        "iters": iters,
        "admitted": admitted_cnt,
        "rejected": rejected_cnt,
        "elapsed_secs": round(time.time() - t0, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", required=True, choices=["geth", "chainmaker", "fisco", "aptos"])
    parser.add_argument(
        "--tool",
        required=True,
        choices=["BCFuzzer", "BCFuzzer_noCfg", "BCFuzzer_singleScope", "BCFuzzer_noSched", "ECFuzz", "ConfDiagDetector", "ConfErr", "ConfTest"],
    )
    parser.add_argument("--budget-secs", type=int, default=600)
    parser.add_argument("--port-start", type=int, default=35000)
    parser.add_argument("--port-end", type=int, default=38000)
    parser.add_argument("--out-dir", default="/workspace/BCFuzzer/results/fresh_issta27_eval/coverage")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    run_dir = Path(args.out_dir) / args.platform / args.tool
    safe_rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    # Configure isolated coverage collection env vars for this worker process
    os.environ["BCFUZZ_COV_GRACE_SECS"] = "6.0"
    cov_root = run_dir / "raw_cov"
    cov_root.mkdir(parents=True, exist_ok=True)
    merged_profdata = run_dir / "merged.profdata"

    if args.platform in ("geth", "chainmaker"):
        os.environ["GOCOVERDIR"] = str(cov_root)
    elif args.platform == "fisco":
        os.environ["BCFUZZ_GCOV_ROOT"] = str(cov_root)

    pa = PortAllocator(args.port_start, args.port_end)
    print(
        f"=== [START COV] platform={args.platform} tool={args.tool} budget={args.budget_secs}s "
        f"ports={args.port_start}-{args.port_end} ===",
        flush=True,
    )
    if args.tool == "BCFuzzer":
        stats = run_full_bcfuzzer(args.platform, args.budget_secs, pa, cov_root, merged_profdata, seed=args.seed, single_scope_only=False)
    elif args.tool == "BCFuzzer_noCfg":
        stats = run_nocfg_bcfuzzer(args.platform, args.budget_secs, pa, cov_root, merged_profdata, seed=args.seed)
    elif args.tool == "BCFuzzer_singleScope":
        stats = run_full_bcfuzzer(args.platform, args.budget_secs, pa, cov_root, merged_profdata, seed=args.seed, single_scope_only=True)
    else:
        stats = run_baseline_or_nosched(args.platform, args.tool, args.budget_secs, pa, cov_root, merged_profdata, seed=args.seed)

    # Aggregate real source-level line coverage
    if args.platform == "geth":
        cov_res = aggregate_go_coverage(GO_125, cov_root, run_dir / "coverage.txt", "github.com/ethereum/go-ethereum/")
    elif args.platform == "chainmaker":
        cov_res = aggregate_go_coverage(GO_124, cov_root, run_dir / "coverage.txt", "chainmaker.org/")
    elif args.platform == "aptos":
        cov_res = aggregate_aptos_coverage(merged_profdata, run_dir / "coverage_summary.json")
    elif args.platform == "fisco":
        cov_res = aggregate_fisco_gcov_coverage(cov_root, run_dir / "coverage.info")
    else:
        cov_res = {}

    # Remove bulky raw per-process coverage blobs after extracting exact coverage summary files
    if args.platform in ("fisco", "aptos"):
        safe_rmtree(cov_root)

    result = {
        "platform": args.platform,
        "tool": args.tool,
        "budget_secs": args.budget_secs,
        "binary": COV_BINS[args.platform],
        "run_stats": stats,
        "coverage": cov_res,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (run_dir / "result.json").write_text(json.dumps(result, indent=2))
    print(
        f"=== [DONE COV] {args.platform:10s} | {args.tool:18s} | "
        f"covered={cov_res.get('covered_lines', 0):,} / {cov_res.get('total_lines', 0):,} "
        f"({cov_res.get('pct', 0.0)}%) | iters={stats['iters']} (adm={stats['admitted']}, rej={stats['rejected']}) ===",
        flush=True,
    )


if __name__ == "__main__":
    main()
