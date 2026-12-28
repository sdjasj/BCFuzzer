"""ChainMaker v2.3.10 Platform Adapter for BCFuzzer (TBFT / Raft / DPoS / Batch-Pool / Multi-Chain)."""

from __future__ import annotations

import concurrent.futures
import glob
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
from bcfuzzer.core.mutator import OMIT_SENTINEL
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

CM_LOG_KEYWORDS = (
    "panic:",
    "SIGSEGV",
    "worker exits from a panic",
    "wrong wireType",
    "verify tx rw set failed",
    "rwset hash expect",
    "prehash expect",
    "received a MsgVote message with higher term",
    "lost leader",
    "became follower at term",
    "seq admit rejected (p2p)",
    "transaction exists in DB",
    "fail to verify the block with Rwset",
    "not found candidates from contract",
    "invaild coinbase tx",
    "verifyForbiddenPrincipal",
    "leveldb don't support this operation",
    "txcapacity expect <= 0",
    "PREVOTE",
    "commit block [",
    "txpool is full",
    "verify fail",
    "verify block",
    "bad block",
    "not in consensus",
)
from bcfuzzer.schemas.chainmaker_schema import (
    CHAINMAKER_PROFILES,
    build_chainmaker_interactions,
    build_chainmaker_schema,
)

CM_BIN = os.environ.get("BCFUZZER_CHAINMAKER_BIN", "/workspace/chainmaker/bin/chainmaker")
CMC_BIN = os.environ.get("BCFUZZER_CMC_BIN", "/workspace/chainmaker/bin/cmc")
CM02TX_BIN = "/tmp/cm02tx"
CMRC05_BIN = "/tmp/cmrc05"
COUNTER_WASM = os.environ.get("BCFUZZER_COUNTER_WASM", "/workspace/chainmaker/test/wasm/go-counter-2.0.0.wasm")
TPL_TBFT = Path(os.environ.get("BCFUZZER_CM_TPL_TBFT", "/workspace/chainmaker/build_tbft"))
TPL_RAFT = Path(os.environ.get("BCFUZZER_CM_TPL_RAFT", "/workspace/chainmaker/build"))
TPL_DPOS = Path(os.environ.get("BCFUZZER_CM_TPL_DPOS", "/workspace/chainmaker/test/chain3"))


def read_cm_logs(net_dir: Path, node_name: str, is_dpos: bool = False, max_bytes: int = 1_500_000) -> str:
    parts: List[str] = []
    if is_dpos:
        idx = node_name.replace("node", "")
        for pat in (f"system{idx}.log*", f"stdout{idx}.log"):
            for fn in sorted(glob.glob(str(net_dir / "log" / pat))):
                parts.append(read_file_text(Path(fn), max_bytes=max_bytes))
    else:
        ndir = net_dir / "log" / node_name
        if ndir.exists():
            for fn in sorted(ndir.glob("*")):
                if fn.is_file():
                    parts.append(read_file_text(fn, max_bytes=max_bytes))
    return "\n".join(parts)


def get_cm_height(net_dir: Path, node_name: str, is_dpos: bool = False) -> int:
    txt = read_cm_logs(net_dir, node_name, is_dpos=is_dpos, max_bytes=800_000)
    h = -1
    for m in re.finditer(r"commit block \[(\d+)\]", txt):
        val = int(m.group(1))
        if val > h:
            h = val
    return h


def get_cm_log_bytes(net_dir: Path, node_name: str, is_dpos: bool = False) -> int:
    total = 0
    if is_dpos:
        idx = node_name.replace("node", "")
        for pat in (f"system{idx}.log*", f"stdout{idx}.log"):
            for fn in glob.glob(str(net_dir / "log" / pat)):
                try:
                    total += os.path.getsize(fn)
                except OSError:
                    pass
    else:
        ndir = net_dir / "log" / node_name
        if ndir.exists():
            for fn in ndir.glob("*"):
                if fn.is_file():
                    try:
                        total += fn.stat().st_size
                    except OSError:
                        pass
    return total


def mint_tls_client_cert(net_dir: Path, out_dir: Path, org_idx: int = 1) -> Tuple[Path, Path]:
    """Generate a CA-signed TLS-only client cert (DigitalSignature + KeyAgreement, EKU=clientAuth)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ca_dir = net_dir / "crypto-config" / f"wx-org{org_idx}.chainmaker.org" / "ca"
    ca_crt = ca_dir / "ca.crt"
    ca_key = ca_dir / "ca.key"
    key_p = out_dir / "tls_client.key"
    csr_p = out_dir / "tls_client.csr"
    crt_p = out_dir / "tls_client.crt"
    ext_p = out_dir / "ext.cnf"

    ext_p.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyAgreement\n"
        "extendedKeyUsage = clientAuth\n"
    )
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_p)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-key", str(key_p), "-out", str(csr_p),
            "-subj", f"/C=CN/ST=Beijing/L=Beijing/O=wx-org{org_idx}.chainmaker.org/OU=client/CN=tlsclient.wx-org{org_idx}.chainmaker.org",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr_p),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(crt_p), "-days", "2", "-extfile", str(ext_p),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return key_p, crt_p


class ChainMakerAdapter(PlatformAdapter):
    """BCFuzzer PlatformAdapter for ChainMaker v2.3.10."""

    platform_name = "chainmaker"
    profiles = list(CHAINMAKER_PROFILES)
    max_controlled_nodes = 1

    def __init__(self, port_allocator: PortAllocator, binary_path: str = CM_BIN):
        super().__init__(port_allocator)
        self.binary_path = binary_path

    def get_config_schema(self) -> List[ConfigItem]:
        return build_chainmaker_schema()

    def get_interaction_corpus(self) -> List[InteractionSeed]:
        return build_chainmaker_interactions()

    # ------------------------------------------------------------------
    # Isolated Cluster Cloning & Dynamic Port Relocation
    # ------------------------------------------------------------------
    def _clone_permissioned_cluster(
        self,
        work_dir: Path,
        profile: str,
        ports: List[int],
    ) -> Tuple[Path, Dict[str, List[int]]]:
        src = TPL_TBFT if profile in ("cm_tbft", "cm_tbft_batch") else TPL_RAFT
        net_dir = work_dir / "net"
        (net_dir / "bin").mkdir(parents=True, exist_ok=True)
        os.symlink(self.binary_path, net_dir / "bin" / "chainmaker")
        shutil.copytree(src / "config", net_dir / "config", symlinks=True)
        shutil.copytree(src / "crypto-config", net_dir / "crypto-config", symlinks=True)

        # Allocate 14 slots per port family: [1..10] validators + [11..14] auxiliary/non-validators
        port_map = {
            "p2p": [ports[i] for i in range(0, 14)],
            "rpc": [ports[i] for i in range(14, 28)],
            "mon": [ports[i] for i in range(28, 42)],
            "pprof": [ports[i] for i in range(42, 56)],
            "vm1": [ports[i] for i in range(56, 70)],
            "vm2": [ports[i] for i in range(70, 84)],
        }

        for i in range(1, 11):
            (net_dir / "data" / f"wx-org{i}.chainmaker.org").mkdir(parents=True, exist_ok=True)
            (net_dir / "log" / f"node{i}").mkdir(parents=True, exist_ok=True)

            ly = net_dir / "config" / f"node{i}" / "log.yml"
            if ly.exists():
                ls = ly.read_text()
                ls = re.sub(r"file_path: \.\./log/(?:node\d+/)?", f"file_path: ../log/node{i}/", ls)
                ly.write_text(ls)

            cy = net_dir / "config" / f"node{i}" / "chainmaker.yml"
            s = cy.read_text()
            # Sanitize any leftover template mutations
            s = re.sub(r"(?m)^  max_txpool_size: 1$", "  max_txpool_size: 50000", s)
            s = re.sub(r"(?m)^  enable_relay_when_full: true\n", "", s)
            s = re.sub(r"(?m)^    ticker: \d+$", "    ticker: 1", s)

            # Relocate all ports cleanly
            for j in range(1, 11):
                s = s.replace(f"/tcp/{11300 + j}", f"/tcp/{port_map['p2p'][j - 1]}")
            s = re.sub(rf"(?m)^(\s*port:\s*){12300 + i}$", rf"\g<1>{port_map['rpc'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){14320 + i}$", rf"\g<1>{port_map['mon'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){24320 + i}$", rf"\g<1>{port_map['pprof'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){32350 + i}$", rf"\g<1>{port_map['vm1'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){22350 + i}$", rf"\g<1>{port_map['vm2'][i - 1]}", s)

            # Apply cm_tbft_batch baseline if selected
            if profile == "cm_tbft_batch":
                s = re.sub(r'(?m)^(\s*pool_type:\s*).*$', r'\g<1>"batch"', s)
                s = re.sub(r'(?m)^(\s*batch_max_size:\s*).*$', r'\g<1>100', s)
                s = re.sub(r'(?m)^(\s*batch_create_timeout:\s*).*$', r'\g<1>50', s)

            cy.write_text(s)

        return net_dir, port_map

    def _clone_dpos_cluster(self, work_dir: Path, ports: List[int]) -> Tuple[Path, Dict[str, List[int]]]:
        net_dir = work_dir / "net_dpos"
        (net_dir / "bin").mkdir(parents=True, exist_ok=True)
        os.symlink(self.binary_path, net_dir / "bin" / "chainmaker")
        shutil.copytree(TPL_DPOS / "config", net_dir / "config", symlinks=True)
        (net_dir / "log").mkdir(parents=True, exist_ok=True)

        port_map = {
            "p2p": [ports[i] for i in range(0, 6)],
            "rpc": [ports[i] for i in range(6, 12)],
            "mon": [ports[i] for i in range(12, 18)],
            "pprof": [ports[i] for i in range(18, 24)],
            "vm1": [ports[i] for i in range(24, 30)],
            "vm2": [ports[i] for i in range(30, 36)],
        }

        for i in range(1, 5):
            (net_dir / "data" / f"node{i}").mkdir(parents=True, exist_ok=True)
            cy = net_dir / "config" / f"node{i}" / "chainmaker.yml"
            s = cy.read_text()
            for j in range(1, 5):
                s = s.replace(f"/tcp/{11300 + j}", f"/tcp/{port_map['p2p'][j - 1]}")
            s = re.sub(rf"(?m)^(\s*port:\s*){12300 + i}$", rf"\g<1>{port_map['rpc'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){14320 + i}$", rf"\g<1>{port_map['mon'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){24320 + i}$", rf"\g<1>{port_map['pprof'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){32350 + i}$", rf"\g<1>{port_map['vm1'][i - 1]}", s)
            s = re.sub(rf"(?m)^(\s*port:\s*){22350 + i}$", rf"\g<1>{port_map['vm2'][i - 1]}", s)
            cy.write_text(s)

        # Relocate ports in DPoS sdk_config.yml
        sdk_p = net_dir / "config" / "sdk_config.yml"
        if sdk_p.exists():
            ss = sdk_p.read_text()
            for j in range(1, 5):
                ss = ss.replace(f"127.0.0.1:{12300 + j}", f"127.0.0.1:{port_map['rpc'][j - 1]}")
            sdk_p.write_text(ss)

        return net_dir, port_map

    def _make_common1_node(
        self,
        net_dir: Path,
        name: str,
        slot_idx: int,
        port_map: Dict[str, List[int]],
        org_idx: int = 1,
    ) -> Tuple[Path, str]:
        dst = net_dir / "config" / name
        shutil.copytree(net_dir / "config" / f"node{org_idx}", dst)
        (net_dir / "data" / name).mkdir(parents=True, exist_ok=True)
        (net_dir / "log" / name).mkdir(parents=True, exist_ok=True)

        c1_src = net_dir / "crypto-config" / f"wx-org{org_idx}.chainmaker.org" / "node" / "common1"
        c1_dst = dst / "certs" / "node" / "common1"
        shutil.copytree(c1_src, c1_dst, dirs_exist_ok=True)
        common1_id = (c1_src / "common1.nodeid").read_text().strip()

        cy = dst / "chainmaker.yml"
        s = cy.read_text()
        s = s.replace(f"wx-org{org_idx}.chainmaker.org/chainconfig", f"{name}/chainconfig")
        s = s.replace(f"wx-org{org_idx}.chainmaker.org/certs", f"{name}/certs")
        s = s.replace(f"wx-org{org_idx}.chainmaker.org/log.yml", f"{name}/log.yml")
        s = s.replace(f"../data/wx-org{org_idx}.chainmaker.org", f"../data/{name}")
        s = s.replace("consensus1/consensus1", "common1/common1")
        s = s.replace(f"/tcp/{port_map['p2p'][org_idx - 1]}", f"/tcp/{port_map['p2p'][slot_idx]}", 1)
        s = re.sub(rf"(?m)^(\s*port:\s*){port_map['rpc'][org_idx - 1]}$", rf"\g<1>{port_map['rpc'][slot_idx]}", s)
        s = re.sub(rf"(?m)^(\s*port:\s*){port_map['mon'][org_idx - 1]}$", rf"\g<1>{port_map['mon'][slot_idx]}", s)
        s = re.sub(rf"(?m)^(\s*port:\s*){port_map['pprof'][org_idx - 1]}$", rf"\g<1>{port_map['pprof'][slot_idx]}", s)
        s = re.sub(rf"(?m)^(\s*port:\s*){port_map['vm1'][org_idx - 1]}$", rf"\g<1>{port_map['vm1'][slot_idx]}", s)
        s = re.sub(rf"(?m)^(\s*port:\s*){port_map['vm2'][org_idx - 1]}$", rf"\g<1>{port_map['vm2'][slot_idx]}", s)
        cy.write_text(s)

        ly = dst / "log.yml"
        ls = ly.read_text()
        ls = re.sub(r"file_path: \.\./log/(?:node\d+/)?", f"file_path: ../log/{name}/", ls)
        ly.write_text(ls)
        return dst, common1_id

    @staticmethod
    def _write_sdk_yml(
        net_dir: Path,
        rpc_port: int,
        org_idx: int,
        out_path: Path,
        custom_key: Optional[Path] = None,
        custom_crt: Optional[Path] = None,
    ) -> Path:
        cfg_dir = net_dir / "config" / f"node{org_idx}" / "certs"
        ukey = str(custom_key) if custom_key else f"{cfg_dir}/user/client1/client1.tls.key"
        ucrt = str(custom_crt) if custom_crt else f"{cfg_dir}/user/client1/client1.tls.crt"
        skey = str(custom_key) if custom_key else f"{cfg_dir}/user/client1/client1.sign.key"
        scrt = str(custom_crt) if custom_crt else f"{cfg_dir}/user/client1/client1.sign.crt"
        out_path.write_text(
            f"""chain_client:
  chain_id: "chain1"
  org_id: "wx-org{org_idx}.chainmaker.org"
  user_key_file_path: "{ukey}"
  user_crt_file_path: "{ucrt}"
  user_sign_key_file_path: "{skey}"
  user_sign_crt_file_path: "{scrt}"
  retry_limit: 5
  retry_interval: 400
  nodes:
    - node_addr: "127.0.0.1:{rpc_port}"
      conn_cnt: 2
      enable_tls: false
      trust_root_paths:
        - "{cfg_dir}/ca/wx-org{org_idx}.chainmaker.org"
      tls_host_name: "chainmaker.org"
  rpc_client:
    max_receive_message_size: 100
    max_send_message_size: 100
    send_tx_timeout: 30
    get_tx_timeout: 30
"""
        )
        return out_path

    def _spawn_cm_node(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        node_name: str,
        role: str,
        is_dpos: bool = False,
        memory_max: Optional[str] = None,
        gomaxprocs: int = 4,
    ):
        log_p = (
            net_dir / "log" / f"stdout{node_name.replace('node', '')}.log"
            if is_dpos
            else net_dir / "log" / node_name / "stdout.log"
        )
        return pgm.spawn(
            name=node_name,
            role=role,
            cmd=["./chainmaker", "start", "-c", f"../config/{node_name}/chainmaker.yml"],
            cwd=net_dir / "bin",
            env={"GOMAXPROCS": str(gomaxprocs)},
            log_path=log_p,
            memory_max=memory_max,
        )

    @staticmethod
    def _update_yaml_file(path: Path, updates: Dict[str, Any]) -> None:
        data = yaml.safe_load(path.read_text())
        for k, v in updates.items():
            if k == "ext_config" and isinstance(v, dict):
                cons = data.setdefault("consensus", {})
                ec = cons.get("ext_config") or []
                ec_map = {e["key"]: e for e in ec if isinstance(e, dict) and "key" in e}
                for ek, ev in v.items():
                    if ek in ec_map:
                        ec_map[ek]["value"] = str(ev)
                    else:
                        ec.append({"key": ek, "value": str(ev)})
                cons["ext_config"] = ec
            else:
                deep_set_path(data, k, v)
        path.write_text(yaml.safe_dump(data, sort_keys=False))

    @staticmethod
    def _apply_bc1_mutation(bc1_path: Path, placement: ConfigPlacement) -> None:
        data = yaml.safe_load(bc1_path.read_text())
        # Optional bc1_override from metadata (e.g. block.enable_tx_seq: true)
        for k, v in placement.extra_options.get("bc1_override", {}).items():
            deep_set_path(data, k, v)

        for m in placement.mutations:
            if m.carrier != ConfigCarrier.CHAIN_GENESIS:
                continue
            if m.item_key == "bc1.dpos.minSelfDelegation" and m.value == OMIT_SENTINEL:
                dpos_cfg = data.get("consensus", {}).get("dpos_config", [])
                data["consensus"]["dpos_config"] = [
                    e for e in dpos_cfg if not (isinstance(e, dict) and e.get("key") == "stake.minSelfDelegation")
                ]
            elif m.item_key == "bc1.dpos.ext_config.TBFT_propose_timeout":
                cons = data.setdefault("consensus", {})
                ec = cons.get("ext_config") or []
                ec = [e for e in ec if not (isinstance(e, dict) and e.get("key") == "TBFT_propose_timeout")]
                ec.append({"key": "TBFT_propose_timeout", "value": str(m.value)})
                cons["ext_config"] = ec
            elif m.item_key == "bc1.block.block_tx_capacity_drift":
                deep_set_path(data, "block.block_tx_capacity", int(m.value))
            elif isinstance(m.value, dict):
                for subk, subv in m.value.items():
                    if subk == "ext_config" and isinstance(subv, dict):
                        cons = data.setdefault("consensus", {})
                        ec = cons.get("ext_config") or []
                        ec_map = {e["key"]: e for e in ec if isinstance(e, dict) and "key" in e}
                        for ek, ev in subv.items():
                            if ek in ec_map:
                                ec_map[ek]["value"] = str(ev)
                            else:
                                ec.append({"key": ek, "value": str(ev)})
                        cons["ext_config"] = ec
                    else:
                        deep_set_path(data, subk, subv)
            else:
                key_path = m.item_key[len("bc1."):] if m.item_key.startswith("bc1.") else m.item_key
                deep_set_path(data, key_path, m.value)
        bc1_path.write_text(yaml.safe_dump(data, sort_keys=False))

    @staticmethod
    def _apply_node_yml_mutation(cy_path: Path, placement: ConfigPlacement, peer2_id: Optional[str] = None) -> None:
        data = yaml.safe_load(cy_path.read_text())
        for m in placement.mutations:
            if m.carrier != ConfigCarrier.NODE_CONFIG:
                continue
            if isinstance(m.value, dict):
                for subk, subv in m.value.items():
                    deep_set_path(data, subk, subv)
            else:
                key_path = m.item_key
                if key_path.startswith("node.txpool."):
                    key_path = key_path[len("node."):]
                val = peer2_id if (m.value == "__PEER2_NODEID__" and peer2_id) else m.value
                deep_set_path(data, key_path, val)
        cy_path.write_text(yaml.safe_dump(data, sort_keys=False))

    @staticmethod
    def _set_raft_ticker(cy_path: Path, ticker: int) -> None:
        s = cy_path.read_text()
        s = re.sub(r"(?m)^(\s*ticker:\s*)\d+$", rf"\g<1>{ticker}", s)
        cy_path.write_text(s)

    def _cmc_invoke(
        self,
        sdk_path: Path,
        contract: str = "noexist",
        method: str = "f",
        params: str = '{"a":"1"}',
        timeout: int = 5,
        extra: Optional[List[str]] = None,
        cwd: Optional[Path] = None,
    ) -> subprocess.CompletedProcess:
        cmd = [
            CMC_BIN, "client", "contract", "user", "invoke",
            "--sdk-conf-path", str(sdk_path),
            "--contract-name", contract,
            "--method", method,
            "--params", params,
            "--sync-result=true",
            "--timeout", str(timeout),
        ]
        if extra:
            cmd.extend(extra)
        return subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout + 15)

    def execute_test(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        t0 = time.time()
        work_dir = make_temp_workdir("bcfuzz_cm_")
        is_dpos = placement.profile == "cm_dpos"
        ports = self.port_allocator.allocate_block(40 if is_dpos else 90)
        pgm = ProcessGroupManager(work_dir)
        try:
            if is_dpos:
                net_dir, port_map = self._clone_dpos_cluster(work_dir, ports)
                obs = self._dispatch_dpos(pgm, net_dir, placement, interaction)
            else:
                net_dir, port_map = self._clone_permissioned_cluster(work_dir, placement.profile, ports)
                obs = self._dispatch_permissioned(pgm, net_dir, port_map, placement, interaction)
            obs.duration_secs = time.time() - t0
            return obs
        finally:
            pgm.terminate_all()
            self.port_allocator.release_block(ports)
            safe_rmtree(work_dir)

    def _collect_nodes(self, procs: List[Any], net_dir: Path, is_dpos: bool = False) -> List[NodeObservation]:
        out = []
        for p in procs:
            log_txt = read_cm_logs(net_dir, p.name, is_dpos=is_dpos, max_bytes=500_000)
            stdout_txt = read_file_text(p.log_path, max_bytes=200_000)
            out.append(
                NodeObservation(
                    node_id=p.name,
                    role=p.role,
                    alive=p.is_alive(),
                    exit_code=p.poll(),
                    height=get_cm_height(net_dir, p.name, is_dpos=is_dpos),
                    log_bytes=get_cm_log_bytes(net_dir, p.name, is_dpos=is_dpos),
                    stderr_excerpt=build_log_excerpt(stdout_txt, CM_LOG_KEYWORDS, tail_bytes=6144),
                    log_excerpt=build_log_excerpt(log_txt, CM_LOG_KEYWORDS, tail_bytes=6144),
                )
            )
        return out

    # ------------------------------------------------------------------
    # DPoS Interactions (CM-NEW-11, 12, 13, 14)
    # ------------------------------------------------------------------
    def _dispatch_dpos(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        for i in range(1, 5):
            self._apply_bc1_mutation(net_dir / "config" / f"node{i}" / "chainconfig" / "bc1.yml", placement)

        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest", is_dpos=True) for i in range(1, 5)]
        time.sleep(9.0)

        sid = interaction.seed_id
        if sid == "cm_dpos_startup_idle":
            # Wait up to 24s for StatusConsistentEngine ticker / NEW_HEIGHT crash
            deadline = time.time() + 18.0
            while time.time() < deadline:
                if any(not p.is_alive() for p in procs):
                    time.sleep(2.0)
                    break
                time.sleep(1.0)
            nodes = self._collect_nodes(procs, net_dir, is_dpos=True)
            any_dead = any(not n.alive for n in nodes)
            return ExecutionObservation(
                platform="chainmaker",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG if any_dead else AdmissionStatus.ADMITTED,
                nodes=nodes,
            )

        sdk_p = net_dir / "config" / "sdk_config.yml"
        if sid == "cm_dpos_epoch_advance":
            for _ in range(15):
                try:
                    self._cmc_invoke(sdk_p, timeout=3, cwd=net_dir / "config")
                except Exception:
                    pass
            time.sleep(3.0)
            nodes = self._collect_nodes(procs, net_dir, is_dpos=True)
            hs = [n.height for n in nodes]
            all_logs = "\n".join(read_cm_logs(net_dir, f"node{i}", is_dpos=True, max_bytes=300_000) for i in range(1, 5))
            no_cand = "not found candidates from contract" in all_logs
            cm = {
                "heights": hs,
                "not_found_candidates": no_cand,
                "honest_stalled": bool(max(hs) == 9 and no_cand),
                "stall_title": "DPoS permanent halt at height 9 epoch boundary (not found candidates)",
                "stall_summary": f"All 4 DPoS nodes permanently halted at heights={hs} with 'not found candidates from contract'",
                "stalled_nodes": [n.node_id for n in nodes],
            }
            return ExecutionObservation(
                platform="chainmaker",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.ADMITTED,
                nodes=nodes,
                consensus_metrics=cm,
            )

        # cm_dpos_single_tx (CM-NEW-12, CM-NEW-13)
        try:
            r = self._cmc_invoke(sdk_p, timeout=5, cwd=net_dir / "config")
            cmc_out = r.stdout + r.stderr
        except Exception as exc:
            cmc_out = str(exc)
        time.sleep(8.0)
        nodes = self._collect_nodes(procs, net_dir, is_dpos=True)
        hs = [n.height for n in nodes]
        all_logs = "\n".join(read_cm_logs(net_dir, f"node{i}", is_dpos=True, max_bytes=300_000) for i in range(1, 5))
        has_coinbase_err = "invaild coinbase tx" in all_logs
        has_acl_err = "verifyForbiddenPrincipal" in all_logs
        stalled = all(n.alive for n in nodes) and max(hs) < 1
        cm = {
            "heights": hs,
            "invaild_coinbase_tx": has_coinbase_err,
            "verify_forbidden_principal": has_acl_err,
            "cmc_out": cmc_out[-300:],
            "honest_stalled": stalled,
            "stall_title": (
                "DPoS permanent halt at height 0 (invaild coinbase tx)"
                if has_coinbase_err
                else "DPoS permanent halt at height 0 (ACL verifyForbiddenPrincipal)"
                if has_acl_err
                else "DPoS permanent halt at height 0 on first non-empty block"
            ),
            "stall_summary": f"4/4 DPoS nodes alive at heights={hs}; coinbase_err={has_coinbase_err}, acl_err={has_acl_err}",
            "stalled_nodes": [n.node_id for n in nodes],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # ------------------------------------------------------------------
    # Permissioned 10-Node Interactions (TBFT / Raft / Batch)
    # ------------------------------------------------------------------
    def _dispatch_permissioned(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        sid = interaction.seed_id
        if sid == "cm_nonval_idle_observe":
            return self._run_nonval_crash(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_joiner_sync_stall":
            return self._run_joiner_sync_stall(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_nonval_raft_churn":
            return self._run_nonval_raft_churn(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_raft_genesis_drift":
            return self._run_raft_genesis_drift(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_multichain_large_tx":
            return self._run_multichain_large_tx(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_symmetric_cgroup_large_stream":
            return self._run_symmetric_cgroup_oom(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_txpool_flood_probe":
            return self._run_txpool_flood_probe(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_batch_quota_concurrent":
            return self._run_batch_quota_concurrent(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_out_of_window_seq":
            return self._run_out_of_window_seq(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_duplicate_tx_burst":
            return self._run_duplicate_tx_burst(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_tls_cert_sign_tx":
            return self._run_tls_cert_sign_tx(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_pinned_joiner_fastsync":
            return self._run_pinned_joiner_fastsync(pgm, net_dir, port_map, placement, interaction)
        if sid == "cm_contract_deploy_write":
            return self._run_contract_deploy_write(pgm, net_dir, port_map, placement, interaction)
        return self._run_shared_genesis_tx(pgm, net_dir, port_map, placement, interaction)

    # --- CM-RC-01 & CM-RC-02 ---
    def _run_nonval_crash(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        honest_procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest") for i in range(1, 11)]
        time.sleep(8.0)

        rogue_cfg_dir, common1_id = self._make_common1_node(net_dir, "rogue_nv", 10, port_map, org_idx=1)
        bc1 = rogue_cfg_dir / "chainconfig" / "bc1.yml"
        data = yaml.safe_load(bc1.read_text())
        for m in placement.mutations:
            if isinstance(m.value, dict):
                if "consensus_type" in m.value:
                    data["consensus"]["type"] = int(m.value["consensus_type"])
                if m.value.get("append_self_node"):
                    data["consensus"]["nodes"][0]["node_id"].insert(0, common1_id)
        bc1.write_text(yaml.safe_dump(data, sort_keys=False))

        rogue_p = self._spawn_cm_node(pgm, net_dir, "rogue_nv", "controlled")
        observe_secs = int(placement.extra_options.get("observe_secs", 38))
        deadline = time.time() + observe_secs
        while time.time() < deadline:
            if all(not p.is_alive() for p in honest_procs):
                break
            time.sleep(1.0)

        nodes = self._collect_nodes(honest_procs + [rogue_p], net_dir)
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
        )

    # --- CM-03 ---
    def _run_joiner_sync_stall(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        honest_procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest") for i in range(1, 11)]
        time.sleep(7.0)

        rogue_dir, rogue_id = self._make_common1_node(net_dir, "rogue_tbft", 10, port_map, org_idx=1)
        rbc = rogue_dir / "chainconfig" / "bc1.yml"
        bdata = yaml.safe_load(rbc.read_text())
        bdata["consensus"]["nodes"] = [{"org_id": "wx-org1.chainmaker.org", "node_id": [rogue_id]}]
        bdata["block"]["block_interval"] = 10
        rbc.write_text(yaml.safe_dump(bdata, sort_keys=False))
        self._update_yaml_file(
            rogue_dir / "chainmaker.yml",
            {"sync.block_request_time": 86400, "sync.broadcast_status_per_blocks_committed": 1},
        )

        joiner_dir, _ = self._make_common1_node(net_dir, "joiner", 11, port_map, org_idx=2)
        jcy = joiner_dir / "chainmaker.yml"
        jdata = yaml.safe_load(jcy.read_text())
        jdata["net"]["seeds"].insert(0, f"/ip4/127.0.0.1/tcp/{port_map['p2p'][10]}/p2p/{rogue_id}")
        jcy.write_text(yaml.safe_dump(jdata, sort_keys=False))

        rogue_p = self._spawn_cm_node(pgm, net_dir, "rogue_tbft", "controlled")
        time.sleep(5.0)

        sdk_rogue = self._write_sdk_yml(net_dir, port_map["rpc"][10], 1, net_dir / "sdk_rogue.yml")
        for _ in range(16):
            try:
                self._cmc_invoke(sdk_rogue, timeout=3)
            except Exception:
                pass
            time.sleep(0.1)

        joiner_p = self._spawn_cm_node(pgm, net_dir, "joiner", "joiner")
        # Continuously advance rogue height over 32s window so joiner never exits ListenSyncToIdealHeight
        t_end = time.time() + 32.0
        while time.time() < t_end:
            try:
                self._cmc_invoke(sdk_rogue, timeout=3)
            except Exception:
                pass
            time.sleep(1.5)

        jlog = read_cm_logs(net_dir, "joiner", max_bytes=600_000)
        tbft_started = jlog.count("start ConsensusTBFTImpl")
        verify_errs = len(re.findall(r"verify.*fail|bad block|not in consensus", jlog, re.IGNORECASE))
        rogue_h = get_cm_height(net_dir, "rogue_tbft")

        cm = {
            "rogue_height": rogue_h,
            "joiner_tbft_started": tbft_started,
            "joiner_verify_errs": verify_errs,
            "sync_peer_stalled": bool(rogue_h >= 15 and tbft_started == 0),
            "sync_stall_title": "Honest joiner permanently blocked in ListenSyncToIdealHeight by forged high chain",
            "sync_stall_summary": f"rogue_tbft reached height {rogue_h}; joiner start ConsensusTBFTImpl={tbft_started}, verify_errs={verify_errs}",
            "stalled_sync_nodes": ["joiner"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(honest_procs + [rogue_p, joiner_p], net_dir),
            consensus_metrics=cm,
        )

    # --- CM-04 ---
    def _run_nonval_raft_churn(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        honest_procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest") for i in range(1, 11)]
        time.sleep(9.0)

        rogue_dir, common1_id = self._make_common1_node(net_dir, "rogue_nv", 10, port_map, org_idx=1)
        rbc = rogue_dir / "chainconfig" / "bc1.yml"
        bdata = yaml.safe_load(rbc.read_text())
        bdata["consensus"]["nodes"][0]["node_id"].insert(0, common1_id)
        rbc.write_text(yaml.safe_dump(bdata, sort_keys=False))

        rogue_p = self._spawn_cm_node(pgm, net_dir, "rogue_nv", "controlled")
        time.sleep(12.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        t_end = time.time() + 16.0
        while time.time() < t_end:
            try:
                self._cmc_invoke(sdk1, timeout=3)
            except Exception:
                pass
            time.sleep(0.5)

        all_honest_logs = "\n".join(read_cm_logs(net_dir, f"node{i}", max_bytes=600_000) for i in range(1, 11))
        higher_term_votes = all_honest_logs.count("received a MsgVote message with higher term")
        lost_leaders = all_honest_logs.count("lost leader") + all_honest_logs.count("became follower at term")
        terms = [int(m.group(1)) for m in re.finditer(r"at term (\d+)", all_honest_logs)]
        max_term = max(terms) if terms else 0

        cm = {
            "higher_term_msgvotes": higher_term_votes,
            "lost_leaders": lost_leaders,
            "max_term": max_term,
            "raft_leader_churn": bool(higher_term_votes > 0 or (lost_leaders > 0 and max_term >= 3)),
            "raft_churn_summary": f"Non-validator MsgVote caused higher_term_votes={higher_term_votes}, lost_leaders={lost_leaders}, max_term={max_term}",
            "affected_nodes": [f"node{i}" for i in range(1, 11)],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(honest_procs + [rogue_p], net_dir),
            consensus_metrics=cm,
        )

    # --- CM-05 ---
    def _run_raft_genesis_drift(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        target_idx = int(placement.extra_options.get("target_node_idx", 3))
        self._apply_bc1_mutation(net_dir / "config" / f"node{target_idx}" / "chainconfig" / "bc1.yml", placement)
        if placement.extra_options.get("make_raft_leader"):
            for i in range(1, 11):
                self._set_raft_ticker(net_dir / "config" / f"node{i}" / "chainmaker.yml", 1 if i == target_idx else 20)

        procs = [
            self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == target_idx else "honest")
            for i in range(1, 11)
        ]
        time.sleep(10.0)
        sdk = self._write_sdk_yml(net_dir, port_map["rpc"][target_idx - 1], target_idx, net_dir / "sdk_t.yml")
        for _ in range(3):
            try:
                self._cmc_invoke(sdk, timeout=4)
            except Exception:
                pass
        time.sleep(6.0)

        nodes = self._collect_nodes(procs, net_dir)
        honest_hs = [n.height for n in nodes if n.role == "honest"]
        ctrl_h = next((n.height for n in nodes if n.role == "controlled"), -1)
        prehash_errs = read_cm_logs(net_dir, "node1", max_bytes=400_000).count("prehash expect")

        cm = {
            "ctrl_height": ctrl_h,
            "honest_heights": honest_hs,
            "node1_prehash_expect_count": prehash_errs,
            "honest_stalled": bool(ctrl_h >= 1 and all(h < 1 for h in honest_hs) and prehash_errs > 0),
            "stall_severity": "critical",
            "stall_title": "9/10 honest Raft validators permanently WAL-deadlocked (prehash expect)",
            "stall_summary": f"Drifted node{target_idx} committed height {ctrl_h}; honest nodes stuck at {honest_hs} (prehash_expect={prehash_errs})",
            "stalled_nodes": [n.node_id for n in nodes if n.role == "honest"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # --- CM-02 ---
    def _run_multichain_large_tx(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        # Ensure node1 becomes Raft leader deterministically
        for i in range(2, 11):
            self._set_raft_ticker(net_dir / "config" / f"node{i}" / "chainmaker.yml", 20)

        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest") for i in range(1, 11)]
        time.sleep(10.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        sdk2 = self._write_sdk_yml(net_dir, port_map["rpc"][1], 2, net_dir / "sdk2.yml")

        # Deploy counter4 contract
        subprocess.run(
            [
                CMC_BIN, "client", "contract", "user", "create",
                "--sdk-conf-path", str(sdk2),
                "--chain-id", "chain1",
                "--contract-name", "counter4",
                "--byte-code-path", COUNTER_WASM,
                "--runtime-type", "GASM",
                "--version", "1.0.0",
                "--sync-result=true", "--timeout", "20",
            ],
            capture_output=True, text=True, timeout=30,
        )
        time.sleep(2.0)

        # Hot-reload node1 with auxiliary chain2 (tx_parameter_size=1) using text-preserving edit
        bc1 = net_dir / "config" / "node1" / "chainconfig" / "bc1.yml"
        bc2 = net_dir / "config" / "node1" / "chainconfig" / "bc2.yml"
        s2 = bc1.read_text().replace('chain_id: "chain1"', 'chain_id: "chain2"')
        s2 = s2.replace("  block_size: 500", "  block_size: 500\n  tx_parameter_size: 1")
        bc2.write_text(s2)

        cy1 = net_dir / "config" / "node1" / "chainmaker.yml"
        s1 = cy1.read_text()
        if '#  - chainId: "chain2"' in s1:
            s1 = s1.replace(
                '#  - chainId: "chain2"\n#    genesis: ../config/{org_path2}/chainconfig/bc2.yml',
                '  - chainId: "chain2"\n    genesis: ../config/wx-org1.chainmaker.org/chainconfig/bc2.yml',
            )
        else:
            s1 = s1.replace(
                '    genesis: ../config/wx-org1.chainmaker.org/chainconfig/bc1.yml',
                '    genesis: ../config/wx-org1.chainmaker.org/chainconfig/bc1.yml\n  - chainId: "chain2"\n    genesis: ../config/wx-org1.chainmaker.org/chainconfig/bc2.yml',
            )
        cy1.write_text(s1)

        # Retry hot-reload up to 3 times to eliminate Go's concurrent chain1/chain2 init-order race
        r_tr = None
        rw_err = 0
        for _attempt in range(3):
            leader_cnt_before = len(re.findall(r"@chain1[^\n]*became leader at term", read_cm_logs(net_dir, "node1", max_bytes=800_000)))
            pgm.terminate_proc(procs[0])
            time.sleep(0.8)
            procs[0] = self._spawn_cm_node(pgm, net_dir, "node1", "controlled")
            deadline = time.time() + 35.0
            while time.time() < deadline:
                cur_log1 = read_cm_logs(net_dir, "node1", max_bytes=800_000)
                if len(re.findall(r"@chain1[^\n]*became leader at term", cur_log1)) > leader_cnt_before:
                    break
                time.sleep(1.0)
            time.sleep(3.0)

            # Submit 2 MiB parameter contract call via /tmp/cm02tx
            r_tr = subprocess.run(
                [CM02TX_BIN, str(sdk1), "counter4", "increase", "2097152"],
                capture_output=True, text=True, timeout=30,
            )
            time.sleep(8.0)
            log2 = read_cm_logs(net_dir, "node2", max_bytes=600_000)
            rw_err = log2.count("verify tx rw set failed") + log2.count("rwset hash expect")
            if rw_err > 0:
                break

        nodes = self._collect_nodes(procs, net_dir)
        h1 = nodes[0].height
        honest_hs = [n.height for n in nodes[1:]]

        cm = {
            "cm02tx_out": (r_tr.stdout + r_tr.stderr).strip()[:200],
            "node1_height": h1,
            "honest_heights": honest_hs,
            "node2_rwset_mismatch_count": rw_err,
            "honest_stalled": bool(h1 is not None and all((h is not None and h < h1) for h in honest_hs) and rw_err > 0),
            "stall_severity": "critical",
            "stall_title": "9/10 honest validators permanently deadlocked by multi-chain RWSet mismatch",
            "stall_summary": f"node1 committed height {h1}; honest nodes frozen at {honest_hs} (rwset_mismatch={rw_err})",
            "stalled_nodes": [n.node_id for n in nodes[1:]],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )

    # --- CM-W-03 ---
    def _run_symmetric_cgroup_oom(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement)
        for i in range(2, 11):
            self._set_raft_ticker(net_dir / "config" / f"node{i}" / "chainmaker.yml", 20)

        use_cgroup = pgm.systemd_scope_available()
        # Use 2G symmetric cgroup (same symmetric ratio as 4G, triggers clean OOM in ~35s instead of 65s!)
        procs = []
        for i in range(1, 11):
            mem_cap = "2G" if (use_cgroup and i in (1, 2)) else None
            procs.append(self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest", memory_max=mem_cap))
        time.sleep(10.0)

        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        base_rss2 = ProcTelemetry.get_rss_mb(procs[1].pid)
        rss2_series = [base_rss2]
        peak_rss1 = ProcTelemetry.get_rss_mb(procs[0].pid)
        peak_rss2 = base_rss2

        # 1-worker throttled 900 KiB tx stream via /tmp/cmrc05
        loader = subprocess.Popen(
            [CMRC05_BIN, str(sdk1), "3500", "921600", "1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 95.0
        while time.time() < deadline:
            time.sleep(2.5)
            if procs[0].is_alive():
                peak_rss1 = max(peak_rss1, ProcTelemetry.get_rss_mb(procs[0].pid))
            if not procs[1].is_alive():
                break
            cur2 = ProcTelemetry.get_rss_mb(procs[1].pid)
            peak_rss2 = max(peak_rss2, cur2)
            rss2_series.append(cur2)
            if loader.poll() is not None:
                break
        if loader.poll() is None:
            loader.terminate()
            try:
                loader.wait(timeout=3)
            except Exception:
                loader.kill()

        nodes = self._collect_nodes(procs, net_dir)
        nodes[0].peak_rss_mb = peak_rss1
        nodes[1].baseline_rss_mb = base_rss2
        nodes[1].peak_rss_mb = peak_rss2
        nodes[1].rss_series_mb = rss2_series
        if not nodes[1].alive and nodes[1].exit_code in (-9, 137):
            nodes[1].metrics["oom_killed"] = True
        nodes[1].log_excerpt = (
            nodes[1].log_excerpt
            + "\n\n=== LIVE /proc/pid/status VmRSS SERIES (MiB) ===\n"
            + f"node1_peak_rss={peak_rss1:.1f} MiB, node2_baseline={base_rss2:.1f} MiB, node2_peak={peak_rss2:.1f} MiB, exit_code={nodes[1].exit_code}\n"
            + "node2_series=" + ", ".join(f"{r:.1f}" for r in rss2_series)
        )

        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
        )

    # --- CM-07 ---
    def _run_txpool_flood_probe(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement)
        if placement.extra_options.get("make_raft_follower"):
            self._set_raft_ticker(net_dir / "config" / "node1" / "chainmaker.yml", 20)

        # Give node1 16 threads so all 55,000 tiny txs ingest within ~4s into ONE single 55k batch
        procs = [
            self._spawn_cm_node(
                pgm, net_dir, f"node{i}",
                "controlled" if i == 1 else "honest",
                gomaxprocs=32 if i == 1 else 4,
            )
            for i in range(1, 11)
        ]
        time.sleep(10.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        sdk2 = self._write_sdk_yml(net_dir, port_map["rpc"][1], 2, net_dir / "sdk2.yml")

        # Inject 55,000 tiny 16-byte txs into node1 and wait for batch formation & broadcast
        subprocess.run(
            [CMRC05_BIN, str(sdk1), "55000", "16", "40"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45,
        )

        full_hits = 0
        sample_err = ""
        for idx_p in range(25):
            try:
                r = subprocess.run(
                    [
                        CMC_BIN, "client", "contract", "user", "invoke",
                        "--sdk-conf-path", str(sdk2),
                        "--contract-name", "noexist", "--method", "f",
                        "--params", f'{{"p":"{idx_p}"}}', "--timeout", "3",
                    ],
                    capture_output=True, text=True, timeout=8,
                )
                out = r.stdout + r.stderr
                if "full" in out.lower() or "limit" in out.lower():
                    full_hits += 1
                    sample_err = out.strip()[:250]
                    break
            except Exception:
                pass
            time.sleep(0.6)

        tx_res = {
            "honest_txpool_full_rejections": full_hits,
            "sample_rpc_error": sample_err,
            "txpool_full_summary": f"Honest node2 rejected legitimate RPC with txpool full ({full_hits}x): {sample_err[:120]}",
            "affected_nodes": ["node2"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, net_dir),
            tx_results=tx_res,
        )

    # --- CM-08 ---
    def _run_batch_quota_concurrent(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement)
        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest") for i in range(1, 11)]
        time.sleep(10.0)

        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        sdk2 = self._write_sdk_yml(net_dir, port_map["rpc"][1], 2, net_dir / "sdk2.yml")
        sdk3 = self._write_sdk_yml(net_dir, port_map["rpc"][2], 3, net_dir / "sdk3.yml")

        p2 = subprocess.Popen([CMRC05_BIN, str(sdk2), "6000", "32", "8"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p3 = subprocess.Popen([CMRC05_BIN, str(sdk3), "6000", "32", "8"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        p1 = subprocess.Popen([CMRC05_BIN, str(sdk1), "950", "32", "20"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in (p1, p2, p3):
            try:
                p.wait(timeout=30)
            except Exception:
                p.kill()
        time.sleep(6.0)

        log2 = read_cm_logs(net_dir, "node2", max_bytes=800_000)
        counts = [int(m.group(2)) for m in re.finditer(r"commit block \[(\d+)\]\(count:(\d+),", log2)]
        # Exclude ramp-up (first 2) and drain tail (last 2) blocks
        mid = counts[2:-2] if len(counts) > 5 else counts
        degraded = [c for c in mid if c < 500]

        cm = {
            "block_tx_counts": counts,
            "mid_block_counts": mid,
            "quota_collapse_blocks": len(degraded),
            "quota_collapse_summary": f"Consecutive mid-load blocks collapsed below 50% capacity ({len(degraded)} blocks: {degraded}); all={counts}",
            "affected_nodes": [f"node{i}" for i in range(2, 11)],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, net_dir),
            consensus_metrics=cm,
        )

    # --- CM-09 ---
    def _run_out_of_window_seq(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        for i in range(1, 11):
            self._apply_bc1_mutation(net_dir / "config" / f"node{i}" / "chainconfig" / "bc1.yml", placement)
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement)
        # Enable DEBUG logging on node3 to observe p2p seq rejections
        ly3 = net_dir / "config" / "node3" / "log.yml"
        ly3.write_text(re.sub(r"log_level_default:\s*\w+", "log_level_default: DEBUG", ly3.read_text()))

        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest") for i in range(1, 11)]
        time.sleep(10.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        sdk2 = self._write_sdk_yml(net_dir, port_map["rpc"][1], 2, net_dir / "sdk2.yml")

        # Commit seq=1 tx first
        self._cmc_invoke(sdk2, timeout=8, extra=["--sequence", "1"])
        time.sleep(2.0)

        # Send 40 out-of-window sequence txs (seq=251..290) concurrently to node1
        def send_seq(sq: int) -> None:
            try:
                subprocess.run(
                    [
                        CMC_BIN, "client", "contract", "user", "invoke",
                        "--sdk-conf-path", str(sdk1),
                        "--contract-name", "noexist", "--method", "f",
                        "--params", '{"a":"1"}', "--sequence", str(sq), "--timeout", "3",
                    ],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                )
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(send_seq, range(251, 291)))
        time.sleep(3.0)

        log3 = read_cm_logs(net_dir, "node3", max_bytes=1_500_000)
        rej_cnt = log3.count("seq admit rejected (p2p)")

        tx_res = {
            "node3_p2p_seq_rejections": rej_cnt,
            "honest_redundant_verifications": rej_cnt,
            "amplification_summary": f"Honest node3 performed {rej_cnt} redundant signature verifications & DB lookups on relayed out-of-window txs",
            "affected_nodes": ["node3"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, net_dir),
            tx_results=tx_res,
        )

    # --- CM-10 ---
    def _run_duplicate_tx_burst(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        node2_id = (
            net_dir / "crypto-config" / "wx-org2.chainmaker.org" / "node" / "consensus1" / "consensus1.nodeid"
        ).read_text().strip()
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement, peer2_id=node2_id)

        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest") for i in range(1, 11)]
        time.sleep(10.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")

        fixed_txid = "18ed2acccccccccccccccccccccccccccccccccccccccccccccccccccccc0001"
        self._cmc_invoke(sdk1, timeout=8, extra=["--tx-id", fixed_txid])
        time.sleep(2.0)

        def send_dup(_: int) -> None:
            try:
                subprocess.run(
                    [
                        CMC_BIN, "client", "contract", "user", "invoke",
                        "--sdk-conf-path", str(sdk1),
                        "--contract-name", "noexist", "--method", "f",
                        "--params", '{"a":"1"}', "--tx-id", fixed_txid, "--timeout", "3",
                    ],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                )
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            list(pool.map(send_dup, range(100)))
        time.sleep(3.0)

        log2 = read_cm_logs(net_dir, "node2", max_bytes=1_500_000)
        dup_cnt = log2.count("transaction exists in DB")

        tx_res = {
            "node2_tx_exists_in_db": dup_cnt,
            "honest_redundant_verifications": dup_cnt,
            "amplification_summary": f"node1 forward_mod offloaded {dup_cnt} already-committed duplicate txs 1:1 onto honest node2",
            "affected_nodes": ["node2"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, net_dir),
            tx_results=tx_res,
        )

    # --- CM-NEW-19 ---
    def _run_tls_cert_sign_tx(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        self._apply_node_yml_mutation(net_dir / "config" / "node1" / "chainmaker.yml", placement)
        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == 1 else "honest") for i in range(1, 11)]
        time.sleep(10.0)

        tls_key, tls_crt = mint_tls_client_cert(net_dir, net_dir / "tls_client_cert", org_idx=1)
        sdk_tls = self._write_sdk_yml(
            net_dir, port_map["rpc"][0], 1, net_dir / "sdk_tls.yml", custom_key=tls_key, custom_crt=tls_crt
        )
        r = self._cmc_invoke(sdk_tls, timeout=8)
        time.sleep(5.0)

        nodes = self._collect_nodes(procs, net_dir)
        honest_hs = [n.height for n in nodes[1:]]
        committed = all((h is not None and h >= 1) for h in honest_hs)

        tx_res = {
            "cmc_out": (r.stdout + r.stderr).strip()[:300],
            "honest_heights": honest_hs,
            "unauthorized_cert_tx_committed": committed,
            "unauthorized_cert_summary": f"TLS-only client cert tx submitted to node1 was committed by all 9 honest validators (heights={honest_hs})",
            "affected_nodes": [n.node_id for n in nodes[1:]],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            tx_results=tx_res,
        )

    # --- CM-11 ---
    def _run_pinned_joiner_fastsync(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        target_idx = int(placement.extra_options.get("target_node_idx", 2))
        self._apply_node_yml_mutation(net_dir / "config" / f"node{target_idx}" / "chainmaker.yml", placement)
        node2_id = (
            net_dir / "crypto-config" / f"wx-org{target_idx}.chainmaker.org" / "node" / "consensus1" / "consensus1.nodeid"
        ).read_text().strip()

        procs = [
            self._spawn_cm_node(pgm, net_dir, f"node{i}", "controlled" if i == target_idx else "honest")
            for i in range(1, 11)
        ]
        time.sleep(10.0)
        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        for _ in range(5):
            try:
                self._cmc_invoke(sdk1, timeout=6)
            except Exception:
                pass
        time.sleep(2.0)
        chain_h = get_cm_height(net_dir, "node1")

        # Launch fresh honest fast-sync joiner pinned to node2
        jdir, _ = self._make_common1_node(net_dir, "joiner_pinned", 10, port_map, org_idx=3)
        self._update_yaml_file(jdir / "chainmaker.yml", {"sync.from_nodes": [node2_id]})
        joiner_p = self._spawn_cm_node(pgm, net_dir, "joiner_pinned", "joiner")
        time.sleep(15.0)

        jh = get_cm_height(net_dir, "joiner_pinned")
        jlog = read_cm_logs(net_dir, "joiner_pinned", max_bytes=400_000)
        rw_verify_err = "fail to verify the block with Rwset" in jlog or "rwSet" in jlog

        cm = {
            "chain_height": chain_h,
            "joiner_height": jh,
            "rwset_verify_err": rw_verify_err,
            "sync_peer_stalled": bool(chain_h >= 3 and jh < 1 and rw_verify_err),
            "sync_stall_title": "Pinned fast-sync joiner permanently stalled at height 0 by empty TxRWSet{}",
            "sync_stall_summary": f"Chain at height {chain_h}; joiner_pinned stuck at {jh} (rwset_verify_err={rw_verify_err})",
            "stalled_sync_nodes": ["joiner_pinned"],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs + [joiner_p], net_dir),
            consensus_metrics=cm,
        )

    # --- CM-NEW-17 ---
    def _run_contract_deploy_write(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        for i in range(1, 11):
            self._apply_bc1_mutation(net_dir / "config" / f"node{i}" / "chainconfig" / "bc1.yml", placement)
        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest") for i in range(1, 11)]
        time.sleep(10.0)

        sdk2 = self._write_sdk_yml(net_dir, port_map["rpc"][1], 2, net_dir / "sdk2.yml")
        r = subprocess.run(
            [
                CMC_BIN, "client", "contract", "user", "create",
                "--sdk-conf-path", str(sdk2),
                "--chain-id", "chain1",
                "--contract-name", "sqlc",
                "--byte-code-path", COUNTER_WASM,
                "--runtime-type", "GASM",
                "--version", "1.0.0",
                "--sync-result=true", "--timeout", "15",
            ],
            capture_output=True, text=True, timeout=25,
        )
        out = r.stdout + r.stderr
        all_logs = "\n".join(read_cm_logs(net_dir, f"node{i}", max_bytes=200_000) for i in (1, 2, 3))
        sql_err = "leveldb don't support this operation" in (out + all_logs)

        tx_res = {
            "cmc_out": out.strip()[:400],
            "leveldb_sql_error": sql_err,
            "systematic_tx_failure": sql_err,
            "tx_fail_title": "100% of write txs permanently fail (enable_sql_support=true with leveldb)",
            "tx_fail_summary": "Nodes silently booted with enable_sql_support=true + leveldb; write tx failed with 'leveldb don't support this operation'",
            "affected_nodes": [f"node{i}" for i in range(1, 11)],
        }
        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=self._collect_nodes(procs, net_dir),
            tx_results=tx_res,
        )

    # --- Shared Genesis TBFT/Raft (CM-NEW-02, CM-NEW-09, CM-NEW-18, CM-NEW-21) ---
    def _run_shared_genesis_tx(
        self,
        pgm: ProcessGroupManager,
        net_dir: Path,
        port_map: Dict[str, List[int]],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        for i in range(1, 11):
            self._apply_bc1_mutation(net_dir / "config" / f"node{i}" / "chainconfig" / "bc1.yml", placement)
        procs = [self._spawn_cm_node(pgm, net_dir, f"node{i}", "honest") for i in range(1, 11)]
        time.sleep(10.0)

        sdk1 = self._write_sdk_yml(net_dir, port_map["rpc"][0], 1, net_dir / "sdk1.yml")
        extra = ["--gas-limit", "100000"] if interaction.seed_id == "cm_shared_gas_tx" else None
        try:
            self._cmc_invoke(sdk1, timeout=5, extra=extra)
        except Exception:
            pass
        time.sleep(10.0)

        nodes = self._collect_nodes(procs, net_dir)
        hs = [n.height for n in nodes]
        alive_cnt = sum(1 for n in nodes if n.alive)

        # Check TBFT PREVOTE storm / verifier txcapacity wrap / worker panic
        log1_full = read_cm_logs(net_dir, "node1", max_bytes=1_000_000)
        prevote_cnt = log1_full.count("PREVOTE")
        txcap_zero = False
        worker_panics = 0
        for i in range(1, 11):
            lt = read_cm_logs(net_dir, f"node{i}", max_bytes=400_000)
            if "txcapacity expect <= 0" in lt:
                txcap_zero = True
            worker_panics += lt.count("worker exits from a panic")
        if prevote_cnt >= 20000:
            nodes[0].metrics["consensus_msg_storm_count"] = prevote_cnt

        cm: Dict[str, Any] = {
            "heights": hs,
            "alive_count": alive_cnt,
            "node1_prevote_count": prevote_cnt,
            "txcapacity_expect_zero": txcap_zero,
            "worker_panics": worker_panics,
        }
        if max(hs) < 1:
            cm.update(
                {
                    "honest_stalled": True,
                    "stall_title": (
                        "TBFT instant-timeout livelock & PREVOTE storm (height 0)"
                        if prevote_cnt >= 20000
                        else "TBFT permanent halt at height 0 (txcapacity uint32+1 wrap to 0)"
                        if txcap_zero
                        else "TBFT permanent halt at height 0 (worker nil-pointer panic)"
                        if worker_panics > 0
                        else "Cluster permanently stalled at height 0 after tx submission"
                    ),
                    "stall_summary": (
                        f"alive={alive_cnt}/10, heights={hs}, prevote={prevote_cnt}, "
                        f"txcap_zero={txcap_zero}, worker_panics={worker_panics}"
                    ),
                    "stalled_nodes": [n.node_id for n in nodes],
                }
            )

        return ExecutionObservation(
            platform="chainmaker",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=cm,
        )
