"""Go-Ethereum (Geth v1.17.11-unstable) Platform Adapter for BCFuzzer."""

from __future__ import annotations

import base64
import copy
import fcntl
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

# Ensure poc_workspace/pylibs is importable for eth_account
_PYLIBS = os.environ.get("BCFUZZER_PYLIBS", "")
if _PYLIBS not in sys.path and os.path.isdir(_PYLIBS):
    sys.path.insert(0, _PYLIBS)

try:
    from eth_account import Account  # noqa: E402
except ImportError:  # pragma: no cover - optional for offline schema listing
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
from bcfuzzer.core.mutator import OMIT_SENTINEL
from bcfuzzer.core.utils import (
    PortAllocator,
    ProcTelemetry,
    ProcessGroupManager,
    build_log_excerpt,
    deep_delete_path,
    deep_set_path,
    make_temp_workdir,
    read_file_text,
    safe_rmtree,
)

GETH_LOG_KEYWORDS = (
    "Starting p2p dial",
    "FINDNODE/v5",
    "PING/v5",
    "HANDSHAKE/v5",
    "PONG/v4",
    "PING/v4",
    "NAT mapped",
    "netrestrict",
    "Not enough blob space left",
    "BAD BLOCK",
    "invalid gas limit",
    "invalid timestamp",
    "gas limit too high",
    "NewPayload",
    "Forkchoice",
    "panic:",
    "SIGSEGV",
    "Fatal:",
)
from bcfuzzer.schemas.geth_schema import (
    GETH_PROFILES,
    build_geth_interactions,
    build_geth_schema,
)

GETH_BIN = "/tmp/geth-bin"
GETH_ETH72_BIN = os.environ.get("BCFUZZER_GETH_ETH72_BIN", str(Path(__file__).resolve().parents[2] / "bin" / "bcfuzzer-geth-eth72"))


def _rlp_decode_items(buf: bytes) -> List[bytes]:
    """Minimal RLP decoder for flat ENR list [sig, seq, k1, v1, k2, v2, ...]."""
    if not buf:
        return []
    pos = 0
    b0 = buf[0]
    if 0xC0 <= b0 <= 0xF7:
        pos = 1
        end = 1 + (b0 - 0xC0)
    elif b0 >= 0xF8:
        ll = b0 - 0xF7
        length = int.from_bytes(buf[1 : 1 + ll], "big")
        pos = 1 + ll
        end = pos + length
    else:
        return []
    end = min(end, len(buf))
    items: List[bytes] = []
    while pos < end:
        prefix = buf[pos]
        if prefix < 0x80:
            items.append(buf[pos : pos + 1])
            pos += 1
        elif prefix <= 0xB7:
            slen = prefix - 0x80
            items.append(buf[pos + 1 : pos + 1 + slen])
            pos += 1 + slen
        elif prefix <= 0xBF:
            ll = prefix - 0xB7
            slen = int.from_bytes(buf[pos + 1 : pos + 1 + ll], "big")
            items.append(buf[pos + 1 + ll : pos + 1 + ll + slen])
            pos += 1 + ll + slen
        elif prefix <= 0xF7:
            llen = prefix - 0xC0
            items.append(buf[pos + 1 : pos + 1 + llen])
            pos += 1 + llen
        else:
            ll = prefix - 0xF7
            llen = int.from_bytes(buf[pos + 1 : pos + 1 + ll], "big")
            items.append(buf[pos + 1 + ll : pos + 1 + ll + llen])
            pos += 1 + ll + llen
    return items


def decode_enr_fields(enr_str: str) -> Dict[str, Any]:
    """Decode an Ethereum Node Record ('enr:-...') into key->value fields."""
    if not enr_str or not enr_str.startswith("enr:"):
        return {}
    raw_b64 = enr_str[4:]
    raw_b64 += "=" * ((4 - len(raw_b64) % 4) % 4)
    raw = base64.urlsafe_b64decode(raw_b64)
    items = _rlp_decode_items(raw)
    if len(items) < 2:
        return {}
    out: Dict[str, Any] = {"seq": int.from_bytes(items[1], "big") if items[1] else 0}
    kv = items[2:]
    for i in range(0, len(kv) - 1, 2):
        k = kv[i].decode("latin1", errors="ignore")
        v = kv[i + 1]
        if k in ("udp", "udp6", "tcp", "tcp6", "quic", "quic6"):
            out[k] = int.from_bytes(v, "big") if v else 0
        elif k == "ip" and len(v) == 4:
            out[k] = ".".join(str(b) for b in v)
        else:
            out[k] = v.hex()
    return out


class _NatPmpResponder:
    """Minimal RFC 6886 NAT-PMP UDP gateway on 127.0.0.1:5351 for live Geth NAT+QUIC tests."""

    def __init__(self, port_map: Dict[Tuple[str, int], int], ext_ip: str = "127.0.0.1"):
        self.port_map = dict(port_map)
        self.ext_ip = ext_ip
        self.requests: List[Dict[str, Any]] = []
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._lock_fh = None

    def start(self) -> None:
        self._lock_fh = open("/tmp/bcfuzz_natpmp_5351.lock", "w")
        fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_EX)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 5351))
        s.settimeout(0.2)
        self._sock = s
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        t0 = time.time()
        ext_ip_bytes = socket.inet_aton(self.ext_ip)
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 2 or data[0] != 0:
                continue
            op = data[1]
            epoch = int(time.time() - t0) + 1
            if op == 0:
                resp = struct.pack("!BBHI4s", 0, 128, 0, epoch, ext_ip_bytes)
                self._sock.sendto(resp, addr)
                self.requests.append({"op": "ext_ip", "ip": self.ext_ip})
            elif op in (1, 2) and len(data) >= 12:
                _, _, _, int_port, req_ext, lifetime = struct.unpack("!BBHHHI", data[:12])
                proto = "UDP" if op == 1 else "TCP"
                if lifetime == 0:
                    mapped = 0
                else:
                    mapped = self.port_map.get((proto, int_port), req_ext or int_port)
                resp = struct.pack("!BBHIHHI", 0, op | 0x80, 0, epoch, int_port, mapped, lifetime)
                self._sock.sendto(resp, addr)
                self.requests.append(
                    {"op": f"map_{proto}", "int_port": int_port, "ext_port": mapped, "lifetime": lifetime}
                )

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None
        if self._lock_fh is not None:
            try:
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
                self._lock_fh.close()
            except Exception:
                pass
            self._lock_fh = None

# Pre-funded Hardhat test accounts (chainId 1337)
ACCT0_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ACCT0_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ACCT1_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ACCT1_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

DEPOSIT_CODE = (
    "0x61024060306000397f649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5"
    "6102406000a10000000000000000000000000000000000000000000000000000000000000000a0000000"
    "000000000000000000000000000000000000000000000000000000010000000000000000000000000000"
    "000000000000000000000000000000000140000000000000000000000000000000000000000000000000"
    "000000000000018000000000000000000000000000000000000000000000000000000000000002000000"
    "000000000000000000000000000000000000000000000000000000000301111111111111111111111111"
    "111111111111111111111111111111111111111111111111111111111111111111111111111111111111"
    "111111111111110000000000000000000000000000000000000000000000000000000000000000202222"
    "222222222222222222222222222222222222222222222222222222222222000000000000000000000000"
    "000000000000000000000000000000000000000800000000000000200000000000000000000000000000"
    "000000000000000000000000000000006033333333333333333333333333333333333333333333333333"
    "333333333333333333333333333333333333333333333333333333333333333333333333333333333333"
    "333333333333333333333333333333333333333333333333333333000000000000000000000000000000"
    "000000000000000000000000000000000800000000000000010000000000000000000000000000000000"
    "00000000000000"
)


def base_prague_osaka_genesis() -> Dict[str, Any]:
    return {
        "config": {
            "chainId": 1337,
            "homesteadBlock": 0,
            "eip150Block": 0,
            "eip155Block": 0,
            "eip158Block": 0,
            "byzantiumBlock": 0,
            "constantinopleBlock": 0,
            "petersburgBlock": 0,
            "istanbulBlock": 0,
            "berlinBlock": 0,
            "londonBlock": 0,
            "arrowGlacierBlock": 0,
            "grayGlacierBlock": 0,
            "mergeNetsplitBlock": 0,
            "terminalTotalDifficulty": 0,
            "shanghaiTime": 0,
            "cancunTime": 0,
            "pragueTime": 0,
            "osakaTime": 0,
            "blobSchedule": {
                "cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
                "prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
                "osaka": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
            },
            "depositContractAddress": "0x00000000000000000000000000000000000000d0",
        },
        "alloc": {
            "0x00000000000000000000000000000000000000d0": {"balance": "0x0", "code": DEPOSIT_CODE},
            "0x00000961ef480eb55e80d19ad83579a64c007002": {"balance": "0x0", "code": "0x00"},
            "0x0000bbddc7ce488642fb579f8b00f3a590007251": {"balance": "0x0", "code": "0x00"},
            ACCT0_ADDR: {"balance": "0x56bc75e2d63100000"},
            ACCT1_ADDR: {"balance": "0x56bc75e2d63100000"},
        },
        "coinbase": "0x0000000000000000000000000000000000000000",
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "nonce": "0x0",
        "timestamp": "0x0",
    }


def make_jwt_token(secret_bytes: bytes) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(json.dumps({"iat": int(time.time())}).encode()).rstrip(b"=")
    signing_input = header + b"." + payload
    sig = base64.urlsafe_b64encode(hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()).rstrip(b"=")
    return (signing_input + b"." + sig).decode()


def rpc_call(url: str, method: str, params: List[Any], jwt_secret: Optional[bytes] = None, timeout: float = 15.0) -> Dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if jwt_secret is not None:
        headers["Authorization"] = f"Bearer {make_jwt_token(jwt_secret)}"
    resp = requests.post(
        url,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        headers=headers,
        timeout=timeout,
    )
    return resp.json()


def wait_http_rpc(url: str, proc_check, timeout: float = 20.0) -> Tuple[bool, str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not proc_check():
            return False, "process_exited"
        try:
            r = rpc_call(url, "eth_blockNumber", [], timeout=1.0)
            if "result" in r:
                return True, "ok"
        except Exception:
            pass
        time.sleep(0.15)
    return False, "timeout"


class GethAdapter(PlatformAdapter):
    """BCFuzzer PlatformAdapter for Go-Ethereum v1.17.11-unstable."""

    platform_name = "geth"
    profiles = list(GETH_PROFILES)
    max_controlled_nodes = 2

    def __init__(self, port_allocator: PortAllocator, binary_path: str = GETH_BIN):
        super().__init__(port_allocator)
        self.binary_path = binary_path

    def get_config_schema(self) -> List[ConfigItem]:
        return build_geth_schema()

    def get_interaction_corpus(self) -> List[InteractionSeed]:
        return build_geth_interactions()

    def _apply_genesis_mutations(self, genesis: Dict[str, Any], placement: ConfigPlacement) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Apply genesis mutations; returns (gen_a, gen_b_or_None)."""
        gen_a = copy.deepcopy(genesis)
        gen_b: Optional[Dict[str, Any]] = None
        for m in placement.mutations:
            if m.carrier != ConfigCarrier.CHAIN_GENESIS:
                continue
            if placement.scope == PlacementScope.SUBSET_SPLIT and isinstance(m.value, dict):
                gen_b = copy.deepcopy(gen_a)
                for k, v in m.value.get("group_a_set", {}).items():
                    deep_set_path(gen_a, k, v)
                for k in m.value.get("group_b_delete", []):
                    deep_delete_path(gen_b, k)
                for k, v in m.value.get("group_b_set", {}).items():
                    deep_set_path(gen_b, k, v)
            elif isinstance(m.value, dict):
                for k, v in m.value.items():
                    if v == OMIT_SENTINEL:
                        deep_delete_path(gen_a, k)
                    else:
                        deep_set_path(gen_a, k, v)
            else:
                gkey = m.item_key
                if gkey.startswith("genesis."):
                    gkey = gkey[len("genesis."):]
                if m.value == OMIT_SENTINEL:
                    deep_delete_path(gen_a, gkey)
                else:
                    deep_set_path(gen_a, gkey, m.value)
        return gen_a, gen_b

    def _cli_flags_for_controlled(self, placement: ConfigPlacement) -> List[str]:
        flags: List[str] = []
        for m in placement.mutations:
            if m.carrier != ConfigCarrier.CLI_FLAG:
                continue
            if isinstance(m.value, dict):
                continue
            if m.item_key == "cli.netrestrict" and placement.extra_options.get("inbound_discv4_bypass"):
                continue
            fname = m.item_key
            if fname.startswith("cli."):
                fname = fname[len("cli."):]
            flags.extend([f"--{fname}", str(m.value)])
        return flags

    def _init_datadir(self, datadir: Path, genesis_path: Path) -> Tuple[int, str]:
        r = subprocess.run(
            [self.binary_path, "--datadir", str(datadir), "init", str(genesis_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=45,
        )
        return r.returncode, r.stdout

    def execute_test(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        t0 = time.time()
        work_dir = make_temp_workdir("bcfuzz_geth_")
        ports: List[int] = []
        pgm = ProcessGroupManager(work_dir)
        try:
            if placement.profile in ("geth_discv4", "geth_discv5"):
                ports = self.port_allocator.allocate_block(10)
                obs = self._run_discovery_test(work_dir, pgm, ports, placement, interaction)
            elif interaction.seed_id == "geth_nat_quic_enr":
                ports = self.port_allocator.allocate_block(10)
                obs = self._run_nat_quic_test(work_dir, pgm, ports, placement, interaction)
            elif interaction.seed_id == "geth_eth72_blob_partial_delivery":
                ports = self.port_allocator.allocate_block(6)
                obs = self._run_eth72_blob_test(work_dir, pgm, ports, placement, interaction)
            elif placement.scope == PlacementScope.SUBSET_SPLIT:
                ports = self.port_allocator.allocate_block(16)
                obs = self._run_subset_split_test(work_dir, pgm, ports, placement, interaction)
            elif placement.scope == PlacementScope.SINGLE_VALIDATOR:
                ports = self.port_allocator.allocate_block(16)
                obs = self._run_single_validator_engine_test(work_dir, pgm, ports, placement, interaction)
            else:
                ports = self.port_allocator.allocate_block(16)
                obs = self._run_shared_genesis_test(work_dir, pgm, ports, placement, interaction)
            obs.duration_secs = time.time() - t0
            return obs
        finally:
            pgm.terminate_all()
            if ports:
                self.port_allocator.release_block(ports)
            safe_rmtree(work_dir)

    # ------------------------------------------------------------------
    # Discovery v4 / v5 (GE-01, GE-02)
    # ------------------------------------------------------------------
    def _run_discovery_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        genesis = base_prague_osaka_genesis()
        gen_path = work_dir / "genesis.json"
        gen_path.write_text(json.dumps(genesis))

        d0 = work_dir / "n0"
        d1 = work_dir / "n1"
        self._init_datadir(d0, gen_path)
        self._init_datadir(d1, gen_path)

        p2p0, http0, auth0, p2p1, http1, auth1 = ports[:6]
        is_v5 = placement.profile == "geth_discv5"
        disc_flags = ["--discovery.v4=false", "--discovery.v5"] if is_v5 else ["--discovery.v5=false"]
        ctrl_cli = self._cli_flags_for_controlled(placement)
        target_ip = str(placement.extra_options.get("target_ip", ""))
        honest_netrestrict = placement.extra_options.get("honest_netrestrict")

        log0 = work_dir / "n0.log"
        log1 = work_dir / "n1.log"

        if is_v5 or placement.extra_options.get("inbound_discv4_bypass"):
            # Start honest victim (n1) FIRST so external attacker (n0) sends inbound HANDSHAKE/v5 or PING/v4
            cmd1 = [
                self.binary_path,
                "--datadir", str(d1),
                "--networkid", "1337",
                "--port", str(p2p1),
                "--http", "--http.port", str(http1), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth1),
                "--ipcdisable", "--verbosity", "5",
                "--bootnodes", "",
                *disc_flags,
            ]
            if honest_netrestrict:
                cmd1.extend(["--netrestrict", str(honest_netrestrict)])
            p1 = pgm.spawn("node1", "honest", cmd1, log_path=log1)
            ok1, _ = wait_http_rpc(f"http://127.0.0.1:{http1}", p1.is_alive, timeout=18.0)
            if not ok1:
                return self._startup_failure_obs(placement, interaction, [p1])
            enode1 = rpc_call(f"http://127.0.0.1:{http1}", "admin_nodeInfo", [])["result"]["enode"]
            enode1_local = re.sub(r"@[^:]+:", "@127.0.0.1:", enode1)

            cmd0 = [
                self.binary_path,
                "--datadir", str(d0),
                "--networkid", "1337",
                "--port", str(p2p0),
                "--http", "--http.port", str(http0), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth0),
                "--ipcdisable", "--verbosity", "5",
                "--bootnodes", enode1_local,
                *disc_flags,
                *ctrl_cli,
            ]
            p0 = pgm.spawn("node0", "external", cmd0, log_path=log0)
            ok0, _ = wait_http_rpc(f"http://127.0.0.1:{http0}", p0.is_alive, timeout=18.0)
            if not ok0:
                return self._startup_failure_obs(placement, interaction, [p0, p1])
            time.sleep(8.0 if placement.extra_options.get("inbound_discv4_bypass") else 10.0)
        else:
            # discv4: start advertiser (n0) first, honest victim (n1) dials bootnode n0
            cmd0 = [
                self.binary_path,
                "--datadir", str(d0),
                "--networkid", "1337",
                "--port", str(p2p0),
                "--http", "--http.port", str(http0), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth0),
                "--ipcdisable", "--verbosity", "5",
                *disc_flags,
                *ctrl_cli,
            ]
            p0 = pgm.spawn("node0", "external", cmd0, log_path=log0)
            ok0, _ = wait_http_rpc(f"http://127.0.0.1:{http0}", p0.is_alive, timeout=18.0)
            if not ok0:
                return self._startup_failure_obs(placement, interaction, [p0])
            enode0 = rpc_call(f"http://127.0.0.1:{http0}", "admin_nodeInfo", [])["result"]["enode"]
            enode0_local = re.sub(r"@[^:]+:", "@127.0.0.1:", enode0)

            cmd1 = [
                self.binary_path,
                "--datadir", str(d1),
                "--networkid", "1337",
                "--port", str(p2p1),
                "--http", "--http.port", str(http1), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth1),
                "--ipcdisable", "--verbosity", "5",
                "--bootnodes", enode0_local,
                *disc_flags,
            ]
            p1 = pgm.spawn("node1", "honest", cmd1, log_path=log1)
            ok1, _ = wait_http_rpc(f"http://127.0.0.1:{http1}", p1.is_alive, timeout=18.0)
            if not ok1:
                return self._startup_failure_obs(placement, interaction, [p0, p1])
            time.sleep(10.0)

        log1_text = read_file_text(log1)
        if placement.extra_options.get("inbound_discv4_bypass"):
            peer_addr = f"127.0.0.1:{p2p0}"
            pong_v4 = len(re.findall(rf">>\s*PONG/v4[^\n]*addr={re.escape(peer_addr)}", log1_text))
            ping_v4 = len(re.findall(rf">>\s*PING/v4[^\n]*addr={re.escape(peer_addr)}", log1_text))
            tcp_dials = 0
            udp_findnode = 0
            udp_ping = ping_v4
            total_unverified = pong_v4 + ping_v4
            net_metrics = {
                "target_ip": peer_addr,
                "honest_netrestrict": str(honest_netrestrict),
                "protocol": "discv4",
                "udp_pong_v4": pong_v4,
                "udp_ping_v4": ping_v4,
                "unverified_outbound_dials": total_unverified,
                "bypassed_netrestrict": bool(total_unverified > 0),
                "affected_nodes": ["node1"],
                "outbound_dial_summary": (
                    f"Honest node1 (--netrestrict {honest_netrestrict}) replied to external discv4 PING from "
                    f"{peer_addr}: pong_v4={pong_v4}, bonding_ping_v4={ping_v4}"
                ),
            }
            disc_kws = (*GETH_LOG_KEYWORDS, peer_addr)
        else:
            tcp_dials = len(re.findall(rf"Starting p2p dial[^\n]*endpoint={re.escape(target_ip)}", log1_text)) if target_ip else 0
            udp_findnode = len(re.findall(rf">>\s*FINDNODE/v5[^\n]*addr={re.escape(target_ip)}", log1_text)) if target_ip else 0
            udp_ping = len(re.findall(rf">>\s*PING/v5[^\n]*addr={re.escape(target_ip)}", log1_text)) if target_ip else 0
            total_unverified = tcp_dials + udp_findnode + udp_ping

            ip_class = placement.extra_options.get("ip_class", "")
            net_metrics = {
                "target_ip": target_ip,
                "ip_class": ip_class,
                "protocol": "discv5" if is_v5 else "discv4",
                "tcp_dials": tcp_dials,
                "udp_findnode": udp_findnode,
                "udp_ping": udp_ping,
                "unverified_outbound_dials": total_unverified,
                "bypassed_netrestrict": bool(honest_netrestrict and (udp_findnode + udp_ping > 0)),
                "special4_dialed": bool(ip_class == "special4" and total_unverified > 0),
                "affected_nodes": ["node1"],
                "outbound_dial_summary": (
                    f"Honest node1 ({'discv5' if is_v5 else 'discv4'}) sent outbound probes to advertised "
                    f"{ip_class} IP {target_ip}: tcp_dials={tcp_dials}, udp_findnode={udp_findnode}, udp_ping={udp_ping}"
                ),
            }
            disc_kws = (*GETH_LOG_KEYWORDS, target_ip) if target_ip else GETH_LOG_KEYWORDS
        nodes = [
            NodeObservation(
                node_id="node0",
                role="external",
                alive=p0.is_alive(),
                exit_code=p0.poll(),
                log_excerpt=build_log_excerpt(read_file_text(log0, 200_000), disc_kws, tail_bytes=4096),
            ),
            NodeObservation(
                node_id="node1",
                role="honest",
                alive=p1.is_alive(),
                exit_code=p1.poll(),
                log_excerpt=build_log_excerpt(log1_text, disc_kws, tail_bytes=4096),
            ),
        ]
        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            network_metrics=net_metrics,
        )

    # ------------------------------------------------------------------
    # NAT-PMP + QUIC Port Mapping ENR Corruption (GE-HA-04)
    # ------------------------------------------------------------------
    def _run_nat_quic_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        genesis = base_prague_osaka_genesis()
        gen_path = work_dir / "genesis.json"
        gen_path.write_text(json.dumps(genesis))

        d0, d1 = work_dir / "n0", work_dir / "n1"
        self._init_datadir(d0, gen_path)
        self._init_datadir(d1, gen_path)

        p2p0, http0, auth0, quic0, p2p1, http1, auth1, ext_disc, ext_quic, ext_tcp = ports[:10]
        pmp = _NatPmpResponder(
            port_map={
                ("UDP", p2p0): ext_disc,
                ("UDP", quic0): ext_quic,
                ("TCP", p2p0): ext_tcp,
            },
            ext_ip="127.0.0.1",
        )
        pmp.start()
        try:
            cmd0 = [
                self.binary_path,
                "--datadir", str(d0),
                "--networkid", "1337",
                "--port", str(p2p0),
                "--discovery.port", str(p2p0),
                "--quic.port", str(quic0),
                "--nat", "pmp:127.0.0.1",
                "--http", "--http.port", str(http0), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth0),
                "--ipcdisable", "--verbosity", "4",
                "--bootnodes", "",
            ]
            p0 = pgm.spawn("node0", "controlled", cmd0, log_path=work_dir / "n0.log")
            ok0, _ = wait_http_rpc(f"http://127.0.0.1:{http0}", p0.is_alive, timeout=18.0)
            if not ok0:
                return self._startup_failure_obs(placement, interaction, [p0])

            cmd1 = [
                self.binary_path,
                "--datadir", str(d1),
                "--networkid", "1337",
                "--port", str(p2p1),
                "--http", "--http.port", str(http1), "--http.api", "admin,eth,net",
                "--authrpc.port", str(auth1),
                "--ipcdisable", "--nodiscover",
            ]
            p1 = pgm.spawn("node1", "honest", cmd1, log_path=work_dir / "n1.log")
            ok1, _ = wait_http_rpc(f"http://127.0.0.1:{http1}", p1.is_alive, timeout=18.0)
            if not ok1:
                return self._startup_failure_obs(placement, interaction, [p0, p1])

            # Wait up to 6s for NAT-PMP mappings (TCP + discovery UDP + QUIC UDP) to complete
            deadline = time.time() + 6.0
            while time.time() < deadline:
                mapped_ports = {(r["op"], r["int_port"]) for r in pmp.requests if r["op"].startswith("map_")}
                if ("map_UDP", p2p0) in mapped_ports and ("map_UDP", quic0) in mapped_ports:
                    time.sleep(0.8)
                    break
                time.sleep(0.2)

            info0 = rpc_call(f"http://127.0.0.1:{http0}", "admin_nodeInfo", []).get("result") or {}
            enode0_raw = str(info0.get("enode", ""))
            # Connect node1 directly to node0's local TCP listener so node1 receives node0's live ENR
            enode0_local = re.sub(r"@[^?]+", f"@127.0.0.1:{p2p0}", enode0_raw)
            rpc_call(f"http://127.0.0.1:{http1}", "admin_addPeer", [enode0_local])
            time.sleep(2.0)

            enr0_str = str(rpc_call(f"http://127.0.0.1:{http0}", "admin_nodeInfo", []).get("result", {}).get("enr", ""))
            enr0 = decode_enr_fields(enr0_str)
            peers1 = rpc_call(f"http://127.0.0.1:{http1}", "admin_peers", []).get("result") or []
            peer_enr_str = str(peers1[0].get("enr", "")) if peers1 else ""
            peer_enr = decode_enr_fields(peer_enr_str) if peer_enr_str else enr0

            got_quic = peer_enr.get("quic", enr0.get("quic"))
            got_udp = peer_enr.get("udp", enr0.get("udp"))
            got_tcp = peer_enr.get("tcp", enr0.get("tcp"))
            quic_unmapped = (got_quic == quic0) and (got_quic != ext_quic)
            udp_overwritten = (got_udp == ext_quic)
            nat_mapped_ok = any(r.get("op") == "map_UDP" and r.get("int_port") == quic0 for r in pmp.requests)

            net_metrics = {
                "local_disc_udp": p2p0,
                "local_quic_udp": quic0,
                "nat_mapped_disc_udp": ext_disc,
                "nat_mapped_quic_udp": ext_quic,
                "nat_mapped_tcp": ext_tcp,
                "enr_self": enr0,
                "enr_peer_visible": peer_enr,
                "peer_count_node1": len(peers1),
                "pmp_requests": pmp.requests[:12],
                "quic_unmapped": quic_unmapped,
                "udp_overwritten_by_quic": udp_overwritten,
                "enr_nat_port_mismatch": bool(nat_mapped_ok and (quic_unmapped or udp_overwritten)),
                "affected_nodes": ["node0", "node1"],
                "enr_mismatch_summary": (
                    f"NAT-PMP mapped disc_udp {p2p0}->{ext_disc}, quic_udp {quic0}->{ext_quic}, tcp {p2p0}->{ext_tcp}, "
                    f"yet peer-visible ENR advertises udp={got_udp}, quic={got_quic}, tcp={got_tcp} "
                    f"(quic_unmapped={quic_unmapped}, udp_overwritten_by_quic={udp_overwritten})"
                ),
            }
            nodes = [
                NodeObservation(
                    node_id=p.name,
                    role=p.role,
                    alive=p.is_alive(),
                    exit_code=p.poll(),
                    log_excerpt=build_log_excerpt(read_file_text(p.log_path, 150_000), GETH_LOG_KEYWORDS, tail_bytes=4096),
                )
                for p in (p0, p1)
            ]
            return ExecutionObservation(
                platform="geth",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.ADMITTED,
                nodes=nodes,
                network_metrics=net_metrics,
            )
        finally:
            pmp.stop()

    # ------------------------------------------------------------------
    # ETH/72 BlobFetcher Partial-Delivery State Leak (GE-HA-06)
    # ------------------------------------------------------------------
    def _run_eth72_blob_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        genesis = base_prague_osaka_genesis()
        gen_path = work_dir / "genesis.json"
        gen_path.write_text(json.dumps(genesis, indent=2))
        jwt_bytes = os.urandom(32)
        jwt_path = work_dir / "jwt.hex"
        jwt_path.write_text(jwt_bytes.hex())

        d0 = work_dir / "n0"
        self._init_datadir(d0, gen_path)
        p2p0, http0, auth0, met0 = ports[:4]
        ctrl_cli = self._cli_flags_for_controlled(placement)
        cmd0 = [
            self.binary_path,
            "--datadir", str(d0),
            "--networkid", "1337",
            "--syncmode", "full",
            "--port", str(p2p0),
            "--http", "--http.port", str(http0), "--http.api", "admin,eth,net,txpool",
            "--authrpc.port", str(auth0),
            "--authrpc.jwtsecret", str(jwt_path),
            "--metrics", "--metrics.addr", "127.0.0.1", "--metrics.port", str(met0),
            "--nodiscover", "--ipcdisable", "--maxpeers", "25",
            *ctrl_cli,
        ]
        p0 = pgm.spawn("node0", "controlled", cmd0, log_path=work_dir / "n0.log")
        http_url = f"http://127.0.0.1:{http0}"
        auth_url = f"http://127.0.0.1:{auth0}"
        ok0, _ = wait_http_rpc(http_url, p0.is_alive, timeout=18.0)
        if not ok0:
            return self._startup_failure_obs(placement, interaction, [p0])

        # Seal Block 1 via Engine API so ethHandler sets synced=true and accepts ETH/72 tx announcements
        gen_hash = rpc_call(http_url, "eth_getBlockByNumber", ["0x0", False])["result"]["hash"]
        zero_hash = "0x" + "00" * 32
        fcs = {"headBlockHash": gen_hash, "safeBlockHash": gen_hash, "finalizedBlockHash": gen_hash}
        attrs = {
            "timestamp": hex(int(time.time()) - 24),
            "prevRandao": zero_hash,
            "suggestedFeeRecipient": ACCT0_ADDR,
            "withdrawals": [],
            "parentBeaconBlockRoot": zero_hash,
        }
        fcu = rpc_call(auth_url, "engine_forkchoiceUpdatedV3", [fcs, attrs], jwt_bytes)
        pid = (fcu.get("result") or {}).get("payloadId")
        if pid:
            time.sleep(0.5)
            gp = rpc_call(auth_url, "engine_getPayloadV5", [pid], jwt_bytes)
            if "error" in gp:
                gp = rpc_call(auth_url, "engine_getPayloadV4", [pid], jwt_bytes)
            ep = (gp.get("result") or {}).get("executionPayload")
            exec_reqs = (gp.get("result") or {}).get("executionRequests", [])
            if ep:
                bh1 = ep["blockHash"]
                rpc_call(auth_url, "engine_newPayloadV4", [ep, [], zero_hash, exec_reqs], jwt_bytes)
                rpc_call(
                    auth_url,
                    "engine_forkchoiceUpdatedV3",
                    [{"headBlockHash": bh1, "safeBlockHash": bh1, "finalizedBlockHash": bh1}, None],
                    jwt_bytes,
                )

        enode0 = rpc_call(http_url, "admin_nodeInfo", [])["result"]["enode"]
        enode0_local = re.sub(r"@[^:]+:", "@127.0.0.1:", enode0)

        # Drive real ETH/72 partial & empty cell deliveries via standalone helper
        dr = subprocess.run(
            [GETH_ETH72_BIN, "--enode", enode0_local, "--rounds", "3", "--empty-probe=true"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=40,
        )
        driver_json: Dict[str, Any] = {}
        try:
            driver_json = json.loads(dr.stdout.strip().splitlines()[-1])
        except Exception:
            driver_json = {"raw_stdout": dr.stdout[-300:], "raw_stderr": dr.stderr[-300:], "rc": dr.returncode}

        time.sleep(1.0)
        peers_after = int(rpc_call(http_url, "net_peerCount", []).get("result", "0x0"), 16)
        prom_text = ""
        try:
            prom_text = requests.get(f"http://127.0.0.1:{met0}/debug/metrics/prometheus", timeout=5.0).text
        except Exception:
            pass

        def _prom_int(metric_name: str) -> int:
            m = re.search(rf"(?m)^{re.escape(metric_name)}\s+([0-9.eE+-]+)$", prom_text)
            return int(float(m.group(1))) if m else 0

        fetching_hashes = _prom_int("eth_fetcher_blob_fetching_hashes")
        fetching_peers = _prom_int("eth_fetcher_blob_fetching_peers")
        req_done = _prom_int("eth_fetcher_blob_request_done")
        req_out = _prom_int("eth_fetcher_blob_request_out")

        leaked = fetching_hashes if (peers_after == 0 and fetching_hashes > 0) else 0
        net_metrics = {
            "driver_result": driver_json,
            "peers_after_disconnect": peers_after,
            "blob_fetching_hashes": fetching_hashes,
            "blob_fetching_peers": fetching_peers,
            "blob_request_out": req_out,
            "blob_request_done": req_done,
            "leaked_fetcher_hashes": leaked,
            "affected_nodes": ["node0"],
            "fetcher_leak_summary": (
                f"After {driver_json.get('partial_deliveries', 0)} partial ETH/72 cell deliveries and peer disconnects "
                f"(net_peerCount={peers_after}), BlobFetcher permanently leaked eth_fetcher_blob_fetching_hashes={fetching_hashes}"
            ),
        }
        nodes = [
            NodeObservation(
                node_id=p0.name,
                role=p0.role,
                alive=p0.is_alive(),
                exit_code=p0.poll(),
                log_excerpt=build_log_excerpt(read_file_text(p0.log_path, 150_000), GETH_LOG_KEYWORDS, tail_bytes=4096),
            )
        ]
        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            network_metrics=net_metrics,
        )

    # ------------------------------------------------------------------
    # Shared Genesis (GE-NEW-02, 03, 06, 07, 08, 12)
    # ------------------------------------------------------------------
    def _run_shared_genesis_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        genesis, _ = self._apply_genesis_mutations(base_prague_osaka_genesis(), placement)
        gen_path = work_dir / "genesis.json"
        gen_path.write_text(json.dumps(genesis, indent=2))

        jwt_bytes = os.urandom(32)
        jwt_path = work_dir / "jwt.hex"
        jwt_path.write_text(jwt_bytes.hex())

        # Use 4 nodes for multi-node block validation tests, 1 node for pure startup crash/hang & timestamp boundary
        num_nodes = 4 if interaction.seed_id == "geth_engine_build_block" else 1
        procs = []
        http_urls = []
        auth_urls = []

        for i in range(num_nodes):
            ddir = work_dir / f"n{i}"
            rc, init_out = self._init_datadir(ddir, gen_path)
            if rc != 0:
                return ExecutionObservation(
                    platform="geth",
                    placement=placement,
                    interaction=interaction,
                    admission=AdmissionStatus.CLEAN_REJECTED,
                    admission_detail=f"geth init rejected genesis: {init_out[-300:]}",
                )
            p2p_p = ports[i * 3]
            http_p = ports[i * 3 + 1]
            auth_p = ports[i * 3 + 2]
            log_p = work_dir / f"n{i}.log"
            cmd = [
                self.binary_path,
                "--datadir", str(ddir),
                "--networkid", "1337",
                "--syncmode", "full",
                "--port", str(p2p_p),
                "--http", "--http.port", str(http_p), "--http.api", "admin,eth,net,txpool",
                "--authrpc.port", str(auth_p),
                "--authrpc.jwtsecret", str(jwt_path),
                "--nodiscover", "--ipcdisable", "--maxpeers", "20",
            ]
            p = pgm.spawn(f"node{i}", "honest", cmd, log_path=log_p)
            procs.append(p)
            http_urls.append(f"http://127.0.0.1:{http_p}")
            auth_urls.append(f"http://127.0.0.1:{auth_p}")

        # Wait for RPC readiness while measuring CPU (detects both startup panic AND GE-NEW-06 infinite CPU hang!)
        cpu_start = {p.name: ProcTelemetry.get_cpu_secs(p.pid) for p in procs}
        t_wait0 = time.time()
        all_ready = True
        fail_reason = ""
        for p, url in zip(procs, http_urls):
            ok, reason = wait_http_rpc(url, p.is_alive, timeout=15.0)
            if not ok:
                all_ready = False
                fail_reason = reason
                break

        if not all_ready:
            elapsed = max(0.2, time.time() - t_wait0)
            node_obs = []
            for p in procs:
                alive = p.is_alive()
                cpu_delta = max(0.0, ProcTelemetry.get_cpu_secs(p.pid) - cpu_start[p.name]) if alive else 0.0
                cpu_avg = cpu_delta / elapsed
                log_txt = read_file_text(p.log_path, 32768)
                is_spin = bool(
                    alive
                    and cpu_avg >= 0.9
                    and "HTTP server started" not in log_txt
                    and "Starting peer-to-peer node" not in log_txt
                )
                node_obs.append(
                    NodeObservation(
                        node_id=p.name,
                        role=p.role,
                        alive=alive,
                        exit_code=p.poll(),
                        cpu_cores_avg=cpu_avg,
                        log_excerpt=log_txt,
                        metrics={"startup_cpu_hang": is_spin},
                    )
                )
            # Post-init crash or infinite CPU spin -> STARTUP_CRASH_OR_HANG (NOT benign invalid!)
            has_panic_or_hang = any(
                "panic:" in n.log_excerpt
                or "SIGSEGV" in n.log_excerpt
                or n.metrics.get("startup_cpu_hang")
                for n in node_obs
            )
            return ExecutionObservation(
                platform="geth",
                placement=placement,
                interaction=interaction,
                admission=AdmissionStatus.STARTUP_CRASH_OR_HANG if has_panic_or_hang else AdmissionStatus.CLEAN_REJECTED,
                admission_detail=f"post-init startup failure ({fail_reason})",
                nodes=node_obs,
            )

        # Nodes admitted cleanly! Now execute inner interaction d
        genesis_block = rpc_call(http_urls[0], "eth_getBlockByNumber", ["0x0", False])["result"]
        gen_hash = genesis_block["hash"]
        gen_ts = int(genesis_block["timestamp"], 16)
        consensus_metrics: Dict[str, Any] = {"genesis_hash": gen_hash}

        if interaction.seed_id == "geth_engine_timestamp_boundary":
            fcs = {"headBlockHash": gen_hash, "safeBlockHash": gen_hash, "finalizedBlockHash": gen_hash}
            zero_hash = "0x" + "00" * 32
            attrs_max = {
                "timestamp": "0xffffffffffffffff",
                "prevRandao": zero_hash,
                "suggestedFeeRecipient": ACCT0_ADDR,
                "withdrawals": [],
                "parentBeaconBlockRoot": zero_hash,
            }
            attrs_overflow = dict(attrs_max, timestamp="0x10000000000000000")
            r_max = rpc_call(auth_urls[0], "engine_forkchoiceUpdatedV3", [fcs, attrs_max], jwt_bytes)
            r_ovf = rpc_call(auth_urls[0], "engine_forkchoiceUpdatedV3", [fcs, attrs_overflow], jwt_bytes)
            err1 = r_max.get("error", {})
            err2 = r_ovf.get("error", {})
            consensus_metrics["fcu_max_u64"] = r_max
            consensus_metrics["fcu_overflow_u64"] = r_ovf
            if err1.get("code") == -38003 and err2.get("code") == -32602:
                consensus_metrics["honest_stalled"] = True
                consensus_metrics["stall_title"] = "Permanent Block 1 liveness deadlock (genesis timestamp=MaxUint64)"
                consensus_metrics["stall_summary"] = (
                    f"Engine API rejected both MaxUint64 ({err1.get('code')}) and 2^64 ({err2.get('code')}); "
                    "no valid uint64 timestamp > parent.Time exists"
                )
                consensus_metrics["stalled_nodes"] = [p.name for p in procs]

        elif interaction.seed_id == "geth_engine_build_block":
            # Build Block 1 on node0 and verify across all nodes via Engine API
            fcs = {"headBlockHash": gen_hash, "safeBlockHash": gen_hash, "finalizedBlockHash": gen_hash}
            zero_hash = "0x" + "00" * 32
            next_ts = hex(max(gen_ts + 12, int(time.time()) - 60))
            attrs = {
                "timestamp": next_ts,
                "prevRandao": zero_hash,
                "suggestedFeeRecipient": ACCT0_ADDR,
                "withdrawals": [],
                "parentBeaconBlockRoot": zero_hash,
            }
            r_fcu = rpc_call(auth_urls[0], "engine_forkchoiceUpdatedV3", [fcs, attrs], jwt_bytes)
            pid = (r_fcu.get("result") or {}).get("payloadId")
            if pid:
                time.sleep(1.0)
                r_gp = rpc_call(auth_urls[0], "engine_getPayloadV5", [pid], jwt_bytes)
                if "error" in r_gp:
                    r_gp = rpc_call(auth_urls[0], "engine_getPayloadV4", [pid], jwt_bytes)
                if "error" in r_gp:
                    r_gp = rpc_call(auth_urls[0], "engine_getPayloadV3", [pid], jwt_bytes)
                res = r_gp.get("result", {})
                ep = res.get("executionPayload")
                exec_reqs = res.get("executionRequests", [])
                statuses = []
                for idx, aurl in enumerate(auth_urls):
                    np_res = rpc_call(
                        aurl,
                        "engine_newPayloadV4",
                        [ep, [], zero_hash, exec_reqs],
                        jwt_bytes,
                    )
                    st = (np_res.get("result") or {}).get("status")
                    verr = (np_res.get("result") or {}).get("validationError", "")
                    statuses.append({"node": f"node{idx}", "status": st, "validationError": verr})
                consensus_metrics["new_payload_statuses"] = statuses
                if all(s["status"] == "INVALID" for s in statuses):
                    consensus_metrics["honest_stalled"] = True
                    consensus_metrics["stall_title"] = f"All {num_nodes}/{num_nodes} nodes reject Block 1 as INVALID"
                    consensus_metrics["stall_summary"] = (
                        f"Locally built Block 1 rejected by 100% of nodes: {statuses[0].get('validationError')}"
                    )
                    consensus_metrics["stalled_nodes"] = [f"node{i}" for i in range(num_nodes)]

        nodes = []
        for p, url in zip(procs, http_urls):
            h = None
            try:
                h = int(rpc_call(url, "eth_blockNumber", [])["result"], 16)
            except Exception:
                pass
            nodes.append(
                NodeObservation(
                    node_id=p.name,
                    role=p.role,
                    alive=p.is_alive(),
                    exit_code=p.poll(),
                    height=h,
                    log_excerpt=build_log_excerpt(read_file_text(p.log_path, 200_000), GETH_LOG_KEYWORDS, tail_bytes=8192),
                )
            )

        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=consensus_metrics,
        )

    # ------------------------------------------------------------------
    # Single Validator Engine API (GE-09: --miner.maxblobs -1)
    # ------------------------------------------------------------------
    def _run_single_validator_engine_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        genesis = base_prague_osaka_genesis()
        gen_path = work_dir / "genesis.json"
        gen_path.write_text(json.dumps(genesis, indent=2))
        jwt_bytes = os.urandom(32)
        jwt_path = work_dir / "jwt.hex"
        jwt_path.write_text(jwt_bytes.hex())

        ctrl_cli = self._cli_flags_for_controlled(placement)
        num_nodes = 4
        procs, http_urls, auth_urls, enodes = [], [], [], []
        for i in range(num_nodes):
            ddir = work_dir / f"n{i}"
            self._init_datadir(ddir, gen_path)
            p2p_p, http_p, auth_p = ports[i * 3], ports[i * 3 + 1], ports[i * 3 + 2]
            extra = ctrl_cli + ["--verbosity", "5"] if i == 0 else []
            cmd = [
                self.binary_path,
                "--datadir", str(ddir),
                "--networkid", "1337",
                "--syncmode", "full",
                "--port", str(p2p_p),
                "--http", "--http.port", str(http_p), "--http.api", "admin,eth,net,txpool",
                "--authrpc.port", str(auth_p),
                "--authrpc.jwtsecret", str(jwt_path),
                "--nodiscover", "--ipcdisable", "--maxpeers", "25",
                *extra,
            ]
            p = pgm.spawn(f"node{i}", "controlled" if i == 0 else "honest", cmd, log_path=work_dir / f"n{i}.log")
            procs.append(p)
            http_urls.append(f"http://127.0.0.1:{http_p}")
            auth_urls.append(f"http://127.0.0.1:{auth_p}")

        for p, url in zip(procs, http_urls):
            ok, _ = wait_http_rpc(url, p.is_alive, timeout=8.0)
            if not ok:
                return self._startup_failure_obs(placement, interaction, procs)
            enode = rpc_call(url, "admin_nodeInfo", [])["result"]["enode"]
            enodes.append(re.sub(r"@[^:]+:", "@127.0.0.1:", enode))

        # Full-mesh peering
        for i in range(num_nodes):
            for j in range(i + 1, num_nodes):
                rpc_call(http_urls[i], "admin_addPeer", [enodes[j]])
        time.sleep(2.0)

        # Submit 10 ordinary legacy ETH transfer txs to node0 and node1
        acct = Account.from_key(ACCT1_KEY)
        for nonce in range(10):
            signed = acct.sign_transaction(
                {
                    "nonce": nonce,
                    "gasPrice": 10**10,
                    "gas": 21000,
                    "to": "0x000000000000000000000000000000000000dEaD",
                    "value": 1,
                    "chainId": 1337,
                }
            )
            raw_bytes = getattr(signed, "raw_transaction", None) or signed.rawTransaction
            raw_hex = "0x" + raw_bytes.hex()
            rpc_call(http_urls[0], "eth_sendRawTransaction", [raw_hex])
            rpc_call(http_urls[1], "eth_sendRawTransaction", [raw_hex])
        time.sleep(1.2)

        pool0 = rpc_call(http_urls[0], "txpool_status", []).get("result", {})
        pending0 = int(pool0.get("pending", "0x0"), 16)

        gen_hash = rpc_call(http_urls[0], "eth_getBlockByNumber", ["0x0", False])["result"]["hash"]
        zero_hash = "0x" + "00" * 32
        base_ts = int(time.time()) - 120

        def propose_slot(proposer_idx: int, parent_hash: str, ts: int) -> Tuple[str, int, int]:
            fcs = {"headBlockHash": parent_hash, "safeBlockHash": parent_hash, "finalizedBlockHash": parent_hash}
            attrs = {
                "timestamp": hex(ts),
                "prevRandao": zero_hash,
                "suggestedFeeRecipient": ACCT0_ADDR,
                "withdrawals": [],
                "parentBeaconBlockRoot": zero_hash,
            }
            fcu_r = rpc_call(auth_urls[proposer_idx], "engine_forkchoiceUpdatedV3", [fcs, attrs], jwt_bytes)
            pid = fcu_r["result"]["payloadId"]
            time.sleep(0.8)
            gp = rpc_call(auth_urls[proposer_idx], "engine_getPayloadV5", [pid], jwt_bytes)
            if "error" in gp:
                gp = rpc_call(auth_urls[proposer_idx], "engine_getPayloadV4", [pid], jwt_bytes)
            ep = gp["result"]["executionPayload"]
            exec_reqs = gp["result"].get("executionRequests", [])
            bhash = ep["blockHash"]
            tx_cnt = len(ep.get("transactions", []))
            valid_cnt = 0
            for aurl in auth_urls:
                r_np = rpc_call(aurl, "engine_newPayloadV4", [ep, [], zero_hash, exec_reqs], jwt_bytes)
                if (r_np.get("result") or {}).get("status") == "VALID":
                    valid_cnt += 1
                rpc_call(
                    aurl,
                    "engine_forkchoiceUpdatedV3",
                    [{"headBlockHash": bhash, "safeBlockHash": bhash, "finalizedBlockHash": bhash}, None],
                    jwt_bytes,
                )
            return bhash, tx_cnt, valid_cnt

        b1_hash, slot1_txs, slot1_valid = propose_slot(0, gen_hash, base_ts + 12)
        b2_hash, slot2_txs, slot2_valid = propose_slot(1, b1_hash, base_ts + 24)

        log0_text = read_file_text(procs[0].log_path)
        blob_drop_trace = "Not enough blob space left for transaction" in log0_text

        consensus_metrics = {
            "pending_before_slot1": pending0,
            "slot1_mutant_txs": slot1_txs,
            "slot1_valid_peers": slot1_valid,
            "slot2_honest_txs": slot2_txs,
            "slot2_valid_peers": slot2_valid,
            "blob_drop_trace": blob_drop_trace,
            "empty_block_with_pending_txs": bool(pending0 >= 5 and slot1_txs == 0 and slot2_txs > 0),
            "empty_block_summary": (
                f"Mutated proposer node0 produced 0-tx empty Block 1 (accepted by {slot1_valid}/{num_nodes} peers) "
                f"despite {pending0} pending plain txs; honest node1 included {slot2_txs} txs in Block 2"
            ),
            "affected_nodes": ["node0", "node1", "node2", "node3"],
        }

        nodes = [
            NodeObservation(
                node_id=p.name,
                role=p.role,
                alive=p.is_alive(),
                exit_code=p.poll(),
                log_excerpt=build_log_excerpt(read_file_text(p.log_path, 500_000), GETH_LOG_KEYWORDS, tail_bytes=4096),
            )
            for p in procs
        ]
        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=consensus_metrics,
        )

    # ------------------------------------------------------------------
    # Subset Split (GE-NEW-01: osakaTime=0 vs omitted)
    # ------------------------------------------------------------------
    def _run_subset_split_test(
        self,
        work_dir: Path,
        pgm: ProcessGroupManager,
        ports: List[int],
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        gen_a, gen_b = self._apply_genesis_mutations(base_prague_osaka_genesis(), placement)
        assert gen_b is not None
        gen_a_path = work_dir / "genesis_a.json"
        gen_b_path = work_dir / "genesis_b.json"
        gen_a_path.write_text(json.dumps(gen_a, indent=2))
        gen_b_path.write_text(json.dumps(gen_b, indent=2))

        jwt_bytes = os.urandom(32)
        jwt_path = work_dir / "jwt.hex"
        jwt_path.write_text(jwt_bytes.hex())

        specs = [("A0", "controlled", gen_a_path), ("A1", "controlled", gen_a_path), ("B0", "honest", gen_b_path), ("B1", "honest", gen_b_path)]
        procs, http_urls, auth_urls, enodes = [], [], [], []

        for idx, (name, role, gpath) in enumerate(specs):
            ddir = work_dir / name
            self._init_datadir(ddir, gpath)
            p2p_p, http_p, auth_p = ports[idx * 3], ports[idx * 3 + 1], ports[idx * 3 + 2]
            cmd = [
                self.binary_path,
                "--datadir", str(ddir),
                "--networkid", "1337",
                "--port", str(p2p_p),
                "--http", "--http.port", str(http_p), "--http.api", "admin,eth,net,txpool",
                "--authrpc.port", str(auth_p),
                "--authrpc.jwtsecret", str(jwt_path),
                "--nodiscover", "--ipcdisable", "--maxpeers", "20",
            ]
            p = pgm.spawn(name, role, cmd, log_path=work_dir / f"{name}.log")
            procs.append(p)
            http_urls.append(f"http://127.0.0.1:{http_p}")
            auth_urls.append(f"http://127.0.0.1:{auth_p}")

        for p, url in zip(procs, http_urls):
            ok, _ = wait_http_rpc(url, p.is_alive, timeout=8.0)
            if not ok:
                return self._startup_failure_obs(placement, interaction, procs)
            enode = rpc_call(url, "admin_nodeInfo", [])["result"]["enode"]
            enodes.append(re.sub(r"@[^:]+:", "@127.0.0.1:", enode))

        # Verify genesis hashes & peer all 4 into full mesh
        ghashes = [rpc_call(u, "eth_getBlockByNumber", ["0x0", False])["result"]["hash"] for u in http_urls]
        for i in range(4):
            for j in range(i + 1, 4):
                rpc_call(http_urls[i], "admin_addPeer", [enodes[j]])
        time.sleep(2.5)
        peers_pre = [int(rpc_call(u, "net_peerCount", [])["result"], 16) for u in http_urls]

        # Submit 20,000,000-gas EIP-1559 tx (> EIP-7825 16,777,216 cap on Osaka, < 30M block limit)
        acct = Account.from_key(ACCT0_KEY)
        signed = acct.sign_transaction(
            {
                "type": 2,
                "chainId": 1337,
                "nonce": 0,
                "maxFeePerGas": 2 * 10**9,
                "maxPriorityFeePerGas": 10**9,
                "gas": 20_000_000,
                "to": ACCT1_ADDR,
                "value": 1,
                "data": b"",
            }
        )
        raw_bytes = getattr(signed, "raw_transaction", None) or signed.rawTransaction
        raw_hex = "0x" + raw_bytes.hex()
        res_a0_tx = rpc_call(http_urls[0], "eth_sendRawTransaction", [raw_hex])
        res_b0_tx = rpc_call(http_urls[2], "eth_sendRawTransaction", [raw_hex])
        time.sleep(1.0)

        # Build Block 1 on B0 (non-Osaka) and deliver to B1, A0, A1
        gen_hash = ghashes[2]
        zero_hash = "0x" + "00" * 32
        fcs = {"headBlockHash": gen_hash, "safeBlockHash": gen_hash, "finalizedBlockHash": gen_hash}
        attrs = {
            "timestamp": hex(int(time.time()) - 30),
            "prevRandao": zero_hash,
            "suggestedFeeRecipient": ACCT0_ADDR,
            "withdrawals": [],
            "parentBeaconBlockRoot": zero_hash,
        }
        fcu_b0 = rpc_call(auth_urls[2], "engine_forkchoiceUpdatedV3", [fcs, attrs], jwt_bytes)
        pid = fcu_b0["result"]["payloadId"]
        time.sleep(1.0)
        gp_b0 = rpc_call(auth_urls[2], "engine_getPayloadV4", [pid], jwt_bytes)
        if "error" in gp_b0:
            gp_b0 = rpc_call(auth_urls[2], "engine_getPayloadV5", [pid], jwt_bytes)
        ep = gp_b0["result"]["executionPayload"]
        exec_reqs = gp_b0["result"].get("executionRequests", [])

        np_results = {}
        for idx, name in enumerate(["A0", "A1", "B0", "B1"]):
            r_np = rpc_call(auth_urls[idx], "engine_newPayloadV4", [ep, [], zero_hash, exec_reqs], jwt_bytes)
            np_results[name] = r_np.get("result", r_np)

        time.sleep(1.0)
        peers_post = [int(rpc_call(u, "net_peerCount", [])["result"], 16) for u in http_urls]

        b1_valid = np_results["B1"].get("status") == "VALID"
        a_invalid = np_results["A0"].get("status") == "INVALID" and np_results["A1"].get("status") == "INVALID"
        still_peered = all(c >= 3 for c in peers_post)

        consensus_metrics = {
            "identical_genesis_hash": len(set(ghashes)) == 1,
            "genesis_hash": gen_hash,
            "peers_pre": peers_pre,
            "peers_post": peers_post,
            "tx_a0": res_a0_tx,
            "tx_b0": res_b0_tx,
            "block1_tx_count": len(ep.get("transactions", [])),
            "new_payload_results": np_results,
            "consensus_split": bool(b1_valid and a_invalid and still_peered),
            "split_nodes": ["A0", "A1", "B0", "B1"],
            "split_summary": (
                f"Identical genesisHash {gen_hash[:12]}.. peered full-mesh ({peers_pre} -> {peers_post}): "
                f"B1=VALID, A0/A1=INVALID ({np_results['A0'].get('validationError', '')})"
            ),
        }

        nodes = [
            NodeObservation(
                node_id=p.name,
                role=p.role,
                alive=p.is_alive(),
                exit_code=p.poll(),
                log_excerpt=build_log_excerpt(read_file_text(p.log_path, 200_000), GETH_LOG_KEYWORDS, tail_bytes=4096),
            )
            for p in procs
        ]
        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.ADMITTED,
            nodes=nodes,
            consensus_metrics=consensus_metrics,
        )

    def _startup_failure_obs(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
        procs: List[Any],
    ) -> ExecutionObservation:
        nodes = [
            NodeObservation(
                node_id=p.name,
                role=p.role,
                alive=p.is_alive(),
                exit_code=p.poll(),
                log_excerpt=read_file_text(p.log_path, 16384),
            )
            for p in procs
        ]
        has_crash = any("panic:" in n.log_excerpt or "SIGSEGV" in n.log_excerpt or (not n.alive and n.exit_code not in (None, 0, 1)) for n in nodes)
        return ExecutionObservation(
            platform="geth",
            placement=placement,
            interaction=interaction,
            admission=AdmissionStatus.STARTUP_CRASH_OR_HANG if has_crash else AdmissionStatus.CLEAN_REJECTED,
            admission_detail="node failed startup check",
            nodes=nodes,
        )
