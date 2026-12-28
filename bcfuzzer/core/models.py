"""Core domain data models for BCFuzzer (faithful to paper Sec. 3-4 + 6 design optimizations)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class ConfigCategory(str, Enum):
    """Five semantic configuration categories defined in BCFuzzer Sec. 3.1.1."""

    CONSENSUS = "consensus"
    NETWORK = "network"
    TRANSACTION = "transaction"
    STORAGE = "storage"
    OTHER = "other"


class ValueKind(str, Enum):
    """Data-type semantics for Type-Aware Mutation Rules."""

    INT = "int"
    UINT32 = "uint32"
    UINT64 = "uint64"
    UINT256 = "uint256"
    FLOAT = "float"
    BOOL = "bool"
    STRING = "string"
    DURATION = "duration"
    ENUM = "enum"
    IP_EXT = "ip_ext"
    PEER_REF = "peer_ref"
    WEIGHT_VECTOR = "weight_vector"
    NODE_LIST = "node_list"
    OBJECT = "object"
    COUPLED = "coupled"


class ConfigCarrier(str, Enum):
    """Configuration carrier surface (Optimization 1: multi-carrier support)."""

    NODE_CONFIG = "node_config"       # e.g., chainmaker.yml, config.ini, node.yaml
    CHAIN_GENESIS = "chain_genesis"   # e.g., bc1.yml, config.genesis, genesis.json
    CLI_FLAG = "cli_flag"             # e.g., geth --nat, --miner.maxblobs
    MULTI_CHAIN = "multi_chain"       # e.g., ChainMaker auxiliary chain2 bc2.yml
    TOPOLOGY_OVERLAY = "topology"     # e.g., non-validator/external/PFN/joiner role overlay


class PlacementScope(str, Enum):
    """Node placement scope for bounded configuration assignments (Optimization 1)."""

    SINGLE_VALIDATOR = "single_validator"         # 1 controlled validator (<= k)
    SINGLE_NON_VALIDATOR = "single_non_validator" # 1 controlled non-validator peer
    EXTERNAL_PEER = "external_peer"               # 1 external/unprivileged peer (PFN / self-signed / disc)
    UPSTREAM_MAJORITY = "upstream_majority"       # >50% upstream of a syncing follower/VFN
    SUBSET_SPLIT = "subset_split"                 # heterogeneous split across two node groups
    SHARED_GENESIS = "shared_genesis"             # chain-wide shared genesis/chain config


class InteractionKind(str, Enum):
    """Three interaction dimensions D = T U M U L (Paper Sec. 3 + Optimization 3)."""

    TRANSACTION = "transaction"   # T: transfers, contract calls, invalid sig, replay, flood, encrypted
    MESSAGE = "message"           # M: protocol/Engine API/discovery/RPC probes
    LIFECYCLE = "lifecycle"       # L: restart, reconnect loop, kill mutant, quorum isolation, joiner sync


class BugType(str, Enum):
    """Three canonical BCB anomaly classes in BCFuzzer Oracle (Paper Sec. 3.3)."""

    PEER_FAILURE = "PeerFailure"
    PROGRESS_FAILURE = "ProgressFailure"
    TRANSACTION_FAILURE = "TransactionFailure"


class AdmissionStatus(str, Enum):
    """Two-stage admission status (Paper Sec. 3.1.2 + Optimization 1)."""

    ADMITTED = "admitted"                       # Node started and joined network
    CLEAN_REJECTED = "clean_rejected"           # Graceful validation/parsing rejection -> MEI invalid
    STARTUP_CRASH_OR_HANG = "startup_anomaly"   # Post-parse crash/panic/SIGABRT/CPU hang -> Oracle BCB!


@dataclass(frozen=True)
class ConfigItem:
    """Single typed configuration item: item = (key, default_value, category).

    Supports both independent items and coupled dependent tuples (Paper Sec. 3.1):
    when `coupled_keys` is non-empty, `key` names the dependency group and mutations
    emit a dict mapping each sub-key (optionally prefixed with carrier) to its value.
    """

    key: str
    default_value: Any
    category: ConfigCategory
    value_kind: ValueKind
    carrier: ConfigCarrier = ConfigCarrier.NODE_CONFIG
    allowed_scopes: Tuple[PlacementScope, ...] = (PlacementScope.SINGLE_VALIDATOR,)
    profiles: Tuple[str, ...] = ()
    candidate_values: Tuple[Any, ...] = ()
    coupled_keys: Tuple[str, ...] = ()
    allow_omit: bool = False
    priority: int = 50  # Higher priority explored earlier in systematic mode
    constraints: Dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass(frozen=True)
class MutationOp:
    """One atomic mutation operation (op_name, item_key, mutated_value, op_meta)."""

    op_name: str
    item_key: str
    category: ConfigCategory
    carrier: ConfigCarrier
    value: Any
    scope: PlacementScope
    profile: str
    priority: int = 50
    meta: Dict[str, Any] = field(default_factory=dict)

    def signature(self) -> str:
        payload = {
            "op": self.op_name,
            "key": self.item_key,
            "val": self.value,
            "scope": self.scope.value,
            "profile": self.profile,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]


@dataclass
class ConfigPlacement:
    """Outer-level placement c in C mapping mutations onto bounded controlled nodes."""

    platform: str
    profile: str
    scope: PlacementScope
    mutations: List[MutationOp]
    controlled_nodes: List[int] = field(default_factory=lambda: [0])
    extra_options: Dict[str, Any] = field(default_factory=dict)

    def placement_hash(self) -> str:
        """Stable placement hash for Inner Policy tracking (Paper Sec. 4)."""
        canonical = {
            "platform": self.platform,
            "profile": self.profile,
            "scope": self.scope.value,
            "nodes": self.controlled_nodes,
            "mutations": [
                {
                    "op": m.op_name,
                    "key": m.item_key,
                    "carrier": m.carrier.value,
                    "val": m.value,
                    "meta": m.meta,
                }
                for m in self.mutations
            ],
        }
        return hashlib.sha256(
            json.dumps(canonical, sort_keys=True, default=str).encode()
        ).hexdigest()[:20]

    @property
    def primary_category(self) -> ConfigCategory:
        if not self.mutations:
            return ConfigCategory.OTHER
        return self.mutations[-1].category

    @property
    def mutated_keys(self) -> List[str]:
        return [m.item_key for m in self.mutations]


@dataclass(frozen=True)
class InteractionSeed:
    """Inner-level distributed interaction seed d in D = T U M U L."""

    seed_id: str
    kind: InteractionKind
    platform: str
    category_affinities: Tuple[ConfigCategory, ...]
    profiles: Tuple[str, ...] = ()
    scopes: Tuple[PlacementScope, ...] = ()
    required_tags: Tuple[str, ...] = ()
    params: Dict[str, Any] = field(default_factory=dict)
    estimated_secs: int = 20
    description: str = ""


@dataclass
class NodeObservation:
    """Telemetry collected for one blockchain node during a test execution."""

    node_id: str
    role: str  # "honest", "controlled", "vfn", "pfn", "joiner", "external"
    alive: bool = True
    exit_code: Optional[int] = None
    height: Optional[int] = None
    initial_height: Optional[int] = None
    peak_rss_mb: float = 0.0
    baseline_rss_mb: float = 0.0
    rss_series_mb: List[float] = field(default_factory=list)
    cpu_cores_avg: float = 0.0
    cpu_cores_baseline: float = 0.0
    peak_fds: int = 0
    baseline_fds: int = 0
    log_bytes: int = 0
    log_excerpt: str = ""
    stderr_excerpt: str = ""
    metrics: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ExecutionObservation:
    """Complete observation from executing test tau = <c, d>."""

    platform: str
    placement: ConfigPlacement
    interaction: InteractionSeed
    admission: AdmissionStatus
    admission_detail: str = ""
    duration_secs: float = 0.0
    nodes: List[NodeObservation] = field(default_factory=list)
    tx_results: Dict[str, Any] = field(default_factory=dict)
    consensus_metrics: Dict[str, Any] = field(default_factory=dict)
    network_metrics: Dict[str, Any] = field(default_factory=dict)
    config_audit: Dict[str, Any] = field(default_factory=dict)
    log_signals: Dict[str, Any] = field(default_factory=dict)
    raw_artifacts: Dict[str, str] = field(default_factory=dict)


@dataclass
class AnomalyFinding:
    """Single BCB anomaly detected by one of the 8 Oracle detectors."""

    bug_type: BugType
    detector_id: str        # D1..D8
    title: str
    severity: str           # critical, high, medium, low
    summary: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    affected_nodes: List[str] = field(default_factory=list)


@dataclass
class BugReport:
    """Deduplicated bug report emitted by BugReporter."""

    report_id: str
    timestamp: str
    platform: str
    profile: str
    scope: str
    placement_hash: str
    seed_id: str
    bug_type: str
    detector_id: str
    title: str
    severity: str
    summary: str
    mutations: List[Dict[str, Any]]
    affected_nodes: List[str]
    evidence: Dict[str, Any]
    duration_secs: float
    matched_known_id: Optional[str] = None
