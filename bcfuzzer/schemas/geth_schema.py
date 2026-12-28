"""Typed Config Schema & Interaction Corpus for Go-Ethereum (Geth v1.17.11-unstable)."""

from __future__ import annotations

from typing import List

from bcfuzzer.core.models import (
    ConfigCarrier,
    ConfigCategory,
    ConfigItem,
    InteractionKind,
    InteractionSeed,
    PlacementScope,
    ValueKind,
)

GETH_PROFILES = ["geth_pos_engine", "geth_discv4", "geth_discv5"]


def build_geth_schema() -> List[ConfigItem]:
    """Return Geth's typed configuration items across CLI flags and genesis.json."""
    return [
        # --- NETWORK (CLI flags) ---
        ConfigItem(
            key="cli.nat",
            default_value="none",
            category=ConfigCategory.NETWORK,
            value_kind=ValueKind.IP_EXT,
            carrier=ConfigCarrier.CLI_FLAG,
            allowed_scopes=(PlacementScope.EXTERNAL_PEER,),
            profiles=("geth_discv4", "geth_discv5"),
            candidate_values=(
                {
                    "__op__": "net_nat_public_non_special",
                    "value": "extip:198.51.101.1",
                    "meta": {"target_ip": "198.51.101.1", "ip_class": "public_non_special", "tags": ["discv_probe"]},
                },
                {
                    "__op__": "net_nat_special4",
                    "value": "extip:203.0.113.1",
                    "meta": {
                        "target_ip": "203.0.113.1",
                        "ip_class": "special4",
                        "honest_netrestrict": "127.0.0.0/8",
                        "tags": ["discv_probe"],
                    },
                },
            ),
            priority=95,
            description="External NAT IP advertisement via --nat flag",
        ),
        ConfigItem(
            key="cli.netrestrict",
            default_value="",
            category=ConfigCategory.NETWORK,
            value_kind=ValueKind.STRING,
            carrier=ConfigCarrier.CLI_FLAG,
            allowed_scopes=(PlacementScope.EXTERNAL_PEER,),
            profiles=("geth_discv4",),
            candidate_values=(
                {
                    "__op__": "net_discv4_inbound_netrestrict_bypass",
                    "value": "10.0.0.0/8",
                    "meta": {
                        "honest_netrestrict": "10.0.0.0/8",
                        "inbound_discv4_bypass": True,
                        "tags": ["discv_probe"],
                        "preferred_seed": "geth_discv_peering",
                    },
                },
            ),
            priority=95,
            description="Inbound discv4 PING bypass of --netrestrict CIDR allowlist",
        ),
        ConfigItem(
            key="cli.coupled.nat_quic_port",
            default_value={},
            category=ConfigCategory.NETWORK,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.CLI_FLAG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("geth_pos_engine",),
            coupled_keys=("cli.nat", "cli.quic.port"),
            candidate_values=(
                {
                    "__op__": "net_nat_pmp_with_quic_port",
                    "value": {"nat": "pmp:127.0.0.1", "quic.port": "auto"},
                    "meta": {"tags": ["nat_quic_enr"], "preferred_seed": "geth_nat_quic_enr"},
                },
            ),
            priority=94,
            description="Coupled NAT port mapping (--nat pmp) and QUIC listener (--quic.port) ENR port corruption",
        ),
        # --- TRANSACTION (CLI flags) ---
        ConfigItem(
            key="cli.blobpool.fetchprobability",
            default_value=15,
            category=ConfigCategory.TRANSACTION,
            value_kind=ValueKind.INT,
            carrier=ConfigCarrier.CLI_FLAG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {
                    "__op__": "tx_blobpool_fetchprob_100",
                    "value": 100,
                    "meta": {"tags": ["blob_fetcher_eth72"], "preferred_seed": "geth_eth72_blob_partial_delivery"},
                },
            ),
            priority=94,
            description="Sparse blobpool full-fetch probability (--blobpool.fetchprobability) exercising ETH/72 BlobFetcher",
        ),
        ConfigItem(
            key="cli.miner.maxblobs",
            default_value=6,
            category=ConfigCategory.TRANSACTION,
            value_kind=ValueKind.INT,
            carrier=ConfigCarrier.CLI_FLAG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {
                    "__op__": "tx_maxblobs_neg1",
                    "value": -1,
                    "meta": {"tags": ["proposer_txs"], "preferred_seed": "geth_proposer_plain_txs"},
                },
                {"__op__": "tx_maxblobs_zero", "value": 0, "meta": {"tags": ["proposer_txs"]}},
            ),
            priority=90,
            description="Maximum blobs per built block via --miner.maxblobs",
        ),
        # --- CONSENSUS (Genesis subset fork divergence) ---
        ConfigItem(
            key="genesis.config.osakaTime",
            default_value=0,
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SUBSET_SPLIT,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {
                    "__op__": "cons_subset_osaka_at_genesis",
                    "value": {"group_a_set": {"config.osakaTime": 0}, "group_b_delete": ["config.osakaTime"]},
                    "meta": {"tags": ["fork_split"], "preferred_seed": "geth_high_gas_split"},
                },
            ),
            priority=95,
            description="Heterogeneous genesis-active post-Prague timestamp fork (osakaTime=0 vs omitted)",
        ),
        # --- CONSENSUS (Shared Genesis numeric boundaries) ---
        ConfigItem(
            key="genesis.gasLimit",
            default_value="0x1c9c380",
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.UINT64,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {
                    "__op__": "cons_gaslimit_below_min_5000",
                    "value": "0xfa0",
                    "meta": {"tags": ["engine_build"], "preferred_seed": "geth_engine_build_block"},
                },
            ),
            priority=90,
            description="Genesis block gas limit boundary (< MinGasLimit 5000)",
        ),
        ConfigItem(
            key="genesis.timestamp",
            default_value="0x0",
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.UINT64,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {
                    "__op__": "cons_timestamp_max_u64",
                    "value": "0xffffffffffffffff",
                    "meta": {"tags": ["engine_ts_boundary"], "preferred_seed": "geth_engine_timestamp_boundary"},
                },
            ),
            priority=90,
            description="Genesis header timestamp boundary (MaxUint64)",
        ),
        ConfigItem(
            key="genesis.config.chainId",
            default_value=1337,
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.INT,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            candidate_values=(
                {"__op__": "cons_chainid_zero", "value": 0, "meta": {"tags": ["startup_only"], "preferred_seed": "geth_startup_smoke"}},
                {"__op__": "cons_chainid_neg1", "value": -1, "meta": {"tags": ["startup_only"], "preferred_seed": "geth_startup_smoke"}},
            ),
            priority=92,
            description="Genesis EIP-155 chainId boundary (0, -1)",
        ),
        # --- TRANSACTION / EIP-4844 & EIP-1559 (Coupled Genesis Boundaries) ---
        ConfigItem(
            key="genesis.coupled.pre_cancun_excess_blob_gas",
            default_value={},
            category=ConfigCategory.TRANSACTION,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            coupled_keys=("config.cancunTime", "config.pragueTime", "config.osakaTime", "excessBlobGas"),
            candidate_values=(
                {
                    "__op__": "tx_pre_cancun_excess_blob_zero",
                    "value": {
                        "config.shanghaiTime": 0,
                        "config.cancunTime": 1,
                        "config.pragueTime": 2,
                        "config.osakaTime": 3,
                        "excessBlobGas": "0x0",
                    },
                    "meta": {"tags": ["startup_only"], "preferred_seed": "geth_startup_smoke"},
                },
            ),
            priority=92,
            description="Pre-Cancun fork genesis carrying excessBlobGas=0x0",
        ),
        ConfigItem(
            key="genesis.coupled.cancun_max_excess_blob_gas",
            default_value={},
            category=ConfigCategory.TRANSACTION,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            coupled_keys=("config.cancunTime", "excessBlobGas", "blobGasUsed"),
            candidate_values=(
                {
                    "__op__": "tx_cancun_excess_blob_max_u64",
                    "value": {
                        "config.cancunTime": 0,
                        "excessBlobGas": "0xffffffffffffffff",
                        "blobGasUsed": "0x0",
                    },
                    "meta": {"tags": ["startup_only"], "preferred_seed": "geth_startup_smoke"},
                },
            ),
            priority=92,
            description="Cancun genesis with excessBlobGas=MaxUint64",
        ),
        ConfigItem(
            key="genesis.coupled.eip1559_basefee_overflow",
            default_value={},
            category=ConfigCategory.TRANSACTION,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            allowed_scopes=(PlacementScope.SHARED_GENESIS,),
            profiles=("geth_pos_engine",),
            coupled_keys=("baseFeePerGas", "gasUsed"),
            candidate_values=(
                {
                    "__op__": "tx_basefee_max_u256_high_gasused",
                    "value": {
                        "baseFeePerGas": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                        "gasUsed": "0x1c9c37f",
                    },
                    "meta": {"tags": ["startup_only"], "preferred_seed": "geth_startup_smoke"},
                },
            ),
            priority=92,
            description="Genesis EIP-1559 baseFeePerGas=2^256-1 with gasUsed > target",
        ),
    ]


def build_geth_interactions() -> List[InteractionSeed]:
    """Return Geth's distributed interaction corpus D = T U M U L."""
    return [
        InteractionSeed(
            seed_id="geth_startup_smoke",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.CONSENSUS, ConfigCategory.TRANSACTION, ConfigCategory.OTHER),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SHARED_GENESIS,),
            estimated_secs=8,
            description="Init genesis, start node(s), verify clean startup and RPC readiness",
        ),
        InteractionSeed(
            seed_id="geth_engine_build_block",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.CONSENSUS,),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SHARED_GENESIS,),
            estimated_secs=12,
            description="Drive Engine API FCU+GetPayload+NewPayload to build & validate Block 1 across peers",
        ),
        InteractionSeed(
            seed_id="geth_engine_timestamp_boundary",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.CONSENSUS,),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SHARED_GENESIS,),
            required_tags=("engine_ts_boundary",),
            estimated_secs=8,
            description="Probe Engine API FCU with MaxUint64 and 2^64 boundary timestamps",
        ),
        InteractionSeed(
            seed_id="geth_proposer_plain_txs",
            kind=InteractionKind.TRANSACTION,
            platform="geth",
            category_affinities=(ConfigCategory.TRANSACTION,),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            estimated_secs=12,
            description="Submit 10 plain legacy ETH txs and rotate proposer across mutant & honest nodes",
        ),
        InteractionSeed(
            seed_id="geth_high_gas_split",
            kind=InteractionKind.TRANSACTION,
            platform="geth",
            category_affinities=(ConfigCategory.CONSENSUS, ConfigCategory.TRANSACTION),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SUBSET_SPLIT,),
            estimated_secs=12,
            description="Peer heterogeneous genesis groups, submit 20M-gas EIP-1559 tx, build & broadcast Block 1",
        ),
        InteractionSeed(
            seed_id="geth_discv_peering",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.NETWORK,),
            profiles=("geth_discv4", "geth_discv5"),
            scopes=(PlacementScope.EXTERNAL_PEER,),
            estimated_secs=14,
            description="Run discv4/discv5 handshake peering and audit honest outbound UDP/TCP dials",
        ),
        InteractionSeed(
            seed_id="geth_nat_quic_enr",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.NETWORK,),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("nat_quic_enr",),
            estimated_secs=10,
            description="Run RFC 6886 NAT-PMP gateway with QUIC enabled and decode peer-visible ENR UDP/QUIC ports",
        ),
        InteractionSeed(
            seed_id="geth_eth72_blob_partial_delivery",
            kind=InteractionKind.MESSAGE,
            platform="geth",
            category_affinities=(ConfigCategory.TRANSACTION, ConfigCategory.NETWORK),
            profiles=("geth_pos_engine",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("blob_fetcher_eth72",),
            estimated_secs=12,
            description="Drive ETH/72 peers announcing blob txs, dropping alternate source, and delivering partial/empty CellsPackets",
        ),
    ]
