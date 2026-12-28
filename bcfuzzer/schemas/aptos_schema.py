"""Typed Config Schema & Interaction Corpus for Aptos (main @134ece4e)."""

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

APTOS_PROFILES = ["aptos_validators", "aptos_val_vfn", "aptos_val_vfn_pfn", "aptos_val_vfn_enc"]


def build_aptos_schema() -> List[ConfigItem]:
    """Return Aptos typed configuration items across validator, VFN, and PFN node.yaml."""
    return [
        # --- CONSENSUS (Validator node.yaml) ---
        ConfigItem(
            key="yaml.consensus.coupled_rb_zero_backoff",
            default_value={},
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("aptos_validators",),
            coupled_keys=("consensus.rand_rb_config", "consensus.secret_share_rb_config"),
            candidate_values=(
                {
                    "__op__": "cons_rb_zero_backoff_1ms_timeout",
                    "value": {
                        "consensus.rand_rb_config": {
                            "backoff_policy_base_ms": 0,
                            "backoff_policy_factor": 0,
                            "backoff_policy_max_delay_ms": 0,
                            "rpc_timeout_ms": 1,
                        },
                        "consensus.secret_share_rb_config": {
                            "backoff_policy_base_ms": 0,
                            "backoff_policy_factor": 0,
                            "backoff_policy_max_delay_ms": 0,
                            "rpc_timeout_ms": 1,
                        },
                    },
                    "meta": {"tags": ["dkg_rb_observe"], "preferred_seed": "aptos_dkg_epoch_observe"},
                },
            ),
            priority=92,
            description="Zero-backoff 1ms timeout on randomness & secret-share reliable broadcast",
        ),
        ConfigItem(
            key="yaml.consensus_observer.max_parallel_serialization_tasks",
            default_value=8,
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.UINT32,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("aptos_val_vfn",),
            candidate_values=(
                {
                    "__op__": "cons_observer_serialization_tasks_zero",
                    "value": {
                        "consensus_observer.publisher_enabled": True,
                        "consensus_observer.max_parallel_serialization_tasks": 0,
                    },
                    "meta": {"tags": ["vfn_observer_stall"], "preferred_seed": "aptos_vfn_observer_sync"},
                },
            ),
            priority=94,
            description="ConsensusPublisher max_parallel_serialization_tasks=0 causing buffered(0) deadlock",
        ),
        ConfigItem(
            key="yaml.consensus_observer.coupled_v1_encrypted_tx",
            default_value={},
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("aptos_val_vfn_enc",),
            coupled_keys=("api.allow_encrypted_txns_submission", "consensus_observer.enable_v2_message_sending"),
            candidate_values=(
                {
                    "__op__": "cons_observer_v1_with_encrypted_tx",
                    "value": {
                        "api.allow_encrypted_txns_submission": True,
                        "consensus_observer.enable_v2_message_sending": False,
                    },
                    "meta": {"tags": ["encrypted_tx"], "preferred_seed": "aptos_encrypted_tx_vfn"},
                },
            ),
            priority=98,
            description="Validator sends legacy V1 OrderedBlock while processing ChunkyDKG encrypted tx",
        ),
        # --- STORAGE (Upstream Validator node.yaml) ---
        ConfigItem(
            key="yaml.state_sync.storage_service.zero_chunk_sizes",
            default_value={},
            category=ConfigCategory.STORAGE,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.UPSTREAM_MAJORITY,),
            profiles=("aptos_val_vfn",),
            coupled_keys=(
                "state_sync.storage_service.max_epoch_chunk_size",
                "state_sync.storage_service.max_state_chunk_size",
                "state_sync.storage_service.max_transaction_chunk_size",
                "state_sync.storage_service.max_transaction_output_chunk_size",
            ),
            candidate_values=(
                {
                    "__op__": "stor_zero_all_chunk_sizes",
                    "value": {
                        "state_sync.storage_service.max_epoch_chunk_size": 0,
                        "state_sync.storage_service.max_state_chunk_size": 0,
                        "state_sync.storage_service.max_transaction_chunk_size": 0,
                        "state_sync.storage_service.max_transaction_output_chunk_size": 0,
                    },
                    "meta": {
                        "vfn_watchdog_secs": 30,
                        "tags": ["vfn_storage_sync"],
                        "preferred_seed": "aptos_vfn_storage_sync",
                    },
                },
            ),
            priority=95,
            description="Upstream validator advertises all-zero storage_service max_*_chunk_size",
        ),
        ConfigItem(
            key="yaml.state_sync.storage_service.enable_transaction_data_v2",
            default_value=True,
            category=ConfigCategory.STORAGE,
            value_kind=ValueKind.BOOL,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.UPSTREAM_MAJORITY,),
            profiles=("aptos_val_vfn",),
            candidate_values=(
                {
                    "__op__": "stor_disable_tx_data_v2",
                    "value": {
                        "state_sync.storage_service.enable_transaction_data_v2": False,
                    },
                    "meta": {
                        "tags": ["vfn_storage_sync_v2"],
                        "preferred_seed": "aptos_vfn_storage_sync_v2",
                    },
                },
            ),
            priority=96,
            description="Upstream validator disables storage_service.enable_transaction_data_v2 causing silent V2 drops",
        ),
        ConfigItem(
            key="yaml.consensus.quorum_store.coupled_batch_request_amp",
            default_value={},
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.SINGLE_VALIDATOR,),
            profiles=("aptos_validators",),
            coupled_keys=(
                "consensus.quorum_store.batch_request_num_peers",
                "consensus.quorum_store.batch_request_retry_interval_ms",
                "consensus.quorum_store.batch_quota",
            ),
            candidate_values=(
                {
                    "__op__": "cons_qs_batch_request_num_peers_100k",
                    "value": {
                        "consensus.quorum_store.batch_request_num_peers": 100000,
                        "consensus.quorum_store.batch_request_retry_interval_ms": 1,
                        "consensus.quorum_store.batch_quota": 0,
                    },
                    "meta": {
                        "tags": ["qs_batch_req_load"],
                        "preferred_seed": "aptos_qs_batch_request_load",
                    },
                },
            ),
            priority=95,
            description="Unclamped quorum_store.batch_request_num_peers=100000 with 1ms retry amplifying BatchRequest RPCs",
        ),
        # --- NETWORK (Unprivileged PFN node.yaml) ---
        ConfigItem(
            key="yaml.pfn.synthetic_seed_fanout",
            default_value={},
            category=ConfigCategory.NETWORK,
            value_kind=ValueKind.COUPLED,
            carrier=ConfigCarrier.NODE_CONFIG,
            allowed_scopes=(PlacementScope.EXTERNAL_PEER,),
            profiles=("aptos_val_vfn_pfn",),
            coupled_keys=(
                "full_node_networks[public].seeds",
                "full_node_networks[public].connectivity_check_interval_ms",
                "full_node_networks[public].max_connection_delay_ms",
            ),
            candidate_values=(
                {
                    "__op__": "net_pfn_200_fake_peerids_1ms_redial",
                    "value": {
                        "synthetic_peer_count": 200,
                        "connectivity_check_interval_ms": 1,
                        "max_connection_delay_ms": 1,
                        "connection_backoff_base": 1,
                        "num_dials_before_backoff": 1000000,
                        "max_outbound_connections": 5000,
                        "max_parallel_peer_latency_pings": 1000,
                    },
                    "meta": {"tags": ["pfn_storm"], "preferred_seed": "aptos_pfn_inbound_storm"},
                },
            ),
            priority=95,
            description="Single PFN configured with 200 synthetic PeerIds pointing to target VFN Noise key + 1ms redial",
        ),
    ]


def build_aptos_interactions() -> List[InteractionSeed]:
    """Return Aptos distributed interaction corpus D = T U M U L."""
    return [
        InteractionSeed(
            seed_id="aptos_dkg_epoch_observe",
            kind=InteractionKind.MESSAGE,
            platform="aptos",
            category_affinities=(ConfigCategory.CONSENSUS,),
            profiles=("aptos_validators",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("dkg_rb_observe",),
            estimated_secs=80,
            description="Run 10-validator swarm across DKG epoch transition and audit honest inbound RPC & AugData logs",
        ),
        InteractionSeed(
            seed_id="aptos_vfn_storage_sync",
            kind=InteractionKind.MESSAGE,
            platform="aptos",
            category_affinities=(ConfigCategory.STORAGE,),
            profiles=("aptos_val_vfn",),
            scopes=(PlacementScope.UPSTREAM_MAJORITY,),
            required_tags=("vfn_storage_sync",),
            estimated_secs=55,
            description="Run 10 validators + VFN attached to v0 and verify VFN storage sync progress & watchdog health",
        ),
        InteractionSeed(
            seed_id="aptos_vfn_observer_sync",
            kind=InteractionKind.MESSAGE,
            platform="aptos",
            category_affinities=(ConfigCategory.CONSENSUS,),
            profiles=("aptos_val_vfn",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("vfn_observer_stall",),
            estimated_secs=80,
            description="Run 10 validators + VFN subscribed to v0 ConsensusPublisher and track VFN version stall & fallback",
        ),
        InteractionSeed(
            seed_id="aptos_pfn_inbound_storm",
            kind=InteractionKind.LIFECYCLE,
            platform="aptos",
            category_affinities=(ConfigCategory.NETWORK,),
            profiles=("aptos_val_vfn_pfn",),
            scopes=(PlacementScope.EXTERNAL_PEER,),
            required_tags=("pfn_storm",),
            estimated_secs=50,
            description="Establish 12s VFN baseline, then launch mutated PFN and measure VFN CPU/RSS/FD/tie-break storm",
        ),
        InteractionSeed(
            seed_id="aptos_encrypted_tx_vfn",
            kind=InteractionKind.TRANSACTION,
            platform="aptos",
            category_affinities=(ConfigCategory.CONSENSUS, ConfigCategory.TRANSACTION),
            profiles=("aptos_val_vfn_enc",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("encrypted_tx",),
            estimated_secs=75,
            description="Wait for epoch-2 ChunkyDKG encryption key, submit encrypted coin transfer, monitor default VFN liveness",
        ),
        InteractionSeed(
            seed_id="aptos_vfn_storage_sync_v2",
            kind=InteractionKind.MESSAGE,
            platform="aptos",
            category_affinities=(ConfigCategory.STORAGE,),
            profiles=("aptos_val_vfn",),
            scopes=(PlacementScope.UPSTREAM_MAJORITY,),
            required_tags=("vfn_storage_sync_v2",),
            estimated_secs=48,
            description="Run 10 validators + default VFN attached to v0 and verify V2 storage-sync RPC timeouts and version stall",
        ),
        InteractionSeed(
            seed_id="aptos_qs_batch_request_load",
            kind=InteractionKind.TRANSACTION,
            platform="aptos",
            category_affinities=(ConfigCategory.CONSENSUS, ConfigCategory.TRANSACTION),
            profiles=("aptos_validators",),
            scopes=(PlacementScope.SINGLE_VALIDATOR,),
            required_tags=("qs_batch_req_load",),
            estimated_secs=55,
            description="Submit concurrent transaction burst to 10-validator quorum store and audit honest BatchRequestMsg metrics",
        ),
    ]
