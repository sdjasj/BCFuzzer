"""Unit tests for BCFuzzer core components: MIM, Mutator, MEI, Scheduler, Oracle, BugReporter."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bcfuzzer.core.mei import MutationEligibilityIdentifier
from bcfuzzer.core.models import (
    AdmissionStatus,
    BugType,
    ConfigCarrier,
    ConfigCategory,
    ConfigItem,
    ConfigPlacement,
    ExecutionObservation,
    InteractionKind,
    InteractionSeed,
    MutationOp,
    NodeObservation,
    PlacementScope,
    ValueKind,
)
from bcfuzzer.core.mutator import OMIT_SENTINEL, TypeAwareMutator
from bcfuzzer.core.scheduler import TypeAwareScheduler
from bcfuzzer.oracle.bcb_oracle import BCBOracle
from bcfuzzer.oracle.reporter import BugReporter


class TestBCFuzzerCore(unittest.TestCase):
    def test_type_aware_mutator_and_omission(self):
        mut = TypeAwareMutator()
        item = ConfigItem(
            key="consensus.timeout",
            default_value="3s",
            category=ConfigCategory.CONSENSUS,
            value_kind=ValueKind.DURATION,
            allow_omit=True,
            profiles=("p1",),
        )
        ops = mut.enumerate_candidates(item, ["p1"])
        op_names = {o.op_name for o in ops}
        self.assertIn("omit_optional_key", op_names)
        self.assertIn("generic_consensus_dur_zero", op_names)
        self.assertIn("generic_consensus_dur_malformed", op_names)
        self.assertTrue(any(o.value == OMIT_SENTINEL for o in ops))

    def test_mei_consistent_threshold_and_p_unexplored(self):
        ops = [
            MutationOp(
                op_name=f"op_{i}",
                item_key="net.chain_id",
                category=ConfigCategory.NETWORK,
                carrier=ConfigCarrier.NODE_CONFIG,
                value=i,
                scope=PlacementScope.SINGLE_VALIDATOR,
                profile="p1",
            )
            for i in range(12)
        ] + [
            MutationOp(
                op_name=f"v_{i}",
                item_key="tx.pool_size",
                category=ConfigCategory.TRANSACTION,
                carrier=ConfigCarrier.NODE_CONFIG,
                value=i,
                scope=PlacementScope.SINGLE_VALIDATOR,
                profile="p1",
            )
            for i in range(4)
        ]
        mei = MutationEligibilityIdentifier(ops)
        # 9 clean rejections -> still unknown
        for i in range(9):
            mei.record_admission([ops[i]], AdmissionStatus.CLEAN_REJECTED)
        self.assertFalse(mei.is_consistent("net.chain_id"))
        # 10th clean rejection -> classified consistent (Paper Sec. 3.1.2 threshold=10)
        mei.record_admission([ops[9]], AdmissionStatus.CLEAN_REJECTED)
        self.assertTrue(mei.is_consistent("net.chain_id"))

        # Valid admission classifies item inconsistent and updates P_unexplored(i) = 1/(|V_i|+1)
        self.assertAlmostEqual(mei.p_unexplored("tx.pool_size"), 1.0)
        mei.record_admission([ops[12]], AdmissionStatus.ADMITTED)
        self.assertTrue(mei.is_inconsistent("tx.pool_size"))
        self.assertAlmostEqual(mei.p_unexplored("tx.pool_size"), 0.5)
        mei.record_admission([ops[13]], AdmissionStatus.ADMITTED)
        self.assertAlmostEqual(mei.p_unexplored("tx.pool_size"), 1.0 / 3.0)

        # Startup crash/hang does NOT mark key consistent/invalid!
        mei.record_admission([ops[14]], AdmissionStatus.STARTUP_CRASH_OR_HANG)
        self.assertFalse(mei.is_invalid_op(ops[14]))

    def test_two_level_scheduler_inner_affinity_and_least_tested(self):
        op_net = MutationOp(
            op_name="net_bad",
            item_key="p2p.nat",
            category=ConfigCategory.NETWORK,
            carrier=ConfigCarrier.CLI_FLAG,
            value="extip:1.2.3.4",
            scope=PlacementScope.EXTERNAL_PEER,
            profile="p1",
            priority=90,
        )
        mei = MutationEligibilityIdentifier([op_net])
        seeds = [
            InteractionSeed(
                seed_id="tx_seed",
                kind=InteractionKind.TRANSACTION,
                platform="demo",
                category_affinities=(ConfigCategory.TRANSACTION,),
                profiles=("p1",),
            ),
            InteractionSeed(
                seed_id="net_seed",
                kind=InteractionKind.MESSAGE,
                platform="demo",
                category_affinities=(ConfigCategory.NETWORK,),
                profiles=("p1",),
            ),
        ]
        sched = TypeAwareScheduler("demo", mei, seeds, ["p1"], strategy="fuzz")
        task1 = sched.next_task("exploration")
        self.assertIsNotNone(task1)
        placement, seed1 = task1
        # Must prefer network-affinity seed first
        self.assertEqual(seed1.seed_id, "net_seed")
        sched.record_result(placement, AdmissionStatus.ADMITTED)
        # Second task on same placement should pick least-tested tx_seed
        task2 = sched.next_task("fuzzing")
        self.assertIsNotNone(task2)
        _, seed2 = task2
        self.assertEqual(seed2.seed_id, "tx_seed")

    def test_oracle_detectors_d1_to_d8_and_reporter(self):
        oracle = BCBOracle()
        dummy_op = MutationOp(
            op_name="m1",
            item_key="k1",
            category=ConfigCategory.CONSENSUS,
            carrier=ConfigCarrier.CHAIN_GENESIS,
            value=0,
            scope=PlacementScope.SHARED_GENESIS,
            profile="p1",
        )
        pl = ConfigPlacement("demo", "p1", PlacementScope.SHARED_GENESIS, [dummy_op])
        sd = InteractionSeed("s1", InteractionKind.TRANSACTION, "demo", (ConfigCategory.CONSENSUS,))

        # Clean rejected must return 0 findings
        obs_rej = ExecutionObservation("demo", pl, sd, AdmissionStatus.CLEAN_REJECTED)
        self.assertEqual(oracle.evaluate(obs_rej), [])

        # D1 crash + D4 stall + D5 split + D7 replay + D8 config audit
        obs = ExecutionObservation(
            platform="demo",
            placement=pl,
            interaction=sd,
            admission=AdmissionStatus.ADMITTED,
            nodes=[
                NodeObservation("node1", "honest", alive=False, exit_code=2, stderr_excerpt="panic: invalid chainID 0"),
                NodeObservation("node2", "honest", alive=False, exit_code=-9, peak_rss_mb=2048.0, metrics={"oom_killed": True}),
            ],
            network_metrics={"unverified_outbound_dials": 3, "enr_nat_port_mismatch": True, "leaked_fetcher_hashes": 3},
            consensus_metrics={"honest_stalled": True, "consensus_split": True, "empty_block_with_pending_txs": True},
            tx_results={"expired_tx_replayed": True},
            config_audit={"silent_mismatch": True},
        )
        findings = oracle.evaluate(obs)
        self.assertEqual(len(findings), 10)
        detectors = {f.detector_id for f in findings}
        self.assertEqual(detectors, {"D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8"})
        bug_types = {f.bug_type for f in findings}
        self.assertEqual(bug_types, {BugType.PEER_FAILURE, BugType.PROGRESS_FAILURE, BugType.TRANSACTION_FAILURE})

        with tempfile.TemporaryDirectory() as td:
            rep = BugReporter(Path(td))
            created = rep.record(obs, findings)
            self.assertEqual(len(created), 8)
            # Dedup check: recording identical findings creates 0 duplicates
            self.assertEqual(len(rep.record(obs, findings)), 0)
            self.assertTrue((Path(td) / "findings.json").exists())
            self.assertTrue((Path(td) / "findings.md").exists())


if __name__ == "__main__":
    unittest.main()
