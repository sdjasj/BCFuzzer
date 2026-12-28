"""Deduplicating BugReporter: persists JSON & Markdown bug reports + evidence."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from bcfuzzer.core.models import AnomalyFinding, BugReport, ExecutionObservation


class BugReporter:
    """Archives deduplicated BCB findings with full reproduction context."""

    def __init__(self, output_dir: Path):
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seen_keys: set[str] = set()
        self.reports: List[BugReport] = []

    def _dedup_key(self, obs: ExecutionObservation, finding: AnomalyFinding) -> str:
        mut_sigs = ",".join(sorted(f"{m.item_key}:{m.op_name}" for m in obs.placement.mutations))
        raw = f"{obs.platform}|{obs.placement.profile}|{mut_sigs}|{obs.interaction.seed_id}|{finding.detector_id}|{finding.bug_type.value}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def record(
        self,
        obs: ExecutionObservation,
        findings: List[AnomalyFinding],
    ) -> List[BugReport]:
        new_reports: List[BugReport] = []
        with self._lock:
            for f in findings:
                dkey = self._dedup_key(obs, f)
                if dkey in self._seen_keys:
                    continue
                self._seen_keys.add(dkey)
                rid = f"BCB-{obs.platform.upper()}-{len(self.reports) + 1:03d}-{dkey[:6]}"
                report = BugReport(
                    report_id=rid,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    platform=obs.platform,
                    profile=obs.placement.profile,
                    scope=obs.placement.scope.value,
                    placement_hash=obs.placement.placement_hash(),
                    seed_id=obs.interaction.seed_id,
                    bug_type=f.bug_type.value,
                    detector_id=f.detector_id,
                    title=f.title,
                    severity=f.severity,
                    summary=f.summary,
                    mutations=[
                        {
                            "op": m.op_name,
                            "key": m.item_key,
                            "category": m.category.value,
                            "carrier": m.carrier.value,
                            "value": m.value,
                            "scope": m.scope.value,
                            "profile": m.profile,
                            "meta": m.meta,
                        }
                        for m in obs.placement.mutations
                    ],
                    affected_nodes=list(f.affected_nodes),
                    evidence=f.evidence,
                    duration_secs=round(obs.duration_secs, 2),
                )
                self.reports.append(report)
                new_reports.append(report)
                self._persist_single(report, obs)
            self._persist_index()
        return new_reports

    def _persist_single(self, report: BugReport, obs: ExecutionObservation) -> None:
        rdir = self.output_dir / "reports"
        rdir.mkdir(parents=True, exist_ok=True)
        jpath = rdir / f"{report.report_id}.json"
        jpath.write_text(json.dumps(asdict(report), indent=2, default=str))

        # Persist raw runtime log evidence from live blockchain processes
        edir = self.output_dir / "evidence" / report.report_id
        edir.mkdir(parents=True, exist_ok=True)

        lines: List[str] = [
            f"=== BCFuzzer Runtime Evidence: {report.report_id} ===",
            f"Timestamp:      {report.timestamp}",
            f"Platform:       {report.platform} (profile={report.profile}, scope={report.scope})",
            f"Detector:       {report.detector_id} ({report.bug_type}, severity={report.severity})",
            f"Title:          {report.title}",
            f"Summary:        {report.summary}",
            f"Interaction:    {report.seed_id}",
            f"Admission:      {obs.admission.value} ({obs.admission_detail})",
            f"Duration:       {report.duration_secs}s",
            f"Mutations:      {json.dumps(report.mutations, default=str)}",
            "",
            "--- Structured Runtime Metrics ---",
            f"consensus_metrics: {json.dumps(obs.consensus_metrics, indent=2, default=str)}",
            f"network_metrics:   {json.dumps(obs.network_metrics, indent=2, default=str)}",
            f"tx_results:        {json.dumps(obs.tx_results, indent=2, default=str)}",
            f"config_audit:      {json.dumps(obs.config_audit, indent=2, default=str)}",
            "",
            "--- Live Node Status Summary ---",
        ]
        for n in obs.nodes:
            lines.append(
                f"  node={n.node_id:14s} role={n.role:10s} alive={str(n.alive):5s} "
                f"exit={str(n.exit_code):5s} height={str(n.height):6s} "
                f"rss={n.baseline_rss_mb:.1f}->{n.peak_rss_mb:.1f}MiB "
                f"cpu={n.cpu_cores_baseline:.2f}->{n.cpu_cores_avg:.2f}cores "
                f"fds={n.baseline_fds}->{n.peak_fds} log_bytes={n.log_bytes} "
                f"extra={json.dumps(n.metrics, default=str)}"
            )
            # Save per-node raw logs for nodes that have stderr/log excerpts
            if n.stderr_excerpt.strip():
                (edir / f"{n.node_id}_stderr.log").write_text(n.stderr_excerpt)
            if n.log_excerpt.strip():
                (edir / f"{n.node_id}_runtime.log").write_text(n.log_excerpt)

        # Also include matched key evidence excerpts directly in summary.log for fast audit
        lines.append("")
        lines.append("--- Key Raw Node Log Excerpts ---")
        for n in obs.nodes:
            if n.stderr_excerpt.strip():
                lines.append(f"\n>>> [{n.node_id}] STDERR/STDOUT (tail) <<<")
                lines.append(n.stderr_excerpt[-6000:])
            if n.log_excerpt.strip():
                lines.append(f"\n>>> [{n.node_id}] RUNTIME LOG (excerpt) <<<")
                lines.append(n.log_excerpt[-6000:])

        (edir / "runtime_evidence.log").write_text("\n".join(lines) + "\n")

    def _persist_index(self) -> None:
        idx_json = self.output_dir / "findings.json"
        idx_json.write_text(json.dumps([asdict(r) for r in self.reports], indent=2, default=str))

        lines = [
            "# BCFuzzer Discovered BCBs Report",
            "",
            f"Total unique findings: **{len(self.reports)}**",
            "",
            "| # | Report ID | Platform | Profile | Detector | BugType | Severity | Title | Seed |",
            "|---:|---|---|---|---|---|---|---|---|",
        ]
        for i, r in enumerate(self.reports, 1):
            lines.append(
                f"| {i} | `{r.report_id}` | {r.platform} | `{r.profile}` | `{r.detector_id}` "
                f"| {r.bug_type} | **{r.severity}** | {r.title} | `{r.seed_id}` |"
            )
        (self.output_dir / "findings.md").write_text("\n".join(lines) + "\n")
