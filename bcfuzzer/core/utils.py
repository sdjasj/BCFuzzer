"""Shared infrastructure utilities: PortAllocator, ProcessManager, CgroupRunner, ProcTelemetry, Codecs."""

from __future__ import annotations

import configparser
import copy
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml


class PortAllocator:
    """Thread-safe disjoint port-block allocator with bind verification."""

    def __init__(self, start_port: int = 33000, end_port: int = 59000):
        self._lock = threading.Lock()
        self._cursor = start_port
        self._start = start_port
        self._end = end_port
        self._in_use: set[int] = set()

    @staticmethod
    def _is_port_free(port: int) -> bool:
        for sock_type in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                with socket.socket(socket.AF_INET, sock_type) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", port))
            except OSError:
                return False
        return True

    def allocate_block(self, count: int) -> List[int]:
        with self._lock:
            attempts = 0
            max_attempts = (self._end - self._start) // max(count, 1) + 2
            while attempts < max_attempts:
                base = self._cursor
                if base + count >= self._end:
                    base = self._start
                self._cursor = base + count + 2
                block = list(range(base, base + count))
                if all((p not in self._in_use and self._is_port_free(p)) for p in block):
                    self._in_use.update(block)
                    return block
                attempts += 1
            raise RuntimeError(f"Failed to allocate contiguous block of {count} free ports")

    def release_block(self, ports: Iterable[int]) -> None:
        with self._lock:
            for p in ports:
                self._in_use.discard(p)


@dataclass
class ManagedProc:
    """Handle for a spawned blockchain node process."""

    name: str
    role: str
    popen: subprocess.Popen
    log_path: Optional[Path] = None
    stderr_path: Optional[Path] = None
    cgroup_unit: Optional[str] = None
    _log_fh: Any = field(default=None, repr=False)
    _err_fh: Any = field(default=None, repr=False)

    @property
    def pid(self) -> int:
        return self.popen.pid

    def poll(self) -> Optional[int]:
        return self.popen.poll()

    def is_alive(self) -> bool:
        return self.popen.poll() is None

    def close_logs(self) -> None:
        for fh in (self._log_fh, self._err_fh):
            if fh is not None:
                try:
                    fh.flush()
                    fh.close()
                except Exception:
                    pass
        self._log_fh = None
        self._err_fh = None


class ProcessGroupManager:
    """Spawns, tracks, monitors, and cleanly tears down cluster node processes."""

    def __init__(self, work_dir: Path):
        self.work_dir = work_dir
        self.procs: List[ManagedProc] = []

    @staticmethod
    def systemd_scope_available() -> bool:
        try:
            r = subprocess.run(
                ["systemd-run", "--user", "--scope", "-p", "MemoryMax=256M", "true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return r.returncode == 0
        except Exception:
            return False

    def spawn(
        self,
        name: str,
        role: str,
        cmd: List[str],
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        log_path: Optional[Path] = None,
        stderr_path: Optional[Path] = None,
        memory_max: Optional[str] = None,
        memory_swap_max: Optional[str] = "0",
        cpu_affinity: Optional[str] = None,
    ) -> ManagedProc:
        full_cmd = list(cmd)
        if cpu_affinity:
            full_cmd = ["taskset", "-c", cpu_affinity] + full_cmd
        unit_name = None
        if memory_max:
            unit_name = f"bcfuzz-{name}-{os.getpid()}-{int(time.time() * 1000) % 100000}"
            prefix = [
                "systemd-run",
                "--user",
                "--scope",
                f"--unit={unit_name}",
                "-p",
                f"MemoryMax={memory_max}",
            ]
            if memory_swap_max is not None:
                prefix.extend(["-p", f"MemorySwapMax={memory_swap_max}"])
            prefix.append("--")
            full_cmd = prefix + full_cmd

        stdout_target: Any = subprocess.DEVNULL
        stderr_target: Any = subprocess.STDOUT
        log_fh = None
        err_fh = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_fh = open(log_path, "wb")
            stdout_target = log_fh
        if stderr_path is not None:
            stderr_path.parent.mkdir(parents=True, exist_ok=True)
            err_fh = open(stderr_path, "wb")
            stderr_target = err_fh
        elif log_fh is not None:
            stderr_target = subprocess.STDOUT

        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        # Optional isolated per-process GCOV_PREFIX when collecting C++ gcov coverage
        gcov_root = merged_env.get("BCFUZZ_GCOV_ROOT")
        if gcov_root and "GCOV_PREFIX" not in (env or {}):
            seq = len(self.procs)
            pdir = Path(gcov_root) / f"{name}_{os.getpid()}_{seq}_{int(time.time() * 1000) % 1000000}"
            pdir.mkdir(parents=True, exist_ok=True)
            merged_env["GCOV_PREFIX"] = str(pdir)
            merged_env["GCOV_PREFIX_STRIP"] = "0"

        popen = subprocess.Popen(
            full_cmd,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            stdout=stdout_target,
            stderr=stderr_target,
            start_new_session=True,
        )
        mp = ManagedProc(
            name=name,
            role=role,
            popen=popen,
            log_path=log_path,
            stderr_path=stderr_path,
            cgroup_unit=unit_name,
            _log_fh=log_fh,
            _err_fh=err_fh,
        )
        self.procs.append(mp)
        return mp

    @staticmethod
    def terminate_proc(mp: ManagedProc, grace_secs: float = 3.0) -> Optional[int]:
        cov_grace = os.environ.get("BCFUZZ_COV_GRACE_SECS")
        if cov_grace:
            try:
                grace_secs = max(grace_secs, float(cov_grace))
            except ValueError:
                pass
        if mp.popen.poll() is None:
            try:
                os.killpg(os.getpgid(mp.popen.pid), signal.SIGTERM)
            except Exception:
                try:
                    mp.popen.terminate()
                except Exception:
                    pass
            deadline = time.time() + grace_secs
            while time.time() < deadline and mp.popen.poll() is None:
                time.sleep(0.05)
            if mp.popen.poll() is None:
                try:
                    os.killpg(os.getpgid(mp.popen.pid), signal.SIGKILL)
                except Exception:
                    try:
                        mp.popen.kill()
                    except Exception:
                        pass
                try:
                    mp.popen.wait(timeout=2.0)
                except Exception:
                    pass
        mp.close_logs()
        return mp.popen.poll()

    def terminate_all(self, grace_secs: float = 2.0) -> None:
        cov_grace = os.environ.get("BCFUZZ_COV_GRACE_SECS")
        if cov_grace:
            try:
                grace_secs = max(grace_secs, float(cov_grace))
            except ValueError:
                pass
        # Send SIGTERM to all live process groups first for faster teardown
        for mp in self.procs:
            if mp.popen.poll() is None:
                try:
                    os.killpg(os.getpgid(mp.popen.pid), signal.SIGTERM)
                except Exception:
                    try:
                        mp.popen.terminate()
                    except Exception:
                        pass
        deadline = time.time() + grace_secs
        while time.time() < deadline:
            if all(mp.popen.poll() is not None for mp in self.procs):
                break
            time.sleep(0.05)
        for mp in self.procs:
            if mp.popen.poll() is None:
                try:
                    os.killpg(os.getpgid(mp.popen.pid), signal.SIGKILL)
                except Exception:
                    try:
                        mp.popen.kill()
                    except Exception:
                        pass
                try:
                    mp.popen.wait(timeout=1.0)
                except Exception:
                    pass
            mp.close_logs()


class ProcTelemetry:
    """Lightweight Linux /proc telemetry reader for RSS, CPU ticks, and open FDs."""

    CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

    @staticmethod
    def _find_descendant_pids(pid: int) -> List[int]:
        """Include child PIDs when launched under systemd-run --scope."""
        pids = [pid]
        try:
            children_path = Path(f"/proc/{pid}/task/{pid}/children")
            if children_path.exists():
                for tok in children_path.read_text().split():
                    if tok.isdigit():
                        pids.extend(ProcTelemetry._find_descendant_pids(int(tok)))
        except Exception:
            pass
        return pids

    @classmethod
    def get_rss_mb(cls, pid: int) -> float:
        total_kb = 0.0
        for p in cls._find_descendant_pids(pid):
            try:
                for line in Path(f"/proc/{p}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        total_kb += float(line.split()[1])
                        break
            except Exception:
                pass
        return total_kb / 1024.0

    @classmethod
    def get_cpu_secs(cls, pid: int) -> float:
        total_ticks = 0
        for p in cls._find_descendant_pids(pid):
            try:
                raw = Path(f"/proc/{p}/stat").read_text()
                rparen = raw.rfind(")")
                fields = raw[rparen + 2 :].split()
                utime = int(fields[11])
                stime = int(fields[12])
                total_ticks += utime + stime
            except Exception:
                pass
        return total_ticks / float(cls.CLK_TCK)

    @classmethod
    def get_fd_count(cls, pid: int) -> int:
        total = 0
        for p in cls._find_descendant_pids(pid):
            try:
                total += len(os.listdir(f"/proc/{p}/fd"))
            except Exception:
                pass
        return total


def deep_set_path(obj: Dict[str, Any], dotted_key: str, value: Any) -> None:
    """Set a nested key (e.g. 'a.b.c') in a dict, creating intermediate dicts."""
    parts = dotted_key.split(".")
    cur = obj
    for part in parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = copy.deepcopy(value)


def deep_delete_path(obj: Dict[str, Any], dotted_key: str) -> bool:
    """Delete a nested key if present."""
    parts = dotted_key.split(".")
    cur = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]
        return True
    return False


def read_tail_text(path: Optional[Path], max_bytes: int = 16384) -> str:
    if path is None or not path.exists():
        return ""
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            data = fh.read()
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""


def read_file_text(path: Optional[Path], max_bytes: int = 2_000_000) -> str:
    if path is None or not path.exists():
        return ""
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > max_bytes:
                # Read head + tail so we never miss startup or recent signals
                head = fh.read(max_bytes // 2)
                fh.seek(size - max_bytes // 2)
                tail = fh.read()
                data = head + b"\n...[TRUNCATED]...\n" + tail
            else:
                data = fh.read()
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""


def extract_matching_lines(text: str, keywords: Iterable[str], max_lines: int = 40) -> str:
    """Extract verbatim log lines matching any keyword so critical runtime signals are never lost."""
    kws = [k for k in keywords if k]
    if not kws or not text:
        return ""
    hits: List[str] = []
    for line in text.splitlines():
        if any(k in line for k in kws):
            hits.append(line[:500])
            if len(hits) >= max_lines:
                break
    return "\n".join(hits)


def build_log_excerpt(
    full_text: str,
    keywords: Iterable[str],
    tail_bytes: int = 8192,
    max_matches: int = 40,
) -> str:
    """Combine tail of raw log with verbatim keyword-matched lines so runtime evidence is never lost."""
    if not full_text:
        return ""
    tail = full_text[-tail_bytes:]
    matched = extract_matching_lines(full_text, keywords, max_lines=max_matches)
    if matched:
        return f"{tail}\n\n=== VERBATIM KEY RUNTIME LOG LINES ===\n{matched}"
    return tail


def load_ini_preserving_case(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str  # preserve exact key case
    cp.read(str(path))
    return cp


def write_ini_clean(cp: configparser.ConfigParser, path: Path) -> None:
    with open(path, "w") as fh:
        cp.write(fh, space_around_delimiters=False)


def set_ini_key_safe(cfg_path: Path, section: str, key: str, value: Any) -> None:
    """Line-preserving INI setter safe for indented FISCO config.ini / config.genesis."""
    import re as _re

    sval = str(value).lower() if isinstance(value, bool) else str(value)
    lines = cfg_path.read_text(errors="replace").splitlines(True)
    out: List[str] = []
    in_sec = False
    replaced = False
    sec_hdr = f"[{section}]"
    key_re = _re.compile(rf"^\s*;?\s*{_re.escape(key)}\s*=")
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_sec and not replaced:
                out.append(f"    {key}={sval}\n")
                replaced = True
            in_sec = stripped == sec_hdr
            out.append(line)
        elif in_sec and not replaced and key_re.match(line):
            out.append(f"    {key}={sval}\n")
            replaced = True
        else:
            out.append(line)
    if in_sec and not replaced:
        out.append(f"    {key}={sval}\n")
        replaced = True
    if not replaced:
        out.append(f"\n{sec_hdr}\n    {key}={sval}\n")
    cfg_path.write_text("".join(out))


def get_ini_key_safe(cfg_path: Path, section: str, key: str) -> Optional[str]:
    """Line-based INI getter safe for indented keys."""
    import re as _re

    sec_hdr = f"[{section}]"
    in_sec = False
    key_re = _re.compile(rf"^\s*{_re.escape(key)}\s*=\s*(.*)$")
    for line in cfg_path.read_text(errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_sec = stripped == sec_hdr
        elif in_sec and not stripped.startswith(";"):
            m = key_re.match(line)
            if m:
                return m.group(1).strip()
    return None


def make_temp_workdir(prefix: str = "bcfuzz_") -> Path:
    base = Path("/tmp/bcfuzzer_runs")
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))


def safe_rmtree(path: Path) -> None:
    try:
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
    except Exception:
        pass
