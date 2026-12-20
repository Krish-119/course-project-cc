"""Offline unit tests for scripts/startup/course.py console status and forward ownership."""

from __future__ import annotations

import json
from types import SimpleNamespace
import urllib.error

import psutil
import pytest

from scripts.startup import course


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeProc:
    def __init__(
        self,
        pid: int,
        name: str,
        cmdline: list[str],
        env: dict[str, str] | None = None,
    ) -> None:
        self.pid = pid
        self._name = name
        self._cmdline = cmdline
        self._env = env or {}
        self.terminated = False

    def name(self) -> str:
        return self._name

    def cmdline(self) -> list[str]:
        return list(self._cmdline)

    def environ(self) -> dict[str, str]:
        return dict(self._env)

    def terminate(self) -> None:
        self.terminated = True


class _BusySocket:
    def __enter__(self) -> "_BusySocket":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def bind(self, addr: tuple[str, int]) -> None:
        raise OSError(10048, f"Address already in use: {addr}")


def _setup_course_state(monkeypatch: pytest.MonkeyPatch, tmp_path) -> tuple[object, object]:
    state = tmp_path / "state"
    state.mkdir()
    config = state / "kubeconfig"
    config.write_text("kubeconfig-data", encoding="utf-8")
    (state / "uid").write_text("cluster-uid-1", encoding="utf-8")
    nodes = {
        f"{course.NAME}-control-plane": "cid-1",
        f"{course.NAME}-worker": "cid-2",
    }
    (state / "nodes.json").write_text(json.dumps(nodes), encoding="utf-8")

    monkeypatch.setattr(course, "STATE", state)
    monkeypatch.setattr(course, "CONFIG", config)
    monkeypatch.setattr(course, "ENV", {"KUBECONFIG": str(config)})
    monkeypatch.setattr(course.shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    monkeypatch.setattr(course.subprocess, "call", lambda *a, **kw: 0)

    def fake_run(*args: str, data=None, capture: bool = False):
        if args[:2] == ("docker", "ps"):
            return "\n".join(
                json.dumps({"Names": name, "ID": cid, "State": "running"})
                for name, cid in nodes.items()
            )
        if args[:4] == ("kubectl", "get", "namespace", "kube-system"):
            return "cluster-uid-1"
        return ""

    monkeypatch.setattr(course, "run", fake_run)
    return state, config


def _course_cmdline(config) -> list[str]:
    return [
        "kubectl",
        "--kubeconfig",
        str(config),
        "port-forward",
        "-n",
        "aiops-platform",
        "svc/operations-console",
        f"{course.PORT}:80",
    ]


def test_status_distinguishes_http_readiness_from_no_owned_pid(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, config = _setup_course_state(monkeypatch, tmp_path)
    unowned = _FakeProc(4321, "kubectl.exe", _course_cmdline(config))

    monkeypatch.setattr(
        course.psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(
                laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                status=psutil.CONN_LISTEN,
                pid=unowned.pid,
            )
        ],
    )
    monkeypatch.setattr(course.psutil, "Process", lambda pid: unowned)
    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(200, b'{"status":"ready","database":"ops_db"}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "status"])

    course.main()
    out = capsys.readouterr().out
    assert "Console owned process False" in out
    assert "Console HTTP ready True" in out
    assert "Console same target True" in out
    assert not unowned.terminated


def test_status_reports_unverified_target_for_non_course_http(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_course_state(monkeypatch, tmp_path)
    other = _FakeProc(5555, "python.exe", ["python", "-m", "http.server", str(course.PORT)])

    monkeypatch.setattr(
        course.psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(
                laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                status=psutil.CONN_LISTEN,
                pid=other.pid,
            )
        ],
    )
    monkeypatch.setattr(course.psutil, "Process", lambda pid: other)
    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(200, b'{"ok":true}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "status"])

    course.main()
    out = capsys.readouterr().out
    assert "Console owned process False" in out
    assert "Console HTTP ready True" in out
    assert "Console same target False" in out


def test_status_reports_owned_process_when_http_not_ready(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, config = _setup_course_state(monkeypatch, tmp_path)
    owned = _FakeProc(2222, "kubectl", _course_cmdline(config))
    (state / "forward.pid").write_text(str(owned.pid), encoding="utf-8")

    monkeypatch.setattr(course.psutil, "pid_exists", lambda pid: pid == owned.pid)
    monkeypatch.setattr(course.psutil, "Process", lambda pid: owned)

    def raise_conn_refused(url, timeout=2):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(course.urllib.request, "urlopen", raise_conn_refused)
    monkeypatch.setattr("sys.argv", ["course.py", "status"])

    course.main()
    out = capsys.readouterr().out
    assert "Console owned process True" in out
    assert "Console HTTP ready False" in out
    assert "Console same target True" in out


@pytest.mark.parametrize("net_conns_unavailable", [False, True])
def test_repeated_start_allowed_for_proven_unowned_same_course_target(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
    net_conns_unavailable: bool,
) -> None:
    state, config = _setup_course_state(monkeypatch, tmp_path)
    unowned = _FakeProc(7777, "kubectl.exe", _course_cmdline(config))
    popen_calls = []

    monkeypatch.setattr(course, "build", lambda: {})
    monkeypatch.setattr(course, "deploy", lambda versions: None)
    monkeypatch.setattr(course.socket, "socket", lambda: _BusySocket())
    monkeypatch.setattr(course.subprocess, "Popen", lambda *a, **kw: popen_calls.append(a))

    if net_conns_unavailable:
        def fail_net_conns(kind="inet"):
            raise RuntimeError("GetExtendedTcpTable failed")

        monkeypatch.setattr(course.psutil, "net_connections", fail_net_conns)
        monkeypatch.setattr(course.psutil, "process_iter", lambda: [unowned])
    else:
        monkeypatch.setattr(
            course.psutil,
            "net_connections",
            lambda kind="inet": [
                SimpleNamespace(
                    laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                    status=psutil.CONN_LISTEN,
                    pid=unowned.pid,
                )
            ],
        )
        monkeypatch.setattr(course.psutil, "Process", lambda pid: unowned)

    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(200, b'{"status":"ready","database":"ops_db"}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "start"])

    course.main()
    out = capsys.readouterr().out
    assert f"Console http://127.0.0.1:{course.PORT}" in out
    assert popen_calls == []
    assert not (state / "forward.pid").exists()
    assert not unowned.terminated


def test_start_refuses_other_cluster_kubectl_conflict(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    _setup_course_state(monkeypatch, tmp_path)
    other_kubeconfig = tmp_path / "other-kubeconfig"
    other_proc = _FakeProc(8888, "kubectl.exe", _course_cmdline(other_kubeconfig))

    monkeypatch.setattr(course.socket, "socket", lambda: _BusySocket())
    monkeypatch.setattr(
        course.psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(
                laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                status=psutil.CONN_LISTEN,
                pid=other_proc.pid,
            )
        ],
    )
    monkeypatch.setattr(course.psutil, "Process", lambda pid: other_proc)
    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(200, b'{"status":"ready","database":"ops_db"}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "start"])

    with pytest.raises(SystemExit):
        course.main()
    assert not other_proc.terminated


def test_start_refuses_unrelated_listener_even_with_course_http_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    _setup_course_state(monkeypatch, tmp_path)
    spoof = _FakeProc(9991, "python.exe", ["python", "mock_server.py"])

    monkeypatch.setattr(course.socket, "socket", lambda: _BusySocket())
    monkeypatch.setattr(
        course.psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(
                laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                status=psutil.CONN_LISTEN,
                pid=spoof.pid,
            )
        ],
    )
    monkeypatch.setattr(course.psutil, "Process", lambda pid: spoof)
    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(200, b'{"status":"ready","database":"ops_db"}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "start"])

    with pytest.raises(SystemExit):
        course.main()
    assert not spoof.terminated


def test_start_refuses_unowned_course_kubectl_when_http_not_ready(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    _, config = _setup_course_state(monkeypatch, tmp_path)
    stale_forward = _FakeProc(6666, "kubectl.exe", _course_cmdline(config))

    monkeypatch.setattr(course.socket, "socket", lambda: _BusySocket())
    monkeypatch.setattr(
        course.psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(
                laddr=SimpleNamespace(ip="127.0.0.1", port=course.PORT),
                status=psutil.CONN_LISTEN,
                pid=stale_forward.pid,
            )
        ],
    )
    monkeypatch.setattr(course.psutil, "Process", lambda pid: stale_forward)
    monkeypatch.setattr(
        course.urllib.request,
        "urlopen",
        lambda url, timeout=2: _FakeResponse(503, b'{"error":"unavailable"}'),
    )
    monkeypatch.setattr("sys.argv", ["course.py", "start"])

    with pytest.raises(SystemExit):
        course.main()
    assert not stale_forward.terminated


def test_start_refuses_port_conflict_when_cluster_absent(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    state = tmp_path / "absent-state"
    state.mkdir()
    config = state / "kubeconfig"
    monkeypatch.setattr(course, "STATE", state)
    monkeypatch.setattr(course, "CONFIG", config)
    monkeypatch.setattr(course, "ENV", {"KUBECONFIG": str(config)})
    monkeypatch.setattr(course.shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    monkeypatch.setattr(course.subprocess, "call", lambda *a, **kw: 0)
    monkeypatch.setattr(course, "run", lambda *a, **kw: "")
    monkeypatch.setattr(course.socket, "socket", lambda: _BusySocket())
    monkeypatch.setattr("sys.argv", ["course.py", "start"])

    with pytest.raises(SystemExit):
        course.main()


def test_stop_never_terminates_unowned_process_and_terminates_owned(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    state, config = _setup_course_state(monkeypatch, tmp_path)
    unowned = _FakeProc(3333, "kubectl.exe", _course_cmdline(config))
    monkeypatch.setattr(course.psutil, "process_iter", lambda: [unowned])
    monkeypatch.setattr("sys.argv", ["course.py", "stop"])

    course.main()
    assert not unowned.terminated

    (state / "forward.pid").write_text("not-a-pid", encoding="utf-8")
    assert course.forward() is None

    owned = _FakeProc(4444, "kubectl.exe", _course_cmdline(config))
    (state / "forward.pid").write_text(str(owned.pid), encoding="utf-8")
    monkeypatch.setattr(course.psutil, "pid_exists", lambda pid: pid == owned.pid)
    monkeypatch.setattr(course.psutil, "Process", lambda pid: owned)

    course.main()
    assert owned.terminated
    assert not (state / "forward.pid").exists()


def test_forward_accepts_env_kubeconfig_and_equals_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    state, config = _setup_course_state(monkeypatch, tmp_path)
    proc = _FakeProc(
        1111,
        "kubectl",
        [
            "kubectl",
            "port-forward",
            "--namespace=aiops-platform",
            "svc/operations-console",
            f"127.0.0.1:{course.PORT}:80",
        ],
        env={"KUBECONFIG": str(config)},
    )
    (state / "forward.pid").write_text(f"{proc.pid}\n", encoding="utf-8")
    monkeypatch.setattr(course.psutil, "pid_exists", lambda pid: pid == proc.pid)
    monkeypatch.setattr(course.psutil, "Process", lambda pid: proc)

    assert course.forward() is proc
