"""Run the engine, its API and the console together, and stop them together."""

import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parent.parent
API_PORT = 8000
CONSOLE_PORT = 3000
CONSOLE_URL = f"http://localhost:{CONSOLE_PORT}/app"
_STARTUP_SECONDS = 60
_BUILD_INPUTS = ("src", "public", "scripts", "engine", "package-lock.json", "next.config.ts")
_BUILD_OUTPUT = "public/analyzer/generated"


class StartError(RuntimeError):
    """Raised when a part cannot start, or stops by itself."""


def build_is_current(root: Path = ROOT) -> bool:
    """Whether the console was built after the last change to the code it is made from."""

    build = root / ".next" / "BUILD_ID"
    if not build.is_file():
        return False
    built_at = build.stat().st_mtime
    generated = root / _BUILD_OUTPUT
    for name in _BUILD_INPUTS:
        path = root / name
        files = path.rglob("*") if path.is_dir() else [path]
        for file in files:
            if generated in file.parents or "__pycache__" in file.parts or not file.is_file():
                continue
            if file.stat().st_mtime > built_at:
                return False
    return True


def port_in_use(port: int) -> bool:
    try:
        with socket.create_connection(("localhost", port), timeout=0.5):
            return True
    except OSError:
        return False


def check_ports() -> None:
    for port, name in ((API_PORT, "API"), (CONSOLE_PORT, "console")):
        if port_in_use(port):
            raise StartError(f"Port {port}, which the {name} needs, is in use. SiberAI may already be running.")


def _prepare_console(root: Path) -> list[str]:
    """Return the command that runs the console, after building it when needed."""

    node = shutil.which("node")
    if node is None:
        raise StartError("Node.js was not found. Install it from https://nodejs.org, then start again.")
    next_command = root / "node_modules" / "next" / "dist" / "bin" / "next"
    if not next_command.is_file():
        raise StartError('The console is not installed yet. Run "npm install" once, then start again.')
    if not build_is_current(root):
        print("Preparing the console. This is needed once after each update, and can take a few minutes.", flush=True)
        for step in ([node, "scripts/prepare-analyzer.mjs"], [node, str(next_command), "build", "--webpack"]):
            result = subprocess.run(step, cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if result.returncode:
                raise StartError(f"The console could not be prepared:\n{(result.stderr or result.stdout).strip()[-2000:]}")
    return [node, str(next_command), "start", "--hostname", "localhost", "--port", str(CONSOLE_PORT)]


@contextmanager
def _api(database: Path) -> Iterator[Callable[[], bool]]:
    import uvicorn

    os.environ["SIBERAI_DATABASE"] = str(database)
    from engine.api.app import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=API_PORT, log_level="warning"))
    thread = threading.Thread(target=server.run, name="siberai-api", daemon=True)
    thread.start()
    try:
        _wait_until(lambda: server.started, thread.is_alive, "The API")
        yield thread.is_alive
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@contextmanager
def _console(command: list[str], root: Path) -> Iterator[Callable[[], bool]]:
    environment = os.environ | {"SIBERAI_API_URL": f"http://127.0.0.1:{API_PORT}"}
    process = subprocess.Popen(command, cwd=root, env=environment, stdout=subprocess.DEVNULL)

    def running() -> bool:
        return process.poll() is None

    try:
        _wait_until(_console_answers, running, "The console")
        yield running
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _console_answers() -> bool:
    try:
        with urlopen(CONSOLE_URL, timeout=10) as response:
            return response.status == 200
    except (URLError, OSError):
        return False


def _wait_until(ready: Callable[[], bool], running: Callable[[], bool], name: str) -> None:
    deadline = time.monotonic() + _STARTUP_SECONDS
    while not ready():
        if not running():
            raise StartError(f"{name} stopped while it was starting.")
        if time.monotonic() > deadline:
            raise StartError(f"{name} did not start in {_STARTUP_SECONDS} seconds.")
        time.sleep(0.2)


def run_all(database: Path, work: Callable[[Callable[[], None]], object], *, root: Path = ROOT) -> None:
    """Start the API and the console, then run `work` until it returns or the user stops it.

    `work` receives a function to call regularly. It raises StartError when another part has stopped.
    """

    check_ports()
    # Closing the terminal should stop every part too, not only Ctrl+C.
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), signal.default_int_handler)
    command = _prepare_console(root)
    with _api(database.resolve()) as api_running, _console(command, root) as console_running:

        def check() -> None:
            if not api_running():
                raise StartError("The API stopped.")
            if not console_running():
                raise StartError("The console stopped.")

        print(f"SiberAI is running. Open {CONSOLE_URL} on this computer.", flush=True)
        work(check)


def wait_for_stop(check: Callable[[], None]) -> None:
    """Keep the other parts running until Ctrl+C."""

    print("Press Ctrl+C to stop.", flush=True)
    while True:
        check()
        time.sleep(1)
