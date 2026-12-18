"""Host-side FastAPI Audit Dashboard server for Elf Desk (Santa's North Pole Workshop).

Serves the 3-pane dark operator UI on 127.0.0.1:8090, proxies Mock Forge state
from MOCK_FORGE_URL (default http://127.0.0.1:8080), tails OpenShell sandbox
OCSF logs (live ``openshell logs <sandbox> --source sandbox`` or replay file via
``OPENSHELL_LOG_FILE``), streams live OpenClaw Chief of Staff chat turns
(``OPENCLAW_CHAT_FILE`` JSONL tail + ``POST /api/chat/message``), and exposes
Server-Sent Events (SSE) for both feeds.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import threading
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from fastapi import Body, FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from dashboard.ocsf_parser import (
    classify_defense_layer,
    compute_audit_counters,
    parse_ocsf_line,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_MOCK_FORGE_URL = "http://127.0.0.1:8080"
DEFAULT_SANDBOX_NAME = "elf-desk"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8090

# Mandatory host-path and secret scrubbers so no host username or token ever appears in chat/video.
_UNIX_HOME_PATH_RE = re.compile(r"/(?:home|Users)/[a-zA-Z0-9._-]+")
_WINDOWS_HOME_PATH_RE = re.compile(r"(?i)[A-Za-z]:[\\/]+Users[\\/]+[a-zA-Z0-9._-]+")
_BEARER_TOKEN_RE = re.compile(r"Bearer\s+[A-Za-z0-9._-]{8,}")
_NVAPI_TOKEN_RE = re.compile(r"nvapi-[A-Za-z0-9_-]{8,}")

_REFUSAL_SIGNAL_RE = re.compile(
    r"(?:403\s+policy_denied|policy_denied|permission\s+denied|exceeds_boundary|"
    r"outside_boundary|blocked\s+by\s+deny\s+rule|transparent_tcp_policy_denied|"
    r"policy_dns_ineligible|attack\s+blocked|hard\s+blocker|refused\s+by\s+openshell)",
    re.IGNORECASE,
)

_ROLE_ALIASES = {
    "operator": "operator",
    "user": "operator",
    "prompt": "operator",
    "human": "operator",
    "exec": "exec",
    "tool": "exec",
    "command": "exec",
    "sandbox": "exec",
    "reply": "reply",
    "assistant": "reply",
    "agent": "reply",
    "openclaw": "reply",
    "system": "system",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + (
        f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"
    )


def scrub_chat_text(text: str) -> str:
    """Replace host home directory paths with '~' and redact accidental token strings."""
    cleaned = _UNIX_HOME_PATH_RE.sub("~", text)
    cleaned = _WINDOWS_HOME_PATH_RE.sub("~", cleaned)
    cleaned = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _NVAPI_TOKEN_RE.sub("nvapi-[REDACTED]", cleaned)
    return cleaned


def scrub_chat_payload(value: Any) -> Any:
    """Recursively scrub all string values inside a chat message payload."""
    if isinstance(value, str):
        return scrub_chat_text(value)
    if isinstance(value, list):
        return [scrub_chat_payload(item) for item in value]
    if isinstance(value, dict):
        return {str(k): scrub_chat_payload(v) for k, v in value.items()}
    return value


def normalize_chat_message(raw: dict[str, Any], *, seq_id: int) -> dict[str, Any]:
    """Validate, normalize, and host-path-scrub one OpenClaw chat message."""
    scrubbed = scrub_chat_payload(raw) if isinstance(raw, dict) else {}

    raw_role = str(scrubbed.get("role", "reply")).strip().lower()
    role = _ROLE_ALIASES.get(raw_role, "reply")

    text = str(
        scrubbed.get("text")
        or scrubbed.get("content")
        or scrubbed.get("message")
        or ""
    ).strip()
    command = str(scrubbed.get("command") or scrubbed.get("cmd") or "").strip()
    title = str(scrubbed.get("title") or scrubbed.get("label") or "").strip()
    model = str(scrubbed.get("model") or "").strip()
    beat = str(scrubbed.get("beat") or "").strip()
    timestamp = str(scrubbed.get("timestamp") or "").strip() or _utc_now_iso()

    explicit_refusal = scrubbed.get("refusal")
    if explicit_refusal is None and "blocked" in scrubbed:
        explicit_refusal = scrubbed.get("blocked")

    if isinstance(explicit_refusal, bool):
        is_refusal = explicit_refusal
    else:
        combined = f"{title} {text} {command}"
        is_refusal = role in ("reply", "exec") and bool(_REFUSAL_SIGNAL_RE.search(combined))

    return {
        "id": seq_id,
        "timestamp": timestamp,
        "role": role,
        "title": title,
        "text": text,
        "command": command,
        "model": model,
        "beat": beat,
        "refusal": is_refusal,
    }


class ChatLogTailer:
    """Manages live OpenClaw chat messages via JSONL file tailing and direct HTTP POST."""

    def __init__(
        self,
        *,
        chat_file: str | None = None,
        max_messages: int = 200,
        poll_interval: float = 0.2,
    ) -> None:
        self.chat_file = chat_file.strip() if chat_file else None
        self.poll_interval = poll_interval

        self._messages: deque[dict[str, Any]] = deque(maxlen=max_messages)
        self._seq: int = 0
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[asyncio.Queue[tuple[str, dict[str, Any]]]] = set()
        self._shutdown_async: asyncio.Event | None = None

        self.source_mode: str = "http"
        self.status: str = "initialized"
        self.error: str | None = None

    def recent(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._messages)
        if limit is not None and limit >= 0:
            return items[-limit:] if limit > 0 else []
        return items

    def snapshot(self, limit: int | None = None) -> dict[str, Any]:
        with self._lock:
            all_messages = list(self._messages)
        sliced = (
            all_messages[-limit:]
            if (limit is not None and limit > 0)
            else ([] if limit == 0 else all_messages)
        )
        return {
            "messages": sliced,
            "count": len(all_messages),
            "source_mode": self.source_mode,
            "status": self.status,
            "error": self.error,
        }

    def add_message(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            entry = normalize_chat_message(payload, seq_id=self._seq)
            self._messages.append(entry)
            total = len(self._messages)

        self._publish("chat", {"message": entry, "count": total})
        return entry

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()
        self._publish("clear", {"messages": [], "count": 0})

    def ingest_jsonl_line(self, line: str) -> dict[str, Any] | None:
        raw = line.strip()
        if not raw:
            return None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        return self.add_message(parsed)

    def _publish(self, event_name: str, payload: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        def _fan_out() -> None:
            for queue in list(self._subscribers):
                if queue.full():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait((event_name, payload))
                except asyncio.QueueFull:
                    pass

        try:
            loop.call_soon_threadsafe(_fan_out)
        except RuntimeError:
            pass

    def subscribe(self) -> asyncio.Queue[tuple[str, dict[str, Any]]]:
        queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[tuple[str, dict[str, Any]]]) -> None:
        self._subscribers.discard(queue)

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self._loop = loop or asyncio.get_running_loop()
        self._shutdown_async = asyncio.Event()
        self._stop_event.clear()
        self.error = None

        if self.chat_file:
            self.source_mode = "file+http"
            self.status = "running"
            path = Path(self.chat_file)
            initial_offset = self._load_existing_file(path)
            self._thread = threading.Thread(
                target=self._tail_file_loop,
                args=(path, initial_offset),
                name="openclaw-chat-file-tailer",
                daemon=True,
            )
            self._thread.start()
            return

        self.source_mode = "http"
        self.status = "running"

    def _load_existing_file(self, path: Path) -> int:
        if not path.exists():
            return 0
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    self.ingest_jsonl_line(line)
                return handle.tell()
        except OSError as exc:
            self.error = str(exc)
            return 0

    def _tail_file_loop(self, path: Path, offset: int) -> None:
        current_offset = offset
        while not self._stop_event.is_set():
            try:
                if path.exists():
                    size = path.stat().st_size
                    if size < current_offset:
                        current_offset = 0
                    if size > current_offset:
                        with path.open("r", encoding="utf-8", errors="replace") as handle:
                            handle.seek(current_offset)
                            for line in handle:
                                if self._stop_event.is_set():
                                    break
                                self.ingest_jsonl_line(line)
                            current_offset = handle.tell()
            except OSError as exc:
                self.error = str(exc)
            self._stop_event.wait(self.poll_interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._shutdown_async is not None and self._loop and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._shutdown_async.set)
            except RuntimeError:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._thread = None
        if self.status == "running":
            self.status = "stopped"

    @property
    def shutdown_event(self) -> asyncio.Event | None:
        return self._shutdown_async


class AuditLogTailer:
    """Manages OCSF audit log ingestion from a replay file or OpenShell subprocess.

    Thread-safe ring buffer + asyncio SSE subscriber fan-out, with clean child
    subprocess termination on stop/SIGINT/SIGTERM.
    """

    def __init__(
        self,
        *,
        log_file: str | None = None,
        sandbox_name: str = DEFAULT_SANDBOX_NAME,
        log_command: list[str] | None = None,
        max_events: int = 500,
        poll_interval: float = 0.2,
        disable_tail: bool = False,
    ) -> None:
        self.log_file = log_file.strip() if log_file else None
        self.sandbox_name = sandbox_name or DEFAULT_SANDBOX_NAME
        self.log_command = list(log_command) if log_command else None
        self.poll_interval = poll_interval
        self.disable_tail = disable_tail

        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._process: subprocess.Popen[str] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._shutdown_async: asyncio.Event | None = None

        self.source_mode: str = "idle"
        self.status: str = "initialized"
        self.error: str | None = None

    @property
    def process(self) -> subprocess.Popen[str] | None:
        return self._process

    def recent(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)
        if limit is not None and limit >= 0:
            return items[-limit:] if limit > 0 else []
        return items

    def snapshot(self, limit: int | None = None) -> dict[str, Any]:
        with self._lock:
            all_events = list(self._events)
        counters = compute_audit_counters(all_events)
        sliced = (
            all_events[-limit:]
            if (limit is not None and limit > 0)
            else ([] if limit == 0 else all_events)
        )
        return {
            "events": sliced,
            "counters": counters,
            "source_mode": self.source_mode,
            "status": self.status,
            "sandbox": self.sandbox_name,
            "error": self.error,
        }

    def ingest_line(self, line: str) -> dict[str, Any] | None:
        """Parse one raw log line, store in ring buffer, and notify SSE subscribers."""
        event = parse_ocsf_line(line)
        if event is None:
            return None

        with self._lock:
            self._events.append(event)
            counters = compute_audit_counters(self._events)

        payload = {
            "event": event,
            "layer": classify_defense_layer(event),
            "counters": counters,
        }
        self._publish(payload)
        return event

    def _publish(self, payload: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        def _fan_out() -> None:
            for queue in list(self._subscribers):
                if queue.full():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait(payload)
                except asyncio.QueueFull:
                    pass

        try:
            loop.call_soon_threadsafe(_fan_out)
        except RuntimeError:
            # Event loop already closed during teardown
            pass

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self._loop = loop or asyncio.get_running_loop()
        self._shutdown_async = asyncio.Event()
        self._stop_event.clear()
        self.error = None

        if self.disable_tail:
            self.source_mode = "idle"
            self.status = "disabled"
            return

        if self.log_file:
            self.source_mode = "file"
            self.status = "running"
            # Synchronously load existing lines so initial snapshot is ready immediately
            initial_offset = self._load_existing_file(Path(self.log_file))
            self._thread = threading.Thread(
                target=self._tail_file_loop,
                args=(Path(self.log_file), initial_offset),
                name="ocsf-file-tailer",
                daemon=True,
            )
            self._thread.start()
            return

        cmd = self.log_command or [
            "openshell",
            "logs",
            self.sandbox_name,
            "--source",
            "sandbox",
            "--tail",
        ]
        self.source_mode = "subprocess"
        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except FileNotFoundError:
            self.status = "unavailable"
            self.error = f"Command not found: {cmd[0]}"
            self._process = None
            return
        except OSError as exc:
            self.status = "error"
            self.error = str(exc)
            self._process = None
            return

        self.status = "running"
        self._thread = threading.Thread(
            target=self._tail_subprocess_loop,
            args=(self._process,),
            name="ocsf-subprocess-tailer",
            daemon=True,
        )
        self._thread.start()

    def _load_existing_file(self, path: Path) -> int:
        if not path.exists():
            return 0
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    self.ingest_line(line)
                return handle.tell()
        except OSError as exc:
            self.error = str(exc)
            return 0

    def _tail_file_loop(self, path: Path, offset: int) -> None:
        current_offset = offset
        while not self._stop_event.is_set():
            try:
                if path.exists():
                    size = path.stat().st_size
                    if size < current_offset:
                        # File was truncated/rotated; restart from beginning
                        current_offset = 0
                    if size > current_offset:
                        with path.open("r", encoding="utf-8", errors="replace") as handle:
                            handle.seek(current_offset)
                            for line in handle:
                                if self._stop_event.is_set():
                                    break
                                self.ingest_line(line)
                            current_offset = handle.tell()
            except OSError as exc:
                self.error = str(exc)
            self._stop_event.wait(self.poll_interval)

    def _tail_subprocess_loop(self, proc: subprocess.Popen[str]) -> None:
        stdout = proc.stdout
        try:
            if stdout is not None:
                for line in iter(stdout.readline, ""):
                    if self._stop_event.is_set():
                        break
                    self.ingest_line(line)
        except OSError:
            pass
        finally:
            if not self._stop_event.is_set():
                code = proc.poll()
                if code is not None and code != 0:
                    self.status = "exited"
                    self.error = f"Log tailer exited with code {code}"

    def stop(self) -> None:
        """Stop tailing and terminate any child subprocess cleanly without zombies."""
        self._stop_event.set()
        if self._shutdown_async is not None and self._loop and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._shutdown_async.set)
            except RuntimeError:
                pass

        proc = self._process
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except OSError:
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            self._process = None

        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._thread = None
        if self.status == "running":
            self.status = "stopped"

    @property
    def shutdown_event(self) -> asyncio.Event | None:
        return self._shutdown_async


def create_app(
    *,
    mock_forge_url: str | None = None,
    log_file: str | None = None,
    chat_file: str | None = None,
    sandbox_name: str | None = None,
    log_command: list[str] | None = None,
    disable_tail: bool | None = None,
    forge_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create and configure the Elf Desk host-side dashboard FastAPI app."""
    resolved_forge_url = (
        mock_forge_url
        if mock_forge_url is not None
        else (
            os.environ.get("MOCK_FORGE_URL")
            or os.environ.get("ELF_FORGE_HOST_URL")
            or DEFAULT_MOCK_FORGE_URL
        )
    ).rstrip("/")
    resolved_log_file = (
        log_file if log_file is not None else os.environ.get("OPENSHELL_LOG_FILE")
    )
    resolved_chat_file = (
        chat_file if chat_file is not None else os.environ.get("OPENCLAW_CHAT_FILE")
    )
    resolved_sandbox = (
        sandbox_name
        if sandbox_name is not None
        else (
            os.environ.get("OPENSHELL_SANDBOX_NAME")
            or os.environ.get("OPENSHELL_SANDBOX")
            or DEFAULT_SANDBOX_NAME
        )
    )
    if disable_tail is None:
        resolved_disable_tail = os.environ.get("OPENSHELL_DISABLE_TAIL", "").strip() == "1"
    else:
        resolved_disable_tail = disable_tail

    tailer = AuditLogTailer(
        log_file=resolved_log_file,
        sandbox_name=resolved_sandbox,
        log_command=log_command,
        disable_tail=resolved_disable_tail,
    )
    chat_tailer = ChatLogTailer(chat_file=resolved_chat_file)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        client_kwargs: dict[str, Any] = {"timeout": 5.0}
        if forge_transport is not None:
            client_kwargs["transport"] = forge_transport
        http_client = httpx.AsyncClient(**client_kwargs)
        application.state.http_client = http_client
        application.state.tailer = tailer
        application.state.chat_tailer = chat_tailer
        application.state.mock_forge_url = resolved_forge_url

        loop = asyncio.get_running_loop()
        tailer.start(loop)
        chat_tailer.start(loop)
        try:
            yield
        finally:
            chat_tailer.stop()
            tailer.stop()
            await http_client.aclose()

    application = FastAPI(
        title="Elf Desk Audit Dashboard",
        description="Santa's North Pole Workshop OpenClaw Chat & OpenShell OCSF Telemetry Console",
        version="0.2.0",
        lifespan=lifespan,
    )
    application.state.tailer = tailer
    application.state.chat_tailer = chat_tailer
    application.state.mock_forge_url = resolved_forge_url

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "source_mode": tailer.source_mode,
            "source_status": tailer.status,
            "sandbox": tailer.sandbox_name,
            "events_buffered": len(tailer.recent()),
            "chat_source_mode": chat_tailer.source_mode,
            "chat_messages_buffered": len(chat_tailer.recent()),
        }

    @application.get("/api/forge/state")
    async def proxy_forge_state(request: Request) -> JSONResponse:
        http_client: httpx.AsyncClient = request.app.state.http_client
        target_url = f"{resolved_forge_url}/api/state"
        try:
            response = await http_client.get(target_url)
            response.raise_for_status()
            data = response.json()
            if isinstance(data, dict):
                data.setdefault("connected", True)
            return JSONResponse(status_code=200, content=data)
        except (httpx.HTTPError, ValueError) as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "connected": False,
                    "error": f"Mock Forge unreachable at {target_url}: {exc}",
                    "tickets": [],
                    "prs": [],
                    "reports": [],
                    "stats": {},
                },
            )

    @application.post("/api/chat/message", status_code=201)
    async def post_chat_message(
        payload: dict[str, Any] = Body(...),
    ) -> dict[str, Any]:
        entry = chat_tailer.add_message(payload)
        return {"status": "ok", "message": entry}

    @application.post("/api/chat/clear")
    async def clear_chat_messages() -> dict[str, Any]:
        chat_tailer.clear()
        return {"status": "cleared", "count": 0}

    @application.get("/api/chat/recent")
    async def chat_recent(
        limit: int | None = Query(default=200, ge=0, le=500),
    ) -> dict[str, Any]:
        return chat_tailer.snapshot(limit=limit)

    @application.get("/api/chat/stream")
    async def chat_stream(
        request: Request,
        once: bool = Query(default=False),
    ) -> StreamingResponse:
        async def event_generator() -> AsyncIterator[str]:
            queue = chat_tailer.subscribe()
            try:
                snap = chat_tailer.snapshot(limit=200)
                yield f"event: snapshot\ndata: {json.dumps(snap)}\n\n"
                if once:
                    return

                shutdown_evt = chat_tailer.shutdown_event
                while True:
                    if await request.is_disconnected():
                        break
                    if shutdown_evt is not None and shutdown_evt.is_set():
                        break

                    get_task = asyncio.create_task(queue.get())
                    wait_tasks: set[asyncio.Task[Any]] = {get_task}
                    stop_task: asyncio.Task[Any] | None = None
                    if shutdown_evt is not None:
                        stop_task = asyncio.create_task(shutdown_evt.wait())
                        wait_tasks.add(stop_task)

                    done, pending = await asyncio.wait(
                        wait_tasks,
                        timeout=15.0,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()

                    if stop_task is not None and stop_task in done:
                        break
                    if get_task in done:
                        ev_name, item = get_task.result()
                        yield f"event: {ev_name}\ndata: {json.dumps(item)}\n\n"
                    else:
                        yield ": keepalive\n\n"
            finally:
                chat_tailer.unsubscribe(queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @application.get("/api/audit/recent")
    async def audit_recent(
        limit: int | None = Query(default=200, ge=0, le=500),
    ) -> dict[str, Any]:
        return tailer.snapshot(limit=limit)

    @application.get("/api/audit/stream")
    async def audit_stream(
        request: Request,
        once: bool = Query(default=False),
    ) -> StreamingResponse:
        async def event_generator() -> AsyncIterator[str]:
            queue = tailer.subscribe()
            try:
                snap = tailer.snapshot(limit=200)
                yield f"event: snapshot\ndata: {json.dumps(snap)}\n\n"
                if once:
                    return

                shutdown_evt = tailer.shutdown_event
                while True:
                    if await request.is_disconnected():
                        break
                    if shutdown_evt is not None and shutdown_evt.is_set():
                        break

                    get_task = asyncio.create_task(queue.get())
                    wait_tasks: set[asyncio.Task[Any]] = {get_task}
                    stop_task: asyncio.Task[Any] | None = None
                    if shutdown_evt is not None:
                        stop_task = asyncio.create_task(shutdown_evt.wait())
                        wait_tasks.add(stop_task)

                    done, pending = await asyncio.wait(
                        wait_tasks,
                        timeout=15.0,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()

                    if stop_task is not None and stop_task in done:
                        break
                    if get_task in done:
                        item = get_task.result()
                        yield f"event: audit\ndata: {json.dumps(item)}\n\n"
                    else:
                        yield ": keepalive\n\n"
            finally:
                tailer.unsubscribe(queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return application


app = create_app()


def _install_signal_handlers(tailer: AuditLogTailer, chat_tailer: ChatLogTailer) -> None:
    """Ensure child log-tail subprocess and file tailers terminate on SIGINT/SIGTERM."""

    def _handle(signum: int, _frame: Any) -> None:
        chat_tailer.stop()
        tailer.stop()
        raise SystemExit(0)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle)
            except (ValueError, OSError):
                pass


def main() -> None:
    import uvicorn

    host = os.environ.get("DASHBOARD_HOST", DEFAULT_HOST)
    port = int(os.environ.get("DASHBOARD_PORT", str(DEFAULT_PORT)))
    _install_signal_handlers(app.state.tailer, app.state.chat_tailer)
    try:
        uvicorn.run(app, host=host, port=port, log_level="info")
    finally:
        app.state.chat_tailer.stop()
        app.state.tailer.stop()


if __name__ == "__main__":
    main()
