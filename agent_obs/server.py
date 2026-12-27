"""Localhost-only stdlib HTTP server for the Agent Observability dashboard."""

from __future__ import annotations

import argparse
from datetime import date, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .insights import build_dashboard_overview, get_run_detail, list_runs
from .prices import default_prices_path, load_prices, save_prices
from .store import connect_sqlite, init_schema

_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_STATIC_DIR = Path(__file__).resolve().parent / "static"


def _is_valid_local_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    try:
        hostname = urlparse(f"//{host_header.strip()}").hostname
    except ValueError:
        return False
    return bool(hostname and hostname.lower() in _ALLOWED_HOSTS)


def _validate_iso_param(raw: str, name: str) -> str:
    txt = raw.strip()
    chk = txt[:-1] + "+00:00" if txt.endswith("Z") else txt
    try:
        if len(chk) == 10:
            date.fromisoformat(chk)
        else:
            datetime.fromisoformat(chk)
    except ValueError as exc:
        raise ValueError(f"invalid {name}: expected YYYY-MM-DD or ISO-8601") from exc
    return txt


def _parse_run_filters(qs: dict[str, list[str]]) -> dict[str, Any]:
    include_dev = qs.get("include_dev", ["0"])[0] in {"1", "true", "yes"}
    seed_raw = qs.get("seed", [""])[0].strip()
    seed = None
    if seed_raw:
        try:
            seed = int(seed_raw)
        except ValueError as exc:
            raise ValueError("invalid seed: expected integer") from exc
    df_raw = qs.get("date_from", [""])[0].strip()
    dt_raw = qs.get("date_to", [""])[0].strip()
    return {
        "include_dev": include_dev,
        "source": qs.get("source", [""])[0] or None,
        "status": qs.get("status", [""])[0] or None,
        "model": qs.get("model", [""])[0] or None,
        "date_from": _validate_iso_param(df_raw, "date_from") if df_raw else None,
        "date_to": _validate_iso_param(dt_raw, "date_to") if dt_raw else None,
        "condition": qs.get("condition", [""])[0] or None,
        "task_id": qs.get("task_id", [""])[0] or None,
        "seed": seed,
    }


def _is_valid_origin(origin_header: str | None) -> bool:
    if not origin_header:
        return True
    try:
        hostname = urlparse(origin_header.strip()).hostname
    except ValueError:
        return False
    return bool(hostname and hostname.lower() in _ALLOWED_HOSTS)


class DashboardServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to 127.0.0.1 serving API + local static dashboard."""

    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], *, db_path: Path | str, prices_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path)
        self.prices_path = Path(prices_path) if prices_path is not None else default_prices_path(self.db_path)
        conn = connect_sqlite(self.db_path)
        try:
            init_schema(conn)
        finally:
            conn.close()
        load_prices(self.prices_path, create_if_missing=True)
        super().__init__(server_address, DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def log_message(self, format: str, *args: object) -> None:  # quiet stdout/stderr during tests/runs
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        self._send_bytes(status, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _guard_host(self) -> bool:
        if not _is_valid_local_host(self.headers.get("Host")):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden Host header (localhost only)"})
            return False
        return True

    def _open_ro(self):
        return connect_sqlite(self.server.db_path, read_only=True)

    def do_GET(self) -> None:
        if not self._guard_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            fp = _STATIC_DIR / "index.html"
            if not fp.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "index.html not found"})
                return
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", fp.read_bytes())
            return

        if path == "/static/chart.umd.min.js":
            fp = _STATIC_DIR / "chart.umd.min.js"
            if not fp.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "chart.umd.min.js not found"})
                return
            self._send_bytes(HTTPStatus.OK, "application/javascript; charset=utf-8", fp.read_bytes())
            return

        if path == "/api/prices":
            try:
                self._send_json(HTTPStatus.OK, load_prices(self.server.prices_path))
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if path == "/api/overview":
            try:
                filters = _parse_run_filters(qs)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            conn = self._open_ro()
            try:
                ptable = load_prices(self.server.prices_path)
                data = build_dashboard_overview(conn, price_table=ptable, **filters)
                data["prices_note"] = ptable["note"]
                self._send_json(HTTPStatus.OK, data)
            finally:
                conn.close()
            return

        if path == "/api/runs":
            try:
                filters = _parse_run_filters(qs)
                limit = int(qs.get("limit", ["200"])[0])
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            conn = self._open_ro()
            try:
                ptable = load_prices(self.server.prices_path)
                runs = list_runs(conn, price_table=ptable, limit=limit, **filters)
                self._send_json(HTTPStatus.OK, {"runs": runs, **filters})
            finally:
                conn.close()
            return

        if path.startswith("/api/runs/"):
            run_id = unquote(path[len("/api/runs/") :]).strip("/")
            if not run_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing run_id"})
                return
            conn = self._open_ro()
            try:
                detail = get_run_detail(conn, run_id, price_table=load_prices(self.server.prices_path))
                if detail is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "run not found"})
                    return
                self._send_json(HTTPStatus.OK, detail)
            finally:
                conn.close()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._guard_host():
            return
        if not _is_valid_origin(self.headers.get("Origin")):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden cross-origin POST"})
            return
        if urlparse(self.path).path != "/api/prices":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 256 * 1024:
                raise ValueError("request body too empty or large")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            saved = save_prices(self.server.prices_path, payload)
            self._send_json(HTTPStatus.OK, saved)
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def create_server(*, db_path: Path | str, port: int = 8765, prices_path: Path | str | None = None) -> DashboardServer:
    """Create the localhost-only DashboardServer on 127.0.0.1."""
    return DashboardServer(("127.0.0.1", port), db_path=db_path, prices_path=prices_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve local Agent Observability dashboard on 127.0.0.1.")
    parser.add_argument("--db", default="agent_obs.db", help="SQLite DB path (default: agent_obs.db).")
    parser.add_argument("--prices", default=None, help="Optional editable prices.json path.")
    parser.add_argument("--port", type=int, default=8765, help="Localhost port (default: 8765).")
    args = parser.parse_args(argv)

    srv = create_server(db_path=args.db, port=args.port, prices_path=args.prices)
    actual_port = srv.server_address[1]
    print(f"Agent Observability dashboard listening at http://127.0.0.1:{actual_port}/ (db={srv.db_path})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
