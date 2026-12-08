"""Developer Review Web Server (Flow step X).
Provides a lightweight local HTTP server with REST APIs for running scans,
inspecting the architectural flow, reviewing diffs, and applying verified patches.
Uses only Python standard library.
"""
import http.server
import json
import mimetypes
import os
import re
import shutil
import socket
import socketserver
import sys
import threading
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .findings import Finding
from .orchestrator import run
from .rag_engine import RAGExtension
from .safety import validate_patch_safety
from .validator import NotAuthorized, authorize_project, validate_project

# Pre-compute dist dir at import time so it's always correct regardless of CWD
_DIST_DIR = Path(__file__).resolve().parent.parent / "web" / "dist"


class AutoPatchAPIHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for AutoPatch Developer Review Dashboard."""

    project_dir: Path = Path.cwd()
    output_dir: Path = Path.cwd() / "autopatch-out"
    latest_report: Optional[dict] = None

    def log_message(self, format, *args):
        # Suppress noisy access logs, only print errors
        if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            sys.stderr.write(f"[autopatch-server] {format % args}\n")

    def end_headers(self):
        # Enable CORS for development
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # --- API routes ---
        if path == "/api/health":
            self._send_json(200, {"status": "ok", "service": "AutoPatch AI Review Server"})
            return

        if path == "/api/projects":
            sample_path = (self.project_dir / "examples" / "vulnerable_app").resolve()
            sample_str = str(sample_path) if sample_path.is_dir() else "examples/vulnerable_app"
            discovered = [
                {"name": "examples/vulnerable_app (Sample Vulnerable App)", "path": sample_str}
            ]
            seen_paths = {sample_str, "examples/vulnerable_app"}
            # Dynamically discover project folders on ANY OS / Device (Windows, Mac, Linux):
            search_dirs = [
                self.project_dir / "uploaded_projects",
                self.project_dir / "examples",
                self.project_dir.parent,  # Parent of current repo
                Path.home() / "projects",
                Path.home() / "Projects",
                Path.home() / "Documents",
                Path.home() / "Desktop",
                Path.home() / "code",
                Path("C:/projects") if os.name == "nt" else Path.home(),
            ]
            for candidate in search_dirs:
                if candidate and candidate.is_dir():
                    try:
                        for item in candidate.iterdir():
                            if item.is_dir() and not item.name.startswith(".") and item.name != "AIvul":
                                item_str = str(item.resolve())
                                if item_str not in seen_paths:
                                    seen_paths.add(item_str)
                                    prefix = "[Uploaded] " if candidate.name == "uploaded_projects" else ""
                                    discovered.append({
                                        "name": f"{prefix}{item.name} ({item_str})",
                                        "path": item_str,
                                    })
                    except Exception:
                        pass
            self._send_json(200, {"projects": discovered})
            return

        if path == "/api/report":
            report = self._get_latest_report()
            if report:
                self._send_json(200, report)
            else:
                self._send_json(404, {"error": "No scan report yet. Run a scan first."})
            return

        if path == "/api/flow":
            report = self._get_latest_report()
            if report and "flow_execution" in report:
                self._send_json(200, {
                    "project": report.get("project"),
                    "flow_execution": report.get("flow_execution"),
                    "counts": report.get("counts"),
                    "metrics": report.get("metrics"),
                })
            else:
                self._send_json(200, {"status": "idle", "message": "No active or completed flow execution."})
            return

        if path == "/api/project/validate":
            query = parse_qs(parsed.query)
            target = query.get("path", [str(self.project_dir)])[0]
            val = validate_project(Path(target))
            self._send_json(200, val.to_dict())
            return

        # --- Static file serving from web/dist ---
        self._serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

        try:
            data = json.loads(body)
        except Exception:
            data = {}

        if path == "/api/project/authorize":
            target = data.get("project", "")
            if not target:
                self._send_json(400, {"error": "Missing 'project' path"})
                return
            target_path = Path(target)
            if not target_path.is_absolute():
                target_path = (self.project_dir / target_path).resolve()
            if not target_path.exists():
                self._send_json(404, {"error": f"Directory not found: {target_path}"})
                return
            cfg_file = authorize_project(target_path)
            self._send_json(200, {
                "status": "authorized",
                "message": f"Successfully authorized '{target_path.name}'.",
                "config_file": str(cfg_file),
            })
            return

        if path == "/api/upload_folder":
            project_name = data.get("project_name", "uploaded_project").strip() or "uploaded_project"
            # Sanitize project name
            project_name = re.sub(r'[^A-Za-z0-9_\-\.]', '_', project_name)
            files = data.get("files", [])
            if not files:
                self._send_json(400, {"error": "No files provided in upload payload."})
                return

            upload_root = self.project_dir / "uploaded_projects" / project_name
            upload_root.mkdir(parents=True, exist_ok=True)

            written_count = 0
            for f in files:
                rel_path = f.get("path", "").lstrip("/").replace("\\", "/")
                content = f.get("content", "")
                parts = rel_path.split("/")
                if rel_path and not any(part in {".git", "__pycache__", "node_modules", "venv", ".venv"} for part in parts):
                    dest = upload_root / rel_path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(content, encoding="utf-8", errors="replace")
                    written_count += 1

            # Authorize uploaded project
            authorize_project(upload_root)

            # Automatically run AutoPatch pipeline on the uploaded project
            try:
                report = run(
                    repo=upload_root,
                    out=self.output_dir,
                    apply=False,
                    enable_dast=True,
                    enable_ai=True,
                )
                AutoPatchAPIHandler.latest_report = report
                self._send_json(200, {
                    "status": "success",
                    "project_name": project_name,
                    "uploaded_files_count": written_count,
                    "project_path": str(upload_root),
                    "report": report,
                })
            except Exception as e:
                self._send_json(500, {"status": "error", "error": str(e)})
            return

        if path == "/api/scan":
            target = data.get("project", "examples/vulnerable_app")
            target_path = Path(target)
            if not target_path.is_absolute():
                target_path = (self.project_dir / target_path).resolve()

            if bool(data.get("auto_authorize", False)) and target_path.exists():
                authorize_project(target_path)

            apply = bool(data.get("apply", False))
            enable_dast = bool(data.get("enable_dast", True))
            enable_ai = bool(data.get("enable_ai", True))

            try:
                report = run(
                    repo=target_path,
                    out=self.output_dir,
                    apply=apply,
                    enable_dast=enable_dast,
                    enable_ai=enable_ai,
                )
                AutoPatchAPIHandler.latest_report = report
                self._send_json(200, {"status": "success", "report": report})
            except NotAuthorized as e:
                self._send_json(403, {"status": "unauthorized", "error": str(e)})
            except Exception as e:
                self._send_json(500, {"status": "error", "error": str(e)})
            return

        if path == "/api/apply":
            report = self._get_latest_report()
            if not report:
                self._send_json(400, {"error": "No scan report available to apply patches from."})
                return

            repo_path = Path(report.get("repo_path", ""))
            work_path = self.output_dir / "work"
            originals_path = self.output_dir / "originals"

            if not repo_path.exists() or not work_path.exists():
                self._send_json(400, {"error": "Repository or working copy paths not found."})
                return

            target_file = data.get("file")
            applied_count = 0

            for orig in originals_path.rglob("*"):
                if orig.is_file():
                    rel = orig.relative_to(originals_path).as_posix()
                    if target_file and rel != target_file.replace("\\", "/"):
                        continue
                    work_f = work_path / rel
                    repo_f = repo_path / rel
                    if work_f.exists() and work_f.read_text(encoding="utf-8") != orig.read_text(encoding="utf-8"):
                        repo_f.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(work_f, repo_f)
                        applied_count += 1

            self._send_json(200, {
                "status": "applied",
                "applied_files_count": applied_count,
                "message": f"Applied {applied_count} verified patch file(s) to source.",
            })
            return

        if path == "/api/patch/customize":
            report = self._get_latest_report()
            if not report:
                self._send_json(400, {"error": "No scan report loaded."})
                return

            fingerprint = data.get("fingerprint")
            instruction = data.get("instruction", "").strip()
            if not fingerprint or not instruction:
                self._send_json(400, {"error": "Missing 'fingerprint' or 'instruction'."})
                return

            # Find matching finding in report
            target_finding = None
            for f in report.get("findings", []):
                if f.get("fingerprint") == fingerprint:
                    target_finding = f
                    break

            if not target_finding:
                self._send_json(404, {"error": f"Finding with fingerprint '{fingerprint}' not found."})
                return

            rel_file = target_finding.get("file", "")
            orig_path = self.output_dir / "originals" / rel_file
            work_path = self.output_dir / "work" / rel_file

            source_code = ""
            if orig_path.exists():
                source_code = orig_path.read_text(encoding="utf-8")
            elif work_path.exists():
                source_code = work_path.read_text(encoding="utf-8")
            else:
                self._send_json(404, {"error": f"Source file {rel_file} not found in output directory."})
                return

            rag = RAGExtension()
            finding_obj = Finding(
                rule_id=target_finding["rule_id"],
                file=target_finding["file"],
                line=target_finding["line"],
                col=target_finding["col"],
                snippet=target_finding["snippet"],
                fingerprint=target_finding["fingerprint"],
            )

            patched_src, explanation, diff = rag.customize_patch(
                source_code=source_code,
                finding=finding_obj,
                user_instruction=instruction,
                ctx={"placeholder": report.get("placeholder", "?")},
            )

            if patched_src:
                safety = validate_patch_safety(source_code, patched_src, finding_obj)
                if not safety.is_safe:
                    self._send_json(400, {
                        "error": f"Customized patch rejected by safety validator: {', '.join(safety.rejection_reasons)}"
                    })
                    return

                work_path.parent.mkdir(parents=True, exist_ok=True)
                work_path.write_text(patched_src, encoding="utf-8")
                target_finding["diff"] = diff
                target_finding["status"] = "accepted"
                target_finding["reason"] = explanation
                target_finding["developer_instruction"] = instruction

                # Persist updated report
                rep_file = self.output_dir / "report.json"
                if rep_file.is_file():
                    rep_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

                self._send_json(200, {
                    "status": "customized",
                    "finding": target_finding,
                    "diff": diff,
                    "explanation": explanation,
                })
            else:
                self._send_json(400, {"error": "Could not customize patch with given instruction."})
            return

        if path == "/api/patch/decision":
            report = self._get_latest_report()
            if not report:
                self._send_json(400, {"error": "No scan report loaded."})
                return

            fingerprint = data.get("fingerprint")
            decision = data.get("decision", "accepted")
            comment = data.get("comment", "").strip()

            target_finding = None
            for f in report.get("findings", []):
                if f.get("fingerprint") == fingerprint:
                    target_finding = f
                    break

            if not target_finding:
                self._send_json(404, {"error": f"Finding with fingerprint '{fingerprint}' not found."})
                return

            target_finding["status"] = decision
            if comment:
                target_finding["developer_comment"] = comment

            # Update report counts
            report["counts"]["accepted"] = sum(1 for f in report["findings"] if f.get("status") == "accepted")
            report["counts"]["rejected"] = sum(1 for f in report["findings"] if f.get("status") == "rejected")
            report["counts"]["manual_review"] = sum(1 for f in report["findings"] if f.get("status") == "manual_review")

            # Persist updated report
            rep_file = self.output_dir / "report.json"
            if rep_file.is_file():
                rep_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

            self._send_json(200, {
                "status": "updated",
                "finding": target_finding,
                "counts": report["counts"],
            })
            return

        self._send_json(404, {"error": "Not found"})

    def _serve_static(self, path: str):
        """Serve files from web/dist, falling back to index.html for SPA routing."""
        # Try to serve from the pre-built React dist
        if _DIST_DIR.is_dir():
            # Strip leading slash, default to index.html
            rel = path.lstrip("/") or "index.html"
            file_path = (_DIST_DIR / rel).resolve()

            # Security: ensure the resolved path is inside dist dir
            try:
                file_path.relative_to(_DIST_DIR)
            except ValueError:
                self._send_json(403, {"error": "Forbidden"})
                return

            if file_path.is_file():
                self._serve_file(file_path)
                return

            # SPA fallback — serve index.html for client-side routes
            index = _DIST_DIR / "index.html"
            if index.is_file():
                self._serve_file(index)
                return

        # Fallback: serve built-in minimal dashboard (no React build found)
        self._serve_minimal_review_page()

    def _get_latest_report(self) -> Optional[dict]:
        if AutoPatchAPIHandler.latest_report:
            return AutoPatchAPIHandler.latest_report
        rep_file = self.output_dir / "report.json"
        if rep_file.is_file():
            try:
                AutoPatchAPIHandler.latest_report = json.loads(rep_file.read_text(encoding="utf-8"))
                return AutoPatchAPIHandler.latest_report
            except Exception:
                pass
        return None

    def _send_json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, file_path: Path):
        content = file_path.read_bytes()
        suffix = file_path.suffix.lower()
        # Explicit MIME map — don't rely on mimetypes on Windows (unreliable for .js)
        mime_map = {
            ".html": "text/html",
            ".js": "application/javascript",
            ".mjs": "application/javascript",
            ".css": "text/css",
            ".json": "application/json",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
            ".woff": "font/woff",
            ".woff2": "font/woff2",
        }
        mime = mime_map.get(suffix, "application/octet-stream")

        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        # Cache-control: cache assets (hashed filenames), no-cache for index.html
        if file_path.name == "index.html":
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        else:
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.end_headers()
        self.wfile.write(content)

    def _serve_minimal_review_page(self):
        html = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>AutoPatch AI - Developer Review Dashboard</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; background: #0f172a; color: #f8fafc; }
    h1 { color: #38bdf8; }
    .card { background: #1e293b; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; border: 1px solid #334155; }
    button { background: #0284c7; color: white; border: none; border-radius: 6px; padding: 0.6rem 1.2rem; cursor: pointer; font-size: 1rem; }
    button:hover { background: #0369a1; }
    pre { background: #020617; padding: 1rem; border-radius: 6px; overflow-x: auto; color: #a5f3fc; white-space: pre-wrap; word-break: break-all; }
    .info { color: #94a3b8; font-size: 0.9rem; margin-top: 0.5rem; }
  </style>
</head>
<body>
  <h1>🛡 AutoPatch AI Developer Review Dashboard</h1>
  <div class="card">
    <h3>⚠️ React Build Not Found</h3>
    <p>The full React dashboard was not found at <code>web/dist/</code>. This is the fallback minimal UI.</p>
    <p class="info">To build the React dashboard: <code>npm --prefix web run build</code></p>
    <p class="info">Or run Vite dev server: <code>npm --prefix web run dev</code> (then visit http://localhost:5173)</p>
  </div>
  <div class="card">
    <h3>Run Security Pipeline</h3>
    <p>Triggers SAST &amp; DAST scanning, risk classification, RAG/AI patch generation, and automated verification.</p>
    <button onclick="runScan()">Execute AutoPatch Scan</button>
  </div>
  <div class="card">
    <h3>Latest Scan Results</h3>
    <pre id="output">Loading report...</pre>
  </div>
  <script>
    async function loadReport() {
      try {
        const res = await fetch('/api/report');
        if (res.ok) {
          const data = await res.json();
          document.getElementById('output').textContent = JSON.stringify(data, null, 2);
        } else {
          document.getElementById('output').textContent = 'No scan run yet. Click above to scan.';
        }
      } catch(e) {
        document.getElementById('output').textContent = 'Error: ' + e;
      }
    }
    async function runScan() {
      document.getElementById('output').textContent = 'Running scan...';
      const res = await fetch('/api/scan', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({}) });
      const data = await res.json();
      document.getElementById('output').textContent = JSON.stringify(data, null, 2);
    }
    loadReport();
  </script>
</body>
</html>"""
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class DualStackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """HTTP server that listens on both IPv4 and IPv6 (dual-stack) on Windows."""
    daemon_threads = True
    allow_reuse_address = True


def _make_server(port: int) -> DualStackServer:
    """Create a server bound to 0.0.0.0 (IPv4) with a fallback if port is busy."""
    # Try IPv4 first (most reliable on Windows for localhost)
    try:
        srv = DualStackServer(("0.0.0.0", port), AutoPatchAPIHandler)
        return srv
    except OSError as e:
        raise RuntimeError(f"Cannot bind to port {port}: {e}") from e


def start_server(port: int = 8765, project_dir: Optional[Path] = None, output_dir: Optional[Path] = None):
    """Start local review dashboard server."""
    AutoPatchAPIHandler.project_dir = Path(project_dir or Path.cwd()).resolve()
    AutoPatchAPIHandler.output_dir = Path(output_dir or (Path.cwd() / "autopatch-out")).resolve()

    if _DIST_DIR.is_dir():
        react_status = f"React build found at {_DIST_DIR}"
    else:
        react_status = f"React build NOT found at {_DIST_DIR} (serving minimal fallback)"

    with _make_server(port) as httpd:
        print(f"\n=======================================================", flush=True)
        print(f" AutoPatch AI Developer Review Server", flush=True)
        print(f" Open in browser: http://localhost:{port}", flush=True)
        print(f" API health:      http://localhost:{port}/api/health", flush=True)
        print(f" {react_status}", flush=True)
        print(f" Press Ctrl+C to stop.", flush=True)
        print(f"=======================================================\n", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server.", flush=True)
            httpd.server_close()
