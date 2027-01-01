import base64
import concurrent.futures
import json
import os
import socket
import subprocess
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

GOOGLE_TEST_URL = "https://www.gstatic.com/generate_204"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def vless_to_outbound(uri: str, require_tls: bool = True) -> tuple[dict | None, str]:
    parsed = urlparse(uri)
    if parsed.scheme != "vless" or not parsed.hostname or not parsed.port or not parsed.username:
        return None, "unsupported_params"

    qs = parse_qs(parsed.query)
    security = (qs.get("security", ["none"])[0] or "none").strip().lower()
    if require_tls and security not in ("tls", "reality"):
        return None, "insecure_skipped"

    net_type = (qs.get("type", ["tcp"])[0] or "tcp").strip().lower()
    sni = qs.get("sni", [parsed.hostname])[0]
    fp = qs.get("fp", ["chrome"])[0]
    flow = qs.get("flow", [""])[0]

    outbound: dict = {
        "type": "vless",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port,
        "uuid": unquote(parsed.username),
    }
    if flow:
        outbound["flow"] = flow

    if net_type == "ws":
        outbound["transport"] = {
            "type": "ws",
            "path": qs.get("path", ["/"])[0],
            "headers": {"Host": qs.get("host", [sni])[0]},
        }
    elif net_type == "grpc":
        outbound["transport"] = {
            "type": "grpc",
            "service_name": qs.get("serviceName", [""])[0],
        }
    elif net_type != "tcp":
        return None, "unsupported_params"

    if security in ("tls", "reality"):
        tls_cfg: dict = {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp},
        }
        if security == "reality":
            pbk = qs.get("pbk", [""])[0]
            if not pbk:
                return None, "unsupported_params"
            tls_cfg["reality"] = {
                "enabled": True,
                "public_key": pbk,
                "short_id": qs.get("sid", [""])[0],
            }
        outbound["tls"] = tls_cfg

    return outbound, "ok"


def check_google_via_socks(port: int, test_url: str, timeout_s: int) -> tuple[bool, int | None]:
    try:
        res = subprocess.run(
            [
                "curl",
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                str(timeout_s),
                "--socks5-hostname",
                f"127.0.0.1:{port}",
                test_url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s + 3,
        )
        code = int(res.stdout.strip()) if res.stdout.strip().isdigit() else None
        return code in (200, 204), code
    except Exception:
        return False, None


def probe_one(uri: str, test_url: str, timeout_s: int, boot_wait_s: float, require_tls: bool) -> dict:
    outbound, prep_reason = vless_to_outbound(uri, require_tls=require_tls)
    if not outbound:
        return {"uri": uri, "ok": False, "reason": prep_reason}

    port = pick_free_port()
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [outbound],
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = subprocess.Popen(
        ["sing-box", "run", "-c", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(boot_wait_s)
        start = time.monotonic()
        ok, code = check_google_via_socks(port, test_url, timeout_s)
        if ok:
            latency_ms = int((time.monotonic() - start) * 1000)
            return {
                "uri": uri,
                "ok": True,
                "url": test_url,
                "status_code": code,
                "latency_ms": latency_ms,
            }
        return {"uri": uri, "ok": False, "reason": "google_probe_failed", "status_code": code}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        Path(cfg_path).unlink(missing_ok=True)


def _plain_txt_files(paths: list[Path]) -> list[Path]:
    return sorted(p for p in paths if p.is_file() and not p.name.endswith(".b64.txt"))


def select_candidates(dist: Path, limit: int) -> tuple[list[str], str]:
    parts = _plain_txt_files(list(dist.glob("*-verified.part-*.txt")))
    if parts:
        run_num = int(os.environ.get("GITHUB_RUN_NUMBER", "1"))
        chosen = parts[(run_num - 1) % len(parts)]
    else:
        verified_plain = _plain_txt_files(list(dist.glob("*-verified.txt")))
        if verified_plain:
            chosen = verified_plain[0]
        else:
            filtered_plain = _plain_txt_files(list((dist / "filtered").glob("*.txt")))
            if not filtered_plain:
                return [], "none"
            run_num = int(os.environ.get("GITHUB_RUN_NUMBER", "1"))
            chosen = filtered_plain[(run_num - 1) % len(filtered_plain)]

    lines = [
        ln.strip()
        for ln in chosen.read_text(encoding="utf-8").splitlines()
        if ln.strip().startswith("vless://")
    ]
    return lines[:limit], chosen.name


def main() -> None:
    dist = Path("dist")
    verified_dir = dist / "verified"
    verified_dir.mkdir(parents=True, exist_ok=True)

    limit = int(os.environ.get("SAMPLE_LIMIT", "120"))
    workers = int(os.environ.get("PROBE_WORKERS", "8"))
    timeout_s = int(os.environ.get("PROBE_TIMEOUT", "6"))
    boot_wait_s = float(os.environ.get("PROBE_BOOT_WAIT", "0.6"))
    require_tls = os.environ.get("REQUIRE_TLS", "true").strip().lower() in ("1", "true", "yes")
    test_url = os.environ.get("GOOGLE_TEST_URL", GOOGLE_TEST_URL).strip() or GOOGLE_TEST_URL

    candidates, source_file = select_candidates(dist, limit)
    results: list[dict] = []

    if candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(probe_one, uri, test_url, timeout_s, boot_wait_s, require_tls)
                for uri in candidates
            ]
            for fut in concurrent.futures.as_completed(futures):
                results.append(fut.result())

    passed_items = sorted([r for r in results if r["ok"]], key=lambda x: x["latency_ms"])
    passed_uris = [r["uri"] for r in passed_items]
    fail_reasons = dict(Counter(r["reason"] for r in results if not r["ok"]))

    plain = "\n".join(passed_uris) + ("\n" if passed_uris else "")
    (verified_dir / "vless-g204-sample.txt").write_text(plain, encoding="utf-8")
    (verified_dir / "vless-g204-sample.b64.txt").write_text(
        base64.b64encode(plain.encode("utf-8")).decode("ascii"),
        encoding="utf-8",
    )

    summary = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": source_file,
        "probe_mode": "google_only",
        "require_tls": require_tls,
        "is_full_set": False,
        "test_url": test_url,
        "sample_size": len(candidates),
        "passed": len(passed_uris),
        "pass_rate": round(len(passed_uris) / len(candidates), 4) if candidates else 0.0,
        "fail_reasons": fail_reasons,
        "top_latencies_ms": [r["latency_ms"] for r in passed_items[:20]],
        "plain_file": "verified/vless-g204-sample.txt",
        "base64_file": "verified/vless-g204-sample.b64.txt",
    }
    (verified_dir / "probe.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    manifest_path = dist / "manifest.json"
    if manifest_path.exists():
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(manifest_data, dict):
            manifest_data["verified"] = summary
            manifest_path.write_text(json.dumps(manifest_data, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()