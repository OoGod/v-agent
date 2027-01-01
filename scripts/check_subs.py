import base64
import concurrent.futures
import hashlib
import json
import re
import socket
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse, urlunparse
import urllib.request

SUPPORTED_SCHEMES = ("ss://", "vmess://", "vless://", "trojan://", "hy2://", "hysteria2://")
PROTOCOL_ALIASES = {"hy2": "hysteria2", "hysteria2": "hysteria2"}
INVALID_HOSTS = {"", "0.0.0.0", "127.0.0.1", "localhost", "::1"}


def normalize_protocol(uri: str) -> str:
    scheme = uri.split("://", 1)[0].strip().lower()
    return PROTOCOL_ALIASES.get(scheme, scheme)


def decode_subscription(raw_text: str) -> list[str]:
    text = raw_text.strip()
    if not text:
        return []
    if "\n" not in text and not text.startswith(SUPPORTED_SCHEMES):
        padded = text + "=" * (-len(text) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="ignore")
            if any(line.strip().startswith(SUPPORTED_SCHEMES) for line in decoded.splitlines()):
                text = decoded
        except Exception:
            pass
    return [line.strip() for line in text.splitlines() if line.strip().startswith(SUPPORTED_SCHEMES)]


def build_output_slug(source_url: str, custom_name: str | None = None) -> str:
    parsed = urlparse(source_url)
    digest = hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:8]
    base_label = custom_name or f"{parsed.hostname or 'sub'}{parsed.path or ''}"
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", base_label).strip("-").lower() or "sub"
    return f"{slug[:40]}-{digest}"


def parse_vmess_endpoint(uri: str) -> tuple[str, int, str] | None:
    payload = uri[len("vmess://"):].split("#", 1)[0].strip()
    padded = payload + "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="ignore")
        data = json.loads(raw)
        host = str(data.get("add", "")).strip().lower()
        port = int(data.get("port", 0))
        uid = str(data.get("id", "")).strip()
        tls = str(data.get("tls", "")).strip().lower()
        if not uid or host in INVALID_HOSTS or not (1 <= port <= 65535):
            return None
        security = "tls" if tls in ("tls", "reality") else "none"
        return host, port, security
    except Exception:
        return None


def validate_and_tag_uri(
    uri: str,
    tag: str,
    exclude_insecure: bool = True,
) -> tuple[str, tuple[str, int]] | None:
    scheme = normalize_protocol(uri)

    if scheme == "vmess":
        ep_info = parse_vmess_endpoint(uri)
        if not ep_info:
            return None
        host, port, security = ep_info
        if exclude_insecure and security == "none":
            return None
        parsed = urlparse(uri)
        old_remark = unquote(parsed.fragment) if parsed.fragment else "vmess"
        new_remark = quote(f"{old_remark} [{tag}]", safe="")
        tagged = urlunparse(parsed._replace(fragment=new_remark))
        return tagged, (host, port)

    parsed = urlparse(uri)
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port
    if host in INVALID_HOSTS or port is None or not (1 <= port <= 65535):
        return None

    if scheme in ("vless", "trojan") and not (parsed.username or "").strip():
        return None

    if exclude_insecure and scheme == "vless":
        qs = parse_qs(parsed.query)
        security = (qs.get("security", ["none"])[0] or "none").strip().lower()
        if security not in ("tls", "reality"):
            return None

    old_remark = unquote(parsed.fragment) if parsed.fragment else scheme
    new_remark = quote(f"{old_remark} [{tag}]", safe="")
    tagged = urlunparse(parsed._replace(fragment=new_remark))
    return tagged, (host, port)


def tcp_probe(endpoint: tuple[str, int], timeout: float) -> bool:
    host, port = endpoint
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def filter_endpoints_tcp(
    items: list[tuple[str, tuple[str, int]]],
    timeout: float,
    max_workers: int,
) -> list[str]:
    endpoints = sorted({ep for _, ep in items})
    alive_endpoints: set[tuple[str, int]] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(tcp_probe, ep, timeout): ep for ep in endpoints}
        for future in concurrent.futures.as_completed(future_map):
            ep = future_map[future]
            if future.result():
                alive_endpoints.add(ep)

    return [uri for uri, ep in items if ep in alive_endpoints]


def fetch_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; SubChecker/1.2)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def write_sub_pair(plain_path: Path, b64_path: Path, entries: list[str]) -> None:
    plain_path.parent.mkdir(parents=True, exist_ok=True)
    plain_text = "\n".join(entries) + ("\n" if entries else "")
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii")
    plain_path.write_text(plain_text, encoding="utf-8")
    b64_path.write_text(b64_text, encoding="utf-8")


def write_chunked_outputs(
    base_dir: Path,
    prefix: str,
    entries: list[str],
    chunk_size: int,
) -> dict[str, object]:
    if chunk_size <= 0 or len(entries) <= chunk_size:
        plain_path = base_dir / f"{prefix}.txt"
        b64_path = base_dir / f"{prefix}.b64.txt"
        write_sub_pair(plain_path, b64_path, entries)
        return {
            "count": len(entries),
            "chunked": False,
            "plain_file": plain_path.name,
            "base64_file": b64_path.name,
            "parts": [],
        }

    parts = []
    total_parts = (len(entries) + chunk_size - 1) // chunk_size
    for idx in range(total_parts):
        chunk = entries[idx * chunk_size : (idx + 1) * chunk_size]
        part_name = f"{prefix}.part-{idx + 1:02d}"
        plain_path = base_dir / f"{part_name}.txt"
        b64_path = base_dir / f"{part_name}.b64.txt"
        write_sub_pair(plain_path, b64_path, chunk)
        parts.append({
            "part": idx + 1,
            "count": len(chunk),
            "plain_file": plain_path.name,
            "base64_file": b64_path.name,
        })

    return {
        "count": len(entries),
        "chunked": True,
        "chunk_size": chunk_size,
        "parts": parts,
    }


def main() -> None:
    cfg = json.loads(Path("config/sources.json").read_text(encoding="utf-8"))
    timeout = int(cfg.get("timeout_seconds", 15))
    enable_tcp_check = bool(cfg.get("enable_tcp_check", True))
    tcp_timeout = float(cfg.get("tcp_timeout_seconds", 0.8))
    max_workers = int(cfg.get("max_workers", 64))
    dedup_endpoint = bool(cfg.get("dedup_by_endpoint", False))
    exclude_insecure = bool(cfg.get("exclude_insecure", True))
    chunk_size = int(cfg.get("chunk_size", 1000))

    out_dir = Path(cfg.get("output_dir", "dist"))
    proto_root = out_dir / "by-protocol"
    out_dir.mkdir(parents=True, exist_ok=True)
    proto_root.mkdir(parents=True, exist_ok=True)

    manifest = []
    global_by_proto: dict[str, list[str]] = defaultdict(list)
    global_seen_uri: dict[str, set[str]] = defaultdict(set)

    for item in cfg.get("sources", []):
        src_url = item["url"]
        suffix = item.get("suffix", "checked")
        out_name = f"{build_output_slug(src_url, item.get('name'))}-{suffix}"

        try:
            raw = fetch_text(src_url, timeout=timeout)
            seen_uri: set[str] = set()
            seen_ep: set[tuple[str, int]] = set()
            candidates: list[tuple[str, tuple[str, int]]] = []

            for entry in decode_subscription(raw):
                parsed_item = validate_and_tag_uri(entry, out_name, exclude_insecure=exclude_insecure)
                if not parsed_item:
                    continue
                tagged, ep = parsed_item
                if tagged in seen_uri:
                    continue
                if dedup_endpoint and ep in seen_ep:
                    continue
                seen_uri.add(tagged)
                seen_ep.add(ep)
                candidates.append((tagged, ep))

            if not candidates:
                manifest.append({"source": src_url, "status": "empty", "count": 0})
                continue

            if enable_tcp_check:
                valid_entries = filter_endpoints_tcp(candidates, timeout=tcp_timeout, max_workers=max_workers)
            else:
                valid_entries = [uri for uri, _ in candidates]

            if not valid_entries:
                manifest.append({
                    "source": src_url,
                    "status": "no_alive_nodes",
                    "candidates": len(candidates),
                    "count": 0,
                })
                continue

            source_out = write_chunked_outputs(out_dir, out_name, valid_entries, chunk_size)

            source_by_proto: dict[str, list[str]] = defaultdict(list)
            for uri in valid_entries:
                source_by_proto[normalize_protocol(uri)].append(uri)

            proto_summary: dict[str, object] = {}
            for proto, proto_entries in sorted(source_by_proto.items()):
                proto_dir = proto_root / proto
                proto_out = write_chunked_outputs(proto_dir, out_name, proto_entries, chunk_size)
                proto_summary[proto] = proto_out

                for node in proto_entries:
                    if node not in global_seen_uri[proto]:
                        global_seen_uri[proto].add(node)
                        global_by_proto[proto].append(node)

            manifest.append({
                "source": src_url,
                "status": "ok",
                "candidates": len(candidates),
                "tcp_checked": enable_tcp_check,
                "exclude_insecure": exclude_insecure,
                **source_out,
                "by_protocol": proto_summary,
            })
        except Exception as exc:
            manifest.append({"source": src_url, "status": "error", "error": str(exc)})

    global_proto_manifest: dict[str, object] = {}
    for proto, nodes in sorted(global_by_proto.items()):
        proto_dir = proto_root / proto
        global_proto_manifest[proto] = write_chunked_outputs(
            proto_dir, f"All_{proto}_Sub", nodes, chunk_size
        )

    manifest_path = out_dir / "manifest.json"
    existing_verified = None
    if manifest_path.exists():
        try:
            old_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(old_data, dict):
                existing_verified = old_data.get("verified")
        except Exception:
            existing_verified = None

    report: dict[str, object] = {
        "sources": manifest,
        "global_by_protocol": global_proto_manifest,
    }
    if existing_verified is not None:
        report["verified"] = existing_verified

    manifest_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()