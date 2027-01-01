import base64
import concurrent.futures
import json
import socket
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

from filter_security import normalize_protocol, parse_vmess_endpoint


def extract_endpoint(uri: str) -> tuple[str, int] | None:
    scheme = normalize_protocol(uri)
    if scheme == "vmess":
        ep_info = parse_vmess_endpoint(uri)
        if not ep_info:
            return None
        return ep_info[0], ep_info[1]

    parsed = urlparse(uri)
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port
    if not host or port is None or not (1 <= port <= 65535):
        return None
    return host, port


def tcp_probe(endpoint: tuple[str, int], timeout: float) -> bool:
    host, port = endpoint
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def filter_endpoints_tcp(items: list[tuple[str, tuple[str, int]]], timeout: float, max_workers: int) -> list[str]:
    endpoints = sorted({ep for _, ep in items})
    alive_endpoints: set[tuple[str, int]] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(tcp_probe, ep, timeout): ep for ep in endpoints}
        for future in concurrent.futures.as_completed(future_map):
            ep = future_map[future]
            if future.result():
                alive_endpoints.add(ep)

    return [uri for uri, ep in items if ep in alive_endpoints]


def write_sub_pair(plain_path: Path, b64_path: Path, entries: list[str]) -> None:
    plain_path.parent.mkdir(parents=True, exist_ok=True)
    plain_text = "\n".join(entries) + ("\n" if entries else "")
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii")
    plain_path.write_text(plain_text, encoding="utf-8")
    b64_path.write_text(b64_text, encoding="utf-8")


def write_chunked_outputs(base_dir: Path, prefix: str, entries: list[str], chunk_size: int) -> dict[str, object]:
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
    tcp_timeout = float(cfg.get("tcp_timeout_seconds", 0.8))
    max_workers = int(cfg.get("max_workers", 64))
    dedup_endpoint = bool(cfg.get("dedup_by_endpoint", False))
    chunk_size = int(cfg.get("chunk_size", 1000))

    out_dir = Path(cfg.get("output_dir", "dist"))
    filtered_dir = out_dir / "filtered"
    proto_root = out_dir / "by-protocol"
    proto_root.mkdir(parents=True, exist_ok=True)

    manifest = []
    global_by_proto: dict[str, list[str]] = defaultdict(list)
    global_seen_uri: dict[str, set[str]] = defaultdict(set)

    for src_file in sorted(filtered_dir.glob("*.txt")):
        out_name = src_file.stem
        entries = [ln.strip() for ln in src_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

        seen_ep: set[tuple[str, int]] = set()
        candidates: list[tuple[str, tuple[str, int]]] = []
        for uri in entries:
            ep = extract_endpoint(uri)
            if not ep:
                continue
            if dedup_endpoint and ep in seen_ep:
                continue
            seen_ep.add(ep)
            candidates.append((uri, ep))

        if not candidates:
            manifest.append({"file": src_file.name, "status": "empty", "count": 0})
            continue

        valid_entries = filter_endpoints_tcp(candidates, timeout=tcp_timeout, max_workers=max_workers)
        if not valid_entries:
            manifest.append({
                "file": src_file.name,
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
            proto_out = write_chunked_outputs(proto_root / proto, out_name, proto_entries, chunk_size)
            proto_summary[proto] = proto_out
            for node in proto_entries:
                if node not in global_seen_uri[proto]:
                    global_seen_uri[proto].add(node)
                    global_by_proto[proto].append(node)

        manifest.append({
            "file": src_file.name,
            "status": "ok",
            "candidates": len(candidates),
            **source_out,
            "by_protocol": proto_summary,
        })

    global_proto_manifest = {
        proto: write_chunked_outputs(proto_root / proto, f"All_{proto}_Sub", nodes, chunk_size)
        for proto, nodes in sorted(global_by_proto.items())
    }

    manifest_path = out_dir / "manifest.json"
    report: dict[str, object] = {}
    if manifest_path.exists():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                report = loaded
        except Exception:
            report = {}

    report["tcp_checked_sources"] = manifest
    report["global_by_protocol"] = global_proto_manifest
    manifest_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()