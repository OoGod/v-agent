import base64
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote, unquote, urlparse, urlunparse
import urllib.request

SUPPORTED_SCHEMES = ("ss://", "vmess://", "vless://", "trojan://", "hy2://", "hysteria2://")
PROTOCOL_ALIASES = {"hy2": "hysteria2", "hysteria2": "hysteria2"}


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


def validate_and_tag_uri(uri: str, tag: str) -> str | None:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port:
        if parsed.scheme not in ("ss", "vmess"):
            return None
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        return None
    old_remark = unquote(parsed.fragment) if parsed.fragment else "node"
    new_remark = quote(f"{old_remark} [{tag}]", safe="")
    return urlunparse(parsed._replace(fragment=new_remark))


def fetch_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; SubChecker/1.0)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def write_sub_pair(plain_path: Path, b64_path: Path, entries: list[str]) -> None:
    plain_path.parent.mkdir(parents=True, exist_ok=True)
    plain_text = "\n".join(entries) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii")
    plain_path.write_text(plain_text, encoding="utf-8")
    b64_path.write_text(b64_text, encoding="utf-8")


def main() -> None:
    cfg = json.loads(Path("config/sources.json").read_text(encoding="utf-8"))
    timeout = int(cfg.get("timeout_seconds", 15))
    out_dir = Path(cfg.get("output_dir", "dist"))
    proto_root = out_dir / "by-protocol"
    out_dir.mkdir(parents=True, exist_ok=True)
    proto_root.mkdir(parents=True, exist_ok=True)

    manifest = []
    global_by_proto: dict[str, list[str]] = defaultdict(list)
    global_seen_by_proto: dict[str, set[str]] = defaultdict(set)

    for item in cfg.get("sources", []):
        src_url = item["url"]
        suffix = item.get("suffix", "checked")
        out_name = f"{build_output_slug(src_url, item.get('name'))}-{suffix}"
        try:
            raw = fetch_text(src_url, timeout=timeout)
            seen: set[str] = set()
            valid_entries: list[str] = []
            source_by_proto: dict[str, list[str]] = defaultdict(list)
            for entry in decode_subscription(raw):
                tagged = validate_and_tag_uri(entry, out_name)
                if tagged and tagged not in seen:
                    seen.add(tagged)
                    valid_entries.append(tagged)
                    source_by_proto[normalize_protocol(tagged)].append(tagged)
            if not valid_entries:
                manifest.append({"source": src_url, "status": "empty", "output": None})
                continue

            plain_path = out_dir / f"{out_name}.txt"
            b64_path = out_dir / f"{out_name}.b64.txt"
            write_sub_pair(plain_path, b64_path, valid_entries)

            proto_summary: dict[str, dict[str, object]] = {}
            for proto, proto_entries in sorted(source_by_proto.items()):
                proto_dir = proto_root / proto
                src_proto_plain = proto_dir / f"{out_name}.txt"
                src_proto_b64 = proto_dir / f"{out_name}.b64.txt"
                write_sub_pair(src_proto_plain, src_proto_b64, proto_entries)
                for node in proto_entries:
                    if node not in global_seen_by_proto[proto]:
                        global_seen_by_proto[proto].add(node)
                        global_by_proto[proto].append(node)
                proto_summary[proto] = {
                    "count": len(proto_entries),
                    "plain_file": f"by-protocol/{proto}/{src_proto_plain.name}",
                    "base64_file": f"by-protocol/{proto}/{src_proto_b64.name}",
                }

            manifest.append({
                "source": src_url,
                "status": "ok",
                "count": len(valid_entries),
                "plain_file": plain_path.name,
                "base64_file": b64_path.name,
                "by_protocol": proto_summary,
            })
        except Exception as exc:
            manifest.append({"source": src_url, "status": "error", "error": str(exc)})

    global_proto_manifest: dict[str, dict[str, object]] = {}
    for proto, nodes in sorted(global_by_proto.items()):
        proto_dir = proto_root / proto
        all_plain = proto_dir / f"All_{proto}_Sub.txt"
        all_b64 = proto_dir / f"All_{proto}_Sub.b64.txt"
        write_sub_pair(all_plain, all_b64, nodes)
        global_proto_manifest[proto] = {
            "count": len(nodes),
            "plain_file": f"by-protocol/{proto}/{all_plain.name}",
            "base64_file": f"by-protocol/{proto}/{all_b64.name}",
        }

    (out_dir / "manifest.json").write_text(
        json.dumps({"sources": manifest, "global_by_protocol": global_proto_manifest}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()