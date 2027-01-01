import base64
import hashlib
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse, urlunparse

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


def validate_and_tag_uri(uri: str, tag: str, exclude_insecure: bool = True) -> str | None:
    scheme = normalize_protocol(uri)

    if scheme == "vmess":
        ep_info = parse_vmess_endpoint(uri)
        if not ep_info:
            return None
        _, _, security = ep_info
        if exclude_insecure and security == "none":
            return None
        parsed = urlparse(uri)
        old_remark = unquote(parsed.fragment) if parsed.fragment else "vmess"
        new_remark = quote(f"{old_remark} [{tag}]", safe="")
        return urlunparse(parsed._replace(fragment=new_remark))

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
    return urlunparse(parsed._replace(fragment=new_remark))


def fetch_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; SubFilter/1.0)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def main() -> None:
    cfg = json.loads(Path("config/sources.json").read_text(encoding="utf-8"))
    timeout = int(cfg.get("timeout_seconds", 15))
    exclude_insecure = bool(cfg.get("exclude_insecure", True))

    out_dir = Path(cfg.get("output_dir", "dist"))
    filtered_dir = out_dir / "filtered"
    filtered_dir.mkdir(parents=True, exist_ok=True)

    filtered_manifest = []
    for item in cfg.get("sources", []):
        src_url = item["url"]
        suffix = item.get("suffix", "verified")
        slug = build_output_slug(src_url, item.get("name"))
        out_name = f"{slug}-{suffix}"
        out_file = filtered_dir / f"{out_name}.txt"

        try:
            raw = fetch_text(src_url, timeout=timeout)
            seen: set[str] = set()
            kept: list[str] = []
            for entry in decode_subscription(raw):
                tagged = validate_and_tag_uri(entry, out_name, exclude_insecure=exclude_insecure)
                if not tagged or tagged in seen:
                    continue
                seen.add(tagged)
                kept.append(tagged)

            out_file.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
            filtered_manifest.append({
                "name": out_name,
                "source": src_url,
                "status": "ok",
                "count": len(kept),
                "file": f"filtered/{out_file.name}",
            })
        except Exception as exc:
            filtered_manifest.append({"name": out_name, "source": src_url, "status": "error", "error": str(exc)})

    manifest_path = out_dir / "manifest.json"
    report: dict[str, object] = {}
    if manifest_path.exists():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                report = loaded
        except Exception:
            report = {}

    report["exclude_insecure"] = exclude_insecure
    report["filtered_sources"] = filtered_manifest
    manifest_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()