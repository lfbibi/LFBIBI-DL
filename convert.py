#!/usr/bin/env python3
"""LFBIBI-DL: 抓取公开免费节点订阅, 去重 + TCP 连通筛选, 转成三份客户端订阅。

输出:
  - sub          base64 订阅 (v2rayN / v2rayNG / 小火箭 Shadowrocket)
  - links.txt    明文节点链接
  - singbox.json sing-box 配置 (sing-box / Hiddify / Karing)
  - clash.yaml   Mihomo 配置 (Clash Verge / Mihomo / FlClash)
  - status.json  来源统计、条数与更新时间

每小时由 GitHub Actions 自动运行。TCP 连通只代表端口能连上, 不保证节点可用。
"""
import base64
import concurrent.futures
import json
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_TOTAL = int(os.environ.get("MAX_TOTAL", "300"))
SKIP_CHECK = os.environ.get("SKIP_CHECK") == "1"

SOURCES = [
    ("Pawdroid/Free-servers", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("free-nodes/v2rayfree", "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub"),
    ("snakem982/proxypool", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
    ("roosterkid/openproxylist", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_BASE64.txt"),
    ("Alirewa/V2ray-Configs", "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt"),
    ("haiwanai/free-nodes", "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt"),
    ("freenodess/freenodess", "https://raw.githubusercontent.com/freenodess/freenodess/main/output/v2ray-base64.txt"),
    ("chengaopan/AutoMergePublicNodes", "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt"),
    ("free18/v2ray", "https://raw.githubusercontent.com/free18/v2ray/main/v.txt"),
    ("ches2010/free-sub", "https://raw.githubusercontent.com/ches2010/free-sub/main/sub.txt"),
    # 黑名单全量, 只保留亚洲节点 (见 ASIA_ONLY_SOURCES)
    ("igareck/vpn-configs-for-russia", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt"),
]
PER_SOURCE_CAP = 150
# 这些源抓全量后只保留名称带亚洲旗帜的节点, 再截断到 PER_SOURCE_CAP
ASIA_ONLY_SOURCES = {"igareck/vpn-configs-for-russia"}
ASIA_CODES = {"JP", "SG", "HK", "TW", "KR", "MO", "ID", "TH", "VN", "MY",
              "PH", "BN", "KH", "LA", "MM", "IN", "MN"}
PROTOCOLS = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic")


def b64decode_text(s):
    s = re.sub(r"\s+", "", s.strip())
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode("utf-8", "replace")


def link_country(link):
    """从节点名里的旗帜 emoji 解出国家代码, 没有返回空串。"""
    name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else ""
    if link.lower().startswith("vmess://"):
        try:
            name = str(json.loads(b64decode_text(
                link[len("vmess://"):].split("#")[0])).get("ps") or name)
        except Exception:
            pass
    ris = [c for c in name if "\U0001F1E6" <= c <= "\U0001F1FF"]
    if len(ris) >= 2:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in ris[:2])
    return ""


def fetch_links(url, asia_only=False):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 LFBIBI-DL"})
    text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    if "://" not in text:
        try:
            text = b64decode_text(text)
        except Exception:
            return []
    links = []
    for line in text.splitlines():
        line = line.strip()
        if "://" in line and line.split("://", 1)[0].lower() in PROTOCOLS:
            links.append(line)
    if asia_only:
        links = [l for l in links if link_country(l) in ASIA_CODES]
    return links[:PER_SOURCE_CAP]


def clean_name(name, fallback):
    name = urllib.parse.unquote(name or "").strip()
    name = re.sub(r"https?://\S+", "", name).strip(" -_|")
    name = re.sub(r"\s+", " ", name)[:40].strip()
    return name or fallback


def parse_link(link):
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            d = json.loads(b64decode_text(link[len("vmess://"):].split("#")[0]))
            return {
                "type": "vmess", "link": link,
                "name": clean_name(d.get("ps"), "vmess"),
                "server": str(d.get("add", "")), "port": int(d.get("port") or 443),
                "uuid": str(d.get("id", "")), "alter_id": int(d.get("aid") or 0),
                "cipher": d.get("scy") or "auto",
                "network": d.get("net") or "tcp",
                "security": "tls" if d.get("tls") == "tls" else "none",
                "sni": d.get("sni") or d.get("host") or "",
                "host_header": d.get("host") or d.get("sni") or "",
                "path": d.get("path") or "/",
                "fp": d.get("fp") or "", "alpn": d.get("alpn") or "",
                "params": {}, "vmess": d,
            }
        if scheme == "ss":
            body, _, frag = link[len("ss://"):].partition("#")
            body, _, query = body.partition("?")
            if "@" in body:
                userinfo, _, hostport = body.rpartition("@")
                try:
                    userinfo = b64decode_text(userinfo)
                except Exception:
                    userinfo = urllib.parse.unquote(userinfo)
            else:
                decoded = b64decode_text(body)
                userinfo, _, hostport = decoded.rpartition("@")
            method, _, password = userinfo.partition(":")
            host, _, port = hostport.rpartition(":")
            return {
                "type": "ss", "link": link,
                "name": clean_name(frag, "ss"),
                "server": host.strip("[]"), "port": int(port or 8388),
                "method": method, "password": password,
                "network": "tcp", "security": "none", "sni": "",
                "host_header": "", "path": "/", "fp": "", "alpn": "",
                "params": dict(urllib.parse.parse_qsl(query)),
            }
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        node = {
            "type": "hysteria2" if scheme == "hy2" else scheme,
            "link": link,
            "name": clean_name(u.fragment, scheme),
            "server": u.hostname or "", "port": u.port or 443,
            "network": q.get("type") or "tcp",
            "security": q.get("security") or ("tls" if scheme in ("trojan", "hysteria2", "hy2", "tuic") else "none"),
            "sni": q.get("sni") or q.get("peer") or q.get("host") or "",
            "host_header": q.get("host") or q.get("sni") or "",
            "path": q.get("path") or "/",
            "fp": q.get("fp") or "", "alpn": q.get("alpn") or "",
            "flow": q.get("flow") or "",
            "params": q,
        }
        if scheme == "tuic":
            node["uuid"] = urllib.parse.unquote(u.username or "")
            node["password"] = urllib.parse.unquote(u.password or "")
        elif scheme in ("trojan", "hysteria2", "hy2"):
            node["password"] = urllib.parse.unquote(u.username or "")
            if u.password:
                node["password"] += ":" + urllib.parse.unquote(u.password)
        else:  # vless
            node["uuid"] = urllib.parse.unquote(u.username or "")
        return node
    except Exception:
        return None


def node_key(n):
    cred = n.get("uuid") or n.get("password") or ""
    return (n["type"], n["server"].lower(), n["port"], cred)


def tcp_check(node):
    if node["type"] in ("hysteria2", "tuic"):
        return None  # UDP 协议, 不做 TCP 检查
    start = time.time()
    try:
        with socket.create_connection((node["server"], node["port"]), timeout=2.5):
            return int((time.time() - start) * 1000)
    except Exception:
        return -1


def rename_link(node, name):
    link = node["link"]
    if node["type"] == "vmess":
        d = dict(node["vmess"])
        d["ps"] = name
        return "vmess://" + base64.b64encode(
            json.dumps(d, ensure_ascii=False).encode()).decode()
    base = link.split("#", 1)[0]
    return base + "#" + urllib.parse.quote(name, safe="")


def ys(s):
    return json.dumps(str(s), ensure_ascii=False)


def clash_proxy(n):
    lines = [f"  - name: {ys(n['name'])}",
             f"    type: {n['type']}",
             f"    server: {ys(n['server'])}",
             f"    port: {n['port']}"]
    q = n["params"]
    if n["type"] in ("vless", "vmess", "tuic"):
        lines.append(f"    uuid: {ys(n.get('uuid', ''))}")
    if n["type"] == "vmess":
        lines.append(f"    alterId: {n.get('alter_id', 0)}")
        lines.append(f"    cipher: {ys(n.get('cipher', 'auto'))}")
    if n["type"] in ("trojan", "ss", "hysteria2", "tuic"):
        lines.append(f"    password: {ys(n.get('password', ''))}")
    if n["type"] == "ss":
        lines.append(f"    cipher: {ys(n.get('method', 'aes-256-gcm'))}")
    if n["type"] == "hysteria2":
        if q.get("obfs"):
            lines.append(f"    obfs: {ys(q['obfs'])}")
            lines.append(f"    obfs-password: {ys(q.get('obfs-password', ''))}")
        if q.get("insecure") in ("1", "true"):
            lines.append("    skip-cert-verify: true")
    if n["type"] == "tuic":
        lines.append(f"    congestion-controller: {ys(q.get('congestion_control', 'bbr'))}")
        if q.get("allow_insecure") in ("1", "true"):
            lines.append("    skip-cert-verify: true")
    lines.append("    udp: true")
    if n.get("flow"):
        lines.append(f"    flow: {ys(n['flow'])}")
    if n["security"] in ("tls", "reality") and n["type"] in ("vless", "vmess", "trojan", "tuic"):
        lines.append("    tls: true")
        if n["sni"]:
            lines.append(f"    servername: {ys(n['sni'])}")
        if n["fp"]:
            lines.append(f"    client-fingerprint: {ys(n['fp'])}")
        if n["alpn"]:
            lines.append("    alpn: [" + ", ".join(ys(a) for a in n["alpn"].split(",")) + "]")
        if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
            lines.append("    skip-cert-verify: true")
    if n["security"] == "reality":
        lines.append("    reality-opts:")
        lines.append(f"      public-key: {ys(q.get('pbk', ''))}")
        lines.append(f"      short-id: {ys(q.get('sid', ''))}")
    if n["network"] == "ws":
        lines.append("    network: ws")
        lines.append("    ws-opts:")
        lines.append(f"      path: {ys(n['path'])}")
        if n["host_header"]:
            lines.append("      headers:")
            lines.append(f"        Host: {ys(n['host_header'])}")
    elif n["network"] == "grpc":
        lines.append("    network: grpc")
        lines.append("    grpc-opts:")
        lines.append(f"      grpc-service-name: {ys(q.get('serviceName', ''))}")
    elif n["network"] in ("h2", "http"):
        lines.append("    network: h2")
        lines.append("    h2-opts:")
        lines.append(f"      path: {ys(n['path'])}")
        if n["host_header"]:
            lines.append(f"      host: [{ys(n['host_header'])}]")
    return lines


def build_clash(nodes):
    lines = ["# LFBIBI-DL - Clash Verge / Mihomo / FlClash",
             "mixed-port: 7890", "allow-lan: false", "mode: rule",
             "log-level: info", "ipv6: false", "proxies:"]
    for n in nodes:
        lines += clash_proxy(n)
    names = [n["name"] for n in nodes]
    lines += ["proxy-groups:",
              "  - name: \"TG灵风-免费节点\"", "    type: select",
              "    proxies:", "      - \"自动测速\""]
    lines += [f"      - {ys(x)}" for x in names]
    lines += ["  - name: \"自动测速\"", "    type: url-test",
              "    url: \"https://www.gstatic.com/generate_204\"",
              "    interval: 300", "    tolerance: 50", "    proxies:"]
    lines += [f"      - {ys(x)}" for x in names]
    lines += ["rules:", "  - MATCH,TG灵风-免费节点", ""]
    return "\n".join(lines)


def singbox_outbound(n):
    q = n["params"]
    type_map = {"ss": "shadowsocks"}
    ob = {"type": type_map.get(n["type"], n["type"]), "tag": n["name"],
          "server": n["server"], "server_port": n["port"]}
    if n["type"] in ("vless", "vmess", "tuic"):
        ob["uuid"] = n.get("uuid", "")
    if n["type"] == "vmess":
        ob["alter_id"] = n.get("alter_id", 0)
        ob["security"] = n.get("cipher", "auto")
    if n["type"] in ("trojan", "hysteria2", "tuic"):
        ob["password"] = n.get("password", "")
    if n["type"] == "ss":
        ob["method"] = n.get("method", "aes-256-gcm")
        ob["password"] = n.get("password", "")
    if n.get("flow"):
        ob["flow"] = n["flow"]
    if n["type"] == "hysteria2" and q.get("obfs"):
        ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
    if n["type"] == "tuic":
        ob["congestion_control"] = q.get("congestion_control", "bbr")
    if n["security"] in ("tls", "reality") or n["type"] in ("hysteria2", "tuic"):
        tls = {"enabled": True}
        if n["sni"]:
            tls["server_name"] = n["sni"]
        if n["alpn"]:
            tls["alpn"] = n["alpn"].split(",")
        if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true") \
                or q.get("allow_insecure") in ("1", "true"):
            tls["insecure"] = True
        if n["fp"]:
            tls["utls"] = {"enabled": True, "fingerprint": n["fp"]}
        if n["security"] == "reality":
            tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""),
                              "short_id": q.get("sid", "")}
        ob["tls"] = tls
    if n["network"] == "ws":
        ob["transport"] = {"type": "ws", "path": n["path"],
                           "headers": {"Host": n["host_header"]} if n["host_header"] else {}}
    elif n["network"] == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}
    elif n["network"] in ("h2", "http"):
        ob["transport"] = {"type": "http", "path": n["path"],
                           "host": [n["host_header"]] if n["host_header"] else []}
    elif n["network"] == "httpupgrade":
        ob["transport"] = {"type": "httpupgrade", "path": n["path"],
                           "host": n["host_header"]}
    return ob


def build_singbox(nodes):
    names = [n["name"] for n in nodes]
    outbounds = [
        {"type": "selector", "tag": "TG灵风-免费节点",
         "outbounds": ["自动测速"] + names, "default": "自动测速"},
        {"type": "urltest", "tag": "自动测速", "outbounds": names,
         "url": "https://www.gstatic.com/generate_204",
         "interval": "5m", "tolerance": 50},
    ] + [singbox_outbound(n) for n in nodes] + [{"type": "direct", "tag": "direct"}]
    config = {
        "log": {"level": "info", "timestamp": True},
        "dns": {"servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1",
                             "detour": "TG灵风-免费节点"}], "final": "remote"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": outbounds,
        "route": {"final": "TG灵风-免费节点", "auto_detect_interface": True},
    }
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


def main():
    all_nodes, seen, stats = [], set(), []
    for source, url in SOURCES:
        try:
            links = fetch_links(url, asia_only=source in ASIA_ONLY_SOURCES)
        except Exception as e:
            stats.append({"source": source, "fetched": 0, "error": str(e)[:80]})
            print(f"{source}: fetch failed {e}")
            continue
        kept = 0
        for link in links:
            node = parse_link(link)
            if not node or not node["server"] or "." not in node["server"]:
                continue
            key = node_key(node)
            if key in seen:
                continue
            seen.add(key)
            node["source"] = source
            all_nodes.append(node)
            kept += 1
        stats.append({"source": source, "fetched": len(links), "kept": kept})
        print(f"{source}: fetched {len(links)}, kept {kept}")
    print(f"total deduped: {len(all_nodes)}")
    if len(all_nodes) < 20:
        print("节点条数异常, 保留旧订阅不覆盖", file=sys.stderr)
        sys.exit(1)

    if SKIP_CHECK:
        nodes = all_nodes[:MAX_TOTAL]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool:
            latencies = list(pool.map(tcp_check, all_nodes))
        alive = []
        for node, ms in zip(all_nodes, latencies):
            if ms is None:
                node["latency_ms"] = None
                alive.append(node)
            elif ms >= 0:
                node["latency_ms"] = ms
                alive.append(node)
        print(f"tcp alive: {len(alive)}/{len(all_nodes)}")
        if len(alive) >= 20:
            alive.sort(key=lambda n: (n["latency_ms"] is None, n["latency_ms"] or 9999))
            nodes = alive[:MAX_TOTAL]
        else:
            print("连通条数异常, 不做筛选", file=sys.stderr)
            nodes = all_nodes[:MAX_TOTAL]

    # 统一命名: 保留原名, 重名加序号
    used = {}
    for i, n in enumerate(nodes, 1):
        base = n["name"]
        if base in used:
            used[base] += 1
            n["name"] = f"{base} #{used[base]}"
        else:
            used[base] = 1
    links = [rename_link(n, n["name"]) for n in nodes]
    outputs = {
        "links.txt": "\n".join(links) + "\n",
        "sub": base64.b64encode(("\n".join(links) + "\n").encode()).decode() + "\n",
        "clash.yaml": build_clash(nodes),
        "singbox.json": build_singbox(nodes),
        "status.json": json.dumps({
            "ok": True, "count": len(nodes),
            "protocols": {t: sum(1 for n in nodes if n["type"] == t)
                          for t in sorted({n["type"] for n in nodes})},
            "sources": stats,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }, ensure_ascii=False, indent=2) + "\n",
    }
    for name, content in outputs.items():
        with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
            f.write(content)
    print(f"published {len(nodes)} nodes -> sub / links.txt / clash.yaml / singbox.json")


if __name__ == "__main__":
    main()
