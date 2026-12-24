#!/usr/bin/env python3
"""LFBIBI-DL: 把 LFBIBI-JD 优选清单转换成各代理客户端可直接导入的订阅。

输入:
  - 优选清单: https://raw.githubusercontent.com/lfbibi/LFBIBI-JD/main/nodes.txt
    每行格式 host:port#名称, 只是 Cloudflare 优选入口, 不是完整节点。
  - 节点模板: 环境变量 NODE_LINK 或同目录 node.txt 里的一条 vless:// / trojan://
    节点链接。转换时只替换服务器地址/端口和名称, UUID、SNI、Host、路径等
    其余参数原样保留。

输出:
  - sub          base64 订阅 (v2rayN / v2rayNG / 小火箭 Shadowrocket)
  - links.txt    明文节点链接 (同上, 方便复制单条)
  - singbox.json sing-box 完整配置 (sing-box / Hiddify / Karing)
  - clash.yaml   Mihomo 配置 (Clash Verge / Mihomo / FlClash)
  - status.json  条数与更新时间
"""
import base64
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SOURCE_URL = os.environ.get(
    "SOURCE_URL",
    "https://raw.githubusercontent.com/lfbibi/LFBIBI-JD/main/nodes.txt",
)
HERE = os.path.dirname(os.path.abspath(__file__))


def fetch_entries():
    req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "LFBIBI-DL"})
    text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        addr, _, name = line.partition("#")
        host, _, port = addr.rpartition(":")
        if not host:
            host, port = addr, "443"
        if "." not in host:
            continue
        entries.append({"host": host.strip(), "port": int(port or 443),
                        "name": name.strip() or host.strip()})
    return entries


def load_template():
    link = os.environ.get("NODE_LINK", "").strip()
    if not link:
        path = os.path.join(HERE, "node.txt")
        if os.path.exists(path):
            link = open(path, encoding="utf-8").read().strip().splitlines()[0].strip()
    if not link or "://" not in link:
        print("缺少节点模板: 请设置环境变量 NODE_LINK, 或在 node.txt 放一条 "
              "vless:// / trojan:// 节点链接", file=sys.stderr)
        sys.exit(2)
    return link


def parse_template(link):
    u = urllib.parse.urlparse(link)
    scheme = u.scheme.lower()
    if scheme not in ("vless", "trojan"):
        print(f"不支持的节点类型: {scheme} (只支持 vless / trojan)", file=sys.stderr)
        sys.exit(2)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    return {
        "scheme": scheme,
        "credential": urllib.parse.unquote(u.username or ""),
        "params": q,
        "sni": q.get("sni") or q.get("peer") or q.get("host") or u.hostname or "",
        "host_header": q.get("host") or q.get("sni") or u.hostname or "",
        "path": q.get("path") or "/",
        "network": q.get("type") or "tcp",
        "security": q.get("security") or ("tls" if scheme == "trojan" else "none"),
        "fp": q.get("fp") or "",
        "alpn": q.get("alpn") or "",
        "flow": q.get("flow") or "",
        "encryption": q.get("encryption") or "none",
    }


def build_link(tpl, entry):
    q = dict(tpl["params"])
    query = urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
    name = urllib.parse.quote(entry["name"], safe="")
    cred = urllib.parse.quote(tpl["credential"], safe="")
    return (f"{tpl['scheme']}://{cred}@{entry['host']}:{entry['port']}"
            f"?{query}#{name}")


def yaml_str(s):
    return json.dumps(str(s), ensure_ascii=False)


def build_clash(tpl, entries):
    lines = [
        "# LFBIBI-DL - Clash Verge / Mihomo / FlClash",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "proxies:",
    ]
    names = []
    for e in entries:
        names.append(e["name"])
        lines.append(f"  - name: {yaml_str(e['name'])}")
        lines.append(f"    type: {tpl['scheme']}")
        lines.append(f"    server: {yaml_str(e['host'])}")
        lines.append(f"    port: {e['port']}")
        if tpl["scheme"] == "vless":
            lines.append(f"    uuid: {yaml_str(tpl['credential'])}")
            if tpl["flow"]:
                lines.append(f"    flow: {yaml_str(tpl['flow'])}")
        else:
            lines.append(f"    password: {yaml_str(tpl['credential'])}")
        lines.append("    udp: true")
        if tpl["security"] in ("tls", "reality"):
            lines.append("    tls: true")
            lines.append(f"    servername: {yaml_str(tpl['sni'])}")
            if tpl["fp"]:
                lines.append(f"    client-fingerprint: {yaml_str(tpl['fp'])}")
            if tpl["alpn"]:
                alpn = ", ".join(yaml_str(a) for a in tpl["alpn"].split(","))
                lines.append(f"    alpn: [{alpn}]")
        if tpl["network"] == "ws":
            lines.append("    network: ws")
            lines.append("    ws-opts:")
            lines.append(f"      path: {yaml_str(tpl['path'])}")
            lines.append("      headers:")
            lines.append(f"        Host: {yaml_str(tpl['host_header'])}")
        elif tpl["network"] in ("grpc",):
            lines.append("    network: grpc")
            lines.append("    grpc-opts:")
            lines.append(f"      grpc-service-name: {yaml_str(tpl['params'].get('serviceName', ''))}")
    lines += [
        "proxy-groups:",
        "  - name: \"TG灵风-优选\"",
        "    type: select",
        "    proxies:",
        "      - \"自动测速\"",
    ]
    lines += [f"      - {yaml_str(n)}" for n in names]
    lines += [
        "  - name: \"自动测速\"",
        "    type: url-test",
        "    url: \"https://www.gstatic.com/generate_204\"",
        "    interval: 300",
        "    tolerance: 50",
        "    proxies:",
    ]
    lines += [f"      - {yaml_str(n)}" for n in names]
    lines += ["rules:", "  - MATCH,TG灵风-优选", ""]
    return "\n".join(lines)


def build_singbox(tpl, entries):
    outbounds = [
        {"type": "selector", "tag": "TG灵风-优选",
         "outbounds": ["自动测速"] + [e["name"] for e in entries],
         "default": "自动测速"},
        {"type": "urltest", "tag": "自动测速",
         "outbounds": [e["name"] for e in entries],
         "url": "https://www.gstatic.com/generate_204",
         "interval": "5m", "tolerance": 50},
    ]
    for e in entries:
        ob = {"type": tpl["scheme"], "tag": e["name"],
              "server": e["host"], "server_port": e["port"]}
        if tpl["scheme"] == "vless":
            ob["uuid"] = tpl["credential"]
            if tpl["flow"]:
                ob["flow"] = tpl["flow"]
        else:
            ob["password"] = tpl["credential"]
        if tpl["security"] in ("tls", "reality"):
            tls = {"enabled": True, "server_name": tpl["sni"]}
            if tpl["alpn"]:
                tls["alpn"] = tpl["alpn"].split(",")
            if tpl["fp"]:
                tls["utls"] = {"enabled": True, "fingerprint": tpl["fp"]}
            ob["tls"] = tls
        if tpl["network"] == "ws":
            ob["transport"] = {"type": "ws", "path": tpl["path"],
                               "headers": {"Host": tpl["host_header"]}}
        elif tpl["network"] == "grpc":
            ob["transport"] = {"type": "grpc",
                               "service_name": tpl["params"].get("serviceName", "")}
        outbounds.append(ob)
    outbounds.append({"type": "direct", "tag": "direct"})
    config = {
        "log": {"level": "info", "timestamp": True},
        "dns": {"servers": [{"type": "https", "tag": "remote",
                             "server": "1.1.1.1", "detour": "TG灵风-优选"}],
                "final": "remote"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": outbounds,
        "route": {"final": "TG灵风-优选", "auto_detect_interface": True},
    }
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


def main():
    entries = fetch_entries()
    if len(entries) < 10:
        print(f"优选清单条数异常: {len(entries)}, 保留旧订阅不覆盖", file=sys.stderr)
        sys.exit(1)
    tpl = parse_template(load_template())
    links = [build_link(tpl, e) for e in entries]
    outputs = {
        "links.txt": "\n".join(links) + "\n",
        "sub": base64.b64encode(("\n".join(links) + "\n").encode()).decode() + "\n",
        "clash.yaml": build_clash(tpl, entries),
        "singbox.json": build_singbox(tpl, entries),
        "status.json": json.dumps({
            "ok": True,
            "count": len(entries),
            "source": SOURCE_URL,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }, ensure_ascii=False, indent=2) + "\n",
    }
    for name, content in outputs.items():
        with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
            f.write(content)
    print(f"converted {len(entries)} entries -> sub / links.txt / clash.yaml / singbox.json")


if __name__ == "__main__":
    main()
