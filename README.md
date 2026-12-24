# LFBIBI-DL

把 [LFBIBI-JD](https://github.com/lfbibi/LFBIBI-JD) 每小时测速发布的 Cloudflare
优选清单，转换成各代理客户端可直接导入的订阅。每小时自动更新。

## 订阅地址

| 适用客户端 | 订阅地址 |
|---|---|
| v2rayN / v2rayNG / 小火箭 Shadowrocket | `https://raw.githubusercontent.com/lfbibi/LFBIBI-DL/main/sub` |
| sing-box / Hiddify / Karing | `https://raw.githubusercontent.com/lfbibi/LFBIBI-DL/main/singbox.json` |
| Clash Verge / Mihomo / FlClash | `https://raw.githubusercontent.com/lfbibi/LFBIBI-DL/main/clash.yaml` |

明文节点链接在 `links.txt`，可复制单条导入。

## 使用方法

- **v2rayN / v2rayNG**：订阅分组 → 添加订阅 → 粘贴 `sub` 地址 → 更新订阅。
- **小火箭 Shadowrocket**：右上角 + → 类型选 Subscribe → 粘贴 `sub` 地址。
- **sing-box / Hiddify / Karing**：添加配置/订阅 → 粘贴 `singbox.json` 地址。
- **Clash Verge / Mihomo / FlClash**：订阅 → 新建 → 粘贴 `clash.yaml` 地址 → 导入。

节点名为 `TG灵风-优选NN·地区`，按优选清单测速排名排列；Clash 与 sing-box
配置里带「自动测速」组，可自动选最快的一条。

## 转换原理

优选清单每行是 `IP/域名:443#名称`，只是 Cloudflare 优选入口。转换程序
`convert.py` 以一条真实节点链接为模板，只把服务器地址换成优选入口，
UUID、SNI、Host、路径等参数原样保留，生成上面三种格式。

模板链接通过仓库 Actions Secret `NODE_LINK` 注入，不写进代码。生成的订阅
文件包含节点参数，属于公开订阅，拿到地址的人都能使用。

## 说明

- 免费节点，不保证可用性与速度，失效时更新订阅或换一条。
- 重要账号不要走免费节点。
- 本站累计条数与更新时间见 `status.json`。
