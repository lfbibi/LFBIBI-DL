# LFBIBI-DL

每小时抓取公开免费节点订阅，去重、TCP 连通筛选后，转换成各代理客户端
可直接导入的订阅。由 GitHub Actions 自动更新。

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

Clash 与 sing-box 配置里带「自动测速」组，会自动选延迟最低的一条。

## 来源

节点来自以下公开免费订阅仓库，版权归原作者，本仓库只做格式转换与聚合：

- Pawdroid/Free-servers
- free-nodes/v2rayfree
- snakem982/proxypool
- roosterkid/openproxylist
- Alirewa/V2ray-Configs
- haiwanai/free-nodes
- freenodess/freenodess
- chengaopan/AutoMergePublicNodes
- free18/v2ray
- ches2010/free-sub
- igareck/vpn-configs-for-russia（黑名单全量，仅保留亚洲节点）

每轮统计见 `status.json`。

## 说明

- 免费节点，不保证可用性与速度；TCP 连通只代表端口能连上，不等于能用。
  失效时更新订阅，或在自动测速组里换一条。
- 重要账号不要走免费节点。
- 每小时第 37 分钟自动更新一次。
