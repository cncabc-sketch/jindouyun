<div align="center">

# 筋斗云 JindouYun

**一个筋斗，十万八千里。**

一台 VPS 出 8 个住宅代理出口 · VPNGate 节点管理与 HTTP / SOCKS5 多出口网关（V2）

[![License](https://img.shields.io/badge/License-GPL--3.0-334155?style=flat-square)](LICENSE)

</div>

## 这是什么

筋斗云把 [VPNGate](https://www.vpngate.net/) 的免费节点变成一个**能自己照顾自己的多出口代理网关**：

- **一台出 8 个出口**（默认 4 个、最多 8 个，端口 7928 起顺延），每个出口独立钉一个节点，**指纹浏览器一号一 IP**
- 不用套 3x-ui：每个出口就是现成的带账号密码 HTTP / SOCKS5 代理口，填进指纹浏览器/软件就能用
- 每出口按**国家 + IP 类型（住宅 / 机房）**选线，节点失效自动同国换优；也可亲手挑 IP 钉住（固定 IP 模式）
- **TCP + UDP 节点都收**（V2 新增）：很多国家的好节点是 UDP，旧版用不上，V2 全放行
- 每个节点带 **IP 纯净度评分 + 共享风险估算（分开标）**：纯净度看 IP 干不干净，共享看多少人在共用，按用途选口
- **驱动 API**：带令牌的编程接口，脚本和 AI 助手可查出口、切节点、列节点池
- 出口双重排他（节点 ID + IP），几个号绝不撞同一个出口 IP

适合：指纹浏览器多开一号一 IP；给设备、脚本、AI 工具准备干净的住宅出口；注册海外服务前先看 IP 干不干净、共享高不高。

> 志愿池礼仪：VPNGate 是志愿者提供的免费池，出口够用就好、别无上限硬开，池子跑没了大家都没得用。默认 4 出口就是这个考虑。

> 本项目是 YouTube 频道 **《八戒哥科技》** 的配套开源项目，搭建和使用教程见频道视频。
>
> 频道主页：[youtube.com/@bajiegekeji](https://www.youtube.com/@bajiegekeji)
> TG 交流群：https://t.me/bajiewankeji
>  同系列简易版：[盘丝洞](https://github.com/cncabc-sketch/pansidong) —— 给现成节点套住宅 IP，一键安装、新手友好
> 
> 📺 第 1 集：[我一口气注册了3个Muse账号，全部秒过！没年龄验证、没等待区｜最新Muse注册方法](https://youtu.be/Vhx3PbfrEl4) —— 用筋斗云的住宅 IP 注册 Muse，全过程实录
> 

## 界面预览

> 以下为 V2 新版面板截图（演示数据渲染，IP 为文档示例地址）。

**出口总览**：每个出口各自钉一个节点，一号一 IP；纯净度、共享风险、延迟、服务器负载一眼看清。

![出口总览](docs/screenshots/panel-overview.png)

**节点池**：按国家/类型/状态筛选、按纯净度排序，看中哪个 IP 点行尾「切到出口」直接切换。

![节点池](docs/screenshots/panel-pool.png)

**设置**：选线与探测、共用代理账号、面板账号、Scamalytics 纯净度数据源都在一页。

![设置](docs/screenshots/panel-settings.png)

**驱动 API**：让脚本和 AI 助手直接驱动筋斗云，查出口、切节点、列节点池。

![驱动 API](docs/screenshots/panel-api.png)

## 相比原版的增强

本项目基于 [AimiliVPN](https://github.com/baoweise-bot/aimili-vpngate) v2.1.5 二次开发，以下功能为本项目新增 / 修复（详见 [CHANGES.md](CHANGES.md)）：

0. **V2 多出口引擎** —— 一台出 8 个独立出口、UDP 节点支持、节点池直切、驱动 API、新版仪表盘 UI（详见下方 V2 更新）
1. **节点批量检测** —— 列表页一键检测本页全部节点，不用一个个点
2. **国家筛选修复** —— 修复国家下拉被锁死、只能看到一个国家的问题
3. **面板内代理设置** —— 代理账号、密码、协议类型（HTTP+SOCKS5 / 仅 HTTP / 仅 SOCKS5）直接在设置里改
4. **IP 纯净度检测** —— 节点表新增纯净度列（配置 Scamalytics Key 后以其欺诈分为主数据源，proxycheck.io、ip-api.com 兜底，按 IP 缓存 7 天）
5. **纯净度优先的自动切换** —— 固定地区模式下节点失效时，先比纯净度、再比存活时长、最后比延迟；没测过的候选会在切换时现测
6. **节点列表按纯净度排序** —— 纯净度高的节点排在前面，没测过的排在后面
7. **节点存活时长** —— 节点表新增「存活」列（VPNGate 上报的连续在线时长）；同纯净度时优先存活久的节点，连续跑了几十天的节点远比刚上线的更不容易中途掉线换 IP，注册养号更稳

## 快速开始

环境：一台 Linux VPS（Ubuntu / Debian 等），root 权限，能访问 vpngate.net。

```bash
# 克隆本仓库后，用自带脚本一键源码部署
git clone https://github.com/cncabc-sketch/jindouyun.git
cd jindouyun
bash install.sh
```

部署完成后：

- Web 面板：`http://<服务器IP>:8787/<秘密路径>/`（首次安装随机生成账号/密码/秘密路径，安装完成打印一次，请保存）
- 代理出口：`socks5://<账号>:<密码>@<服务器IP>:7928` 起，出口 1–8 对应端口 7928–7935（HTTP 与 SOCKS5 同端口；云厂商安全组记得放行 8787 与 7928–7935）
- 指纹浏览器：每个浏览器环境填一个出口，一号一 IP
- 驱动 API：令牌在服务器 `vpngate_data/engine/api_token`，接口 `GET /api/v1/exits`、`POST /api/v1/exits/<n>/switch`、`GET /api/v1/nodes`（仅本机/白名单）
- 服务管理：`systemctl status aimilivpn`
- 从 V1 升级：直接重跑安装脚本，老单出口配置自动迁移为出口 1 策略，面板账号不变

更完整的部署方式（Docker、二进制包等）见原版文档 [docs/UPSTREAM_README.md](docs/UPSTREAM_README.md)。

## 使用要点

- **自动选线最省心**：每出口选好国家 + 住宅 IP，节点断了会自动换同国的，优先换纯净度高的
- **亲手挑 IP**：出口卡「🎯 挑 IP」或节点池行尾「切到出口」直接钉住某个 IP
- **与盘丝洞拼用**：手机要抗封节点链接时，用同系列 [盘丝洞](https://github.com/cncabc-sketch/pansidong) 出 HY2/Reality，出站指向筋斗云某个出口——盘丝洞负责连，筋斗云负责挑 IP
- VPNGate 节点是志愿者提供的家用电脑，上下线频繁是常态，**不要把它当付费机场用**
- 注册重要账号前，先在面板里点一下节点的「检测纯净度」，分数高再用
- **纯净度数据源（可选）**：在 [Scamalytics](https://scamalytics.com) 申请免费 API（每月 5,000 次），在面板「网关设置与自检 → IP 纯净度数据源」里把欢迎邮件里的 user / key / 接口主机填进去即可（保存立即生效；也可用环境变量 `SCAMALYTICS_API_USER`、`SCAMALYTICS_API_KEY`、`SCAMALYTICS_API_HOST` 注入，面板保存优先），纯净度即改为按欺诈分计算（纯净度 = 100 − 欺诈分），比 proxycheck.io 的「当过代理就扣分」更能区分节点；不配置则沿用原数据源。本地另有每日 150 次的用量上限保护免费额度

## 服务器推荐

本项目一台 VPS 就能跑。以下为博主在用的商家推荐链接，通过链接购买博主可获得少量返佣，不影响你的价格。

| 商家 | 特点 | 链接 |
| --- | --- | --- |
| 搬瓦工 BandwagonHost | 老牌 VPS 商家，有 CN2 GIA 等对国内友好的线路，低价入门款就够跑本项目 | [进入官网](https://bandwagonhost.com/aff.php?aff=86437) |

## 致谢与许可

- 本项目基于 **AimiliVPN**（作者 [baoweise-bot](https://github.com/baoweise-bot)）v2.1.5 二次开发，原项目文档保留在 [docs/UPSTREAM_README.md](docs/UPSTREAM_README.md)
- 节点数据来自 [VPNGate](https://www.vpngate.net/)（筑波大学学术研究项目）
- 本项目以 **GPL-3.0** 许可发布，与原项目保持一致；修改过的文件清单见 [CHANGES.md](CHANGES.md)

## 法律声明

本项目仅供网络技术学习与研究使用。使用者应遵守所在国家和地区的法律法规，因使用本项目产生的任何后果由使用者自行承担。
