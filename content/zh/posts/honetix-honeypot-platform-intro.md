---
title: "为什么我放弃了 HFish，自己搭了一套多蜜罐平台 Honetix"
date: 2026-12-22T11:00:00-03:30
draft: false

translationKey: honetix-honeypot-platform-intro
slug: honetix-honeypot-platform-intro

tags: ["Honetix", "Honeypot", "Cowrie", "OpenCanary", "Heralding", "H0neytr4p", "Security", "DotNet", "Vue"]
categories: ["engineering"]

summary: "记录放弃 HFish、基于四个开源蜜罐自建 Honetix 聚合分析平台的动机、容器网络隔离方案、TTY 终端回放实现与踩坑，以及整体架构。本文是蜜罐系列开篇，后续会陆续整理样本分析。"
---

## 写在前面

在公网跑了几台机器之后，每天看着 SSH 登录失败日志不断滚动，迟早会产生一个朴素的念头：干脆专门放几个蜜罐，看看外面到底是谁在扫、在爆破、在往机器上丢什么东西。

最开始我也像大多数人一样先试了现成的方案——HFish。跑了一段时间之后，最终还是决定把它撤掉，换成**成熟开源蜜罐 + 自研控制面 Honetix** 的组合。

这篇文章是这个系列的开篇，主要聊清楚为什么没用 HFish、为什么要自己写 Honetix、这四个蜜罐怎么分工和隔离，以及顺手介绍一个我自己觉得挺有意思的功能——Cowrie TTY 终端回放播放器。后面有空会陆续把抓到的恶意样本、有意思的交互会话拆出来单独写。

![Honetix 全球态势大屏](/images/honetix/big-screen.png)
*独立的 `/screen` 全球态势大屏：ECharts 世界地图实时渲染攻击弧线、来源地区排行、节点在线状态与最新捕获样本（节点名与攻击源 IP 已打码）。*

## 为什么不用 HFish

HFish 的优点很明确：开箱即用，中文文档友好，自带一批常见协议和后台界面，如果只是想快速起一个蜜罐看看热闹，它确实省事。

但它有几个点跟我自己的部署习惯和需求不太合得来：

- **运行权限过重**。当时部署 `threatbook/hfish-server:latest` 需要直接开 `privileged: true` 和 `network_mode: host`。对于一个故意暴露在公网、专门吸引攻击流量的容器来说，把宿主机网络和特权模式直接交出去，隔离边界几乎等于没有，这跟我其他服务坚持的最小权限原则冲突太明显。
- **核心是闭源黑盒**。作为一款背后有商业安全厂商的免费工具，它的服务端镜像并不是完全开源透明的。跑在自己 VPS 上、还直面公网扫描流量的组件，我更希望每一层都在可控范围内，不依赖外部平台或黑盒二进制。
- **定制和分析空间有限**。等真正开始关心后续分析，比如想把 TTY 终端录屏嵌入自己的界面回放、按 SHA-256 去重集中管理样本、统一做双源 GeoIP 补全、接自己现有的 Keycloak OIDC 登录、输出带只读 Token 鉴权的纯文本 IOC 黑名单订阅源（给防火墙直接拉取）时，现成的一体化蜜罐就很难顺手扩展了。

## 为什么要自己开发 Honetix

这里先划清边界：**我没有重新实现任何蜜罐协议栈**。模拟 SSH/Telnet 交互、伪造数据库握手、识别 Web 漏洞利用这些事情，社区里早就有非常成熟的项目在做了，自己重写既低效又容易写出真正的漏洞。

我要自研的只是上面那一层**控制面和数据分析台**——Honetix。它负责把分布在多个节点、不同种类蜜罐的日志和捕获文件统一收拢过来，做成顺手的工作流：

- 多节点 Gzip 批量事件采集，新节点首次上报自动注册；
- 按 SHA-256 去重的 TTY 录屏与恶意样本存储，前端内置 `asciinema-player` 直接回放交互过程，样本支持文本安全预览、ZIP 打包下载和一键跳转 VirusTotal；
- 聚合攻击源 IP、独立命令和爆破账密，支持下钻回对应的原始会话，以及一键导出 `TXT / CSV / JSON` 或订阅 `/api/ioc/blocklist`；
- MaxMind GeoLite2（City / ASN）+ DB-IP City Lite 双源地理归属查询与 ETag 定时热更新；
- 面向 Telegram、Discord 和通用 Webhook 的规则告警（登录成功、命令执行、新样本、高频扫描、节点离线），带排除 CIDR 和同源冷却抗噪；
- 独立的 `/screen` 全球态势大屏，基于 ECharts 和 SignalR 实时推送。

技术栈选的都是自己平时最顺手的：后端 `.NET 11 + ASP.NET Core + EF Core (PostgreSQL) + SignalR`，前端 `Vue 3 + TypeScript + Element Plus + Tailwind CSS v4 + ECharts`，统一认证直接复用已有的 `Keycloak OIDC (PKCE + JWT)`，采集端则是用 Python 标准库写的零第三方依赖插件/脚本。

整体链路大概是这样：

![Honetix 采集与分析架构图](/images/honetix/architecture.png)

公网流量打到各节点的四个蜜罐容器（各自隔离网桥 + `iptables` / `tc` 限速）→ 零依赖 Python 采集插件或只读 Sidecar 通过 `HTTPS` 以 Gzip 批量推送事件、按 SHA-256 `HEAD`/`PUT` 去重上传 TTY 与样本 → `Honetix.Api` 统一写入 PostgreSQL 与本地去重存储，并通过 SignalR 实时推送到 Vue 3 控制台和态势大屏。

## 控制台长什么样

比起文字罗列，直接看几张界面更直观。

![Honetix 态势总览](/images/honetix/dashboard.png)
*态势总览页：支持按 24h / 72h / 7d 查看攻击趋势、攻击深度漏斗、协议与事件分类占比以及客户端指纹排行。*

![恶意样本库与脚本预览](/images/honetix/samples.png)
*样本库：按 SHA-256 去重归档 Cowrie 和 H0neytr4p 捕获到的载荷，支持文本安全预览、ZIP 打包下载和跳转 VirusTotal。图中是一个典型的多架构 `curl.sh` dropper（IP 已打码）。*

## 挺有意思的一个功能：TTY 终端回放播放器

光看命令列表有时候很难还原攻击者到底干了什么，比如对方有没有输错命令、有没有用退格、或者脚本是怎么循环刷屏的。Cowrie 原生会把每个交互会话录成二进制的 TTY 日志，所以我干脆在会话详情抽屉里嵌了一个在线回放器，直接像看视频一样重放整个入侵过程。

![攻击会话与 TTY 终端回放](/images/honetix/session-replay.png)
*会话详情抽屉：整合事件时间线、关联样本和基于 `asciinema-player` 的 Cowrie 终端录屏回放，支持 `1x / 2x / 4x` 倍速播放。图中是一段在 `/proc/[0-9]*/maps` 和 `/proc/mounts` 里循环查杀竞品木马的 Telnet 会话。*

实现本身其实出奇地轻量：

- **Cowrie 的 TTY 格式很简单**：每一帧前面就是一个 24 字节的小端二进制头，依次是 `op`（打开 / 关闭 / 写入）、`ttyId`、`length`、`direction`（输入 / 输出 / 非交互指令）以及秒和微秒时间戳，后面紧跟 `length` 字节载荷。
- **服务端实时转 `asciicast v2`**：`CowrieTtyConverter.cs` 把这些二进制帧流式解码成标准的 `asciicast v2` JSONL（`[elapsed, "o", text]`），并在 header 里设好 `idle_time_limit: 2.0` 自动压缩发呆时间，前端直接交给 `asciinema-player` 渲染，再在顶栏配了 `1x / 2x / 4x` 倍速切换。

## 四个蜜罐怎么分工，以及怎么把它们"关进笼子"

四个蜜罐不是随便堆在一起的，我特意按攻击面把端口拆开，避免互相抢端口：

| 蜜罐 | 角色定位 | 开放端口 / 协议 | 接入 Honetix 方式 |
| :--- | :--- | :--- | :--- |
| **Cowrie** | 高交互 SSH/Telnet 壳，录 TTY、抓下载/上传样本 | TCP `22`、`23`（容器内 `2222`、`2223`） | 内置 `output_honetix` 输出插件 |
| **H0neytr4p** | Web 漏洞陷阱，捕获请求和上传载荷 | TCP `80`（开启 wildcard 陷阱匹配） | 独立 `h0neytr4p-shipper` Sidecar |
| **Heralding** | 专攻凭证捕获 | TCP `110` (POP3)、`143` (IMAP)、`1080` (SOCKS5)、`5432` (PostgreSQL) | 独立 `heralding-shipper` Sidecar |
| **OpenCanary** | 铺开常见基础设施扫描面 | TCP `21` (FTP)、`1433` (MSSQL)、`3306` (MySQL)、`3389` (RDP)、`5900` (VNC)、`6379` (Redis)、`8080` (HTTP Proxy)、`9418` (Git)、`27017` (MongoDB)；UDP `69` (TFTP)、`123` (NTP)、`161` (SNMP)、`5060` (SIP) | `PyLogger` 内置 `HonetixHandler` |

部署这四个容器时，相比以前裸跑 HFish，我把隔离做得比较彻底：

- **非 root + 只读根文件系统 + 丢掉所有 Capabilities**：四个蜜罐全部配了 `cap_drop: [ALL]`、`read_only: true`、`no-new-privileges:true` 和 `cpus: 0.3`（Sidecar 限制 `0.1`），运行用户是非 root 的 UID（如 `2000:2000` 或 `65534:65534`）。
- **不用 root 绑定低端口**：在 Compose 里给容器加了 `sysctls: net.ipv4.ip_unprivileged_port_start: 0`，非特权用户也能直接监听 `21`、`69`、`80`、`110`、`123`、`143`、`161` 这些 1024 以下的端口（`heralding` 额外保留了 `NET_BIND_SERVICE`）。
- **显式 IPv4 绑定 + 独立网桥 + `DOCKER-USER` 防护**：所有端口映射都显式写成 `0.0.0.0:<port>:<port>`，避免 `docker-proxy` 监听 IPv6 绕开 IPv4 `DOCKER-USER` 规则。每个蜜罐各占一个固定命名的 bridge（`br-cowrie`、`br-opencanary`、`br-heralding`、`br-h0neytr4p`），配套脚本挂成 systemd 服务：
  - 入站用 `connlimit` 和 `hashlimit` 同时卡单 IP 并发、单 IP 速率和全局速率（OpenCanary 单独限了 UDP）；
  - 出站直接拦截回环、RFC1918 内网、Docker 网段、Tailscale `100.64.0.0/10` 以及云厂商元数据地址 `169.254.0.0/16`；
  - 对 OpenCanary、Heralding、H0neytr4p，出站除 DNS 外**只放行 TCP 443**，刚好够上报 Honetix，其他主动外连一律 `DROP`；
  - 用 `tc qdisc ... root tbf` 把出站带宽卡在 `512kbit`，防止异常流量把 VPS 带宽打满或被拿去做放大跳板。
- **采集插件零第三方依赖**：四个采集器全部只用 Python 标准库（`urllib`、`gzip`、`hashlib`、`queue`、`threading`），可以直接挂载进官方镜像或 `python:3.13-alpine` 运行。Cowrie 和 OpenCanary 走内置扩展直接上报；Heralding 和 H0neytr4p 不改动官方镜像，配 `logrotate`（`copytruncate`）和只读 Sidecar 维护 `*.state.json` 做断点续传。

## 后续计划

Honetix 本身现在已经稳定跑起来了，源码和基础架构也基本定型。接下来这个系列打算把重心从"怎么搭"转到"看到了什么"：

- 从 Cowrie / H0neytr4p 抓到的恶意样本静态分析（下载脚本、ELF 木马、挖矿/僵尸网络载荷）；
- 有意思的 TTY 交互回放拆解（除了自动化脚本，偶尔也会碰到手敲命令的）；
- 不同协议的爆破账密、高频扫描源和命令分布观察；
- 蜜罐部署后的抗噪、封禁反馈与 IOC 订阅联动经验。

如果你也在自己折腾蜜罐或者做类似的聚合分析平台，欢迎交流。
