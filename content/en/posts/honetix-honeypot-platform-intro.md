---
title: "Why I Dropped HFish and Built My Own Multi-Honeypot Platform, Honetix"
date: 2026-12-22T11:00:00-03:30
draft: false

translationKey: honetix-honeypot-platform-intro
slug: honetix-honeypot-platform-intro

tags: ["Honetix", "Honeypot", "Cowrie", "OpenCanary", "Heralding", "H0neytr4p", "Security", "DotNet", "Vue"]
categories: ["engineering"]

summary: "Why I moved away from HFish to a self-built control plane (Honetix) sitting on top of four open-source honeypots, how each sensor is isolated, and how the Cowrie TTY replay player works. This kicks off a series that will cover captured malware samples next."
---

## Introduction

After running a few public servers for a while and watching SSH login failures scroll past every day, you eventually have the same simple thought: why not put up a few dedicated honeypots and see who is scanning, what credentials they are trying, and what payloads they are dropping?

Like most people, I started with a turnkey option: HFish. After running it for a bit, I decided to retire it and switch to **four mature open-source honeypots paired with a self-built control plane, Honetix**.

This post kicks off a series. Here I cover why I stopped using HFish, why I built Honetix, how the four honeypots are split up and locked down, and one feature I especially like: the Cowrie TTY terminal replay player. Future posts will dive into captured malware samples and interesting sessions.

![Honetix Global Situational Awareness Screen](/images/honetix/big-screen.png)
*The standalone `/screen` big-screen view: an ECharts world map rendering live attack arcs, top source countries, online sensor status, and latest captured samples (node names and attacker IPs redacted).*

## Why Not HFish

HFish has clear strengths: it works out of the box, supports common protocols, and comes with a ready-made dashboard. If you just want to spin up a honeypot quickly and see what hits it, it is convenient.

It just clashed with how I wanted to deploy and analyze things:

- **Overly broad container privileges.** Running `threatbook/hfish-server:latest` in my setup required `privileged: true` and `network_mode: host`. For a container intentionally exposed to the public internet to attract hostile traffic, handing over host networking and privileged mode eliminates most of the isolation boundary and breaks the least-privilege baseline I keep for everything else.
- **Closed-source core.** Even though the community edition is free, the server binary is not fully open source and carries commercial lineage. For a component directly facing internet scanners on my own VPS hosts, I prefer full visibility and zero dependency on an opaque image.
- **Limited room for custom analysis.** Once I started caring about actual triage—embedding Cowrie TTY session replays, deduplicating malware samples by SHA-256, running dual-source GeoIP enrichment, plugging into my existing Keycloak OIDC setup, and serving a read-only token-authenticated IOC blocklist feed for firewalls—an all-in-one honeypot got in the way fast.

## Why Build Honetix

To be clear: **I did not reimplement a single honeypot protocol stack.** Emulating SSH/Telnet shells, faking database handshakes, and catching web exploit attempts are already solved well by open-source projects, and rewriting them would be slow and risky.

What I built is purely the **control plane and analysis console** on top—Honetix. It pulls logs and captured artifacts from multiple sensors across nodes into one clean workflow:

- Multi-node Gzip-batched event ingestion with automatic node registration on first report;
- SHA-256 deduplicated storage for TTY recordings and malware samples, with an embedded `asciinema-player` for session replay, safe text preview for scripts, ZIP downloads, and quick links to VirusTotal;
- Aggregated attacker IPs, executed commands, and brute-force credentials with drill-down back to raw sessions, plus `TXT / CSV / JSON` exports and a `/api/ioc/blocklist` subscription endpoint;
- Dual-source GeoIP lookups using MaxMind GeoLite2 (City / ASN) and DB-IP City Lite with scheduled ETag hot-reloading;
- Rule-based alerting to Telegram, Discord, and generic webhooks (successful login, command execution, new sample, high-rate scan, node offline) with CIDR exclusions and per-source cooldowns;
- A standalone dark-mode `/screen` map view driven by ECharts and SignalR real-time updates.

The stack is simply what I am most productive in: `.NET 11 + ASP.NET Core + EF Core (PostgreSQL) + SignalR` on the backend, `Vue 3 + TypeScript + Element Plus + Tailwind CSS v4 + ECharts` on the frontend, `Keycloak OIDC (PKCE + JWT)` for console authentication, and zero-dependency Python standard-library shippers on each honeypot node.

Here is how the pipeline fits together:

![Honetix Ingestion and Analysis Architecture](/images/honetix/architecture.png)

Internet traffic hits four containerized honeypots on each node (each behind its own bridge network with `iptables` and `tc` limits) → zero-dependency Python plugins or read-only sidecars ship events over `HTTPS` in Gzip batches and upload TTY logs/samples via SHA-256 `HEAD`/`PUT` deduplication → `Honetix.Api` persists everything into PostgreSQL and local deduplicated storage, then pushes live updates over SignalR to the Vue 3 console and big-screen view.

## Inside the Console

A few screenshots give a better feel than a feature list.

![Honetix Overview Dashboard](/images/honetix/dashboard.png)
*Overview dashboard: 24h / 72h / 7d attack trends, depth funnel, protocol and event category breakdowns, and client fingerprint rankings.*

![Malware Sample Library and Script Preview](/images/honetix/samples.png)
*Sample library: payloads captured by Cowrie and H0neytr4p deduplicated by SHA-256, with safe text preview, ZIP export, and VirusTotal lookups. Shown here is a typical multi-architecture `curl.sh` dropper (IPs redacted).*

## A Fun Feature: The TTY Terminal Replay Player

Reading a flat list of commands often loses the texture of a session—typos, retries, backspaces, or loops spamming the terminal. Since Cowrie records interactive sessions as binary TTY logs, I embedded an online replay player right inside the session detail drawer so you can watch a session unfold like a video.

![Attack Session and TTY Terminal Replay](/images/honetix/session-replay.png)
*Session detail drawer combining the event timeline, linked samples, and an `asciinema-player` replay of a Cowrie session with `1x / 2x / 4x` speed controls. Shown here is a Telnet session looping through `/proc/[0-9]*/maps` and `/proc/mounts` to kill rival botnet processes.*

The implementation is surprisingly lightweight:

- **Cowrie's TTY format is simple.** Each frame starts with a 24-byte little-endian header containing `op` (open / close / write), `ttyId`, `length`, `direction` (input / output / non-interactive command), and second/microsecond timestamps, followed by `length` bytes of payload.
- **On-the-fly conversion to `asciicast v2`.** `CowrieTtyConverter.cs` decodes the binary stream into standard `asciicast v2` JSONL (`[elapsed, "o", text]`) with `idle_time_limit: 2.0` to compress long pauses, auto-sizes the terminal dimensions, highlights shell prompts, and hands the result straight to `asciinema-player` with `1x / 2x / 4x` playback controls.

## How the Four Honeypots Are Split and Isolated

Rather than piling overlapping services together, the four honeypots partition the port surface cleanly:

| Honeypot | Role | Exposed Ports / Protocols | Honetix Integration |
| :--- | :--- | :--- | :--- |
| **Cowrie** | High-interaction SSH/Telnet shell with TTY recording and payload capture | TCP `22`, `23` (container `2222`, `2223`) | Built-in `output_honetix` plugin |
| **H0neytr4p** | Web vulnerability trap capturing requests and uploaded payloads | TCP `80` (wildcard trap matching enabled) | Dedicated `h0neytr4p-shipper` sidecar |
| **Heralding** | Credential harvesting across common services | TCP `110` (POP3), `143` (IMAP), `1080` (SOCKS5), `5432` (PostgreSQL) | Dedicated `heralding-shipper` sidecar |
| **OpenCanary** | Broad infrastructure scan surface | TCP `21` (FTP), `1433` (MSSQL), `3306` (MySQL), `3389` (RDP), `5900` (VNC), `6379` (Redis), `8080` (HTTP Proxy), `9418` (Git), `27017` (MongoDB); UDP `69` (TFTP), `123` (NTP), `161` (SNMP), `5060` (SIP) | Built-in `PyLogger` `HonetixHandler` |

Compared to running HFish with host networking and `privileged: true`, every sensor is tightly boxed in:

- **Non-root, read-only rootfs, zero capabilities.** All four honeypot containers run with `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`, `cpus: 0.3` (sidecars at `0.1`), and non-root UIDs (such as `2000:2000` or `65534:65534`).
- **Low ports without root.** Setting `sysctls: net.ipv4.ip_unprivileged_port_start: 0` lets unprivileged processes bind directly to ports below 1024 like `21`, `69`, `80`, `110`, `123`, `143`, and `161` (`heralding` additionally keeps `NET_BIND_SERVICE`).
- **Explicit IPv4 bindings, dedicated bridges, and `DOCKER-USER` guards.** Every port mapping explicitly binds `0.0.0.0:<port>:<port>` so `docker-proxy` does not listen on IPv6 and bypass IPv4 `DOCKER-USER` rules. Each sensor sits on its own named bridge (`br-cowrie`, `br-opencanary`, `br-heralding`, `br-h0neytr4p`) guarded by a systemd unit:
  - Ingress rules apply `connlimit` and `hashlimit` for per-IP concurrency, per-IP rate, and global rate (with separate UDP rules on OpenCanary);
  - Egress rules drop loopback, RFC1918 private ranges, Docker subnets, Tailscale `100.64.0.0/10`, and cloud metadata `169.254.0.0/16`;
  - For OpenCanary, Heralding, and H0neytr4p, outbound traffic is restricted to **DNS plus TCP 443 only**—just enough to ship events to Honetix;
  - `tc qdisc ... root tbf` caps egress bandwidth at `512kbit` so a misbehaving sensor can never saturate a VPS link or act as an amplification relay.
- **Zero-dependency Python shippers.** All four collectors use only Python's standard library (`urllib`, `gzip`, `hashlib`, `queue`, `threading`) and mount cleanly into upstream images or `python:3.13-alpine`. Cowrie and OpenCanary push straight from inside the process; Heralding and H0neytr4p leave the upstream images untouched, using `logrotate` (`copytruncate`) and read-only sidecars with `*.state.json` offset tracking for resumable shipping.

## What Comes Next

Honetix itself is now stable and running smoothly. From here, this series will shift from how the platform is built to what actually shows up inside it:

- Static analysis of malware samples captured by Cowrie and H0neytr4p (dropper scripts, ELF binaries, botnet and miner payloads);
- Walkthroughs of interesting TTY session replays (alongside the flood of automated scripts, real humans occasionally wander in);
- Credential, command, and scanning patterns across protocols;
- Noise filtering, blocking workflows, and feeding `/api/ioc/blocklist` into firewalls.

If you are running your own honeypots or building a similar aggregation setup, feel free to compare notes.
