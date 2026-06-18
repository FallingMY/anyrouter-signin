<div align="center">

# AnyRouter Auto Sign-In

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)

**Cross-platform CLI tool for automatic sign-in at AnyRouter**

跨平台 AnyRouter 自动签到工具

</div>

---

## 🇬🇧 English

### Overview

AnyRouter is a VPN/proxy service provider. This tool automatically performs daily sign-in to collect free traffic rewards.

Features:
- **Cross-platform** — Works on Linux, macOS, and Windows (via WSL or native Python)
- **No GPG / `pass` dependency** — Credentials stored in simple JSON config
- **Auto WAF bypass** — Handles `acw_sc__v2` Cloudflare-style challenge
- **Session caching** — Avoids repeated logins; auto re-login when session expires
- **Network resilience** — Waits for network, retries on failure with exponential backoff
- **CLI friendly** — Colorful terminal output, `--clear` to reset session, `--version`

### Quick Start

```bash
# 1. Clone or download
git clone https://github.com/FallingMY/anyrouter-signin.git
cd anyrouter-signin

# 2. Install dependency
pip install requests

# 3. Configure credentials
cp config.example.json config.json
# Edit config.json with your AnyRouter username and password

# 4. Run
python anyrouter_signin.py
```

### CLI Options

| Flag | Description |
|------|-------------|
| (no flag) | Sign in now |
| `--clear` | Clear cached session |
| `--version` / `-V` | Show version |
| `--help` | Show help message |

### Automate with Cron

```bash
# Sign in daily at 9:00 AM
crontab -e
0 9 * * * cd /path/to/anyrouter-signin && python anyrouter_signin.py
```

### Files

| File | Purpose |
|------|---------|
| `anyrouter_signin.py` | Main script |
| `config.json` | Credentials (user-created, gitignored) |
| `config.example.json` | Config template |
| `~/.local/share/anyrouter-signin/session.json` | Cached session (auto-managed) |
| `~/.local/share/anyrouter-signin/signin.log` | Log file |

### Disclaimer

This tool is provided for **educational purposes only**. Users are solely responsible for compliance with AnyRouter's Terms of Service. The author assumes no liability for any misuse or consequences arising from the use of this software.

---

## 🇨🇳 中文

### 概述

AnyRouter 是一个 VPN/代理服务提供商。该工具自动执行每日签到以获取免费流量奖励。

功能特点：
- **跨平台** — 支持 Linux、macOS 和 Windows（WSL 或原生 Python）
- **无 GPG / `pass` 依赖** — 凭证明文存储于 JSON 配置文件
- **自动 WAF 绕过** — 处理 `acw_sc__v2` 反爬挑战
- **Session 缓存** — 避免重复登录；session 过期自动重新登录
- **网络容错** — 等待网络就绪，失败时指数退避重试
- **CLI 友好** — 彩色终端输出，`--clear` 重置 session，`--version` 查看版本

### 快速开始

```bash
# 1. 克隆或下载
git clone https://github.com/FallingMY/anyrouter-signin.git
cd anyrouter-signin

# 2. 安装依赖
pip install requests

# 3. 配置账号
cp config.example.json config.json
# 编辑 config.json，填入 AnyRouter 的用户名和密码

# 4. 运行
python anyrouter_signin.py
```

### CLI 参数

| 参数 | 说明 |
|------|------|
| （无参数） | 立即签到 |
| `--clear` | 清除缓存的 session |
| `--version` / `-V` | 显示版本号 |
| `--help` | 显示帮助信息 |

### 定时任务（Cron）

```bash
# 每天上午 9:00 自动签到
crontab -e
0 9 * * * cd /path/to/anyrouter-signin && python anyrouter_signin.py
```

### 文件说明

| 文件 | 用途 |
|------|------|
| `anyrouter_signin.py` | 主脚本 |
| `config.json` | 配置文件（需用户创建，已 gitignore） |
| `config.example.json` | 配置模板 |
| `~/.local/share/anyrouter-signin/session.json` | Session 缓存（自动管理） |
| `~/.local/share/anyrouter-signin/signin.log` | 日志文件 |

### 免责声明

本工具仅供**学习研究**使用。用户需自行遵守 AnyRouter 的服务条款。作者不对因使用本软件产生的任何后果承担责任。

---

## 📜 License / 许可证

[MIT](LICENSE) © 2026 Falling_MY
