# Secure Ops Manager

一个零第三方依赖的本地凭证、项目与服务器管理器。扫描后会自动生成“项目/服务器 → 用途 → 凭证”的匹配清单，高置信项默认选中，冲突和未匹配项可先修改再批量应用。它不保存私钥正文或密码，只管理文件路径、安全存储引用、指纹、用途和关联关系。

同一份注册表可由三种入口使用：

- Codex 插件技能：用自然语言扫描、登记、关联、检查和解析凭证。
- 通用 CLI：任何 Agent 或脚本通过 `secureops --json ...` 获取稳定 JSON。
- 本地 Web UI：通过 `secureops ui` 打开轻量管理界面。

## 快速开始

```sh
# 查看状态；不会初始化或写入注册表
secureops --json state

# macOS 只需安装一次后台服务
secureops service install

# 以后直接打开这个固定地址，无需再运行命令
open http://127.0.0.1:8765/

# 只读界面
secureops ui --read-only

# 扫描默认凭证目录，同时在常见项目目录中发现关系
secureops --json scan --discover-common-projects

# 分开指定凭证目录和项目发现目录
secureops --json scan --only-roots --root /path/to/credentials --project-root /path/to/projects

# 自动登记并绑定扫描出的高置信关系
secureops --json scan --only-roots --root /path/to/credentials --project-root /path/to/projects --apply-high-confidence

# 查看项目所需的一项凭证引用
secureops --json resolve --project PROJECT_ID --purpose PURPOSE --environment production

# 只生成 SSH 命令，不连接
secureops --json server command --id SERVER_ID

# Tailscale SSH：只填一个 Tailscale IP
secureops --json server add --connection-method tailscale-ssh --tailscale-ip 100.64.0.10
```

所有写操作都必须显式调用。删除只删除注册表记录，不删除凭证文件；整理操作只复制并校验，保留原文件。Web UI 只监听回环地址，使用每次启动生成的临时令牌，并且不会从网页直接登录服务器。

匹配分两层：先用路径、Bundle ID、Team ID、Profile UUID、Key ID 和 SSH `IdentityFile` 做可解释的规则匹配；仅将未匹配或冲突项放入脱敏 `agent_review` 分析包。独立 UI 不内置模型 API Key，也不会默认把本机元数据发往外部。

页面打开后会自动运行只读发现，并将 `~/.ssh/id_xxx` 与同名 `.pub` 公钥配成密钥对。标准 SSH 可在保存服务器时自动登记选中的密钥引用；Tailscale SSH 不绑定本地私钥。macOS 登录后台进程若因系统隐私权限无法读取 `Documents` 项目文件，会自动使用安装服务时生成的只读项目元数据索引重新计算匹配；索引不保存项目源码、配置正文或密钥正文。

完整的 Agent/HTTP 调用约定见 [`skills/secure-ops-manager/references/http-api.md`](skills/secure-ops-manager/references/http-api.md)。
