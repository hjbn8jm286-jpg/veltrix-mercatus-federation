# Veltrix Federation

> **Sovereign by Design. Connected by Choice.**  
> 生而自治，自由互联。

开放式、递归式、高自治、可独立部署的**数字通信联邦**基础设施。  
**Veltrix Mail** 是联邦原生邮件应用，不是整个工程的唯一核心。

## 当前阶段

**Phase 1 — Genesis 0.1.0（待用户审核）**

未经用户批准，禁止进入 Phase 2 Identity。

## 双鹰关系

| 轨道 | 工程 | 说明 |
|------|------|------|
| Eagle-A | Veltrix Bridge / AOS（既有） | 多机编排与智能体外壳 — **不得破坏** |
| Eagle-B | `veltrix-federation`（本仓库） | 通信联邦基础设施 — **独立目录，不覆盖 Bridge** |
| （并行） | Veltrix Native Kernel | 自研内核轨道，与联邦分仓，互不侵入 |

## 快速开始（Genesis）

```bash
cd veltrix-federation
./scripts/run_tests.sh
./scripts/dev_up.sh
./scripts/health_check.sh
export VF_TOKEN=dev-operator-a-token
./scripts/veltrix genesis root create --label veltrix --name "Veltrix"
# Admin UI (real API): http://127.0.0.1:8787/admin/
```

## 文档

- Phase 0: `docs/PHASE_0_REPORT.md`
- Phase 1: `docs/genesis/PHASE_1_REPORT.md` 及同目录其余 Genesis 规范

## 原则摘要

1. 不得强制所有通信经过官方服务器。  
2. 官方关闭后，已建联自治域仍应能独立通信。  
3. 域默认隔离；上级默认无下级解密权。  
4. AI 不得自行突破权限/资源/预算。  
5. 域名控制权 ≠ 密码学身份。
