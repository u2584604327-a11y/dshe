# DSH 原包 v139：签名验收提案（未启用）

目标仅为原包 `com.dsh.android` 从 v138 同签覆盖到 v139。独立 `com.dsh.android.next` 不受本提案影响。[历史验签](https://github.com/u2584604327-a11y/dshe/actions/runs/40810972896/job/123240935006)仅证明已发布 v138 的包名、versionCode=138、公开证书；不证明候选 APK、密钥当前可解锁或真机可升级。

## 第一步：只验证材料，不签 APK

1. 仓库负责人先保护 `main`：需要受审 PR，限制直接与强制推送，保护 workflow 内容；签名环境 `dsh-browser-release` 仅允许 `main` 分支（不是同名标签），要求由不同于触发人的指定审核者审批，禁自审、管理绕过。当前未配置完成则不要触发。由维护者检查配置，代理不能自批。
2. 在同一环境保留已经填入的 5 项材料。为独立比对原始 PKCS#12 的完整性，另以环境 Secret `DSH_SIGNING_P12_SHA256` 存已知的准确文件摘要；不要写进仓库、workflow 输入、日志或聊天。GitHub 环境用于写 Secret 的公钥与 APK 发行证书不是一回事。不要复制或返回私钥、口令或密钥材料。
3. 仅在上述规则真实就绪并经明确授权后，审查并合入**本独立 verify-only 提案**。审核范围不包括 #80，也不包括签名、发布或部署。由仓库本人从保护后的 `main` 手动输入该 HEAD 的完整 SHA；先看无 Secret 的政策作业对分支、身份、SHA 和环境规则回执，再由独立审核者批准。
4. 保护作业再次向 GitHub 查真实审批记录，拒绝绕过、自审、无有效记录、分支变化或权限不足。一旦材料校验失败只返回门禁 PASS/FAIL，不返回路径、摘要值、异常细节或材料。PKCS#12 明文只在 JVM 内存，不写盘；无仓库检出、网络模型、APK、签名、发布或归档。

## 第二步：另行审核原包候选，未包含在此提案

- #80 保持 Draft。原包启动、probeBoot、活动配置输出、真实登录/SSE、既有插件与浏览器、受限代理的正常路径需各自复核；Next/主机/模拟器控制不能代替原包正式正向运行。保持 P47、审批、身份及工作区隔离，不能为使签名通过而放开启动门禁。
- 预期产物来自无 Secret 的构建作业，固定完整候选 SHA、已知 v138 签名输入和工具链。独立复核 APK 包名 `com.dsh.android`、versionCode 139、ARM64、来源/依赖和候选 SHA，并把可信构建运行身份/候选摘要列入单独批准。
- 拟签名作业只读经审核的 unsigned APK 和校验回执，不运行任何产品分支脚本、缓存、APK 或用户提供的可执行内容。以受保护 job 的可信工具签名，临时材料不离开 job；输出仅签名候选 + 非敏感来源/校验证据。此提案没有实际签名 job、正式发布配置或主线更改。
- 独立无 Secret 复核用 `verify_original_upgrade_identity.py` 检查经认证的 APK 摘要、包名、版本、ARM64、单签名证书、v2/v3 与对齐。静态通过后仍须 vivo 用已有 v138 真机验证覆盖安装、原数据留存、启动/配置、登录/流式/停止、重启及浏览器等，不卸载原包。

## 无生产凭据的复测

- 工作流分支/审批与材料回归使用合成配置及一次性合成 PKCS#12；从不读取本机真实证书。`JAVA_HOME_17_X64` 或 `JAVA_HOME` 指向可信 JDK 17，再从本目录运行 `python3 test_verify_workflow.py`（需要 Python 3.11+、PyYAML、jq）。默认读取本提案工作流，可用 `DSH_VERIFY_WORKFLOW` 指定检出中的同一文件。
- `python3 -m unittest test_original_upgrade_identity` 使用模拟 Android 工具输出，不能冒充实际 v139 APK 已构建或验签。

- `--historical-baseline` 只允许已核对的原始 v138 APK 完整 SHA-256。该版本是 v2 单签名、ARM64 运行库位于 assets，aapt 没有 native-code 行；此历史模式不能用来验收 v139。v139 仍须是原包、原证书、唯一 ARM64 ABI、v2 和 v3 全通过，并检查 16 KiB 对齐。
