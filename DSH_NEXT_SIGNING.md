# DSH Next 长期签名配置

由发行负责人在自己信任的电脑上生成一次专用 PKCS#12 密钥，或选用已经专供 DSH Next 的合法密钥。下列命令会提示输入密码。先确认目标文件不存在，并在运行时保留第一条命令的权限设置。

```bash
umask 077
keytool -genkeypair -keystore dsh-next.p12 -storetype PKCS12 -alias dsh-next \
  -keyalg RSA -keysize 4096 -validity 12000 -dname 'CN=DSH Next'
keytool -exportcert -keystore dsh-next.p12 -storetype PKCS12 -alias dsh-next \
  -file dsh-next-public.der
sha256sum dsh-next-public.der
```

将 `dsh-next.p12` 放入加密离线备份，密码存入受控密码管理器，并确认备份可用。只提交或交接公开 DER 证书的 64 位小写十六进制 SHA-256。安装包会校验 `P50OriginalNodeFixedChild.java` 中的 `STANDALONE_CERTIFICATE`。

1. 为仓库默认分支 `main` 启用分支保护，限制合并和签名工作流更改权限。 [分支设置](https://github.com/u2584604327-a11y/dshe/settings/branches)
2. 创建 `dsh-next-release-signing` environment。仅允许 `main`，要求发行审批并禁止自审。 [环境设置](https://github.com/u2584604327-a11y/dshe/settings/environments)
3. 在该 environment 创建两个 Secret。把 PKCS#12 文件的单行 Base64 存入 `DSH_NEXT_KEYSTORE_B64`，把密码存入 `DSH_NEXT_KEYSTORE_PASSWORD`。Base64 也是私钥材料。使用可信电脑直接写入 GitHub Secrets。

支持 GitHub CLI 时，可从受保护文件直接写入第一个 Secret。

```bash
base64 -w0 < dsh-next.p12 | gh secret set DSH_NEXT_KEYSTORE_B64 \
  --repo u2584604327-a11y/dshe --env dsh-next-release-signing
```

得到正式签名候选包的授权后，从受保护默认分支运行 **DSH Next protected APK signing**，输入已经审查的完整源码 SHA。签名 job 由 environment 审批后执行。候选产物包含 APK、源码和签名指纹记录、SHA256SUMS。正式发布仍需通过完整 ARM64 安装、运行、同签覆盖升级和其他发行门禁。
