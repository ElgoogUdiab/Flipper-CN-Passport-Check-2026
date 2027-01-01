# 参与 Passport Check

欢迎提交兼容性报告、可复现的测试、文档改进和代码修改。项目用于离线比对 2026 年披露的中国电子护照签名证书名单。

## 报告问题

请先描述预期结果和实际结果。NFC 相关问题可以附上这些信息：

- Passport Check 版本、固件名称和版本，以及固件 API 版本（如有）。
- **Test NFC link** 结束后的提示，例如 `ISO 14443-4B ready`。扫描中的 `NFC A` 或 `NFC B` 只表示当前尝试的协议。
- 失败步骤、状态字、返回长度，以及是否能稳定复现。

**请勿在公开 Issue 或 PR 中发布个人证件信息。** 不要提交护照照片、MRZ、证件号、出生或到期日期、芯片 UID、原始射频报文、EF.SOD、其他数据组或调试转储。直接抄写错误提示即可。

## 本地检查

按 [README 的构建步骤](README.md#从源码构建) 安装开发依赖和 F7 SDK。激活虚拟环境后，在仓库根目录执行以下命令。

```sh
export UFBT_HOME="$PWD/.ufbt"
python tools/make_list.py --check
python tests/test_app.py
(cd app && ufbt)
python tests/arm_smoke.py
git diff --check
```

主机测试使用公开测试向量和合成数据。ARM 测试运行编译出的 FAP，通过固定报文模拟芯片。若改动 NFC 交互，请说明哪些结果来自模拟器，哪些来自授权的实机测试。没有硬件时可以注明未做实测。

## 提交修改

- 尽量让每个 PR 解决一个问题。说明复现步骤、改动原因和验证结果。
- 协议或解析修改请补充合成测试。读卡失败、证书歧义和未知格式都不应产生 `No match`。
- `app/snapshot.h` 由 `tools/make_list.py` 生成。历史快照如需更正，请注明公开来源、文件摘要和差异，保留原有事件范围。
- 请保留第三方版权及许可证声明。新增依赖或数据来源时更新 [第三方说明](THIRD_PARTY_NOTICES.md)。
- 提交前用 `git diff --cached` 确认未包含本机路径、个人数据、密钥或构建产物。

原创贡献按本项目的 [MIT 许可证](LICENSE) 提供。第三方材料继续适用其各自条款。
