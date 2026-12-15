# Windows 适配实施计划

将现有 macOS 命令行工具移植到 Windows，保留 Python 3.9+、零第三方依赖和原有 SSO 流程。两端共用命令、非敏感配置和连接逻辑，按平台选择凭据后端和网卡发现方式。只为程序的套接字选择出口，保持系统代理、路由和 DNS 设置不变。

## 凭据和命令行

- [x] 在 tests/test_windows.py 模拟 Win32 凭据接口，检查中文密码、按账号隔离、凭据不存在、访问失败和内存释放。验证原实现无法通过。
- [x] 在 keychain.py 按平台分派，新增 Windows 凭据管理器后端。更新 cli.py 的提示并运行测试。

## 网络和使用说明

- [x] 为混合物理和虚拟网卡、指定中文名称或索引、无效网卡、Fake-IP 和套接字字节序编写测试，确认原实现无法通过。
- [x] 在 net_bypass.py 接入 Windows 网卡信息，将物理网卡索引用于 UDP 和 TCP。验证本机自动选择及套接字设置。
- [x] 更新 README.md 和 pyproject.toml，核对 PowerShell 使用方式。运行 `python -m unittest discover -s tests -v`（设置 PYTHONPATH=src），检查分支差异，不发起真实认证。
