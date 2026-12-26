# GitHub Privacy Check

<p align="center">
  <a href="https://github.com/Huaxiyao/github-privacy-check/actions/workflows/ci.yml">
    <img src="https://github.com/Huaxiyao/github-privacy-check/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/Huaxiyao/github-privacy-check/releases/latest">
    <img src="https://img.shields.io/github/v/release/Huaxiyao/github-privacy-check?label=Release" alt="Latest Release" />
  </a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-0F5C57" alt="Zero Dependencies" />
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-orange" alt="License: MIT" />
  </a>
</p>

在公开仓库之前，先看清别人会拿到什么。这个中文 Skill 附带一个离线 Python 脚本，可以独立检查导出目录、ZIP 以及本地 Git 历史。它适合检查自己准备分享的项目。

## 快速体验

下载 [发布包](https://github.com/Huaxiyao/github-privacy-check/releases/latest)，解压后从 `github-privacy-check` 目录运行。使用 Python 3.10 或更新版本，历史模式需要 Git，均无需安装第三方 Python 包。

```sh
python tests/test_check.py
python scripts/check.py ../release.zip
python scripts/check.py ../my-project --history
```

也可以把整个文件夹放到应用的 Skill 目录，例如 [Codex](https://developers.openai.com/codex/skills/) 的 `~/.agents/skills/` 或 [Antigravity](https://antigravity.google/docs/skills/) 的 `~/.gemini/config/skills/`。从新会话请求“使用 github-privacy-check 检查我准备发布的项目，只做本地检查”。

## 怎样读结果

| 退出码 | 含义 | 建议 |
| --- | --- | --- |
| 0 | 已扫描部分没有命中规则 | 继续核对身份信息、附件和实际发布范围 |
| 1 | 有待复核项目 | 根据类型和位置核实，确认是否适合公开 |
| 2 | 有未检查完的内容，可能同时存在命中 | 查看所有 gap 和 review，补查遗漏 |

例如 `zip:3` 代表压缩包中的第 3 项，`line` 是首次命中行号。脚本不会打印匹配文本。目录路径显示为短指纹，便于减少报告中的隐私信息。可在本地用下面的方式核对某个相对路径。

```sh
python -c "import hashlib; print(hashlib.sha256('docs/notes.md'.encode()).hexdigest()[:12])"
```

## 能力边界

- 规则检查常见邮箱、中国大陆手机号候选、用户目录、部分凭据格式、含敏感参数的链接和高风险文件名。用 `--terms-file` 追加发布目录外的私有词表。真实姓名、学校、截图和自然语言里的身份线索仍需人工检查。
- 普通目录扫描包含隐藏及未跟踪文件，跳过 .git 和链接。历史模式覆盖本地引用可达的最近 300 个提交，可能包含尚未公开的分支。两种模式的结果都不等于远程仓库现状。
- 仅用于受信任的本地输入。文件、ZIP 和文本有检查上限，详见 [操作说明](SKILL.md)。脚本没有上传、自动修改或在线验证凭据的功能。
- GitHub 的 [noreply 邮箱](https://docs.github.com/en/account-and-profile/reference/email-addresses-reference) 能隐藏私人邮箱，但仍然关联账号。如凭据已泄露，请参考 [GitHub 处理指引](https://docs.github.com/en/code-security/tutorials/remediate-leaked-secrets/remediating-a-leaked-secret)。

[MIT 许可证](LICENSE)
