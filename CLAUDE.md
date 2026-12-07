# claude-vault

Claude Code 插件(TypeScript):凭证放 macOS 钥匙串,按目录授权,注入环境变量,输出里自动打码。这里只写读代码看不出来的事;用法看 `README.md`。

## 检查命令

`.claude/` 被 `.gitignore` 忽略,所以检查脚本放在 `scripts/check.sh`(不要改 `.gitignore`)。改了代码收工前跑,并在回复里贴命令和结果:

```bash
scripts/check.sh                # 只查「现在的内容还没有通过凭证」的块
scripts/check.sh manifest tests # 点名查
scripts/check.sh all            # 全查(整个项目才几秒,和不带参数差不多)
scripts/check.sh --status       # 只看每块有没有凭证,不跑检查
```

- `manifest`(约 2 秒):`plugin.json`、`hooks.json` 是不是合法 JSON,再跑 `claude plugin validate .`(会真去解析 `hooks/register.tsx`,语法错、模块加载不了都在这里报)。它的「author 缺失」警告是老样子,不算失败。
- `tests`(约 4 秒):`claude plugin test .`,跑 `hooks/` 下所有 `*.test.ts(x)`(33 个),在和钩子真实运行相仿的环境里。属于「有界面的块」。
- 通过凭证:每块通过时把内容指纹记进 `.git/check-pass/`;内容一变凭证作废;改了 `scripts/check.sh` 本身所有凭证作废。

## 没查到的(别说「应该没问题」)

- **没有 TypeScript 类型检查**。本机没装 `tsc`,也不为检查去装。`~/.npm/_npx/` 的缓存里有 `typescript`,用它按 `tsconfig.json` 跑会报 106 个类型错(多是 `noUncheckedIndexedAccess` 的「可能是 undefined」),所以不能当检查用;插件运行时只做语法解析,不做类型检查,这些错实际不影响运行。
- **面板的实际观感**只能在真实的 Claude Code 里打开 `/vault` 点一遍(`hooks/ui.tsx` 的各个视图、输入框上方的按钮、复制提示)。渲染测试只验结构,不验好不好看。
- **钥匙串、授权对话框、导入导出文件**这类要碰真实系统的路径没有自动化测试;动了 `register.tsx` 里读写钥匙串、调 `osascript` 的部分,要自己在本机用一个测试凭证点一遍。别拿真实凭证试。

## 踩过的坑

- 接收 `$` 的函数必须写在 `hooks/register.tsx` 顶层;其他文件只放纯函数(不碰 `$`、不碰系统),这样测试才能直接 import。
- `claude plugin validate` / `test` 要用和当前 Claude Code 同版本的 `claude` 命令,版本不一致会校验出假问题。
- `tsconfig.json` 和 `.claude-plugin/types/` 是 Claude Code 加载插件时自动生成的,不要手改、不要提交(`tsconfig.json` 已被忽略;`.claude-plugin/types/` 没被忽略,所以它会算进检查脚本的指纹——Claude Code 重新生成它之后,两块的通过凭证会作废,重跑一次检查即可)。`types/index.d.ts`(根目录的)才是自己写的类型。
- `.claude/vault.json` 是本机的凭证清单数据,被忽略,不要读出来贴到别处,不要提交。
- 长密钥分片存钥匙串,每次写入都要读回校验(提交 `d49617c`):不要图省事改成一次写入。
- 清理功能会清空所有凭证、授权和日志(`bdcaffb`、`52519b9`):改它时要保证「孤儿判断」不会把全部凭证都当成孤儿。
