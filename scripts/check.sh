#!/usr/bin/env bash
# 一键检查:改完代码、收工之前跑。
#
#   scripts/check.sh                 只查「当前内容还没有通过凭证」的部分
#   scripts/check.sh all             全部都查(发版前用)
#   scripts/check.sh <部分>...       只查点名的部分
#   scripts/check.sh --status        只报状态,不跑检查(收工守门脚本用它来判断验没验)
#
# 输出:每部分一行 OK / ERROR 和耗时;失败时贴出日志最后 40 行,完整日志的位置也会打出来。
# 退出码:全过是 0,有一项失败是 1。
#
# 通过凭证:每块通过一次,就把它当时所有文件内容的指纹记进 .git/check-pass/<块>
# (含没提交的改动和新建的文件;一个文件里存最近 50 份,因为几个工作目录共用同一个 .git)。
# 一块「有凭证」的意思是:它现在的内容,和某一次通过时一模一样。
# 所以不管提没提交、提了几次、换没换分支、是谁用什么办法改的,内容对得上才算验过。
# 这个脚本自己的内容也算进每一块的指纹:改了检查脚本,所有凭证都作废,要重新查。
# 收工守门脚本(~/.claude/hooks/verify-guard.py)靠 `--status` 的输出判断验没验,
# 所以 --status 那一段的输出格式不要改。
#
# 照着改四处(标了「改这里」):有哪些部分、哪些部分有界面、每部分包含哪些目录、每部分跑什么命令。
# 需要数据库这类环境的测试:能自动连上就连;连不上要在 NOTE 里明说,并设 REMEMBER=0
# (这次不发凭证),不能悄悄跳过后报全过。
# 项目分前后端的,建议再加一块「接口对账」(前端调用的接口后台是不是都有):写一个对账脚本,
# 这块的指纹按「接口清单」算(见 fingerprint 里的说明),并把块名写进 LINK_PARTS。
# 脚本还在跑的时候不要改这个文件(bash 是边读边执行的,会读到一半变样)。

set -u
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
ALL_PARTS="manifest tests"                   # 改这里:项目有哪几部分
# 有界面的部分:检查脚本过了不等于界面对,改了页面还要实际打开看(守门脚本会按这个标记来要求)
# tests 这块含 hooks/ui.tsx(插件在 Claude Code 里的面板和输入框上方的按钮),属于有界面的部分
LOOK_PARTS="tests"                           # 改这里:哪些部分有界面(没有就留空)
# 接口对账那一块的块名(没有就留空)。它的凭证作废说明有一端的接口变了;守门脚本会按这个标记,
# 多要求一句「各端要不要跟着改」的说明(对账只能查地址对不对得上,查不了功能是不是几端都做了)
LINK_PARTS=""
FULL=0
# 通过凭证放在仓库的 .git 里(各个工作目录共用,不进版本管理)
MARK_DIR="$(git rev-parse --git-common-dir 2>/dev/null)/check-pass"
mkdir -p "$MARK_DIR" 2>/dev/null

# 每一块包含哪些目录,结果放进 PATHS。                                  改这里
# 一块依赖另一块时,把被依赖的目录也写进来(它一变,这块的凭证也作废)。
paths_of() {
  case "$1" in
    manifest) PATHS=".claude-plugin commands hooks types" ;;
    tests) PATHS=".claude-plugin commands hooks types" ;;
  esac
}

# 一块当前内容的指纹:它目录下所有文件(纳入版本管理的 + 新建且没被忽略的)加上本脚本,内容合在一起算
fingerprint() {
  # 接口对账那一块不按目录算指纹,按「接口清单」算(清单变了才算变,改注释、改实现不算)。写法示例:
  # if [ "$1" = contract ]; then
  #   { python3 "$ROOT/.claude/contract-check.py" --digest 2>&1; shasum "$SELF" "$ROOT/.claude/contract-check.py" | cut -d' ' -f1; } | shasum | cut -d' ' -f1
  #   return
  # fi
  paths_of "$1"
  # shellcheck disable=SC2086
  { git -c core.quotePath=false ls-files -z -co --exclude-standard -- $PATHS 2>/dev/null \
      | xargs -0 shasum 2>/dev/null; shasum "$SELF" | cut -d' ' -f1; } | shasum | cut -d' ' -f1
}

# 这份内容有没有通过凭证
has_receipt() { grep -qxF "$2" "$MARK_DIR/$1" 2>/dev/null; }
# 发凭证(只留最近 50 份)
give_receipt() {
  has_receipt "$1" "$2" && return
  { cat "$MARK_DIR/$1" 2>/dev/null; printf '%s\n' "$2"; } | tail -n 50 >"$MARK_DIR/$1.tmp" && mv "$MARK_DIR/$1.tmp" "$MARK_DIR/$1"
}
# 收回凭证(这份内容查出问题了)
drop_receipt() {
  [ -f "$MARK_DIR/$1" ] || return
  grep -vxF "$2" "$MARK_DIR/$1" >"$MARK_DIR/$1.tmp"; mv "$MARK_DIR/$1.tmp" "$MARK_DIR/$1"
}

# 只报状态:每块一行,用制表符隔开——块名、OK(有凭证)/ STALE(没有)、指纹、look(有界面)/ link(接口对账)/ -、包含的目录
if [ "${1:-}" = "--status" ]; then
  echo "#check-status v1"
  for p in $ALL_PARTS; do
    fp="$(fingerprint "$p")"; paths_of "$p"
    if has_receipt "$p" "$fp"; then st=OK; else st=STALE; fi
    case " $LOOK_PARTS " in *" $p "*) look=look ;; *) look=- ;; esac
    case " $LINK_PARTS " in *" $p "*) look=link ;; esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$st" "$fp" "$look" "$PATHS"
  done
  exit 0
fi

LOG_DIR="${TMPDIR:-/tmp}/$(basename "$ROOT")-check.$$"
mkdir -p "$LOG_DIR"
PARTS=""
add_part() { case " $PARTS " in *" $1 "*) ;; *) PARTS="$PARTS $1" ;; esac; }

if [ "$#" -eq 0 ]; then
  DESC=""
  for p in $ALL_PARTS; do
    if [ ! -s "$MARK_DIR/$p" ]; then
      add_part "$p"; DESC="$DESC $p(还没有通过凭证)"
    elif ! has_receipt "$p" "$(fingerprint "$p")"; then
      add_part "$p"; DESC="$DESC $p(内容变了,没有凭证)"
    fi
  done
  if [ -z "$PARTS" ]; then
    echo "== 没有要检查的部分:每一块现在的内容都有通过凭证。"
    echo "   要强制全查: scripts/check.sh all"
    rmdir "$LOG_DIR" 2>/dev/null
    exit 0
  fi
  echo "== 检查范围:$DESC"
elif [ "$1" = "all" ]; then
  PARTS="$ALL_PARTS"; FULL=1
  echo "== 检查范围: 全部"
else
  for p in "$@"; do
    case " $ALL_PARTS " in
      *" $p "*) add_part "$p" ;;
      *) echo "ERROR 不认识的部分: $p(可选: $ALL_PARTS,或 all)"; exit 1 ;;
    esac
  done
  echo "== 检查范围:$PARTS(点名)"
fi

FAILED=0
COUNT=0
# run <部分> <说明> <目录> <命令...>
# 通过了就给这块「开跑之前的内容」发凭证(REMEMBER=0 时不发);失败就收回这份内容的凭证。
run() {
  local part="$1" label="$2" dir="$3"; shift 3
  local log="$LOG_DIR/$part.log" start=$SECONDS fp
  fp="$(fingerprint "$part")"
  COUNT=$((COUNT + 1))
  if (cd "$ROOT/$dir" && "$@") >"$log" 2>&1; then
    printf 'OK    %-13s %-36s %3ss %s\n' "$part" "$label" "$((SECONDS - start))" "${NOTE:-}"
    [ "${REMEMBER:-1}" = 1 ] && give_receipt "$part" "$fp"
  else
    FAILED=$((FAILED + 1))
    drop_receipt "$part" "$fp"
    printf 'ERROR %-13s %-36s %3ss 完整日志: %s\n' "$part" "$label" "$((SECONDS - start))" "$log"
    tail -n 40 "$log" | sed 's/^/    | /'
  fi
}

for p in $PARTS; do
  NOTE=""; REMEMBER=1
  case "$p" in                               # 改这里:每部分跑什么;FULL=1 时可以多做慢的(打包等)
    manifest)
      # 没有 tsc(本机没装、也不为检查去装),所以没做 TypeScript 类型检查;
      # 语法和接口用法由 claude plugin validate 解析 register.tsx 时把关。
      NOTE="没查类型(本机无 tsc)"
      REMEMBER=1
      run manifest "JSON 合法 + plugin validate" . sh -c '
        python3 -c "import json,sys
for f in (\".claude-plugin/plugin.json\", \"hooks/hooks.json\"): json.load(open(f))" \
        && claude plugin validate .'
      ;;
    tests)
      NOTE="单元测试 + 渲染测试;没查面板实际观感"
      run tests "claude plugin test" . claude plugin test .
      ;;
  esac
done

if [ "$FAILED" -eq 0 ]; then
  echo "== 结果:$COUNT 项全过"
  rm -rf "$LOG_DIR"
  exit 0
fi
echo "== 结果:$COUNT 项里 $FAILED 项失败"
exit 1
