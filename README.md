# vivo-4.x-kernel-autopatch

给 **vivo / iQOO 的 Linux 4.9 内核**自动打补丁，使 Magisk 等 root 方案能正常工作。

✅真机验证已支持 Magisk 24.3 / 25.2 / 26.4 / 28.1 / 30.7 / 31.1 。

本仓库基于上游 [4accccc/vivo-4.x-kernel-autopatch](https://github.com/4accccc/vivo-4.x-kernel-autopatch) 的 **Kernel4.9 Python 实现**，去掉了 CSharp / Legacy 两个旧实现，并扩展了对 `4.9.77+` 固件的支持（见「本仓库相对上游的改动」）。

> **警告**：改内核有变砖风险。不理解这个工具在做什么，请不要使用。

---

## 环境要求

- **Python 3.12+**（上游写的是 3.11+，但 `networkx` 要求 `>=3.12`）
- 未压缩的 AArch64 Linux 4.9 内核（不是 `boot.img`）
- Android 8+

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

`requirements.txt` 钉了全部直接依赖和传递依赖的版本（实测环境一致，已在干净的 CPython 3.13.17 虚拟环境里按清单重装并复跑验证）。

---

## 使用

```sh
# 打全部 P1–P6（推荐，也是默认）
python source/autopatch.py kernel.raw kernel-patched.raw

# 只打部分补丁（一般不需要）
python source/autopatch.py kernel.raw kernel-patched.raw --patches 1234

# 只分析不写镜像，输出每条规则的识别结果或失败原因
python source/autopatch.py kernel.raw --diagnose --report report.json
```

输出文件旁会生成 JSON 报告（默认 `<output>.json`），记录每个补丁的地址、原/新字节、推导出的证据和验证结果。

**请在独立的临时目录里运行**，不要放在有重要文件的目录。

### 输入从哪来

用 magiskboot 解包原厂 `boot.img` 得到 `kernel`；若是 `Image.gz-dtb` 形式，解压 gzip 取出裸 `Image`。必须是以 `ARM\x64` 开头的未压缩镜像。

---

## 补丁一览

| 补丁 | 作用 | 漏打的后果 |
|---|---|---|
| P1 | 按路径名拦截 `su` 的比较（`'s'`→`'w'`） | `su` 不可用 |
| P2 | 按 dentry 名拦截 `su` 的比较 | `su` 不可用 |
| P3 | `do_mount_check`（编码的 `/system` 路径） | `/system` 无法 remount，模块不生效 |
| P4 | mount 时的 `check_flags` 清零 | 同上 |
| P5 | 凭据守卫：非 PID 1 进程的可执行文件目录检查 | **Magisk ≥ 25 卡在 dm-verity error 页** |
| P6 | 凭据守卫：PID 1 原生 execve 的一次性标志 | **任何 64 位 magiskinit 必 bootloop** |

**六个全打。** P5/P6 对旧版本 Magisk 没有副作用（24.3、25.2 已在 P1–P6 内核上实测正常），而缺少它们时新版本或 64 位 init 起不来。

---

## 兼容性

| 内核 | 状态 |
|---|---|
| 4.9.77+（vivo Y83A / PD1803，固件 `PD1803_A_1.29.33`） | ✔ P1–P6 全部识别并验证 |
| 其它 4.9.x | 上游声明支持 `4.9.77+`；未在本仓库测试 |

在 `4.9.77+` 上的实测：六处补丁共改 14 字节，P4–P6 通过 unicorn 模拟验证；产出的内核已在真机上运行 Magisk 24.3 / 25.2 / 26.4 / 28.1 / 30.7 / 31.1。

**换固件后偏移全部变化**，工具会重新定位；若某条规则报 `unsupported`，见「排错」。

这个工具**只给内核打补丁**，不处理 SELinux、init 脚本、vendor 框架限制等非内核层面的问题。

---

## 本仓库相对上游的改动

### 1. P5/P6 增加按语义识别的路径（`source/xor_name_loop.py`）

上游的 `inline_system_checks` 用一段 **52 字节的硬编码指令模板**匹配守卫函数里的 "system" 名称比较循环，寄存器名也写死。编译器换一种寄存器分配，同一个循环就认不出来——`4.9.77+` 就属于这种情况，上游对它报 `P5/P6 unsupported`。

本仓库**保留原模板路径不变**，只在它未命中时增加一条按指令语义识别的路径：

- 从 `CMP xN,#0` + `CCMP wM,#6,#0,NE` + `B.NE` 的长度检查出发（名称指针与长度必须来自同一个 dentry）；
- 找到地址连续的比较循环，要求其中恰好有：一个 `LDRB [xN, xI]`（名字字节）、一个 `LDRB [xB,#1]` 且 `xB == T + xI`（表字节）、一个以 `I + 0xA5` 为密钥的 `EOR`、一个 `CMP wI,#5`、一个 `MOV wC, wI`；
- 验证 `T[1..6] ^ 0xA5..0xAA == "system"`、下标从常量 0 开始、长度检查分支支配整个循环、失败边到不了成功边。

寄存器、表地址、循环范围、出口分支全部由输入和数据流推导，**没有硬编码任何固件相关的值**。上游模板路径证明的每一条性质，语义路径同样证明。报告里 `path_decoder.kind` 会标出用的是哪条：`inline-xor-template` 或 `inline-xor-semantic`。

### 2. 去掉 `--magisk-version` / `--bits`

上游用这两个参数按「Magisk 版本 × 位数」选补丁子集，并认为 24.x 的 64 位 init 不需要 P6。但实测 **24.3 的 64 位 init 没有 P6 同样 bootloop**，那张选表是错的；而 P5/P6 对低版本又无副作用。所以删掉这两个参数，任何版本都默认全打。

### 3. 目录结构

只保留 Python 实现，`source/` 直接放源码，`requirements.txt` 在顶层。

---

## 排错

`--diagnose` 对每条规则给出 `identified` / `unsupported` / `error`，并附上该规则的定位思路与常见失败点（`repair_guidance`）。

- **P5/P6 报 `credential guard … expected one candidate, got 0`**：守卫函数没找到。先确认 `do_group_exit` 符号存在，再用 `--diagnose` 看是长度检查、循环结构还是解码不匹配。`unsupported` 只表示「证明失败」，**不等于**这台设备没有这个限制。
- **P1/P2 报 unsupported**：内核里 su 拦截的位置或形式变了。
- 输出文件已存在时工具拒绝覆盖，换个名字或删掉旧文件。

---

## 目录

```
source/
  autopatch.py        命令行入口
  analyzer.py         规则组协调
  kernel.py           内核校验、kallsyms 提取
  program.py          指令级 CFG 恢复
  dataflow.py         符号数据流
  aarch64.py          AArch64 寄存器与分支辅助
  rule_exec_name.py   P1/P2
  rule_mount.py       P3/P4
  rule_exec_guard.py  P5/P6
  xor_name_loop.py    P5/P6 的 "system" 循环语义识别（本仓库新增）
  verify.py           字节核对与 unicorn 模拟
  patch.py            Patch 对象与应用
  errors.py           错误与修复指引
```

---

## Credits

- [Magisk](https://github.com/topjohnwu/Magisk) — boot image unpacking and repacking
- 上游：[4accccc/vivo-4.x-kernel-autopatch](https://github.com/4accccc/vivo-4.x-kernel-autopatch)

---

## Disclaimer

本项目**不**提供或分发任何专有漏洞、机密信息或未公开的漏洞。

所使用的补丁方法均为：**公开已知**、**独立研究**、已在开源社区**公开发表**。本项目只是用公开可用的工具和技术，把一个已有的手工过程自动化。

作者：
- **不**主张对底层方法的所有权
- **不**绕过任何服务端或账号层面的保护
- **不**提供任何商业服务

本工具仅用于**研究与教育目的**。使用者自行承担：如何使用本工具、对设备造成的任何损坏、以及误用导致的任何法律后果。

如果本项目违反了任何政策或当地法规，请开 issue 讨论。
