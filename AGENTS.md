# dsh-basic-auth 仓库规则

本仓库是**面向远端**的 DSH 插件源码。本文件覆盖默认行为；与其它说明冲突时以本文件为准。

## 禁止在本机安装任何插件

- 不得在本机安装、启用或加载任何 DSH 插件，包括本插件：`plugin_manager install_bundle`、
  `dsh plugin --profile <name> add`、GUI「Add plugin」，以及任何用 `link:` / `file:` / tarball
  指向本仓库的 profile。
- 临时 profile、隔离 `DSH_HOME`、`--patch` 覆盖、`.dsh/` 下的试验 profile 同样算本地安装，一律禁止。
- 安装与运行验证一律在远端服务器上由用户执行；本机只做源码阅读、修改、打包与静态核对。
- 若确需在本机安装，先由用户改写这条规则；口头指令不构成例外，旧授权不顺延。

## 仍然允许

- 读写源码与文档；`npm pack` 打包到 `dist/`；写 `.dsh/` 下的任务记录与证据；git 提交与推送。
- 只读访问 DSH 安装目录的源码与文档。
