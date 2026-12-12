# CMSS bench

支持全部 13 个目标的镜像重建、容器内 CMSS 多实例运行和去重语料的 gcov 回放。镜像构建、框架测试、实际 bench 和独立 E2E 分别验证；两阶段均成功才返回 0，完整验收状态以对应源码的实际执行报告为准。

在项目根目录运行（宿主机需 Python 3.11+、Docker CLI 和可用的 Docker daemon）：

```bash
python3 cmss_bench.py rebuild live555
python3 cmss_bench.py rebuild live555 --tag candidate
python3 cmss_bench.py bench live555 65 --tag candidate --instances 3

# 列出适配器、只读检查全部本地配置/资源/源码摘要
python3 cmss_bench.py list
python3 cmss_bench.py preflight all

# 单目标示例；target 可替换为下表任意名称
python3 cmss_bench.py rebuild lightftp --tag candidate
python3 cmss_bench.py bench lightftp 60 --tag candidate --instances 3

# 串行执行全部 13 个目标；逐目标保留 PASS/FAIL/BLOCKED
python3 cmss_bench.py rebuild all --tag candidate
python3 cmss_bench.py bench all 60 --tag candidate --instances 3
```

镜像名为 `cmss-<target>:<tag>`，默认 `latest`。若同名镜像存在，先执行不带 force 的删除；删除失败立即停止。构建可使用 Docker 缓存，初次安装依赖需要网络，不自动下载 CMSS 或目标源码。批量结果为 `target/bench/all/日期-时间/batch.json`，任一目标失败或阻塞，整批返回非零；`preflight` 的 READY 仅表示静态输入齐全。

| target | ProFuzzBench subject | 协议/端口 | 额外资源或状态 |
| --- | --- | --- | --- |
| live555 | RTSP/Live555 | TCP RTSP/8554 | 媒体 |
| bftpd | FTP/BFTPD | TCP FTP/21 | 账号、文件目录 |
| lightftp | FTP/LightFTP | TCP FTP/2200 | 配置、证书、文件目录 |
| proftpd | FTP/ProFTPD | TCP FTP/21 | 账号、scoreboard |
| pureftpd | FTP/PureFTPD | TCP FTP/21 | 账号、文件目录 |
| exim | SMTP/Exim | TCP SMTP/25 | 配置、spool |
| openssh | SSH/OpenSSH | TCP SSH/22 | 固定测试主机密钥、OpenSSL 1.0.2 |
| openssl | TLS/OpenSSL | TCP TLS/4433 | 证书、密钥 |
| forked-daapd | DAAP/forked-daapd | TCP HTTP/3689 | 数据库、媒体、D-Bus、Avahi、FFmpeg 4.4.4 |
| dcmtk | DICOM/Dcmtk | TCP DICOM/5158 | 字典、存储目录 |
| dnsmasq | DNS/Dnsmasq | UDP DNS/5353 | 本地固定解析配置 |
| tinydtls | DTLS/TinyDTLS | UDP DTLS12/20220 | 握手语料 |
| kamailio | SIP/Kamailio | UDP SIP/5060 | pjsua/5068、CLI/34254、音频 |

构建仅 COPY 当前 CMSS 构建文件、公共适配层及当前 `bench/<target>/` 的本地源码和资源。目标 Dockerfile 的专用忽略规则排除旧 target、runs、Git、其他目标和缓存，不修改根 Dockerfile 的上下文规则。

基础镜像按摘要固定，直接构建依赖按各目标 `apt-packages.lock` 固定版本；完整已安装包版本、编译器版本及源码清单保存在镜像 `/opt/cmss-metadata/build.json`。每个目标的 fuzz/gcov 构建均使用相同的共用行为补丁，编译器包装器保证旧 Makefile 覆盖 CFLAGS 时仍保留 AFL 或 gcov 插桩。源码归档、固定 revision、许可证位置和摘要见各目标 `SOURCE.md` / `sources.json`。

每次重建的命令、配置、日志、来源摘要和镜像 ID 保存到 `target/bench/<target>/日期-时间/`。重建后核对镜像中实际源码与本地输入，运行期间输入变化则返回失败。

bench 使用已有镜像，不自动重建。新增运行器后需先 rebuild；旧镜像缺少对应 API 时明确报错。宿主机要求 Linux x86_64、可用的 Docker，以及创建网络/挂载命名空间的权限。容器增加 SYS_ADMIN、NET_ADMIN 能力，为每个真实 afl-fuzz 创建独立网络命名空间，保留共享 IPC 和 fuzzer 工作目录；新增目标另创建独立挂载命名空间，将实例状态绑定至 `/opt/cmss-state`，隔离 `/run`、`/tmp`。新增目标使用 `apparmor=unconfined` 以允许 bind mount，保留 Docker 默认 seccomp；不使用 privileged 或宿主机 IPC/网络。受主机策略限制时记录失败/阻塞，不降级为共享端口或目录。

默认结果使用日期时间目录，也可传 `--output` 指定尚不存在的目录。保存 `request.json`、`result.json`、容器日志、`fuzzing.json`、原始队列、种子去重清单、coverage 的逐样本日志、JSON/CSV/HTML 及 gcov 数据归档。只有全部 fuzzer 进入循环后才计时，gcov 回放时间另计。

种子时间是约每秒扫描的首次观察时间，不是精确发现时刻。启动阶段样本在曲线中归入时间 0，退出后才观察到的样本标记 final_snapshot，不能算到更早时间。覆盖率包含各实例队列的并集，不混入 crashes/hangs。服务器退出码只记录，不要求为 0；coverage 回放超时不计失败，记录 `timed_out`、超时阶段和已有覆盖率，必要的强制清理也保留记录。超时样本没有新增 gcov 数据时标记 `gcov_flushed=false`，不因此判失败；非超时样本仍检查 gcov 落盘。信号退出但已保存数据的样本标记 `coverage_partial=true`，汇总为 `partial_samples`，覆盖范围只包括异常退出前已保存的部分。格式损坏、回放器执行错误和 gcov/gcovr 错误仍记为失败。

`config.toml` 的 `[bench.coverage]` 是 bench 内的回放配置，必须存在；参数使用数组，不经 shell 求值。第一版不接受由 CMSS 管理的 AFL 输出/调度参数，也不能跳过 coverage 后宣称完整实验成功。

`make e2e` 是独立本地可运行性验收，不导入 bench，也不构建或启动 Docker；它与完整 bench 的实验结果分别报告。

新增目标的适配差异：FTP 文件目录在每次目标 main 前重置，两种构建均通过公共链接适配关闭真实 chroot，以保持同一协议行为及 gcov 路径可访问；这不是服务器生产部署配置。Exim 使用本地接收配置和私有 spool；OpenSSH 使用来自 ProFuzzBench TLS 样例的固定测试 RSA 密钥及锁定的 OpenSSL 1.0.2；DAAP 仅启用本次 DAAP 协议所需功能，关闭 WebSocket 管理界面，使用本地 FFmpeg 4.4.4，私有 D-Bus/Avahi 随 fuzzer 退出；DNS 关闭 DHCP/TFTP 并使用本地固定解析，避免依赖外网；SIP 每次服务器迭代重启同版本 pjsua，callee 随本次服务器退出，异常提前退出计为基础设施失败。

新增目标的 coverage 构建使用 SIGRTMIN+4，通常通过 self-pipe 唤醒普通线程后退出并写出 gcov，不在信号处理函数中调用 exit。ProFTPD 在主线程信号检查点退出，避免辅助线程与 capabilities/身份切换冲突；PureFTPD 的 coverage 会话退出使用 `exit()` 触发 gcov 回调；TinyDTLS 仅在 coverage 构建中增加报文处理前后的 gcov 检查点，保存已完成的工作并防止重复累计。各 `SOURCE.md` 保留初始导入阶段说明，现行退出机制以本节及实际补丁为准。回放通过 `/proc` 观察 TCP/UDP 绑定状态，不额外建立会消耗单连接服务器的探测连接。回放结束或超时后均给予独立退出宽限时间，尝试保存 gcov，再清理本轮进程。coverage 的运行配置、服务日志和状态文件保存在 `coverage/runtime/state/`。

等待参数对齐原版 ProFuzzBench：大多数目标服务器限时 3 秒，DAAP 为 10 秒并从服务器启动起等待 1 秒再回放；Exim 不设整条回放时限，配置 `per_sample_timeout_seconds=0` 表示禁用此时限。`replay_args` 的两个等待参数按实现分别为 poll 毫秒数、socket 超时微秒数：一般为 `1/1000`，SSH 为 `10/1000`，DTLS 为 `30/1000`，TLS、SMTP 为 `100/1000`，DAAP 为 `100/10000`。报告分别统计失败数、超时数，以及没有新增 gcov 数据的超时样本数。

## 离线导出状态图

在宿主机执行 `python3 cmss_bench.py union-ipsm DIRECTORY`，将已有实验的状态图写入 `DIRECTORY/union_ipsm.dot`，无需 Docker。优先读取 `runtime/master/ipsm.dot` 并保留原有颜色。主图损坏时保留旧输出。

仅当主图缺失时，合并历史 `runtime/fuzzerN/ipsm.dot`。实例数依次取自 `request.json`、`result.json` 或目录编号。相同节点或有向边的颜色冲突时保留蓝色。完整成功返回 0，部分或全部图无效返回 1（仅有有效图时更新输出），元数据或写入错误返回 2。

## 成功验收标准

先执行只读预检，再逐目标 rebuild 和至少 60 秒 bench；默认 3 个实例。框架检查和独立本地 E2E 命令为：

```bash
python3 -m unittest discover -s bench/tests -v
make e2e
```

框架测试的 ProFuzzBench 参考参数保存在 `tests/fixtures/profuzzbench-reference.json`，记录上游提交号及原始脚本摘要，不依赖本地 `profuzzbench/` 克隆。构建仍需要项目当前的 `Makefile`、`src/` 和 `tests/instrumentation/`；这些核心重构应先于 bench 提交进入版本历史。

完整迁移验收必须同时满足以下条件，不能由静态 READY、历史结果或单个 Live555 E2E 代替：

1. 每个目标均以当前工作区 CMSS、本地固定源码和共用补丁完成 fuzz/gcov 双构建；CMSS 插桩自检、`test-fuzz`、目标 AFL 标记及 `.gcno` 检查均成功，保存工具版本、源码摘要、构建日志和镜像 ID。缺资源/依赖为 BLOCKED，编译失败为 FAIL。
2. 每轮由一个 CMSS 启动至少 2 个真实 afl-fuzz，默认 3 个；核对二进制、父子关系、各实例独立网络和挂载命名空间，以及账号、数据库、辅助服务端口、PID/日志文件无冲突。同步后的原始样本仍访问各自相同端口，运行文件与共享种子路径均可访问；应结合导入日志和目标响应核对同步样本可用性。
3. 所有实例进入 fuzzing 循环后共同运行至少 60 秒。CMSS、每个 fuzzer 及所需辅助服务均存活；逐秒有读取进展，结束后各自 `execs_done` 增长。不得将 `fuzzer_stats` 短时间未刷新当作无进展。
4. 到期发送 SIGINT，CMSS 在宽限内返回 0，每个 fuzzer 均有正常退出标记；无强制清理、残留进程或共享内存。每个实例及全局位图完整导出。没有新种子或崩溃不构成失败。
5. 对全部实例结构化队列的并集按 SHA256 去重，保留来源和首次观察时间；所有样本均有回放记录，无损坏格式、回放器执行错误或 gcov/gcovr 错误。服务器退出码与超时不作为失败条件，超时样本记录是否写出新增 gcov；非超时样本仍检查 gcov 落盘。每个样本重置服务器状态，fuzz/gcov 使用一致的协议行为、资源和配置，并用正常请求序列核对关键响应与 AFL 位图区分能力。
6. 生成非空的目标行/分支覆盖率、`coverage.json`、`coverage.csv`、HTML、gcov 数据归档；保存分子、分母及源码范围。`fuzzing.json`、`coverage/result.json`、宿主 `result.json` 均为 PASS，命令返回 0；任一阶段失败即完整 bench 失败，部分报告只作失败证据。
7. 分别验证缺少源码/镜像/权限、无效参数、CMSS/fuzzer 启动失败、中途退出或停止超时，以及损坏样本、回放器执行错误均返回非零且保留原因；coverage 服务器非零退出和回放超时按上述规则记录并继续。全目标批次必须有 13 个独立结果，任一 FAIL/BLOCKED 都不能算整批通过。
8. 最终源码另通过独立本地 `make e2e`：至少 2 个真实实例全部就绪后共同运行至少 60 秒并正常退出。该项不验证各目标构建或 gcov，因此与全目标 bench 分别记录。

回放判定调整通过 bench 单元测试；镜像构建及全目标运行结果仍须以各轮实际报告为准，单元测试不代替完整 bench 验收。
