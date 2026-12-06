# 03: 核心集中取种/交种主循环贯通与本地队列收缩

**What to build:** 打通运行期“执行器按轮取种变异 -> 发现新覆盖后单向交种入池”的完整集中调度主循环，并收缩删除旧的本地种子队列与跨实例广播重放链路。执行器每轮通过 `GET_SEED` 请求下一轮任务；主控进程支持状态感知模式（先支持 `RANDOM` 与 `ROUND_ROBIN` 状态及种子选择）与非状态感知模式，预先计算好有效的 `(target_state_id, M2_start_region_ID, M2_region_count, perf_score)` 连同主种子字节及 `regions` 偏移通过下行载荷槽返回（池中仅有单个或少量种子时允许多个实例并发领取同一种子开展随机变异）。执行器接收任务后通过客户端协议端点适配薄层处理（同端口零开销直通，宿主机多端口配置适配器时自动改写为本实例端口，不可迁移跨端口种子安全跳过），完成 `fuzz_one` 变异与目标发送；一旦抢占到共享 `cvg_map` 新覆盖位，在本地解析请求 `regions` 与响应状态序列后通过 `SUBMIT_SEED` 提交给主控进程，主控进程执行规范化内容的完整 64 字节二进制 SHA-512 去重校验后直接入全局种子池、更新全局状态图并落盘至 `master/`，不再向其余实例广播同步重放。同时彻底移除执行器本地持久 `queue` 及实例目录下的 `queue/`、`replayable-queue/`、`ipsm.dot`（保留 `fuzzer_stats`、`plot_data` 与本地 `replayable-crashes/`、`replayable-hangs/`）。

**Blocked by:** 02: 动态共享内存载荷槽与 sid=0 引导建池闭环

**Status:** ready-for-agent

- [ ] 执行器不再持有本地持久种子链表，运行期仅通过 `GET_SEED` / `SEED_TASK` 从主控进程获取待变异种子，并在每轮 `fuzz_one` 结束时立即释放本轮种子内存
- [ ] 主控进程在状态感知（`RANDOM` / `ROUND_ROBIN`）与非状态感知两种模式下均能返回保证 `M2` 区间合法的任务载荷，单初始种子场景下多个实例可无饥饿并发取种变异
- [ ] 运行期新种子通过 `SUBMIT_SEED` 上报后，主控进程按规范化消息序列完成完整二进制 SHA-512 去重与结构合法性校验，新种子即时入池并写入 `master/queue/`、`master/replayable-queue/`（新增状态路径时刷新 `master/ipsm.dot`），无跨实例广播重放开销
- [ ] 同命名空间异构端口部署下：启用协议适配器时客户端接收薄层正确将取回种子改写至本实例端口且不串扰其他实例端口；`adapter=none` 或包含不可迁移外部字面量的跨端口种子被安全拒收并自动请求下一轮种子；独立网络命名空间同端口部署下零改写直通
- [ ] `fuzzer<sid>/` 目录仅生成 `fuzzer_stats`、`plot_data`、`replayable-crashes/` 与 `replayable-hangs/`，不再产生实例级 `queue/`、`replayable-queue/` 或 `ipsm.dot`，崩溃与超时样本仍能本地去重落盘
- [ ] 进程内协同会话测试与更新后的多进程网络隔离测试全部通过，且至少 3 个真实执行器实例的 60 秒端到端验收（`make e2e`）通过
