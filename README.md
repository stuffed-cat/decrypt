所以如果你使用的是ZFS这种专门为可恢复设计的FileSystem
所以 zpool import 应该能直接成功——根块在完好区、uberblock 在盘尾也完好、indirect blocks 也完好。
唯一的问题是：前 1027MiB 里如果有 data block 被密文覆盖，那些 block 的 checksum 会 fail，但 ZFS 的 copy-on-write 特性意味着只要 uberblock 指向的 rootbp 能读，  
```
┌──────────────────────────────────────────────┐  
│  HDD 0..11 布局                               │  
│                                              │  
│  [0 ─── 1027MiB]  ← 密文破坏区（勒索覆写）     │  
│  [1027MiB ─── 464GiB]  ← 明文完好区 ✓         │  
│                                              │  
│  根块 DVA 位置：                               │  
│    DVA0: HDD5+6  @ 0x2E62185000  ← 在完好区内 │  
│    DVA1: HDD9+10 @ 0x1494B40000 ← 在完好区内  │  
│    DVA2: HDD1+2  @ 0x34566F3000 ← 在完好区内  │  
└──────────────────────────────────────────────┘  
```
For VMs, the first 1027MiB is almost insignificant. The system itself likely exceeds this amount

根块可读（偏移修正后 Fletcher-4 MATCH）
密文只破坏了前 1027MiB（每块盘的前 ~1GiB 被勒索软件覆写）
这个 ddump 证明 object 264 的 L3 block 完好
那整个 pool 的状态就是：只有每块盘最前面那一小条被加密了，后面 463GiB 全是明文——  
而对于VM，前1027MiB重要？不重要,通常来说都是无关数据  
哦，对了，我们在计划把我们解密的过程和资料完整上传并开源，目前包含ext4 toolkit和其他东西，时间太紧缺，来不及。会完善repo  
期待我明天的上传？hack————


## 1. 池身份与拓扑（已恢复）

| 项目 | 值 |
|---|---|
| 池名 | `RIAD6 iSCSI`（原文拼写） |
| Pool GUID | `0xd67ed7e22357b5a2` |
| 原始主机名 | `truenas` |
| 拓扑 | 单个 `raidz` vdev，`nparity=1`（RAID-Z1） |
| 成员盘 | HDD1–HDD12（成员编号 0–11），GUID 与分区 UUID 逐一对应 |
| 最新 uberblock | `txg=10720638`，SPA version 5000，software version 5000 |
| 根块 DVA | DVA0=HDD5+6 @ `0x2E62185000`；DVA1=HDD9+10 @ `0x1494B40000`；DVA2=HDD1+2 @ `0x34566F3000` |

**关键修正**：此前 `zdb -e` 报 `cannot open rootbp [error=5]`，原因是偏移算错了 1 MiB。修正后三份根块副本的 Fletcher-4 校验全部 MATCH（`check_rootbp_fixed.py` + `evidence_fixed/` 36 × 512 KiB 块）。

**密文破坏范围**：仅每块盘的前 ~1027 MiB 被勒索密文覆写；其余 ~463 GiB 为明文完好区。根块 DVA 均落在完好区内。
