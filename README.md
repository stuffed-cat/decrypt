> 以下说这么一大堆不如直接看我网站  
> next-cat.com  
> gateway.gitfox.studio  
> 数据都在，无需多少证据  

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


最新进度
已确认读到的内容：

文件系统结构：ext4 超级块校验通过，根目录枚举正常；/data 向下 4 层共 53 项，/var/lib 下的 Docker、containerd、redis 等目录能列出来。
SafeLine WAF 的部署配置：/data/safeline/.env、docker-compose.yaml、resources/mgt/mgt.db（28,672B）、nginx 配置目录，以及 resources/postgres/data 的 PostgreSQL 数据目录结构。
Docker 卷元数据：/var/lib/docker/volumes/metadata.db 已抽出，65,536B，SHA-256 校验前缀 [HASH_PREFIX_1]；image/overlay2/repositories.json 已抽出，10,451B，前缀 [HASH_PREFIX_2]。这两个是元数据文件，不是业务库。
16 个容器的配置：其中 13 个已成功读出，包括 1Panel 自带的 OpenResty、MySQL、PostgreSQL、MongoDB、Redis、Grafana，以及 Halo、AFFiNE、phpMyAdmin、frpc 等。它们暴露了数据卷路径，例如：
/opt/1panel/apps/mysql/mysql/data
/opt/1panel/apps/postgresql/postgresql/data
/opt/1panel/apps/halo/halo/data
/opt/1panel/apps/affine/affine/data/storage
运维记录：/home/[USERNAME]/.bash_history 等小文件已读出，
## 2. 已恢复的虚拟机描述符

从 ZFS inline 对象（dnode bonus / 小文件）直接读出以下 VM 的完整配置：

### 2.1 mail（邮件/应用服务器）

| 文件 | 来源 | 内容摘要 |
|---|---|---|
| `probe_mailvmx.txt` | obj 650 | 4 vCPU / 8 GiB / EFI / pvscsi / vmxnet3 / Ubuntu 24.04.2；磁盘 `[VMNAME]-000001.vmdk` |
| `probe_maildesc.txt` | base VMDK 描述符 | `[VMNAME]-flat.vmdk` = 64 GiB，thin-provisioned，lsilogic |
| `probe_mailsnap.txt` | delta 描述符 | `[VMNAME]-000001-delta.vmdk`，vmfsSparse，parentCID `<REDACTED-CID>` |
| `probe_mailvmsd.txt` | VMSD | 快照「<SNAPSHOT-NAME>」，1 块磁盘 |

### 2.2 web server for ubuntu（Web 服务器）

| 文件 | 来源 | 内容摘要 |
|---|---|---|
| `probe_webvmx.txt` | obj 415 | 16 vCPU / 32 GiB / EFI / pvscsi / vmxnet3 / Ubuntu 24.04.2；磁盘 `[VMNAME]-000001.vmdk` |
| `probe_webbase.txt` | base VMDK 描述符 | `[VMNAME]-flat.vmdk` = 512 GiB，thin-provisioned，lsilogic |
| `probe_webdesc.txt` | delta 描述符 | `[VMNAME]-000001-delta.vmdk`，vmfsSparse |
| `probe_webvmsd.txt` | VMSD | 快照「<SNAPSHOT-NAME>」，1 块磁盘 |

## 3. 已恢复的 ZFS 对象元数据（dnode dump）——脱敏版

通过 `zdb` 在隔离环境读取以下对象的完整 dnode 与 indirect block 指针：

| 对象 | 路径 | 大小 | 层级 | 状态 |
|---|---|---|---|---|
| `<OBJ-1>` | `/web server for ubuntu/web server for ubuntu-flat.vmdk` | 512 GiB | L4 | dnode + L3 根指针可读；SHA-256 已记录 |
| `<OBJ-2>` | `/mail/mail-flat.vmdk` | 64 GiB | L4 | dnode + L3 根指针可读 |
| `<OBJ-3>` | `/mail/mail-000001-delta.vmdk` | 320 MiB | L3 | dnode + L2 根指针可读 |
| `<OBJ-4>` | `/web server for ubuntu/web server for ubuntu-000001-delta.vmdk` | 376 GiB | L4 | dnode + 1802 条 indirect block 行全部可读 |

此外，`<DNODE-DUMP-FILE>`（430 KB）包含整个 dataset 的完整 dnode 树 dump：
- 根目录 `<OBJ-ROOT>`（`/`）的 microzap 列出 41 个顶层条目
- 所有 VM 目录（obj `<DIR-OBJ-LIST>`）的 Fat ZAP / microzap 内容
- 每个文件的 dnode：size、mtime、ctime、gen、mode、parent、links
