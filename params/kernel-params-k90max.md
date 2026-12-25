# K90 Max 天玑（MTK 6.12.69）CVE-2026-143204 适配参数

来源：`/workspace/25_设备镜像/boot.img` → kernel 字段（LZ4 legacy，magic `02 21 4c 18` 需先解压；
解压后 41576960 字节，含 .BTF @ file 0x19E8CA4）→ BTF + vmlinux-to-elf 恢复的符号表。

- kernel release: `6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k`
- 链接基址 `_text` = `0xffffffc080000000`（VA_BITS=39，PGTABLE_LEVELS=3，KASLR 2MiB 对齐）
- 配置关键项：CFI_CLANG=y (kCFI), CFI_ICALL_NORMALIZE_INTEGERS=y, SYSVIPC=n, UHID=y,
  SLAB_FREELIST_RANDOM/HARDENED=y, RANDOM_KMALLOC_CACHES=n, KPROBES=y, KPROBE_EVENTS=y,
  KALLSYMS_ALL=y, ARM64_MTE=y, ARM64_PAN/EPAN=y, MODVERSIONS=y, MODULE_SIG_FORCE=n,
  MODULE_FORCE_LOAD=n, IO_URING=y, USER_NS=n

## 漏洞是否未修

`inet_connection_sock`（size 0x5d0）BTF:
`icsk_pmtu_cookie` @0x4f4 → `icsk_ca_ops` @0x4f8，中间**没有** `unhashed_state`（上游 8cc3aef0cb19
在 6.18 才修，6.12.69 stable 未回移）→ **未修，可打**。

## 结构偏移（6.12.69 本机 BTF 实测，与 6.18.21 的对照）

| 结构 | 6.12.69 | 6.18.21 | 备注 |
|---|---:|---:|---|
| `sk_buff` | 248 (0xf8) | 248 | 完全一致：sk 0x18 / destructor 0x60 / fclone 0x7e / truesize 0xe8 / users 0xec |
| `sk_buff_fclones` | 504 | 504 | skb1 0 / skb2 0xf8 / fclone_ref 0x1f0（同） |
| `sock` | 0x348 | 同 | sk_prot 0x28 / sk_rmem_alloc 0xc0（=sk_backlog.rmem_alloc） / sk_memcg 0x128 / sk_reserved_mem 0x160 / sk_forward_alloc 0x164 / sk_wmem_alloc 0x17c（同） |
| `proto` | 456 | 同 | memory_allocated 0x100 / per_cpu_fw_alloc 0x108 / memory_pressure 0x118 / sysctl_mem 0x120（同） |
| `cred` | 184 (0xb8) | 184 | cap_effective 0x40 / cap_permitted 0x38 / cap_bset 0x48（同） |
| `selinux_state` | 0x80 | 0x70 | enforcing @0x0（同）；size 不同但不用 |
| `pipe_buffer` | 40 | 40 | ops 0x10（同） |
| `tcp_sock` | 0x980 | 0x980 | out_of_order_queue 0x650 / ooo_last_skb **0x878**（6.18 是 0x8a0；代码不直接用） |
| `inet_connection_sock` | 0x5d0 | 0x5d8 | icsk_accept_queue 0x430 / icsk_pmtu_cookie 0x4f4 / icsk_ca_ops 0x4f8 / icsk_af_ops 0x500 |

结论：`sk_buff` / `sock` / `proto` / `cred` / `selinux_state.enforcing` / `pipe_buffer`
这些被 exploit 直接使用的偏移**与 6.18.21 完全相同**，fake blob 布局不用改。

## 符号（link-time，直接替换源码里的常量）

| 用途 | 6.18.21 | 6.12.69 K90 Max |
|---|---:|---:|
| `anon_pipe_buf_ops` | 0xffffffc0813b56d0 | **0xffffffc0812c09c8** |
| `commit_creds` | 0xffffffc0802bb708 | **0xffffffc08011be80** |
| `prepare_kernel_cred` | 0xffffffc080560288 | **0xffffffc08011c3a0** |
| `root_user` | 0xffffffc0826d1388 | **0xffffffc0825821f0** |
| `init_user_ns` | 0xffffffc0826d10d8 | **0xffffffc082581f78** |
| `init_ucounts` | 0xffffffc0826d2f08 | **0xffffffc082583b88** |
| `init_groups` | 0xffffffc0826d2a48 | **0xffffffc0825836b8** |
| `init_cred` | — | 0xffffffc0825836c0 |
| `sock_rfree` | 0xffffffc08022efb8 | **0xffffffc080f0ae4c** |
| `sock_rmem_free`（umh 链的 Stage B destructor） | 0xffffffc0810b81ec | **0xffffffc080f1969c** |
| `sock_ofree`（profile 里只被解析，链没用） | 0xffffffc0810b1750 | **0xffffffc080f0b344** |
| `__sock_wfree` | 0xffffffc08047da0c | **0xffffffc080f0ab48** |
| `selinux_state` | 0xffffffc082959630 | **0xffffffc082809bc8** |
| `module_blacklist` | — | 0xffffffc0827df8e0 |
| `__per_cpu_offset` | — | 0xffffffc08255b620 |

探针/读内存用到的其余符号（名字存在，kprobe 直接用符号名即可）：
tcp_check_req 0xffffffc081084704, tcp_v6_syn_recv_sock 0xffffffc08115a800,
inet_csk_clone_lock 0xffffffc08105bd88, inet_child_forget 0xffffffc08105c340,
tcp_disconnect 0xffffffc081062a80, skb_rbtree_purge 0xffffffc0811693c,
prepare_creds 0xffffffc08011b8ac（完整列表见 `symbols-k90max.txt`）。

## 为什么 6.12 也能走通这条链（代码层）

- `sock_rfree`（6.12.69 sock.c:2688）：`atomic_sub(len,&sk->sk_rmem_alloc)` **+ `sk_mem_uncharge(sk,len)`**
- `sock_rmem_free`（6.12.69）：**只有** `atomic_sub(skb->truesize,&sk->sk_rmem_alloc)`，不碰 sk_prot
  → 这才是 umh 链 Stage B 的 destructor：那一关 `sk = selinux_state - 0xc0` 不是真 sock，
  用 sock_rfree 会走到 `sk->sk_prot`→`proto->memory_allocated`（0xffffffc082809b30 处是 0）
  读 0x100 → 内核 NULL 解引用 → panic（症状：ROOT_POST/PURGE_READY 之后立刻崩）
  - `sk_mem_uncharge` → `sk_has_account(sk)`（看 `sk_prot->memory_allocated`）
    → `sk_forward_alloc_add(sk,len)`（写 `sk+0x164`，在 blob 内）
    → `sk_mem_reclaim` → reclaimable≥PAGE_SIZE → `__sk_mem_reclaim` → `sk_memory_allocated_sub`
    → `this_cpu_sub_return(*proto->per_cpu_fw_alloc, pages)` → 与 6.18 同一套 per-cpu 写原语
  - 需要 blob 中 `sk_reserved_mem`(0x160)=0、`sk_memcg`(0x128)=0、`proto->memory_pressure`(0x118)=0
    （fake blob 已 memset 0 / 只写了 0x100、0x108，不冲突）
- `__sock_wfree`（sock.c:2625）：`refcount_sub_and_test(truesize, &sk->sk_wmem_alloc)`，
  `sk = selinux_state - 0x17c`，truesize=1 → enforcing `0x01010101-1=0x01010100` → permissive

## 6.12.69 与 6.18.21 不能共用的两处偏移（BTF 实测）

- `struct tracepoint.funcs` = **0x48 (72)**；6.18.21 是 0x38 (56)（6.12 多了 probestub 指针）
- `struct sock.sk_write_space` = **0x2b0 (688)**；6.18.21 是 0x2b8 (696)
  其余 sock 字段一致：sk_flags 0x60 / sk_wq 0x100 / sk_rmem_alloc 0xc0 /
  sk_omem_alloc 0x170 / sk_wmem_alloc 0x17c

其余（sk_buff/sock_backlog/cred/tcp_sock/fclones/pipe_buffer/binder_proc/
subprocess_info/socket_wq/wait_queue_entry/work_struct/completion/ipv6_txoptions）
与 6.18.21 profile 完全相同，struct page = 64。

profile 由 `work/xring_src/.../uar_profile.json` 改写而来，符号取自 `work/syms.txt`：
anon_pipe_buf_ops 0xffffffc0812c09c8 / user_page_pipe_buf_ops 0xffffffc0812c26c8 /
sock_ofree 0xffffffc080f0b344 / sock_rmem_free 0xffffffc080f1969c / sock_rfree 0xffffffc080f0ae4c /
sock_wfree 0xffffffc080f0a8bc / sock_def_wakeup 0xffffffc080f0cd2c /
aio_poll_wake 0xffffffc0804e2190 / call_usermodehelper_exec_work 0xffffffc080106930 /
selinux_state 0xffffffc082809bc8 / module_notify_list 0xffffffc0826077e8 /
__tracepoint_sys_exit 0xffffffc08271b2c0
