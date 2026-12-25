#!/system/bin/sh
T=/sys/kernel/tracing
echo 0 > $T/tracing_on
echo 0 > $T/events/irq/enable
echo 'p:irq/cc commit_creds' >> $T/kprobe_events
echo 'p:irq/sbr skb_rbtree_purge root=$arg1:u64 node=+0($arg1):u64 nusers=+0xec(+0($arg1)):u32 ndestr=+0x60(+0($arg1)):u64 nfclone=+0x7e(+0($arg1)):u8' >> $T/kprobe_events
echo 'p:irq/kf __kfree_skb skb=$arg1:u64 u=+0xec($arg1):u32 d=+0x60($arg1):u64 fr=+0x7e($arg1):u8' >> $T/kprobe_events
echo 'p:irq/shr skb_release_head_state skb=$arg1 destr=+0x60($arg1):u64' >> $T/kprobe_events
echo 'p:irq/kfr kfree_skb' >> $T/kprobe_events
echo 'r:irq/pcr prepare_creds ret=$retval:u64' >> $T/kprobe_events
echo 'p:irq/pco __arm64_sys_getuid o0=@__per_cpu_offset:u64 o1=@__per_cpu_offset+8:u64 o2=@__per_cpu_offset+16:u64 o3=@__per_cpu_offset+24:u64 o4=@__per_cpu_offset+32:u64 o5=@__per_cpu_offset+40:u64 o6=@__per_cpu_offset+48:u64 o7=@__per_cpu_offset+56:u64 o8=@__per_cpu_offset+64:u64 o9=@__per_cpu_offset+72:u64' >> $T/kprobe_events
echo 1 > $T/events/irq/enable
echo 65536 > $T/buffer_size_kb
echo 1 > $T/tracing_on
echo "setup_done=$?"
